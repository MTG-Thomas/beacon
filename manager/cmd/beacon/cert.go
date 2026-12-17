// Certificate lifecycle tooling: `beacon cert inspect|rotate|import`.
//
// These commands extend the lab `gen-cert` lane (see gencert.go) without
// dangerous defaults:
//
//   - inspect is read-only: it never creates, rewrites, or chmods a file.
//   - rotate and import write only behind the exact operator confirmation
//     strings ROTATE / IMPORT, refuse to overwrite existing material
//     without --force, and preserve any replaced pair under backup-<ts>/
//     for rollback.
//   - Nothing here applies configuration or restarts a running manager:
//     a written pair takes effect only when an operator restarts the
//     manager against it, and PnP devices then pin the new CA Pin.
//
// Output carries public material only: subjects, SANs, validity windows,
// and SHA-256 fingerprints / the PnP ca-sha256 pin. Private key bytes are
// never printed.
package main

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// certRotateConfirm / certImportConfirm are the exact, case-sensitive
	// confirmation strings rotate and import require. They guard against
	// script accidents; they are not authentication (anyone who can run
	// this binary can already write the target directory).
	certRotateConfirm = "ROTATE"
	certImportConfirm = "IMPORT"

	certRotateWarning = "warning: rotating the CA de-provisions every device pinned to the old trust (migration window required); re-enroll devices with the new ca-sha256 before retiring the old pair"
	certNoApplyNote   = "note: files written only; nothing was applied or restarted. Restart the manager manually against the new pair, then re-enroll devices."

	certFileCA     = "ca.pem"
	certFileServer = "server.pem"
	certFileKey    = "server.key"

	maxCertPEMBytes = 1 << 20
)

// certNow is the clock for validity checks; tests mint fixtures relative
// to the real clock instead of overriding it.
func certNow() time.Time { return time.Now().UTC() }

// runCert dispatches `beacon cert <subcommand>`.
func runCert(args []string, out, errOut io.Writer) error {
	if len(args) == 0 {
		return errors.New("cert: subcommand required (inspect, rotate, import)")
	}
	switch args[0] {
	case "inspect":
		return runCertInspect(args[1:], out, errOut)
	case "rotate":
		return runCertRotate(args[1:], out, errOut)
	case "import":
		return runCertImport(args[1:], out, errOut)
	default:
		return fmt.Errorf("cert: unknown subcommand %q (inspect, rotate, import)", args[0])
	}
}

// --- shared parsing / validation helpers ---

// certField renders an operator- or certificate-supplied string on one
// output line: control characters (including newlines that could forge
// report lines) collapse to a space.
func certField(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

// readCertBytes reads one PEM input file with a size bound. Errors name
// the role and path only, never file contents.
func readCertBytes(path, role string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cert: cannot read %s file %s", role, path)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, fmt.Errorf("cert: %s path %s must be a regular file", role, path)
	}
	if st.Size() <= 0 || st.Size() > maxCertPEMBytes {
		return nil, fmt.Errorf("cert: %s file %s unreadable or too large", role, path)
	}
	buf := make([]byte, st.Size())
	n := 0
	for n < len(buf) {
		m, err := f.Read(buf[n:])
		n += m
		if err != nil {
			if n == len(buf) {
				break
			}
			return nil, fmt.Errorf("cert: %s file %s unreadable", role, path)
		}
	}
	return buf, nil
}

// parseFirstCert decodes and parses the first CERTIFICATE PEM block.
func parseFirstCert(pemBytes []byte, role string) (*x509.Certificate, error) {
	rest := pemBytes
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return nil, fmt.Errorf("cert: %s PEM contains no certificate", role)
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("cert: %s certificate unparseable", role)
		}
		return cert, nil
	}
}

// parsePrivateKey parses a PEM private key (PKCS#8, PKCS#1, or EC) and
// returns it as a crypto.Signer. The key itself never reaches output.
func parsePrivateKey(pemBytes []byte) (crypto.Signer, error) {
	rest := pemBytes
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return nil, errors.New("cert: key PEM contains no private key")
		}
		if !strings.Contains(block.Type, "PRIVATE KEY") {
			continue
		}
		if signer, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
			if s, ok := signer.(crypto.Signer); ok {
				return s, nil
			}
			return nil, errors.New("cert: private key type unsupported")
		}
		if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
			return key, nil
		}
		if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
			return key, nil
		}
		return nil, errors.New("cert: private key unparseable")
	}
}

// publicKeysEqual compares two public keys by their PKIX encoding.
func publicKeysEqual(a, b crypto.PublicKey) bool {
	ab, err1 := x509.MarshalPKIXPublicKey(a)
	bb, err2 := x509.MarshalPKIXPublicKey(b)
	return err1 == nil && err2 == nil && bytes.Equal(ab, bb)
}

// certFingerprint is the SHA-256 of the DER encoding (the conventional
// certificate fingerprint). It is public material.
func certFingerprint(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

// pnpCAPin is the exact value devices pin: lowercase hex SHA-256 of the
// exact ca.pem bytes served at /pnp/ca/pem (see enroll.LoadCA).
func pnpCAPin(caPEM []byte) string {
	sum := sha256.Sum256(caPEM)
	return hex.EncodeToString(sum[:])
}

// validityProblems reports expiry / not-yet-valid problems for cert at now.
func validityProblems(role string, cert *x509.Certificate, now time.Time) []string {
	var problems []string
	if now.After(cert.NotAfter) {
		problems = append(problems, fmt.Sprintf("%s certificate expired at %s", role, cert.NotAfter.UTC().Format(time.RFC3339)))
	}
	if now.Before(cert.NotBefore) {
		problems = append(problems, fmt.Sprintf("%s certificate not yet valid until %s", role, cert.NotBefore.UTC().Format(time.RFC3339)))
	}
	return problems
}

// sanProblems checks the server cert carries SANs and, when expected
// hosts/IPs are named, that each expected SAN is present.
func sanProblems(leaf *x509.Certificate, wantHosts []string, wantIPs []net.IP) []string {
	var problems []string
	if len(leaf.DNSNames) == 0 && len(leaf.IPAddresses) == 0 && len(leaf.EmailAddresses) == 0 && len(leaf.URIs) == 0 {
		problems = append(problems, "server certificate has no SANs (modern TLS clients require DNS or IP SANs)")
	}
	for _, want := range wantHosts {
		found := false
		for _, dns := range leaf.DNSNames {
			if strings.EqualFold(dns, want) {
				found = true
				break
			}
		}
		if !found {
			problems = append(problems, fmt.Sprintf("SAN mismatch: server certificate missing expected DNS SAN %s", certField(want)))
		}
	}
	for _, want := range wantIPs {
		found := false
		for _, ip := range leaf.IPAddresses {
			if ip.Equal(want) {
				found = true
				break
			}
		}
		if !found {
			problems = append(problems, fmt.Sprintf("SAN mismatch: server certificate missing expected IP SAN %s", want.String()))
		}
	}
	return problems
}

// keyMatchProblem compares a signer against the leaf public key.
func keyMatchProblem(leaf *x509.Certificate, key crypto.Signer) string {
	if key == nil {
		return "server private key missing"
	}
	if !publicKeysEqual(leaf.PublicKey, key.Public()) {
		return "server private key does not match server certificate"
	}
	return ""
}

// chainProblem verifies the leaf signature chains to the CA.
func chainProblem(ca, leaf *x509.Certificate) string {
	if err := leaf.CheckSignatureFrom(ca); err != nil {
		return "server certificate does not chain to CA"
	}
	return ""
}

// certPair is parsed CA + server + optional key material.
type certPair struct {
	CAPEM     []byte
	ServerPEM []byte
	KeyPEM    []byte
	CA        *x509.Certificate
	Server    *x509.Certificate
	Key       crypto.Signer
	HasKey    bool
	CAErr     error
	ServerErr error
	KeyErr    error
}

// pairProblems is the full validation list for a parsed pair. keyRequired
// distinguishes import (key mandatory) from best-effort analysis.
func pairProblems(p *certPair, now time.Time, wantHosts []string, wantIPs []net.IP, keyRequired bool) []string {
	var problems []string
	if p.CAErr != nil {
		problems = append(problems, p.CAErr.Error())
	}
	if p.ServerErr != nil {
		problems = append(problems, p.ServerErr.Error())
	}
	if p.CA != nil {
		if !p.CA.IsCA {
			problems = append(problems, "CA certificate is not a CA (IsCA false)")
		}
		problems = append(problems, validityProblems("CA", p.CA, now)...)
	}
	if p.Server != nil {
		problems = append(problems, validityProblems("server", p.Server, now)...)
		problems = append(problems, sanProblems(p.Server, wantHosts, wantIPs)...)
		if len(p.Server.ExtKeyUsage) > 0 {
			ok := false
			for _, eku := range p.Server.ExtKeyUsage {
				if eku == x509.ExtKeyUsageServerAuth || eku == x509.ExtKeyUsageAny {
					ok = true
					break
				}
			}
			if !ok {
				problems = append(problems, "server certificate extKeyUsage does not include serverAuth")
			}
		}
	}
	if p.CA != nil && p.Server != nil {
		if cp := chainProblem(p.CA, p.Server); cp != "" {
			problems = append(problems, cp)
		}
	}
	if p.KeyErr != nil {
		problems = append(problems, p.KeyErr.Error())
	} else if keyRequired && !p.HasKey {
		problems = append(problems, "server private key missing")
	}
	if p.Server != nil && p.Key != nil {
		if kp := keyMatchProblem(p.Server, p.Key); kp != "" {
			problems = append(problems, kp)
		}
	}
	return problems
}

// parseCertPair parses known-present PEM blobs without writing anything.
func parseCertPair(caPEM, serverPEM, keyPEM []byte) *certPair {
	p := &certPair{CAPEM: caPEM, ServerPEM: serverPEM, KeyPEM: keyPEM}
	p.CA, p.CAErr = parseFirstCert(caPEM, "CA")
	p.Server, p.ServerErr = parseFirstCert(serverPEM, "server")
	if keyPEM != nil {
		p.HasKey = true
		p.Key, p.KeyErr = parsePrivateKey(keyPEM)
	}
	return p
}

// joinSANs renders one SAN category or "-" when empty.
func joinSANs(values []string) string {
	if len(values) == 0 {
		return "-"
	}
	clean := make([]string, len(values))
	for i, v := range values {
		clean[i] = certField(v)
	}
	return strings.Join(clean, ",")
}

func ipSANs(ips []net.IP) string {
	if len(ips) == 0 {
		return "-"
	}
	parts := make([]string, len(ips))
	for i, ip := range ips {
		parts[i] = ip.String()
	}
	return strings.Join(parts, ",")
}

func uriSANs(uris []*url.URL) string {
	if len(uris) == 0 {
		return "-"
	}
	parts := make([]string, len(uris))
	for i, u := range uris {
		parts[i] = certField(u.String())
	}
	return strings.Join(parts, ",")
}

// printCertLines prints one certificate section. expired/notYetValid are
// computed against now.
func printCertLines(out io.Writer, role string, cert *x509.Certificate, now time.Time) {
	fmt.Fprintf(out, "%s subject=%s\n", role, certField(cert.Subject.String()))
	fmt.Fprintf(out, "%s issuer=%s\n", role, certField(cert.Issuer.String()))
	fmt.Fprintf(out, "%s serial=%s\n", role, certField(cert.SerialNumber.Text(16)))
	fmt.Fprintf(out, "%s dns-sans=%s\n", role, joinSANs(cert.DNSNames))
	fmt.Fprintf(out, "%s ip-sans=%s\n", role, ipSANs(cert.IPAddresses))
	fmt.Fprintf(out, "%s email-sans=%s\n", role, joinSANs(cert.EmailAddresses))
	fmt.Fprintf(out, "%s uri-sans=%s\n", role, uriSANs(cert.URIs))
	fmt.Fprintf(out, "%s not-before=%s\n", role, cert.NotBefore.UTC().Format(time.RFC3339))
	fmt.Fprintf(out, "%s not-after=%s\n", role, cert.NotAfter.UTC().Format(time.RFC3339))
	fmt.Fprintf(out, "%s expired=%t\n", role, now.After(cert.NotAfter))
	fmt.Fprintf(out, "%s not-yet-valid=%t\n", role, now.Before(cert.NotBefore))
	fmt.Fprintf(out, "%s is-ca=%t\n", role, cert.IsCA)
	fmt.Fprintf(out, "%s sha256-fingerprint=%s\n", role, certFingerprint(cert))
}

// parseExpectedSANFlags validates --ip values into net.IPs.
func parseExpectedSANFlags(ips stringList) ([]net.IP, error) {
	parsed := make([]net.IP, 0, len(ips))
	for _, raw := range ips {
		ip := net.ParseIP(strings.TrimSpace(raw))
		if ip == nil {
			return nil, fmt.Errorf("cert: invalid --ip %q", raw)
		}
		parsed = append(parsed, ip)
	}
	return parsed, nil
}

// existingCertTargets lists trio files already present in dir and rejects
// non-regular targets (directories, symlinks) that a write must not follow.
func existingCertTargets(dir string) ([]string, error) {
	var present []string
	for _, name := range []string{certFileCA, certFileServer, certFileKey} {
		path := filepath.Join(dir, name)
		st, err := os.Lstat(path)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, fmt.Errorf("cert: cannot stat %s", path)
		}
		if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
			return nil, fmt.Errorf("cert: target %s exists and is not a regular file; refusing to overwrite", path)
		}
		present = append(present, name)
	}
	return present, nil
}

// writeCertBytes writes path with O_CREATE|O_TRUNC then chmods to perm
// (repairing a pre-existing world/group-readable key on rewrite).
func writeCertBytes(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return fmt.Errorf("cert: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("cert: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("cert: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("cert: %w", err)
	}
	if err := os.Chmod(path, perm); err != nil {
		return fmt.Errorf("cert: %w", err)
	}
	return nil
}

// writeCertBytesExclusive is writeCertBytes with O_EXCL, for backups that
// must never clobber an earlier preserved pair.
func writeCertBytesExclusive(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return fmt.Errorf("cert: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("cert: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("cert: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("cert: %w", err)
	}
	if err := os.Chmod(path, perm); err != nil {
		return fmt.Errorf("cert: %w", err)
	}
	return nil
}

func certPermFor(name string) os.FileMode {
	if name == certFileKey {
		return 0600
	}
	return 0644
}

// preserveExistingPair copies the present trio files into
// dir/backup-<UTC timestamp>/ (suffixed on collision) before an operator
// authorized --force overwrite, keeping the old pair for rollback. It
// returns the backup directory path, or "" when nothing existed.
func preserveExistingPair(dir string, present []string, now time.Time) (string, error) {
	if len(present) == 0 {
		return "", nil
	}
	base := filepath.Join(dir, "backup-"+now.UTC().Format("20060102T150405Z"))
	backupDir := base
	for i := 2; ; i++ {
		st, err := os.Lstat(backupDir)
		if os.IsNotExist(err) {
			break
		}
		if err != nil {
			return "", fmt.Errorf("cert: cannot stat backup path %s", backupDir)
		}
		if !st.IsDir() {
			return "", fmt.Errorf("cert: backup path %s exists and is not a directory", backupDir)
		}
		backupDir = fmt.Sprintf("%s-%d", base, i)
	}
	if err := os.Mkdir(backupDir, 0755); err != nil {
		return "", fmt.Errorf("cert: cannot create backup dir %s: %w", backupDir, err)
	}
	for _, name := range present {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return "", fmt.Errorf("cert: cannot read existing %s for backup %s", name, backupDir)
		}
		if err := writeCertBytesExclusive(filepath.Join(backupDir, name), data, certPermFor(name)); err != nil {
			return "", fmt.Errorf("cert: cannot preserve %s into %s: %w", name, backupDir, err)
		}
	}
	return backupDir, nil
}

// writeCertPair writes the trio into dir (must exist), key at 0600.
func writeCertPair(dir string, caPEM, serverPEM, keyPEM []byte) error {
	if err := writeCertBytes(filepath.Join(dir, certFileCA), caPEM, 0644); err != nil {
		return err
	}
	if err := writeCertBytes(filepath.Join(dir, certFileServer), serverPEM, 0644); err != nil {
		return err
	}
	if err := writeCertBytes(filepath.Join(dir, certFileKey), keyPEM, 0600); err != nil {
		return err
	}
	return nil
}

// --- inspect ---

// runCertInspect implements `beacon cert inspect --dir <dir>
// [--host <name>...] [--ip <ip>...]`. It is read-only: it reads
// ca.pem/server.pem/server.key if present, prints subjects, SANs,
// validity, SHA-256 fingerprints, and the exact PnP ca-sha256 devices
// will pin, flags expired / SAN-mismatch / chain / key problems, and
// exits non-zero when problems are found (after printing the report).
func runCertInspect(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("cert inspect", flag.ContinueOnError)
	fs.SetOutput(errOut)
	dir := fs.String("dir", "", "directory holding ca.pem, server.pem, server.key (required)")
	var hosts, ips stringList
	fs.Var(&hosts, "host", "expected DNS SAN on the server cert (repeatable, comma-separated; optional)")
	fs.Var(&ips, "ip", "expected IP SAN on the server cert (repeatable, comma-separated; optional)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("cert inspect: unexpected positional arguments")
	}
	if strings.TrimSpace(*dir) == "" {
		return errors.New("cert inspect requires --dir")
	}
	wantIPs, err := parseExpectedSANFlags(ips)
	if err != nil {
		return err
	}
	return inspectCertDir(*dir, hosts, wantIPs, certNow(), out)
}

func inspectCertDir(dir string, wantHosts []string, wantIPs []net.IP, now time.Time, out io.Writer) error {
	st, err := os.Stat(dir)
	if err != nil || !st.IsDir() {
		return fmt.Errorf("cert inspect: --dir %s is not an existing directory", dir)
	}
	var problems []string
	var caBytes, serverBytes, keyBytes []byte
	// Read directly so missing-file problems are reported per file while
	// the rest of the report still prints. Parse errors are folded in by
	// pairProblems below, not duplicated here.
	caBytes, err = readDirFile(dir, certFileCA)
	if err != nil {
		problems = append(problems, fmt.Sprintf("%s: %s", certFileCA, errText(err)))
	}
	serverBytes, err = readDirFile(dir, certFileServer)
	if err != nil {
		problems = append(problems, fmt.Sprintf("%s: %s", certFileServer, errText(err)))
	}
	keyBytes, err = readDirFile(dir, certFileKey)
	keyPresent := err == nil
	if err != nil {
		problems = append(problems, fmt.Sprintf("%s: %s", certFileKey, errText(err)))
	}

	pair := &certPair{CAPEM: caBytes, ServerPEM: serverBytes, KeyPEM: keyBytes, HasKey: keyPresent}
	if caBytes != nil {
		pair.CA, pair.CAErr = parseFirstCert(caBytes, "CA")
	}
	if serverBytes != nil {
		pair.Server, pair.ServerErr = parseFirstCert(serverBytes, "server")
	}
	if keyPresent {
		pair.Key, pair.KeyErr = parsePrivateKey(keyBytes)
	}

	fmt.Fprintf(out, "cert inspect dir=%s\n", certField(dir))

	fmt.Fprintf(out, "ca file=%s\n", filepath.Join(dir, certFileCA))
	if pair.CA != nil {
		printCertLines(out, "ca", pair.CA, now)
	} else {
		fmt.Fprintln(out, "ca unparseable=true")
	}
	if caBytes != nil {
		fmt.Fprintf(out, "ca pnp-ca-sha256=%s\n", pnpCAPin(caBytes))
		fmt.Fprintln(out, "ca pnp-note=devices pin this exact value (SHA-256 of the exact ca.pem bytes served at /pnp/ca/pem)")
	} else {
		fmt.Fprintln(out, "ca pnp-ca-sha256=unavailable")
	}

	fmt.Fprintf(out, "server file=%s\n", filepath.Join(dir, certFileServer))
	if pair.Server != nil {
		printCertLines(out, "server", pair.Server, now)
	} else {
		fmt.Fprintln(out, "server unparseable=true")
	}

	// Remaining checks (chain, key match, SANs, validity, IsCA) come from
	// the shared validator. keyRequired stays false here: a missing key
	// file was already reported per-file above, and pairProblems still
	// reports an unparseable key and any key/certificate mismatch.
	problems = append(problems, pairProblems(pair, now, wantHosts, wantIPs, false)...)

	chain := "unavailable"
	if pair.CA != nil && pair.Server != nil {
		if cp := chainProblem(pair.CA, pair.Server); cp == "" {
			chain = "ok"
		} else {
			chain = "mismatch"
		}
	}
	fmt.Fprintf(out, "checks chain=%s\n", chain)

	keyMatch := "absent"
	if pair.KeyErr != nil {
		keyMatch = "unparseable"
	} else if pair.Key != nil && pair.Server != nil {
		if keyMatchProblem(pair.Server, pair.Key) == "" {
			keyMatch = "ok"
		} else {
			keyMatch = "mismatch"
		}
	} else if pair.Key != nil {
		keyMatch = "unavailable"
	}
	fmt.Fprintf(out, "checks key-match=%s\n", keyMatch)

	if len(problems) == 0 {
		fmt.Fprintln(out, "status=ok")
		return nil
	}
	fmt.Fprintln(out, "status=problem")
	for _, p := range problems {
		fmt.Fprintf(out, "problem: %s\n", certField(p))
	}
	return fmt.Errorf("cert inspect: %d problem(s): %s", len(problems), strings.Join(problems, "; "))
}

// readDirFile reads dir/name; missing files report "missing".
func readDirFile(dir, name string) ([]byte, error) {
	path := filepath.Join(dir, name)
	st, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, errors.New("missing")
		}
		return nil, errors.New("unreadable")
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	return readCertBytes(path, path)
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// --- rotate ---

// runCertRotate implements `beacon cert rotate --dir <dir> --confirm
// ROTATE [--force] [--host <name>...] [--ip <ip>...]`. It generates a
// NEW lab CA + server pair (reusing the gen-cert minting path), refuses
// unless the confirmation is exactly ROTATE and refuses to overwrite
// existing files without --force. With --force the replaced pair is
// first preserved under backup-<ts>/ for rollback. SANs default to the
// old server cert's SANs, then to localhost/127.0.0.1. It never applies
// or restarts anything.
func runCertRotate(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("cert rotate", flag.ContinueOnError)
	fs.SetOutput(errOut)
	dir := fs.String("dir", "", "directory holding ca.pem, server.pem, server.key (required)")
	confirm := fs.String("confirm", "", "must be exactly ROTATE")
	force := fs.Bool("force", false, "allow overwriting existing ca.pem/server.pem/server.key (old pair preserved under backup-<ts>/)")
	var hosts, ips stringList
	fs.Var(&hosts, "host", "DNS SAN for the new server cert (repeatable; default: old cert SANs, else localhost)")
	fs.Var(&ips, "ip", "IP SAN for the new server cert (repeatable; default: old cert SANs, else 127.0.0.1)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("cert rotate: unexpected positional arguments")
	}
	if strings.TrimSpace(*dir) == "" {
		return errors.New("cert rotate requires --dir")
	}
	if *confirm != certRotateConfirm {
		return errors.New("cert rotate requires --confirm ROTATE (exact)")
	}
	wantIPs, err := parseExpectedSANFlags(ips)
	if err != nil {
		return err
	}

	now := certNow()
	targetDir := *dir
	var present []string
	if st, err := os.Stat(targetDir); err == nil {
		if !st.IsDir() {
			return fmt.Errorf("cert rotate: --dir %s is not a directory", targetDir)
		}
		present, err = existingCertTargets(targetDir)
		if err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("cert rotate: cannot stat --dir %s", targetDir)
	}
	if len(present) > 0 && !*force {
		return fmt.Errorf("cert rotate: %s already exist in %s; refusing to overwrite without --force (old pair can be preserved under backup-<ts>/ with --force)", strings.Join(present, ", "), targetDir)
	}

	// Old fingerprints / SANs before anything changes (best effort: a
	// broken old pair can still be rotated after --force + backup).
	oldPin, oldCAFP, oldHosts, oldIPs := oldPairFacts(targetDir, present)

	newHosts := append([]string(nil), hosts...)
	if len(newHosts) == 0 {
		newHosts = append([]string(nil), oldHosts...)
	}
	if len(newHosts) == 0 {
		newHosts = []string{"localhost"}
	}
	newIPs := wantIPs
	if len(newIPs) == 0 {
		newIPs = oldIPs
	}
	if len(newIPs) == 0 {
		newIPs = []net.IP{net.ParseIP("127.0.0.1")}
	}

	_, newCAPEM, newServerPEM, newKeyPEM, err := mintLabCerts(newHosts, newIPs, now)
	if err != nil {
		return err
	}
	newCA, err := parseFirstCert(newCAPEM, "CA")
	if err != nil {
		return err
	}
	newServer, err := parseFirstCert(newServerPEM, "server")
	if err != nil {
		return err
	}

	if err := os.MkdirAll(targetDir, 0755); err != nil {
		return fmt.Errorf("cert rotate: %w", err)
	}
	backupDir, err := preserveExistingPair(targetDir, present, now)
	if err != nil {
		return err
	}
	if err := writeCertPair(targetDir, newCAPEM, newServerPEM, newKeyPEM); err != nil {
		if backupDir != "" {
			return fmt.Errorf("cert rotate: write failed (%w); previous pair preserved at %s", err, backupDir)
		}
		return err
	}

	fmt.Fprintln(out, certRotateWarning)
	if oldPin != "" {
		fmt.Fprintf(out, "old ca pnp-ca-sha256=%s\n", oldPin)
		fmt.Fprintf(out, "old ca sha256-fingerprint=%s\n", oldCAFP)
	} else {
		fmt.Fprintln(out, "old ca pnp-ca-sha256=unavailable (no existing pair)")
		fmt.Fprintln(out, "old ca sha256-fingerprint=unavailable (no existing pair)")
	}
	fmt.Fprintf(out, "new ca sha256-fingerprint=%s\n", certFingerprint(newCA))
	fmt.Fprintf(out, "new ca pnp-ca-sha256=%s\n", pnpCAPin(newCAPEM))
	fmt.Fprintf(out, "new server sha256-fingerprint=%s\n", certFingerprint(newServer))
	fmt.Fprintf(out, "new server dns-sans=%s\n", joinSANs(newServer.DNSNames))
	fmt.Fprintf(out, "new server ip-sans=%s\n", ipSANs(newServer.IPAddresses))
	if backupDir != "" {
		fmt.Fprintf(out, "backup: old pair preserved at %s (rollback: restore those three files, then re-enroll devices)\n", backupDir)
	}
	fmt.Fprintf(out, "wrote %s\n", filepath.Join(targetDir, certFileCA))
	fmt.Fprintf(out, "wrote %s\n", filepath.Join(targetDir, certFileServer))
	fmt.Fprintf(out, "wrote %s (0600)\n", filepath.Join(targetDir, certFileKey))
	fmt.Fprintln(out, certNoApplyNote)
	return nil
}

// oldPairFacts extracts the old CA pin/fingerprint and server SANs from
// any present files, tolerating missing/unparseable pieces.
func oldPairFacts(dir string, present []string) (pin string, caFingerprint string, hosts []string, ips []net.IP) {
	has := func(name string) bool {
		for _, n := range present {
			if n == name {
				return true
			}
		}
		return false
	}
	if has(certFileCA) {
		if b, err := readCertBytes(filepath.Join(dir, certFileCA), certFileCA); err == nil {
			pin = pnpCAPin(b)
			if ca, err := parseFirstCert(b, "CA"); err == nil {
				caFingerprint = certFingerprint(ca)
			}
		}
	}
	if has(certFileServer) {
		if b, err := readCertBytes(filepath.Join(dir, certFileServer), certFileServer); err == nil {
			if leaf, err := parseFirstCert(b, "server"); err == nil {
				hosts = append([]string(nil), leaf.DNSNames...)
				ips = append([]net.IP(nil), leaf.IPAddresses...)
			}
		}
	}
	return pin, caFingerprint, hosts, ips
}

// --- import ---

// runCertImport implements `beacon cert import --dir <dir> --ca <pem>
// --cert <pem> --key <pem> --confirm IMPORT [--force] [--host ...]
// [--ip ...]`. It validates the operator-supplied chain, key match,
// SANs, and expiry (CA and leaf) before writing anything, refuses
// mismatched keys and expired material, refuses overwrites without
// --force (preserving the old pair under backup-<ts>/ with --force),
// writes the key 0600, and prints public fingerprints only.
func runCertImport(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("cert import", flag.ContinueOnError)
	fs.SetOutput(errOut)
	dir := fs.String("dir", "", "directory to write ca.pem, server.pem, server.key into (required)")
	caPath := fs.String("ca", "", "operator-supplied CA PEM file (required)")
	certPath := fs.String("cert", "", "operator-supplied server certificate PEM file (required)")
	keyPath := fs.String("key", "", "operator-supplied server private key PEM file (required)")
	confirm := fs.String("confirm", "", "must be exactly IMPORT")
	force := fs.Bool("force", false, "allow overwriting existing ca.pem/server.pem/server.key (old pair preserved under backup-<ts>/)")
	var hosts, ips stringList
	fs.Var(&hosts, "host", "expected DNS SAN on the server cert (repeatable; optional)")
	fs.Var(&ips, "ip", "expected IP SAN on the server cert (repeatable; optional)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("cert import: unexpected positional arguments")
	}
	if strings.TrimSpace(*dir) == "" {
		return errors.New("cert import requires --dir")
	}
	if strings.TrimSpace(*caPath) == "" || strings.TrimSpace(*certPath) == "" || strings.TrimSpace(*keyPath) == "" {
		return errors.New("cert import requires --ca, --cert, and --key")
	}
	if *confirm != certImportConfirm {
		return errors.New("cert import requires --confirm IMPORT (exact)")
	}
	wantIPs, err := parseExpectedSANFlags(ips)
	if err != nil {
		return err
	}

	now := certNow()
	caPEM, err := readCertBytes(*caPath, "CA")
	if err != nil {
		return err
	}
	serverPEM, err := readCertBytes(*certPath, "server")
	if err != nil {
		return err
	}
	keyPEM, err := readCertBytes(*keyPath, "key")
	if err != nil {
		return err
	}
	pair := parseCertPair(caPEM, serverPEM, keyPEM)
	if problems := pairProblems(pair, now, hosts, wantIPs, true); len(problems) > 0 {
		return fmt.Errorf("cert import: refusing invalid material: %s", strings.Join(problems, "; "))
	}

	targetDir := *dir
	var present []string
	if st, err := os.Stat(targetDir); err == nil {
		if !st.IsDir() {
			return fmt.Errorf("cert import: --dir %s is not a directory", targetDir)
		}
		present, err = existingCertTargets(targetDir)
		if err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("cert import: cannot stat --dir %s", targetDir)
	}
	if len(present) > 0 && !*force {
		return fmt.Errorf("cert import: %s already exist in %s; refusing to overwrite without --force (old pair can be preserved under backup-<ts>/ with --force)", strings.Join(present, ", "), targetDir)
	}
	oldPin, _, _, _ := oldPairFacts(targetDir, present)

	if err := os.MkdirAll(targetDir, 0755); err != nil {
		return fmt.Errorf("cert import: %w", err)
	}
	backupDir, err := preserveExistingPair(targetDir, present, now)
	if err != nil {
		return err
	}
	if err := writeCertPair(targetDir, caPEM, serverPEM, keyPEM); err != nil {
		if backupDir != "" {
			return fmt.Errorf("cert import: write failed (%w); previous pair preserved at %s", err, backupDir)
		}
		return err
	}

	newPin := pnpCAPin(caPEM)
	fmt.Fprintf(out, "ca subject=%s\n", certField(pair.CA.Subject.String()))
	fmt.Fprintf(out, "ca sha256-fingerprint=%s\n", certFingerprint(pair.CA))
	fmt.Fprintf(out, "ca pnp-ca-sha256=%s\n", newPin)
	fmt.Fprintf(out, "server subject=%s\n", certField(pair.Server.Subject.String()))
	fmt.Fprintf(out, "server sha256-fingerprint=%s\n", certFingerprint(pair.Server))
	fmt.Fprintf(out, "server dns-sans=%s\n", joinSANs(pair.Server.DNSNames))
	fmt.Fprintf(out, "server ip-sans=%s\n", ipSANs(pair.Server.IPAddresses))
	fmt.Fprintf(out, "server not-after=%s\n", pair.Server.NotAfter.UTC().Format(time.RFC3339))
	if oldPin != "" {
		fmt.Fprintf(out, "old ca pnp-ca-sha256=%s\n", oldPin)
		if oldPin != newPin {
			fmt.Fprintln(out, certRotateWarning)
		}
	}
	if backupDir != "" {
		fmt.Fprintf(out, "backup: old pair preserved at %s (rollback: restore those three files, then re-enroll devices)\n", backupDir)
	}
	fmt.Fprintf(out, "wrote %s\n", filepath.Join(targetDir, certFileCA))
	fmt.Fprintf(out, "wrote %s\n", filepath.Join(targetDir, certFileServer))
	fmt.Fprintf(out, "wrote %s (0600)\n", filepath.Join(targetDir, certFileKey))
	fmt.Fprintln(out, certNoApplyNote)
	return nil
}
