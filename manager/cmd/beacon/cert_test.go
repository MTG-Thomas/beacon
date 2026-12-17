package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// --- test PKI helpers ---

type testPKIOpts struct {
	dns       []string
	ips       []net.IP
	notBefore time.Time
	notAfter  time.Time
	caBefore  time.Time
	caAfter   time.Time
}

type testPKI struct {
	caCert  *x509.Certificate
	caKey   *ecdsa.PrivateKey
	caPEM   []byte
	leaf    *x509.Certificate
	leafPEM []byte
	keyPEM  []byte
	key     *ecdsa.PrivateKey
}

// mintTestPKI mints a CA + leaf with caller-chosen validity and SANs so
// expired / SAN-less / not-yet-valid fixtures are constructible.
func mintTestPKI(t *testing.T, opts testPKIOpts) testPKI {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caBefore, caAfter := opts.caBefore, opts.caAfter
	if caBefore.IsZero() {
		caBefore = opts.notBefore.Add(-time.Hour)
	}
	if caAfter.IsZero() {
		caAfter = opts.notAfter.Add(24 * time.Hour)
	}
	if caAfter.Before(opts.notAfter) {
		caAfter = opts.notAfter.Add(24 * time.Hour)
	}
	caSerial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	caTmpl := &x509.Certificate{
		SerialNumber:          caSerial,
		Subject:               pkix.Name{CommonName: "cert-test-ca"},
		NotBefore:             caBefore,
		NotAfter:              caAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	leafTmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "cert-test-server"},
		NotBefore:             opts.notBefore,
		NotAfter:              opts.notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              append([]string(nil), opts.dns...),
		IPAddresses:           append([]net.IP(nil), opts.ips...),
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	return testPKI{
		caCert: caCert, caKey: caKey,
		caPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		leaf:  leaf, leafPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		keyPEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		key:    leafKey,
	}
}

func validPKI(t *testing.T) testPKI {
	t.Helper()
	now := time.Now()
	return mintTestPKI(t, testPKIOpts{
		dns:       []string{"beacon.example"},
		ips:       []net.IP{net.ParseIP("127.0.0.1")},
		notBefore: now.Add(-time.Hour),
		notAfter:  now.Add(365 * 24 * time.Hour),
	})
}

func writePairFiles(t *testing.T, dir string, caPEM, serverPEM, keyPEM []byte) {
	t.Helper()
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), caPEM, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "server.pem"), serverPEM, 0644); err != nil {
		t.Fatal(err)
	}
	if err := writeCertBytes(filepath.Join(dir, "server.key"), keyPEM, 0600); err != nil {
		t.Fatal(err)
	}
}

func readPairFiles(t *testing.T, dir string) (caPEM, serverPEM, keyPEM []byte) {
	t.Helper()
	caPEM, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	serverPEM, err = os.ReadFile(filepath.Join(dir, "server.pem"))
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err = os.ReadFile(filepath.Join(dir, "server.key"))
	if err != nil {
		t.Fatal(err)
	}
	return caPEM, serverPEM, keyPEM
}

func assertNoKeyMaterial(t *testing.T, combined string, keyPEM []byte) {
	t.Helper()
	if strings.Contains(combined, "PRIVATE KEY") {
		t.Fatalf("key PEM header leaked into output:\n%s", combined)
	}
	if len(keyPEM) > 0 && strings.Contains(combined, string(keyPEM)) {
		t.Fatal("key bytes leaked into output")
	}
	// Also catch a lone body line of the key.
	if block, _ := pem.Decode(keyPEM); block != nil && len(block.Bytes) > 16 {
		body := strings.TrimSpace(string(keyPEM))
		if lines := strings.Split(body, "\n"); len(lines) > 2 {
			if strings.Contains(combined, strings.TrimSpace(lines[1])) {
				t.Fatal("key body line leaked into output")
			}
		}
	}
}

func assertKey0600(t *testing.T, path string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm()&0077 != 0 {
		t.Fatalf("%s perm = %o, want 0600", path, fi.Mode().Perm())
	}
}

func backupDirs(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "backup-") {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	return out
}

func runCertCmd(args []string) (string, string, error) {
	var out, errOut bytes.Buffer
	err := run(args, &out, &errOut)
	return out.String(), errOut.String(), err
}

// --- inspect ---

func TestCertInspectGenerated(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "certs")
	var out, errOut bytes.Buffer
	if err := runGenCert([]string{"--dir", dir, "--host", "beacon.example", "--ip", "127.0.0.1"}, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	caPEM, serverPEM, keyPEM := readPairFiles(t, dir)
	before := map[string][]byte{"ca.pem": caPEM, "server.pem": serverPEM, "server.key": keyPEM}

	out.Reset()
	errOut.Reset()
	err := run([]string{"cert", "inspect", "--dir", dir}, &out, &errOut)
	if err != nil {
		t.Fatalf("inspect: %v\nstdout:\n%s\nstderr:\n%s", err, out.String(), errOut.String())
	}
	s := out.String()
	caBlock, _ := pem.Decode(caPEM)
	caCert, _ := x509.ParseCertificate(caBlock.Bytes)
	srvBlock, _ := pem.Decode(serverPEM)
	leaf, _ := x509.ParseCertificate(srvBlock.Bytes)
	caFP := sha256.Sum256(caCert.Raw)
	srvFP := sha256.Sum256(leaf.Raw)
	pinSum := sha256.Sum256(caPEM)
	for _, want := range []string{
		"status=ok",
		"ca subject=" + caCert.Subject.String(),
		"server subject=" + leaf.Subject.String(),
		"server dns-sans=beacon.example",
		"server ip-sans=127.0.0.1",
		"ca sha256-fingerprint=" + hex.EncodeToString(caFP[:]),
		"server sha256-fingerprint=" + hex.EncodeToString(srvFP[:]),
		"ca pnp-ca-sha256=" + hex.EncodeToString(pinSum[:]),
		"ca is-ca=true",
		"server expired=false",
		"not-before=" + leaf.NotBefore.UTC().Format(time.RFC3339),
		"not-after=" + leaf.NotAfter.UTC().Format(time.RFC3339),
		"checks chain=ok",
		"checks key-match=ok",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("inspect output missing %q:\n%s", want, s)
		}
	}
	assertNoKeyMaterial(t, s+errOut.String()+errString(err), keyPEM)

	// Read-only: bytes unchanged, no new files (no backup dirs).
	ca2, srv2, key2 := readPairFiles(t, dir)
	if !bytes.Equal(ca2, before["ca.pem"]) || !bytes.Equal(srv2, before["server.pem"]) || !bytes.Equal(key2, before["server.key"]) {
		t.Fatal("inspect mutated cert files")
	}
	if got := backupDirs(t, dir); len(got) != 0 {
		t.Fatalf("inspect created backups: %v", got)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 3 {
		t.Fatalf("inspect left %d entries, want 3", len(entries))
	}
}

func TestCertInspectExpired(t *testing.T) {
	now := time.Now()
	pki := mintTestPKI(t, testPKIOpts{
		dns:       []string{"beacon.example"},
		notBefore: now.Add(-48 * time.Hour),
		notAfter:  now.Add(-time.Hour),
	})
	dir := filepath.Join(t.TempDir(), "certs")
	writePairFiles(t, dir, pki.caPEM, pki.leafPEM, pki.keyPEM)

	outS, errS, err := runCertCmd([]string{"cert", "inspect", "--dir", dir})
	if err == nil {
		t.Fatalf("expired inspect succeeded:\n%s", outS)
	}
	combined := outS + errS + err.Error()
	assertNoKeyMaterial(t, combined, pki.keyPEM)
	for _, want := range []string{"server expired=true", "status=problem", "expired"} {
		if !strings.Contains(combined, want) {
			t.Fatalf("expired inspect missing %q:\n%s", want, combined)
		}
	}
	// Report is still printed even though it fails closed.
	if !strings.Contains(outS, "server sha256-fingerprint=") {
		t.Fatalf("expired inspect printed no report:\n%s", outS)
	}
}

func TestCertInspectSANMismatchAndMissing(t *testing.T) {
	now := time.Now()
	// SAN mismatch against an explicit expectation.
	pki := mintTestPKI(t, testPKIOpts{
		dns:       []string{"other.example"},
		notBefore: now.Add(-time.Hour),
		notAfter:  now.Add(24 * time.Hour),
	})
	dir := filepath.Join(t.TempDir(), "certs")
	writePairFiles(t, dir, pki.caPEM, pki.leafPEM, pki.keyPEM)
	outS, errS, err := runCertCmd([]string{"cert", "inspect", "--dir", dir, "--host", "beacon.example", "--ip", "127.0.0.1"})
	if err == nil {
		t.Fatalf("SAN-mismatch inspect succeeded:\n%s", outS)
	}
	combined := outS + errS + err.Error()
	for _, want := range []string{"status=problem", "SAN mismatch", "beacon.example", "127.0.0.1", "server dns-sans=other.example"} {
		if !strings.Contains(combined, want) {
			t.Fatalf("SAN-mismatch inspect missing %q:\n%s", want, combined)
		}
	}
	assertNoKeyMaterial(t, combined, pki.keyPEM)

	// No SANs at all.
	pki2 := mintTestPKI(t, testPKIOpts{
		notBefore: now.Add(-time.Hour),
		notAfter:  now.Add(24 * time.Hour),
	})
	dir2 := filepath.Join(t.TempDir(), "certs")
	writePairFiles(t, dir2, pki2.caPEM, pki2.leafPEM, pki2.keyPEM)
	outS, errS, err = runCertCmd([]string{"cert", "inspect", "--dir", dir2})
	if err == nil {
		t.Fatalf("SAN-less inspect succeeded:\n%s", outS)
	}
	combined = outS + errS + err.Error()
	if !strings.Contains(combined, "no SANs") {
		t.Fatalf("SAN-less inspect missing problem:\n%s", combined)
	}
}

func TestCertInspectChainAndKeyMismatch(t *testing.T) {
	pki := validPKI(t)
	other := validPKI(t)
	dir := filepath.Join(t.TempDir(), "certs")
	// Leaf chains to other CA, key mismatches leaf key.
	writePairFiles(t, dir, pki.caPEM, other.leafPEM, pki.keyPEM)
	outS, errS, err := runCertCmd([]string{"cert", "inspect", "--dir", dir})
	if err == nil {
		t.Fatalf("mismatched inspect succeeded:\n%s", outS)
	}
	combined := outS + errS + err.Error()
	for _, want := range []string{"checks chain=mismatch", "checks key-match=mismatch", "does not chain", "does not match"} {
		if !strings.Contains(combined, want) {
			t.Fatalf("mismatch inspect missing %q:\n%s", want, combined)
		}
	}
	assertNoKeyMaterial(t, combined, pki.keyPEM)
	assertNoKeyMaterial(t, combined, other.keyPEM)
}

func TestCertInspectMissingDirAndFiles(t *testing.T) {
	if _, _, err := runCertCmd([]string{"cert", "inspect", "--dir", filepath.Join(t.TempDir(), "nope")}); err == nil {
		t.Fatal("inspect of missing dir succeeded")
	}
	empty := t.TempDir()
	outS, _, err := runCertCmd([]string{"cert", "inspect", "--dir", empty})
	if err == nil {
		t.Fatal("inspect of empty dir succeeded")
	}
	if !strings.Contains(outS, "missing") {
		t.Fatalf("empty-dir inspect missing report:\n%s", outS)
	}
	if _, _, err := runCertCmd([]string{"cert", "inspect"}); err == nil {
		t.Fatal("inspect without --dir succeeded")
	}
	if _, _, err := runCertCmd([]string{"cert", "bogus"}); err == nil {
		t.Fatal("unknown cert subcommand succeeded")
	}
}

// --- rotate ---

func TestCertRotateGuards(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "certs")
	var out, errOut bytes.Buffer
	if err := runGenCert([]string{"--dir", dir, "--host", "beacon.example", "--ip", "127.0.0.1"}, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	origCA, origSrv, origKey := readPairFiles(t, dir)

	// Missing / wrong confirmation: no changes, no backup.
	for _, args := range [][]string{
		{"cert", "rotate", "--dir", dir},
		{"cert", "rotate", "--dir", dir, "--confirm", "rotate"},
		{"cert", "rotate", "--dir", dir, "--confirm", "ROTATE "},
		{"cert", "rotate", "--dir", dir, "--confirm", "IMPORT"},
	} {
		outS, errS, err := runCertCmd(args)
		if err == nil {
			t.Fatalf("rotate %v succeeded:\n%s", args, outS)
		}
		assertNoKeyMaterial(t, outS+errS+err.Error(), origKey)
		ca, srv, key := readPairFiles(t, dir)
		if !bytes.Equal(ca, origCA) || !bytes.Equal(srv, origSrv) || !bytes.Equal(key, origKey) {
			t.Fatalf("refused rotate %v mutated files", args)
		}
		if got := backupDirs(t, dir); len(got) != 0 {
			t.Fatalf("refused rotate %v created backups %v", args, got)
		}
	}

	// Correct confirmation but no --force over existing files: refuse.
	outS, _, err := runCertCmd([]string{"cert", "rotate", "--dir", dir, "--confirm", "ROTATE"})
	if err == nil {
		t.Fatalf("rotate without --force succeeded:\n%s", outS)
	}
	if !strings.Contains(err.Error(), "--force") {
		t.Fatalf("overwrite guard error lacks --force hint: %v", err)
	}
	ca, srv, key := readPairFiles(t, dir)
	if !bytes.Equal(ca, origCA) || !bytes.Equal(srv, origSrv) || !bytes.Equal(key, origKey) {
		t.Fatal("overwrite-guarded rotate mutated files")
	}
	if got := backupDirs(t, dir); len(got) != 0 {
		t.Fatalf("overwrite-guarded rotate created backups %v", got)
	}
}

func TestCertRotateForcePreservesOldPair(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "certs")
	var out, errOut bytes.Buffer
	if err := runGenCert([]string{"--dir", dir, "--host", "beacon.example", "--ip", "127.0.0.1"}, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	oldCA, oldSrv, oldKey := readPairFiles(t, dir)
	oldPin := pnpCAPin(oldCA)

	outS, errS, err := runCertCmd([]string{"cert", "rotate", "--dir", dir, "--confirm", "ROTATE", "--force"})
	if err != nil {
		t.Fatalf("rotate: %v\n%s\n%s", err, outS, errS)
	}
	combined := outS + errS + errString(err)
	assertNoKeyMaterial(t, combined, oldKey)
	newCA, newSrv, newKey := readPairFiles(t, dir)
	assertNoKeyMaterial(t, combined, newKey)
	if bytes.Equal(newCA, oldCA) || bytes.Equal(newSrv, oldSrv) || bytes.Equal(newKey, oldKey) {
		t.Fatal("rotate did not produce a new pair")
	}
	newPin := pnpCAPin(newCA)
	for _, want := range []string{
		"rotating the CA de-provisions every device pinned to the old trust (migration window required)",
		"old ca pnp-ca-sha256=" + oldPin,
		"new ca pnp-ca-sha256=" + newPin,
		"nothing was applied or restarted",
	} {
		if !strings.Contains(combined, want) {
			t.Fatalf("rotate output missing %q:\n%s", want, combined)
		}
	}
	if oldPin == newPin {
		t.Fatal("rotate kept the old CA pin")
	}
	// New leaf chains to new CA and preserves old SANs.
	caBlock, _ := pem.Decode(newCA)
	caCert, _ := x509.ParseCertificate(caBlock.Bytes)
	srvBlock, _ := pem.Decode(newSrv)
	leaf, _ := x509.ParseCertificate(srvBlock.Bytes)
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "beacon.example" {
		t.Fatalf("rotated SANs = %v, want preserved beacon.example", leaf.DNSNames)
	}
	if err := leaf.CheckSignatureFrom(caCert); err != nil {
		t.Fatalf("rotated leaf does not chain: %v", err)
	}
	if fp := certFingerprint(caCert); !strings.Contains(combined, "new ca sha256-fingerprint="+fp) {
		t.Fatalf("rotate output missing new CA fingerprint:\n%s", combined)
	}
	assertKey0600(t, filepath.Join(dir, "server.key"))

	// Old pair preserved verbatim for rollback.
	backups := backupDirs(t, dir)
	if len(backups) != 1 {
		t.Fatalf("backups = %v, want exactly 1", backups)
	}
	bCA, bSrv, bKey := readPairFiles(t, backups[0])
	if !bytes.Equal(bCA, oldCA) || !bytes.Equal(bSrv, oldSrv) || !bytes.Equal(bKey, oldKey) {
		t.Fatal("backup pair differs from old pair (rollback would restore wrong material)")
	}
	assertKey0600(t, filepath.Join(backups[0], "server.key"))
	if !strings.Contains(combined, "backup:") || !strings.Contains(combined, backups[0]) {
		t.Fatalf("rotate output lacks backup path:\n%s", combined)
	}

	// Inspect now reports the new pin as ok.
	outS, _, err = runCertCmd([]string{"cert", "inspect", "--dir", dir})
	if err != nil {
		t.Fatalf("post-rotate inspect: err=%v\n%s", err, outS)
	}
	if !strings.Contains(outS, "ca pnp-ca-sha256="+newPin) || !strings.Contains(outS, "status=ok") {
		t.Fatalf("post-rotate inspect lacks new pin/status:\n%s", outS)
	}
}

func TestCertRotateEmptyDirNoForce(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "fresh")
	outS, errS, err := runCertCmd([]string{"cert", "rotate", "--dir", dir, "--confirm", "ROTATE"})
	if err != nil {
		t.Fatalf("rotate into empty dir: %v\n%s\n%s", err, outS, errS)
	}
	caPEM, _, keyPEM := readPairFiles(t, dir)
	combined := outS + errS
	assertNoKeyMaterial(t, combined, keyPEM)
	if !strings.Contains(combined, "pnp-ca-sha256="+pnpCAPin(caPEM)) {
		t.Fatalf("empty-dir rotate output lacks new pin:\n%s", combined)
	}
	if got := backupDirs(t, dir); len(got) != 0 {
		t.Fatalf("empty-dir rotate created backups %v", got)
	}
	// Wrong confirmation into a nonexistent dir creates nothing.
	missing := filepath.Join(t.TempDir(), "never")
	if _, _, err := runCertCmd([]string{"cert", "rotate", "--dir", missing, "--confirm", "nope"}); err == nil {
		t.Fatal("bad-confirm rotate succeeded")
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatalf("bad-confirm rotate created %s (stat err %v)", missing, err)
	}
}

// --- import ---

func writeSourceFiles(t *testing.T, pki testPKI) (srcDir, caPath, certPath, keyPath string) {
	t.Helper()
	srcDir = t.TempDir()
	caPath = filepath.Join(srcDir, "ca.pem")
	certPath = filepath.Join(srcDir, "server.pem")
	keyPath = filepath.Join(srcDir, "server.key")
	if err := os.WriteFile(caPath, pki.caPEM, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, pki.leafPEM, 0644); err != nil {
		t.Fatal(err)
	}
	if err := writeCertBytes(keyPath, pki.keyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	return srcDir, caPath, certPath, keyPath
}

func importArgs(dir, caPath, certPath, keyPath string, extra ...string) []string {
	args := []string{"cert", "import", "--dir", dir, "--ca", caPath, "--cert", certPath, "--key", keyPath, "--confirm", "IMPORT"}
	return append(args, extra...)
}

func TestCertImportValid(t *testing.T) {
	pki := validPKI(t)
	_, caPath, certPath, keyPath := writeSourceFiles(t, pki)
	dir := filepath.Join(t.TempDir(), "dest")

	outS, errS, err := runCertCmd(importArgs(dir, caPath, certPath, keyPath))
	if err != nil {
		t.Fatalf("import: %v\n%s\n%s", err, outS, errS)
	}
	combined := outS + errS + errString(err)
	assertNoKeyMaterial(t, combined, pki.keyPEM)
	ca, srv, key := readPairFiles(t, dir)
	if !bytes.Equal(ca, pki.caPEM) || !bytes.Equal(srv, pki.leafPEM) || !bytes.Equal(key, pki.keyPEM) {
		t.Fatal("imported files differ from validated source material")
	}
	assertKey0600(t, filepath.Join(dir, "server.key"))
	for _, want := range []string{
		"ca sha256-fingerprint=" + certFingerprint(pki.caCert),
		"server sha256-fingerprint=" + certFingerprint(pki.leaf),
		"ca pnp-ca-sha256=" + pnpCAPin(pki.caPEM),
		"server dns-sans=beacon.example",
		"nothing was applied or restarted",
	} {
		if !strings.Contains(combined, want) {
			t.Fatalf("import output missing %q:\n%s", want, combined)
		}
	}
	// Imported pair inspects clean.
	outS, _, err = runCertCmd([]string{"cert", "inspect", "--dir", dir, "--host", "beacon.example"})
	if err != nil {
		t.Fatalf("imported pair inspect: %v\n%s", err, outS)
	}
}

func TestCertImportRefusals(t *testing.T) {
	now := time.Now()
	valid := validPKI(t)

	expired := mintTestPKI(t, testPKIOpts{
		dns:       []string{"beacon.example"},
		notBefore: now.Add(-48 * time.Hour),
		notAfter:  now.Add(-time.Hour),
	})
	noSAN := mintTestPKI(t, testPKIOpts{
		notBefore: now.Add(-time.Hour),
		notAfter:  now.Add(24 * time.Hour),
	})
	other := validPKI(t)

	cases := []struct {
		name string
		pki  testPKI
		// confirm is the --confirm value; "" means the correct IMPORT,
		// "<skip>" omits the flag entirely.
		confirm string
		wantSub string
	}{
		{name: "wrong-confirm", pki: valid, confirm: "import", wantSub: "--confirm IMPORT"},
		{name: "empty-confirm", pki: valid, confirm: "<skip>", wantSub: "--confirm IMPORT"},
		{name: "expired-leaf", pki: expired, wantSub: "expired"},
		{name: "missing-san", pki: noSAN, wantSub: "no SANs"},
		{name: "key-mismatch", pki: valid, wantSub: "does not match"},
		{name: "chain-mismatch", pki: other, wantSub: "does not chain"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, caPath, certPath, keyPath := writeSourceFiles(t, tc.pki)
			// Key mismatch: valid bundle's cert+ca with another key.
			if tc.name == "key-mismatch" {
				_, _, _, otherKey := writeSourceFiles(t, other)
				keyPath = otherKey
			}
			// Chain mismatch: other's leaf/key under valid's CA.
			if tc.name == "chain-mismatch" {
				_, validCAPath, _, _ := writeSourceFiles(t, valid)
				caPath = validCAPath
			}
			dir := filepath.Join(t.TempDir(), "dest")
			// Seed a sentinel so refused imports prove dest untouched
			// without needing --force relative to a real pair.
			if err := os.MkdirAll(dir, 0755); err != nil {
				t.Fatal(err)
			}
			sentinel := filepath.Join(dir, "ca.pem")
			if err := os.WriteFile(sentinel, []byte("sentinel"), 0644); err != nil {
				t.Fatal(err)
			}
			args := importArgs(dir, caPath, certPath, keyPath)
			if tc.confirm == "<skip>" {
				args = []string{"cert", "import", "--dir", dir, "--ca", caPath, "--cert", certPath, "--key", keyPath}
			} else if tc.confirm != "" {
				args = []string{"cert", "import", "--dir", dir, "--ca", caPath, "--cert", certPath, "--key", keyPath, "--confirm", tc.confirm}
			}
			outS, errS, err := runCertCmd(args)
			if err == nil {
				t.Fatalf("import %s succeeded:\n%s", tc.name, outS)
			}
			combined := outS + errS + err.Error()
			if !strings.Contains(combined, tc.wantSub) {
				t.Fatalf("import %s error missing %q:\n%s", tc.name, tc.wantSub, combined)
			}
			assertNoKeyMaterial(t, combined, tc.pki.keyPEM)
			assertNoKeyMaterial(t, combined, other.keyPEM)
			got, err := os.ReadFile(sentinel)
			if err != nil || string(got) != "sentinel" {
				t.Fatalf("refused import %s mutated dest (sentinel=%q err=%v)", tc.name, got, err)
			}
			if _, err := os.Stat(filepath.Join(dir, "server.key")); !os.IsNotExist(err) {
				t.Fatalf("refused import %s wrote server.key", tc.name)
			}
			if got := backupDirs(t, dir); len(got) != 0 {
				t.Fatalf("refused import %s created backups %v", tc.name, got)
			}
		})
	}
}

func TestCertImportMissingInputAndExpectedSAN(t *testing.T) {
	pki := validPKI(t)
	_, caPath, certPath, keyPath := writeSourceFiles(t, pki)
	dir := filepath.Join(t.TempDir(), "dest")
	// Missing input file.
	outS, errS, err := runCertCmd(importArgs(dir, filepath.Join(t.TempDir(), "nope.pem"), certPath, keyPath))
	if err == nil {
		t.Fatalf("import with missing CA succeeded:\n%s", outS)
	}
	if _, statErr := os.Stat(dir); !os.IsNotExist(statErr) {
		t.Fatalf("missing-input import created dest dir (stat err %v)", statErr)
	}
	assertNoKeyMaterial(t, outS+errS+err.Error(), pki.keyPEM)
	// Expected-SAN mismatch.
	outS, _, err = runCertCmd(importArgs(dir, caPath, certPath, keyPath, "--host", "other.example"))
	if err == nil {
		t.Fatalf("import with SAN mismatch succeeded:\n%s", outS)
	}
	if !strings.Contains(err.Error(), "SAN mismatch") {
		t.Fatalf("expected SAN mismatch error, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(dir, "server.key")); !os.IsNotExist(statErr) {
		t.Fatal("SAN-mismatch import wrote server.key")
	}
}

func TestCertImportOverwriteGuardAndRollback(t *testing.T) {
	// Destination holds a gen-cert pair; importing over it needs --force.
	src := validPKI(t)
	_, caPath, certPath, keyPath := writeSourceFiles(t, src)
	dir := filepath.Join(t.TempDir(), "dest")
	var out, errOut bytes.Buffer
	if err := runGenCert([]string{"--dir", dir, "--host", "lab.example", "--ip", "127.0.0.1"}, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	oldCA, oldSrv, oldKey := readPairFiles(t, dir)

	// Without --force: refuse, untouched.
	outS, errS, err := runCertCmd(importArgs(dir, caPath, certPath, keyPath))
	if err == nil {
		t.Fatalf("overwrite import without --force succeeded:\n%s", outS)
	}
	if !strings.Contains(err.Error(), "--force") {
		t.Fatalf("import overwrite error lacks --force: %v", err)
	}
	ca, srv, key := readPairFiles(t, dir)
	if !bytes.Equal(ca, oldCA) || !bytes.Equal(srv, oldSrv) || !bytes.Equal(key, oldKey) {
		t.Fatal("guarded import mutated dest")
	}
	assertNoKeyMaterial(t, outS+errS+err.Error(), src.keyPEM)

	// With --force: replaced, old pair preserved, CA-change warning shown.
	outS, errS, err = runCertCmd(importArgs(dir, caPath, certPath, keyPath, "--force"))
	if err != nil {
		t.Fatalf("force import: %v\n%s\n%s", err, outS, errS)
	}
	combined := outS + errS
	assertNoKeyMaterial(t, combined, src.keyPEM)
	assertNoKeyMaterial(t, combined, oldKey)
	if !strings.Contains(combined, "rotating the CA de-provisions every device pinned to the old trust (migration window required)") {
		t.Fatalf("force import crossing CA trust lacks de-provision warning:\n%s", combined)
	}
	if !strings.Contains(combined, "old ca pnp-ca-sha256="+pnpCAPin(oldCA)) {
		t.Fatalf("force import lacks old pin:\n%s", combined)
	}
	newCA, _, newKey := readPairFiles(t, dir)
	if !bytes.Equal(newCA, src.caPEM) {
		t.Fatal("force import did not install new CA")
	}
	assertKey0600(t, filepath.Join(dir, "server.key"))
	assertNoKeyMaterial(t, combined, newKey)
	backups := backupDirs(t, dir)
	if len(backups) != 1 {
		t.Fatalf("backups = %v, want 1", backups)
	}
	bCA, bSrv, bKey := readPairFiles(t, backups[0])
	if !bytes.Equal(bCA, oldCA) || !bytes.Equal(bSrv, oldSrv) || !bytes.Equal(bKey, oldKey) {
		t.Fatal("import backup differs from replaced pair")
	}
	assertKey0600(t, filepath.Join(backups[0], "server.key"))
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
