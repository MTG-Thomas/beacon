// Lab-only certificate minting for the optional manager TLS listener.
//
// `beacon gen-cert` writes a synthetic CA plus a server certificate into a
// directory so the PnP enrollment round trip can be proven end-to-end
// without hardware, real credentials, or a public PKI. The output is for
// labs only: the CA key is ephemeral (only ca.pem/server.pem/server.key
// are written), the validity is a long 7300 days, and nothing here belongs
// in production trust stores.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// labCertValidity is the gen-cert lifetime: 20 years. Labs pin the CA by
// SHA-256, so rotation is an explicit re-enrollment, never silent.
const labCertValidity = 7300 * 24 * time.Hour

// stringList is a repeatable, comma-splitting flag value for SAN lists:
// `--host a --host b,c` yields [a b c]. Empty items are dropped.
type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }

func (s *stringList) Set(v string) error {
	for _, part := range strings.Split(v, ",") {
		if p := strings.TrimSpace(part); p != "" {
			*s = append(*s, p)
		}
	}
	return nil
}

// runGenCert implements `beacon gen-cert --dir <dir> [--host <name>...]
// [--ip <ip>...]`. It writes ca.pem, server.pem, server.key (0600) with
// SANs from the flags (default localhost,127.0.0.1) and prints the CA
// SHA-256 in the same lowercase-hex-of-PEM-bytes form the PnP parameters
// carry as ca-sha256. Only the digest and file paths reach the output: key
// material is never printed.
func runGenCert(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("gen-cert", flag.ContinueOnError)
	fs.SetOutput(errOut)
	dir := fs.String("dir", "", "output directory for ca.pem, server.pem, server.key (required)")
	var hosts, ips stringList
	fs.Var(&hosts, "host", "DNS SAN (repeatable, comma-separated; default localhost)")
	fs.Var(&ips, "ip", "IP SAN (repeatable, comma-separated; default 127.0.0.1)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if strings.TrimSpace(*dir) == "" {
		return errors.New("gen-cert requires --dir")
	}
	if len(hosts) == 0 {
		hosts = stringList{"localhost"}
	}
	if len(ips) == 0 {
		ips = stringList{"127.0.0.1"}
	}
	parsedIPs := make([]net.IP, 0, len(ips))
	for _, raw := range ips {
		ip := net.ParseIP(strings.TrimSpace(raw))
		if ip == nil {
			return fmt.Errorf("gen-cert: invalid --ip %q", raw)
		}
		parsedIPs = append(parsedIPs, ip)
	}

	caCert, caPEM, serverPEM, serverKeyPEM, err := mintLabCerts(hosts, parsedIPs, time.Now())
	if err != nil {
		return err
	}
	_ = caCert
	if err := os.MkdirAll(*dir, 0755); err != nil {
		return fmt.Errorf("gen-cert: %w", err)
	}
	if err := writeFileOnly(*dir, "ca.pem", caPEM, 0644); err != nil {
		return err
	}
	if err := writeFileOnly(*dir, "server.pem", serverPEM, 0644); err != nil {
		return err
	}
	if err := writeFileOnly(*dir, "server.key", serverKeyPEM, 0600); err != nil {
		return err
	}
	sum := sha256.Sum256(caPEM)
	fmt.Fprintf(out, "ca-sha256 %s\n", hex.EncodeToString(sum[:]))
	fmt.Fprintf(out, "wrote %s\n", filepath.Join(*dir, "ca.pem"))
	fmt.Fprintf(out, "wrote %s\n", filepath.Join(*dir, "server.pem"))
	fmt.Fprintf(out, "wrote %s\n", filepath.Join(*dir, "server.key"))
	return nil
}

// mintLabCerts mints a synthetic self-signed CA and a server certificate
// signed by it, returning the parsed CA plus the three PEM blobs. ECDSA
// P-256 keeps the lab path fast; both certs carry the full 7300-day lab
// validity.
func mintLabCerts(hosts []string, ips []net.IP, now time.Time) (*x509.Certificate, []byte, []byte, []byte, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, nil, errors.New("gen-cert: generate CA key failed")
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return nil, nil, nil, nil, errors.New("gen-cert: serial failed")
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "beacon-lab-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(labCertValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, nil, nil, errors.New("gen-cert: create CA failed")
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, nil, nil, nil, errors.New("gen-cert: parse CA failed")
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, nil, errors.New("gen-cert: generate server key failed")
	}
	serial, err = rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return nil, nil, nil, nil, errors.New("gen-cert: serial failed")
	}
	// CN is decorative (modern clients use SANs); an empty host list
	// (rotate preserving an IP-only old cert) mints a subject-less-CN
	// cert carrying only IP SANs instead of panicking on hosts[0].
	serverCN := "beacon-lab-server"
	if len(hosts) > 0 {
		serverCN += ":" + hosts[0]
	}
	srvTmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: serverCN},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(labCertValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              append([]string(nil), hosts...),
		IPAddresses:           append([]net.IP(nil), ips...),
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, nil, nil, errors.New("gen-cert: create server cert failed")
	}
	srvPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER})
	keyDER, err := x509.MarshalPKCS8PrivateKey(srvKey)
	if err != nil {
		return nil, nil, nil, nil, errors.New("gen-cert: marshal server key failed")
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return caCert, caPEM, srvPEM, keyPEM, nil
}

// writeFileOnly writes path with O_CREATE|O_TRUNC and then chmods to perm,
// so a rerun repairs a key file that was left group-readable. Parent dirs
// must already exist.
func writeFileOnly(dir, name string, data []byte, perm os.FileMode) error {
	path := filepath.Join(dir, name)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return fmt.Errorf("gen-cert: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("gen-cert: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("gen-cert: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("gen-cert: %w", err)
	}
	if err := os.Chmod(path, perm); err != nil {
		return fmt.Errorf("gen-cert: %w", err)
	}
	return nil
}
