package enroll

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
)

const (
	// CAPEMContentType is served on GET /pnp/ca/pem.
	CAPEMContentType = "application/x-pem-file"
	// maxCAPEMBytes bounds the configured CA PEM (synthetic fixtures only).
	maxCAPEMBytes = 1 << 20
)

// CA is the configured PnP CA. SHA256Hex is the hex SHA-256 of the exact
// PEM bytes served at /pnp/ca/pem; wizard parameters pin that value so the
// probe can verify the download before use.
type CA struct {
	pem []byte
	sha string
}

// LoadCA validates PEM bytes and precomputes their SHA-256.
func LoadCA(pemBytes []byte) (*CA, error) {
	if len(pemBytes) == 0 || len(pemBytes) > maxCAPEMBytes {
		return nil, errors.New("enroll: CA PEM unreadable or too large")
	}
	if !bytes.Contains(pemBytes, []byte("-----BEGIN CERTIFICATE-----")) {
		return nil, errors.New("enroll: CA PEM contains no certificates")
	}
	cp := make([]byte, len(pemBytes))
	copy(cp, pemBytes)
	sum := sha256.Sum256(cp)
	return &CA{pem: cp, sha: hex.EncodeToString(sum[:])}, nil
}

// LoadCAFile reads the configured PEM path (flag/env) with a size bound.
func LoadCAFile(path string) (*CA, error) {
	if path == "" {
		return nil, errors.New("enroll: CA path required")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("enroll: cannot open CA PEM file")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, errors.New("enroll: CA path must be a regular file")
	}
	if st.Size() <= 0 || st.Size() > maxCAPEMBytes {
		return nil, errors.New("enroll: CA PEM unreadable or too large")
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
			return nil, errors.New("enroll: CA PEM unreadable")
		}
	}
	return LoadCA(buf)
}

// PEM returns a copy of the exact served bytes.
func (c *CA) PEM() []byte {
	if c == nil {
		return nil
	}
	out := make([]byte, len(c.pem))
	copy(out, c.pem)
	return out
}

// SHA256Hex is the hex SHA-256 pinned in wizard parameters.
func (c *CA) SHA256Hex() string {
	if c == nil {
		return ""
	}
	return c.sha
}
