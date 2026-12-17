package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func parameters(pin string) string {
	return url.Values{"ca-uri": {"/pnp/ca/pem"}, "ca-sha256": {pin}, "access-key-id": {"test-key"}, "access-key-secret": {"sensitive-test-value"}, "network-id": {"test-network"}, "network-name": {"lab"}}.Encode()
}

func TestEnrollmentTLSAndSecretSafeStatus(t *testing.T) {
	var ca []byte
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/pnp/ca/pem" || r.Header.Get("Authorization") != "" {
			t.Error("unexpected bootstrap request")
		}
		w.Write(ca)
	}))
	defer server.Close()
	ca = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	sum := sha256.Sum256(ca)
	pin := hex.EncodeToString(sum[:])
	manager := strings.TrimPrefix(server.URL, "https://")
	dir := t.TempDir()
	input := filepath.Join(dir, "params")
	os.WriteFile(input, []byte(parameters(pin)), 0600)
	state := filepath.Join(dir, "identity")
	var out bytes.Buffer
	if err := run([]string{"enroll", "--manager", manager, "--parameters-file", input, "--state", state}, &out); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"status", "--state", state}, &out); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"verify", "--state", state}, &out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "sensitive-test-value") || strings.Contains(out.String(), "test-key") {
		t.Fatal("secret or key emitted")
	}
	if !strings.Contains(out.String(), `"CallhomeImplemented":true`) {
		t.Fatal("missing compatibility boundary")
	}
	if err := run([]string{"enroll", "--manager", manager, "--parameters-file", input, "--state", state}, &out); err == nil {
		t.Fatal("identity overwrite accepted")
	}
}

func TestBootstrapRejectsWrongPinAndHostname(t *testing.T) {
	var ca []byte
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(ca) }))
	defer server.Close()
	ca = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	manager := strings.TrimPrefix(server.URL, "https://")
	if _, err := downloadCA(context.Background(), manager, "/pnp/ca/pem", strings.Repeat("0", 64)); err == nil {
		t.Fatal("wrong pin accepted")
	}
	sum := sha256.Sum256(ca)
	e := Enrollment{Manager: strings.Replace(manager, "127.0.0.1", "localhost", 1), CAPEM: string(ca), CASHA256: hex.EncodeToString(sum[:])}
	if err := verifyManager(context.Background(), e); err == nil {
		t.Fatal("wrong hostname accepted")
	}
}

func TestRejectsRedirectAndParameters(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://example.invalid", http.StatusFound)
	}))
	defer server.Close()
	if _, err := downloadCA(context.Background(), strings.TrimPrefix(server.URL, "https://"), "/pnp/ca/pem", strings.Repeat("0", 64)); err == nil {
		t.Fatal("redirect accepted")
	}
	pin := strings.Repeat("0", 64)
	for _, raw := range []string{parameters(pin) + "&access-key-secret=other", strings.Replace(parameters(pin), "%2Fpnp%2Fca%2Fpem", "https%3A%2F%2Felsewhere.invalid", 1), parameters("bad")} {
		if _, _, err := parseParameters("manager", "version", []byte(raw)); err == nil {
			t.Fatal("invalid parameters accepted")
		}
	}
	for _, manager := range []string{"user:password@host", "host/path", "host?x=1", "host:0", "host:99999"} {
		if _, err := managerURL(manager); err == nil {
			t.Fatalf("invalid manager accepted: %s", manager)
		}
	}
}

func TestTamperedStateCA(t *testing.T) {
	e := Enrollment{Manager: "localhost", CAPEM: "tampered", CASHA256: strings.Repeat("0", 64)}
	if err := verifyManager(context.Background(), e); err == nil {
		t.Fatal("tampered CA accepted")
	}
}
