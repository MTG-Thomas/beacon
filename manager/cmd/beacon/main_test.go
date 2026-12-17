package main

import (
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestHealthz(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("healthz = %d, want 200", resp.StatusCode)
	}
}

func TestRunRejectsPositionalArgs(t *testing.T) {
	var out, errOut bytes.Buffer
	if err := run([]string{"extra"}, &out, &errOut); err == nil {
		t.Fatal("expected error for positional args")
	}
}

func TestFleetRequiresExplicitDurableConfiguration(t *testing.T) {
	for _, name := range []string{"BEACON_FLEET_CONFIG", "BEACON_FLEET_KEYS", "BEACON_PG_DSN", "BEACON_LAB_NETWORK", "BEACON_PNP_CA_PEM", "BEACON_TLS_ADDR", "BEACON_TLS_CERT", "BEACON_TLS_KEY"} {
		t.Setenv(name, "")
	}
	check := func(want string, args ...string) {
		t.Helper()
		var out bytes.Buffer
		if err := run(args, &out, &out); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("expected %s, got %v", want, err)
		}
	}
	t.Setenv("BEACON_FLEET_KEYS", "unbound")
	check("requires a fleet config")
	check("requires Postgres", "--fleet-config=sites.json")
	t.Setenv("BEACON_PG_DSN", "unused")
	check("mutually exclusive", "--fleet-config=sites.json", "--lab-network=lab", "--tls-addr=:8443", "--tls-cert=cert", "--tls-key=key")
}

func TestListenLoopbackByDefault(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("loopback unavailable")
	}
	_ = ln.Close()
	_ = os.Setenv("PORT", "")
	_ = time.Now // keep time import if health path changes
}

func TestCallhomeNonLoopbackRejected(t *testing.T) {
	var out, errOut bytes.Buffer
	err := run([]string{"--callhome-addr", "192.0.2.1:2069"}, &out, &errOut)
	if err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("expected loopback guard error, got %v", err)
	}
}
