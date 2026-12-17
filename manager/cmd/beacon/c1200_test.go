package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// cliTestServer is a minimal synthetic C1200 for CLI tests: static golden
// docs, session cookie on login, logout counter. No hardware or secrets.
func cliTestServer(t *testing.T, user, password string, logouts *int64) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/System.xml", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch q.Get("action") {
		case "login":
			if q.Get("user") != user || q.Get("password") != password {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "c1200sess", Value: "cli-session", Path: "/"})
			_, _ = w.Write([]byte(`<?xml version="1.0"?><ResponseData><ActionStatus><statusCode>0</statusCode></ActionStatus></ResponseData>`))
		case "logout":
			atomic.AddInt64(logouts, 1)
			_, _ = w.Write([]byte(`<?xml version="1.0"?><ResponseData><ActionStatus><statusCode>0</statusCode></ActionStatus></ResponseData>`))
		default:
			http.Error(w, "unknown action", http.StatusBadRequest)
		}
	})
	mux.HandleFunc("/wcd", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<?xml version="1.0"?><ResponseData><ActionStatus><statusCode>0</statusCode></ActionStatus><DeviceConfiguration><IPv4InterfaceList><IPv4Interface><Interface>VLAN 1</Interface><IPAddress>192.0.2.79</IPAddress><SubnetMask>255.255.255.0</SubnetMask><Status>Up</Status></IPv4Interface></IPv4InterfaceList></DeviceConfiguration></ResponseData>`))
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func cliPin(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	sum := sha256.Sum256(srv.Certificate().Raw)
	return hex.EncodeToString(sum[:])
}

func TestC1200ReadGolden(t *testing.T) {
	var logouts int64
	srv := cliTestServer(t, "cli-user", "cli-password-123", &logouts)
	t.Setenv("C1200_PASSWORD", "cli-password-123")
	var out, errOut bytes.Buffer
	err := runC1200([]string{"read",
		"--base-url", srv.URL,
		"--target-id", "c1200-cli-01",
		"--pin-sha256", cliPin(t, srv),
		"--user", "cli-user",
	}, &out, &errOut)
	if err != nil {
		t.Fatal(err)
	}
	var summary struct {
		TargetID   string `json:"target_id"`
		LoggedOut  bool   `json:"logged_out"`
		Interfaces []struct {
			Address string `json:"address"`
		} `json:"interfaces"`
	}
	if err := json.Unmarshal(out.Bytes(), &summary); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, out.String())
	}
	if summary.TargetID != "c1200-cli-01" || !summary.LoggedOut || len(summary.Interfaces) != 1 {
		t.Fatalf("summary = %+v", summary)
	}
	if atomic.LoadInt64(&logouts) != 1 {
		t.Fatal("logout was not performed")
	}
	if strings.Contains(out.String(), "cli-password-123") {
		t.Fatal("output leaks the password")
	}
}

func TestC1200ReadRequiresExplicitTarget(t *testing.T) {
	var out, errOut bytes.Buffer
	if err := runC1200([]string{"read", "--target-id", "x"}, &out, &errOut); err == nil {
		t.Fatal("read without --base-url succeeded, want error")
	}
}

func TestC1200ReadRejectsBadPin(t *testing.T) {
	var logouts int64
	srv := cliTestServer(t, "u", "p", &logouts)
	t.Setenv("C1200_PASSWORD", "p")
	var out, errOut bytes.Buffer
	err := runC1200([]string{"read",
		"--base-url", srv.URL,
		"--target-id", "x",
		"--pin-sha256", strings.Repeat("0", 64),
		"--user", "u",
	}, &out, &errOut)
	if err == nil || !strings.Contains(err.Error(), "pin") {
		t.Fatalf("err = %v, want pin mismatch", err)
	}
	if strings.Contains(err.Error(), "cli-password") || strings.Contains(out.String(), "cli-password") {
		t.Fatal("error path leaks credentials")
	}
}

func TestC1200UnknownSubcommand(t *testing.T) {
	var out, errOut bytes.Buffer
	if err := runC1200([]string{"sweep"}, &out, &errOut); err == nil {
		t.Fatal("unknown subcommand succeeded, want error")
	}
}

func TestRunDispatchesC1200(t *testing.T) {
	var out, errOut bytes.Buffer
	// Must fail in c1200 parsing, never by starting the server listener.
	if err := run([]string{"c1200", "bogus"}, &out, &errOut); err == nil ||
		!strings.Contains(err.Error(), "unknown c1200 subcommand") {
		t.Fatalf("err = %v, want c1200 dispatch", err)
	}
}

func TestRunC1200PollValidation(t *testing.T) {
	var out bytes.Buffer
	// No target configured: validation fails before any dial.
	if err := runC1200Poll(nil, c1200PollOptions{}, &out); err == nil {
		t.Fatal("poll without target succeeded, want error")
	}
}
