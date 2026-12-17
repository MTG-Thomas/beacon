package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/metrics"
	"github.com/MTG-Thomas/beacon/manager/internal/reporting"
	"github.com/MTG-Thomas/beacon/manager/internal/store"
)

func envFrom(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestResolveReportSettingsPrecedence(t *testing.T) {
	// Defaults: disabled, 15m.
	s, err := resolveReportSettings("", "", "", 0, false, envFrom(nil))
	if err != nil {
		t.Fatal(err)
	}
	if s.URL != "" || s.Interval != reporting.DefaultInterval {
		t.Fatalf("defaults = %+v, want empty URL + %v", s, reporting.DefaultInterval)
	}

	// Env fills in when flags are unset.
	s, err = resolveReportSettings("", "", "", 0, false, envFrom(map[string]string{
		"BEACON_REPORT_WEBHOOK_URL":         "https://bifrost.example/hook",
		"BEACON_REPORT_INTERVAL":            "5m",
		"BEACON_REPORT_WEBHOOK_SECRET_FILE": "/tmp/secret",
		"BEACON_REPORT_ORG":                 "org-env",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if s.URL != "https://bifrost.example/hook" || s.Interval != 5*time.Minute || s.SecretFile != "/tmp/secret" || s.Org != "org-env" {
		t.Fatalf("env resolution = %+v", s)
	}

	// Explicit flags win over env, including an explicit interval.
	s, err = resolveReportSettings("https://flag.example/hook", "/flag-secret", "org-flag", 42*time.Minute, true, envFrom(map[string]string{
		"BEACON_REPORT_WEBHOOK_URL":         "https://bifrost.example/hook",
		"BEACON_REPORT_INTERVAL":            "5m",
		"BEACON_REPORT_WEBHOOK_SECRET_FILE": "/tmp/secret",
		"BEACON_REPORT_ORG":                 "org-env",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if s.URL != "https://flag.example/hook" || s.Interval != 42*time.Minute || s.SecretFile != "/flag-secret" || s.Org != "org-flag" {
		t.Fatalf("flag precedence = %+v", s)
	}

	// An explicitly-set zero interval stays zero (validate rejects
	// it with a URL set); it must not silently become the default.
	s, err = resolveReportSettings("", "", "", 0, true, envFrom(nil))
	if err != nil {
		t.Fatal(err)
	}
	if s.Interval != 0 {
		t.Fatalf("explicit zero interval resolved to %v, want 0 (validate's call)", s.Interval)
	}

	// A malformed env interval is an error, not a silent default.
	if _, err := resolveReportSettings("", "", "", 0, false, envFrom(map[string]string{
		"BEACON_REPORT_INTERVAL": "banana",
	})); err == nil {
		t.Error("bad BEACON_REPORT_INTERVAL must error")
	}
}

func TestReportSettingsValidate(t *testing.T) {
	cases := []struct {
		name    string
		s       reportSettings
		wantErr bool
	}{
		{"disabled bare", reportSettings{}, false},
		{"secret without URL", reportSettings{SecretFile: "/tmp/s"}, true},
		{"org without URL", reportSettings{Org: "org-1"}, true},
		{"url zero interval", reportSettings{URL: "https://b.example/h"}, true},
		{"url negative interval", reportSettings{URL: "https://b.example/h", Interval: -time.Minute}, true},
		{"url ok", reportSettings{URL: "https://b.example/h", Interval: time.Minute, SecretFile: "/tmp/s", Org: "org-1"}, false},
	}
	for _, tc := range cases {
		err := tc.s.validate()
		if tc.wantErr && err == nil {
			t.Errorf("%s: validate succeeded, want error", tc.name)
		}
		if !tc.wantErr && err != nil {
			t.Errorf("%s: validate = %v, want nil", tc.name, err)
		}
	}
}

// TestRunRejectsReportMisconfiguration proves run() fails fast on
// report flag mistakes before serving (no port, no store work).
func TestRunRejectsReportMisconfiguration(t *testing.T) {
	var out, errOut bytes.Buffer
	err := run([]string{"--report-webhook-secret-file", "/tmp/secret"}, &out, &errOut)
	if err == nil || !strings.Contains(err.Error(), "report-webhook-url") {
		t.Fatalf("secret without URL err = %v, want report-webhook-url pairing error", err)
	}

	t.Setenv("BEACON_REPORT_INTERVAL", "banana")
	err = run([]string{"--report-webhook-url", "https://bifrost.example/hook"}, &out, &errOut)
	if err == nil || !strings.Contains(err.Error(), "BEACON_REPORT_INTERVAL") {
		t.Fatalf("bad env interval err = %v, want BEACON_REPORT_INTERVAL error", err)
	}
	t.Setenv("BEACON_REPORT_INTERVAL", "")

	err = run([]string{"--report-webhook-url", "https://bifrost.example/hook", "--report-interval", "-5m"}, &out, &errOut)
	if err == nil || !strings.Contains(err.Error(), "report-interval") {
		t.Fatalf("negative interval err = %v, want report-interval error", err)
	}
}

// TestStartReportReporter proves the wiring: disabled settings start
// nothing and log nothing; enabled settings load the secret file,
// start the ticker, and log a line that never carries the URL or
// secret. The metrics registry receives the run outcomes.
func TestStartReportReporter(t *testing.T) {
	mem := store.NewMemory()
	reg := metrics.NewRegistry()

	var out, errOut bytes.Buffer
	disabled, err := startReportReporter(context.Background(), mem, reg, reportSettings{Interval: time.Minute}, &out, &errOut)
	if err != nil {
		t.Fatal(err)
	}
	if disabled.Enabled() {
		t.Fatal("empty URL must stay disabled")
	}
	disabled.Stop()
	if out.Len() != 0 || errOut.Len() != 0 {
		t.Fatalf("disabled reporter logged startup lines: out=%q err=%q", out.String(), errOut.String())
	}

	secret := "wiring-secret-DO-NOT-LEAK-0123456789"
	secretPath := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(secretPath, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var lastSig string
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		lastSig = r.Header.Get(reporting.SignatureHeader)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	out.Reset()
	errOut.Reset()
	rep, err := startReportReporter(context.Background(), mem, reg, reportSettings{
		URL:        srv.URL + "/hook?access_token=URL-TOKEN-MUST-NOT-LEAK",
		Interval:   5 * time.Millisecond,
		SecretFile: secretPath,
	}, &out, &errOut)
	if err != nil {
		t.Fatal(err)
	}
	defer rep.Stop()
	if !rep.Enabled() || !rep.Running() {
		t.Fatalf("enabled=%v running=%v, want both true", rep.Enabled(), rep.Running())
	}

	deadline := time.Now().Add(5 * time.Second)
	h := metrics.NewHandler(metrics.Config{Registry: reg})
	var body string
	for {
		mu.Lock()
		n := hits
		mu.Unlock()
		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		body = rec.Body.String()
		okLanded := strings.Contains(body, `beacon_report_runs_total{outcome="ok"} `) &&
			!strings.Contains(body, `beacon_report_runs_total{outcome="ok"} 0`)
		if n >= 1 && okLanded {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("wired reporter never completed a signed delivery (hits=%d)\n%s", n, body)
		}
		time.Sleep(time.Millisecond)
	}
	rep.Stop()

	for _, banned := range []string{"URL-TOKEN-MUST-NOT-LEAK", secret, srv.URL} {
		if strings.Contains(out.String(), banned) || strings.Contains(errOut.String(), banned) {
			t.Fatalf("startup/run logs leaked %q: out=%q err=%q", banned, out.String(), errOut.String())
		}
	}
	if !strings.Contains(out.String(), "report webhook enabled") {
		t.Errorf("missing enabled startup line, out=%q", out.String())
	}
	mu.Lock()
	sig := lastSig
	n := hits
	mu.Unlock()
	if n < 1 || !strings.HasPrefix(sig, "sha256=") {
		t.Errorf("hits=%d sig=%q, want signed deliveries", n, sig)
	}
	if strings.Contains(errOut.String(), sig) {
		t.Errorf("run logs leaked the signature:\n%s", errOut.String())
	}
	// The wait above already required a non-zero ok series; re-check the
	// final scrape so a later error tick cannot hide a successful run.
	if !strings.Contains(body, "beacon_report_runs_total{outcome=\"ok\"}") || strings.Contains(body, "beacon_report_runs_total{outcome=\"ok\"} 0") {
		t.Errorf("metrics missing a non-zero ok report run:\n%s", body)
	}
}
