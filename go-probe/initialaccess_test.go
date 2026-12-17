// Initial-access fetch tests: the enrolled-key Bearer exchange against
// loopback TLS servers with synthetic credentials. Covers success,
// 401-with-hostile-body (secret must never leak), CA pin enforcement,
// TLS hostname/chain enforcement, and the run loop's fetch retries.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const fetchTestSecret = "synthetic-fetch-secret-do-not-leak"
const fetchTestToken = "synthetic.fetched.jwt-token"

func fetchEnrollment(manager, caPEM string) Enrollment {
	e := runEnrollment(manager, caPEM)
	e.KeyID = "fetch-key-1"
	e.Secret = fetchTestSecret
	return e
}

// startInitialAccessServer serves handler over a loopback TLS listener
// presenting cert and returns its host:port.
func startInitialAccessServer(t *testing.T, cert tls.Certificate, handler http.Handler) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	srv := &http.Server{Handler: handler, ErrorLog: log.New(io.Discard, "", 0)}
	go func() { _ = srv.Serve(ln) }()
	return ln.Addr().String()
}

func TestFetchInitialTokenSuccess(t *testing.T) {
	caPEM, cert := testPKI(t)
	var hits atomic.Int32
	var gotMethod, gotPath, gotQuery, gotCT, gotAuth string
	var gotID, gotSecret string
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		gotMethod, gotPath, gotQuery = r.Method, r.URL.Path, r.URL.RawQuery
		gotCT = r.Header.Get("Content-Type")
		gotAuth = r.Header.Get("Authorization")
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
		var req initialAccessRequest
		if err := json.Unmarshal(body, &req); err == nil {
			gotID, gotSecret = req.KeyID, req.KeySecret
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access-token": fetchTestToken,
			"token-type":   "Bearer",
			"expires-in":   900,
		})
	})
	addr := startInitialAccessServer(t, cert, handler)
	e := fetchEnrollment(addr, caPEM)
	tok, err := fetchInitialToken(context.Background(), addr, e)
	if err != nil {
		t.Fatal(err)
	}
	if tok != fetchTestToken {
		t.Fatalf("token = %q, want the fetched token", tok)
	}
	if hits.Load() != 1 {
		t.Fatalf("hits = %d, want 1", hits.Load())
	}
	if gotMethod != http.MethodPost || gotPath != initialAccessPath || gotQuery != "" {
		t.Fatalf("request = %s %s?%s, want POST %s with no query", gotMethod, gotPath, gotQuery, initialAccessPath)
	}
	if !strings.HasPrefix(gotCT, "application/json") {
		t.Fatalf("content-type = %q", gotCT)
	}
	if gotAuth != "" {
		t.Fatal("fetch must not send an Authorization header")
	}
	if gotID != e.KeyID || gotSecret != fetchTestSecret {
		t.Fatal("server did not receive the enrolled key pair")
	}
}

func TestFetchInitialToken401DiscardsBody(t *testing.T) {
	caPEM, cert := testPKI(t)
	// Hostile/confused peer: echoes the secret back in the error body.
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprintf(w, "echo %s marker-jettison", fetchTestSecret)
	})
	addr := startInitialAccessServer(t, cert, handler)
	e := fetchEnrollment(addr, caPEM)
	_, err := fetchInitialToken(context.Background(), addr, e)
	if err == nil {
		t.Fatal("401 accepted")
	}
	if !strings.Contains(err.Error(), "401") {
		t.Fatalf("err = %v, want HTTP 401 status", err)
	}
	if strings.Contains(err.Error(), fetchTestSecret) || strings.Contains(err.Error(), "marker-jettison") {
		t.Fatalf("401 error leaked peer body: %v", err)
	}
}

func TestFetchInitialTokenWrongPinRefusedBeforeRequest(t *testing.T) {
	caPEM, cert := testPKI(t)
	var hits atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"access-token":"x.y.z"}`))
	})
	addr := startInitialAccessServer(t, cert, handler)
	e := fetchEnrollment(addr, caPEM)
	e.CASHA256 = strings.Repeat("0", 64)
	_, err := fetchInitialToken(context.Background(), addr, e)
	if err == nil {
		t.Fatal("wrong pin accepted")
	}
	if hits.Load() != 0 {
		t.Fatal("request was sent despite pin mismatch")
	}
	if strings.Contains(err.Error(), fetchTestSecret) {
		t.Fatal("pin error leaked secret")
	}
}

func TestFetchInitialTokenWrongCAFailsTLS(t *testing.T) {
	_, cert := testPKI(t)
	otherCAPEM, _ := testPKI(t)
	var hits atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"access-token":"x.y.z"}`))
	})
	addr := startInitialAccessServer(t, cert, handler)
	// Enrolled pin matches otherCAPEM, but the server presents a cert
	// chained to a different CA: pinned-CA verification must fail.
	e := fetchEnrollment(addr, otherCAPEM)
	_, err := fetchInitialToken(context.Background(), addr, e)
	if err == nil {
		t.Fatal("foreign-CA server accepted")
	}
	if hits.Load() != 0 {
		t.Fatal("HTTP handler reached despite TLS failure")
	}
	if strings.Contains(err.Error(), fetchTestSecret) {
		t.Fatal("TLS error leaked secret")
	}
}

// wrongHostPKI mints a self-signed cert valid only for other.invalid
// (no IP SANs), so dialing 127.0.0.1 must fail hostname verification.
func wrongHostPKI(t *testing.T) (caPEM string, cert tls.Certificate) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "synthetic-wrong-host"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"other.invalid"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	return pemBytes, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func TestFetchInitialTokenHostnameMismatchFailsTLS(t *testing.T) {
	caPEM, cert := wrongHostPKI(t)
	var hits atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"access-token":"x.y.z"}`))
	})
	addr := startInitialAccessServer(t, cert, handler)
	e := fetchEnrollment(addr, caPEM)
	_, err := fetchInitialToken(context.Background(), addr, e)
	if err == nil {
		t.Fatal("hostname-mismatched cert accepted")
	}
	if hits.Load() != 0 {
		t.Fatal("HTTP handler reached despite hostname failure")
	}
	if strings.Contains(err.Error(), fetchTestSecret) {
		t.Fatal("hostname error leaked secret")
	}
}

func TestFetchInitialTokenMissingKeyMaterial(t *testing.T) {
	caPEM, cert := testPKI(t)
	addr := startInitialAccessServer(t, cert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("handler reached without key material")
	}))
	e := fetchEnrollment(addr, caPEM)
	e.Secret = ""
	if _, err := fetchInitialToken(context.Background(), addr, e); err == nil {
		t.Fatal("missing secret accepted")
	}
}

// TestRunProbeFetchModeRetriesThenConnects: fetch fails twice (401
// shape), then succeeds; the run loop backs off between fetches and
// dials callhome with the fetched token. Secret and token never log.
func TestRunProbeFetchModeRetriesThenConnects(t *testing.T) {
	caPEM, cert := testPKI(t)
	const fetched = "synthetic-fetched-run-token"
	fm := startFakeManager(t, cert, caPEM, []string{fetched}, "synthetic-unused")
	var calls atomic.Int32
	cfg := runProbeConfig(runEnrollment(fm.addr, caPEM), "", "02:00:00:00:00:61")
	cfg.BackoffBase = 10 * time.Millisecond
	cfg.BackoffCap = 20 * time.Millisecond
	cfg.TokenFetcher = func(ctx context.Context, manager string, e Enrollment) (string, error) {
		n := calls.Add(1)
		if n <= 2 {
			return "", fmt.Errorf("initial access token request returned HTTP %d", http.StatusUnauthorized)
		}
		if e.Secret != runTestEnrollmentSecret {
			t.Error("fetcher received wrong enrollment secret")
		}
		return fetched, nil
	}
	cancel, done, out := startProbeRun(cfg)
	conn := fm.waitConn(t, 0)
	select {
	case <-conn.readyCh:
	case <-time.After(10 * time.Second):
		t.Fatal("services-notification never arrived in fetch mode")
	}
	if got := conn.authHeader(); got != "Bearer "+fetched {
		t.Fatalf("callhome authorization = %q, want fetched token", got)
	}
	if calls.Load() < 3 {
		t.Fatalf("fetch calls = %d, want >=3 (2 failures + success)", calls.Load())
	}
	cancel()
	waitRunDone(t, done)
	assertRunOutputClean(t, out, fetched, runTestEnrollmentSecret)
}

// TestRunProbeFetchMode401NeverDials: a permanently refused fetch is
// retried with backoff, never dials callhome, and leaks nothing.
func TestRunProbeFetchMode401NeverDials(t *testing.T) {
	caPEM, cert := testPKI(t)
	fm := startFakeManager(t, cert, caPEM, []string{"synthetic-never-used"}, "synthetic-unused")
	var calls atomic.Int32
	cfg := runProbeConfig(runEnrollment(fm.addr, caPEM), "", "02:00:00:00:00:62")
	cfg.BackoffBase = 10 * time.Millisecond
	cfg.BackoffCap = 20 * time.Millisecond
	cfg.TokenFetcher = func(ctx context.Context, manager string, e Enrollment) (string, error) {
		calls.Add(1)
		return "", fmt.Errorf("initial access token request returned HTTP %d", http.StatusUnauthorized)
	}
	cancel, done, out := startProbeRun(cfg)
	waitForRunCondition(t, "repeated fetch attempts", func() bool { return calls.Load() >= 3 })
	if got := fm.attemptCount(); got != 0 {
		t.Fatalf("callhome attempts = %d, want 0 while fetch refuses", got)
	}
	cancel()
	waitRunDone(t, done)
	if !out.contains("initial token fetch failed") {
		t.Fatalf("output missing fetch-failure line:\n%s", out.String())
	}
	assertRunOutputClean(t, out, runTestEnrollmentSecret)
}

// TestRunProbeFetchModeRefetchesOnReconnect: in fetch mode a dropped
// Connection discards the cached bootstrap token, so the reconnect
// re-authenticates through a fresh initial-access exchange (the second
// fetch's token dials callhome) instead of reusing the first token.
func TestRunProbeFetchModeRefetchesOnReconnect(t *testing.T) {
	caPEM, cert := testPKI(t)
	const first = "synthetic-fetched-token-one"
	const second = "synthetic-fetched-token-two"
	fm := startFakeManager(t, cert, caPEM, []string{first, second}, "synthetic-unused")
	var calls atomic.Int32
	cfg := runProbeConfig(runEnrollment(fm.addr, caPEM), "", "02:00:00:00:00:64")
	cfg.BackoffBase = 10 * time.Millisecond
	cfg.BackoffCap = 20 * time.Millisecond
	cfg.TokenFetcher = func(ctx context.Context, manager string, e Enrollment) (string, error) {
		if calls.Add(1) == 1 {
			return first, nil
		}
		return second, nil
	}
	cancel, done, out := startProbeRun(cfg)
	conn1 := fm.waitConn(t, 0)
	select {
	case <-conn1.readyCh:
	case <-time.After(10 * time.Second):
		t.Fatal("first services-notification never arrived")
	}
	if got := conn1.authHeader(); got != "Bearer "+first {
		t.Fatalf("first authorization = %q, want first fetched token", got)
	}
	conn1.closeFromServer()
	conn2 := fm.waitConn(t, 1)
	select {
	case <-conn2.readyCh:
	case <-time.After(10 * time.Second):
		t.Fatal("reconnect services-notification never arrived")
	}
	if got := conn2.authHeader(); got != "Bearer "+second {
		t.Fatalf("reconnect authorization = %q, want a fresh fetched token, not the cached first one", got)
	}
	if calls.Load() < 2 {
		t.Fatalf("fetch calls = %d, want >=2 (one per Connection)", calls.Load())
	}
	cancel()
	waitRunDone(t, done)
	assertRunOutputClean(t, out, first, second, runTestEnrollmentSecret)
}

// TestRunProbeTokenModeNeverFetches: an operator token (--token-file
// semantics) keeps the existing behavior — no initial-access exchange.
func TestRunProbeTokenModeNeverFetches(t *testing.T) {
	caPEM, cert := testPKI(t)
	const supplied = "synthetic-supplied-run-token"
	fm := startFakeManager(t, cert, caPEM, []string{supplied}, "synthetic-unused")
	var calls atomic.Int32
	cfg := runProbeConfig(runEnrollment(fm.addr, caPEM), supplied, "02:00:00:00:00:63")
	cfg.TokenFetcher = func(ctx context.Context, manager string, e Enrollment) (string, error) {
		calls.Add(1)
		return "", errors.New("fetch must not be called in token mode")
	}
	cancel, done, out := startProbeRun(cfg)
	conn := fm.waitConn(t, 0)
	select {
	case <-conn.readyCh:
	case <-time.After(10 * time.Second):
		t.Fatal("services-notification never arrived in token mode")
	}
	if got := conn.authHeader(); got != "Bearer "+supplied {
		t.Fatalf("authorization = %q, want supplied token", got)
	}
	cancel()
	waitRunDone(t, done)
	if calls.Load() != 0 {
		t.Fatalf("fetch calls = %d, want 0 in token mode", calls.Load())
	}
	assertRunOutputClean(t, out, supplied, runTestEnrollmentSecret)
}

func jwtWithExp(exp int64) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","kid":"k","typ":"JWT"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"exp":%d}`, exp)))
	sig := base64.RawURLEncoding.EncodeToString([]byte("sig"))
	return hdr + "." + payload + "." + sig
}

func TestTokenStoreNeedsFetch(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	cases := []struct {
		name string
		tok  string
		want bool
	}{
		{"empty", "", true},
		{"opaque-no-exp", "synthetic-opaque-token", false},
		{"expired", jwtWithExp(now.Unix() - 10), true},
		{"expiring-within-margin", jwtWithExp(now.Unix() + 10), true},
		{"healthy", jwtWithExp(now.Unix() + 3600), false},
	}
	for _, c := range cases {
		s := &tokenStore{}
		if c.tok != "" {
			s.set(c.tok)
		}
		if got := s.needsFetch(now); got != c.want {
			t.Errorf("%s needsFetch = %v, want %v", c.name, got, c.want)
		}
	}
}
