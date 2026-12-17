package c1200

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
	"github.com/MTG-Thomas/beacon/manager/internal/store"
)

const (
	testUser     = "synthetic-user"
	testPassword = "synthetic-password-0123456789"
	testTargetID = "c1200-pilot-01"
)

// fixture loads a golden XML document from testdata.
func fixture(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// pinOf computes the leaf-cert SHA-256 pin for a test TLS server.
func pinOf(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	if srv.Certificate() == nil {
		t.Fatal("test server has no certificate")
	}
	sum := sha256.Sum256(srv.Certificate().Raw)
	return hex.EncodeToString(sum[:])
}

// goldenHits records which endpoints the synthetic device saw.
type goldenHits struct {
	mu          sync.Mutex
	login       int
	wcd         int
	logout      int
	wcdCookie   bool
	wcdQuery    string
	loginUser   string
	loginAction string
}

func (h *goldenHits) recordLogin(r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.login++
	q := r.URL.Query()
	h.loginUser = q.Get("user")
	h.loginAction = q.Get("action")
}

func (h *goldenHits) recordWCD(r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.wcd++
	h.wcdQuery = r.URL.RawQuery
	if _, err := r.Cookie("c1200sess"); err == nil {
		h.wcdCookie = true
	}
}

func (h *goldenHits) recordLogout(r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.logout++
}

func (h *goldenHits) snapshot() (login, wcd, logout int, cookie bool, query string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.login, h.wcd, h.logout, h.wcdCookie, h.wcdQuery
}

// goldenServer is the synthetic C1200: login sets a session cookie, wcd
// requires it, logout releases it. No hardware, no real credentials.
func goldenServer(t *testing.T, hits *goldenHits, wcdBody *string) *httptest.Server {
	t.Helper()
	loginDoc := fixture(t, "login.xml")
	wcdDoc := fixture(t, "wcd.xml")
	if wcdBody != nil {
		wcdDoc = *wcdBody
	}
	logoutDoc := fixture(t, "logout.xml")
	mux := http.NewServeMux()
	mux.HandleFunc("/System.xml", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch q.Get("action") {
		case "login":
			hits.recordLogin(r)
			if q.Get("user") != testUser || q.Get("password") != testPassword {
				w.Header().Set("Content-Type", "application/xml")
				_, _ = w.Write([]byte(fixture(t, "status-fail.xml")))
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "c1200sess", Value: "synthetic-session", Path: "/"})
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(loginDoc))
		case "logout":
			hits.recordLogout(r)
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(logoutDoc))
		default:
			http.Error(w, "unknown action", http.StatusBadRequest)
		}
	})
	mux.HandleFunc("/wcd", func(w http.ResponseWriter, r *http.Request) {
		hits.recordWCD(r)
		if _, err := r.Cookie("c1200sess"); err != nil {
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(fixture(t, "status-fail.xml")))
			return
		}
		w.Header().Set("Content-Type", "application/xml")
		_, _ = w.Write([]byte(wcdDoc))
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func testClient(t *testing.T, srv *httptest.Server, mutate func(*Config)) *Client {
	t.Helper()
	cfg := Config{
		BaseURL:   srv.URL,
		TargetID:  testTargetID,
		PinSHA256: pinOf(t, srv),
		Timeout:   5 * time.Second,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func assertNoCredentials(t *testing.T, where string, vals ...string) {
	t.Helper()
	for _, v := range vals {
		if v == "" {
			continue
		}
		if strings.Contains(v, testUser) || strings.Contains(v, testPassword) {
			t.Fatalf("%s leaks credentials: %q", where, v)
		}
	}
}

func TestReadGoldenFlow(t *testing.T) {
	hits := &goldenHits{}
	srv := goldenServer(t, hits, nil)
	c := testClient(t, srv, nil)

	res, err := c.Read(context.Background(), testUser, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	if res.TargetID != testTargetID {
		t.Fatalf("target = %q, want %q", res.TargetID, testTargetID)
	}
	if !res.LoggedOut {
		t.Fatal("LoggedOut = false, want true")
	}
	if res.ObservedPinSHA256 != pinOf(t, srv) {
		t.Fatal("observed pin does not match server leaf")
	}
	if len(res.Interfaces) != 2 {
		t.Fatalf("interfaces = %d, want 2", len(res.Interfaces))
	}
	if res.Interfaces[0].Address != "192.0.2.79" || res.Interfaces[0].Name != "VLAN 1" {
		t.Fatalf("interfaces[0] = %+v", res.Interfaces[0])
	}
	if res.Interfaces[1].Address != "198.51.100.7" {
		t.Fatalf("interfaces[1] = %+v", res.Interfaces[1])
	}
	// Device observation plus one per interface, all valid.
	if len(res.Observations) != 3 {
		t.Fatalf("observations = %d, want 3", len(res.Observations))
	}
	for i, o := range res.Observations {
		if err := o.Validate(); err != nil {
			t.Fatalf("observations[%d] invalid: %v", i, err)
		}
		if o.Source != "c1200" {
			t.Fatalf("observations[%d].Source = %q, want c1200", i, o.Source)
		}
	}
	dev := res.Observations[0]
	if dev.Key.NodeID != testTargetID || dev.Type != "device" {
		t.Fatalf("device observation = %+v", dev)
	}
	// Caller-assigned stable id, never a bare IP.
	if dev.Key.NodeID == dev.IP {
		t.Fatal("device node id must not be a bare IP")
	}
	// Flow order and session behavior.
	login, wcd, logout, cookie, query := hits.snapshot()
	if login != 1 || wcd != 1 || logout != 1 {
		t.Fatalf("hits login=%d wcd=%d logout=%d, want 1/1/1", login, wcd, logout)
	}
	if !cookie {
		t.Fatal("wcd arrived without the login session cookie")
	}
	if !strings.Contains(query, "IPv4InterfaceList") {
		t.Fatalf("wcd query = %q, want the IPv4InterfaceList view", query)
	}
	// Nothing returned may carry credentials.
	assertNoCredentials(t, "result", fmt.Sprintf("%+v", res), res.BaseURL)
}

func TestWrongPinRejected(t *testing.T) {
	hits := &goldenHits{}
	srv := goldenServer(t, hits, nil)
	wrong := strings.Repeat("0", 64)
	if wrong == pinOf(t, srv) {
		t.Fatal("test setup: zero pin collides with server pin")
	}
	c := testClient(t, srv, func(cfg *Config) { cfg.PinSHA256 = wrong })
	_, err := c.Read(context.Background(), testUser, testPassword)
	if err == nil || !strings.Contains(err.Error(), "pin") {
		t.Fatalf("err = %v, want pin mismatch", err)
	}
	assertNoCredentials(t, "wrong-pin error", err.Error())
}

func TestDTDRejected(t *testing.T) {
	dtd := fixture(t, "wcd-dtd.xml")
	hits := &goldenHits{}
	srv := goldenServer(t, hits, &dtd)
	c := testClient(t, srv, nil)
	_, err := c.Read(context.Background(), testUser, testPassword)
	if err == nil || !strings.Contains(err.Error(), "DTD") {
		t.Fatalf("err = %v, want DTD rejection", err)
	}
	assertNoCredentials(t, "dtd error", err.Error())
}

func TestOversizeRejected(t *testing.T) {
	big := strings.Repeat("A", MaxDocumentBytes+1)
	hits := &goldenHits{}
	srv := goldenServer(t, hits, &big)
	c := testClient(t, srv, nil)
	_, err := c.Read(context.Background(), testUser, testPassword)
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("err = %v, want oversize rejection", err)
	}
	assertNoCredentials(t, "oversize error", err.Error())
}

func TestNonZeroStatusCode(t *testing.T) {
	fail := fixture(t, "status-fail.xml")
	hits := &goldenHits{}
	srv := goldenServer(t, hits, &fail)
	c := testClient(t, srv, nil)
	_, err := c.Read(context.Background(), testUser, testPassword)
	if err == nil || !strings.Contains(err.Error(), "statusCode=7") {
		t.Fatalf("err = %v, want statusCode=7", err)
	}
	assertNoCredentials(t, "status error", err.Error())
	// The session must still be released on read failure.
	_, _, logout, _, _ := hits.snapshot()
	if logout != 1 {
		t.Fatalf("logout hits = %d, want 1 after failed read", logout)
	}
}

func TestLoginFailure(t *testing.T) {
	hits := &goldenHits{}
	srv := goldenServer(t, hits, nil)
	c := testClient(t, srv, nil)
	_, err := c.Read(context.Background(), testUser, "wrong-"+testPassword)
	if err == nil || !strings.Contains(err.Error(), "login") {
		t.Fatalf("err = %v, want login failure", err)
	}
	assertNoCredentials(t, "login error", err.Error())
}

func TestTimeout(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		_, _ = w.Write([]byte(fixture(t, "login.xml")))
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	c := testClient(t, srv, func(cfg *Config) { cfg.Timeout = 100 * time.Millisecond })
	_, err := c.Read(context.Background(), testUser, testPassword)
	if err == nil {
		t.Fatal("expected timeout error")
	}
	msg := strings.ToLower(err.Error())
	if !strings.Contains(msg, "deadline") && !strings.Contains(msg, "timeout") {
		t.Fatalf("err = %v, want a deadline/timeout failure", err)
	}
	assertNoCredentials(t, "timeout error", err.Error())
}

func TestRedirectNotFollowed(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	c := testClient(t, srv, nil)
	_, err := c.Read(context.Background(), testUser, testPassword)
	if err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("err = %v, want redirect refusal", err)
	}
	assertNoCredentials(t, "redirect error", err.Error())
}

func TestCredentialsNeverInTransportErrors(t *testing.T) {
	// Port 1 is never bound: connection refused before any byte moves.
	cfg := Config{
		BaseURL:   "https://127.0.0.1:1",
		TargetID:  testTargetID,
		PinSHA256: strings.Repeat("1", 64),
		Timeout:   2 * time.Second,
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Read(context.Background(), testUser, testPassword)
	if err == nil {
		t.Fatal("expected connection error")
	}
	assertNoCredentials(t, "transport error", err.Error())
}

func TestTrustBootstrapReportsPin(t *testing.T) {
	hits := &goldenHits{}
	srv := goldenServer(t, hits, nil)
	c := testClient(t, srv, func(cfg *Config) {
		cfg.PinSHA256 = ""
		cfg.TrustBootstrap = true
	})
	res, err := c.Read(context.Background(), testUser, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	if res.ObservedPinSHA256 != pinOf(t, srv) {
		t.Fatal("bootstrap must report the presented leaf pin")
	}
	// The reported pin then works in exact-pin mode: the documented
	// first-contact flow.
	exact, err := New(Config{
		BaseURL:   srv.URL,
		TargetID:  testTargetID,
		PinSHA256: res.ObservedPinSHA256,
		Timeout:   5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := exact.Read(context.Background(), testUser, testPassword); err != nil {
		t.Fatalf("exact-pin reread with observed pin failed: %v", err)
	}
}

func TestNewValidation(t *testing.T) {
	goodPin := strings.Repeat("a", 64)
	cases := []struct {
		name string
		cfg  Config
	}{
		{"empty base", Config{TargetID: testTargetID, PinSHA256: goodPin}},
		{"plain http", Config{BaseURL: "http://192.0.2.1", TargetID: testTargetID, PinSHA256: goodPin}},
		{"userinfo", Config{BaseURL: "https://user:pass@192.0.2.1", TargetID: testTargetID, PinSHA256: goodPin}},
		{"no host", Config{BaseURL: "https://", TargetID: testTargetID, PinSHA256: goodPin}},
		{"empty target", Config{BaseURL: "https://192.0.2.1", PinSHA256: goodPin}},
		{"short pin", Config{BaseURL: "https://192.0.2.1", TargetID: testTargetID, PinSHA256: "abcd"}},
		{"missing pin", Config{BaseURL: "https://192.0.2.1", TargetID: testTargetID}},
		{"pin plus bootstrap", Config{BaseURL: "https://192.0.2.1", TargetID: testTargetID, PinSHA256: goodPin, TrustBootstrap: true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := New(tc.cfg); err == nil {
				t.Fatalf("New(%+v) succeeded, want error", tc.cfg)
			}
		})
	}
}

// fakeApplier collects observations without dialing anything.
type fakeApplier struct {
	obs []inventory.Observation
}

func (f *fakeApplier) ApplyObservation(_ context.Context, o inventory.Observation) (store.Event, error) {
	if err := o.Validate(); err != nil {
		return store.Event{}, err
	}
	f.obs = append(f.obs, o)
	return store.Event{}, nil
}

func TestPollerAppliesObservations(t *testing.T) {
	hits := &goldenHits{}
	srv := goldenServer(t, hits, nil)
	c := testClient(t, srv, nil)
	fake := &fakeApplier{}
	p := &Poller{Client: c, Store: fake}
	sum, err := p.Poll(context.Background(), testUser, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	if sum.TargetID != testTargetID || sum.Interfaces != 2 || sum.Applied != 3 || !sum.LoggedOut {
		t.Fatalf("summary = %+v, want target/interfaces=2/applied=3/logged-out", sum)
	}
	if len(fake.obs) != 3 {
		t.Fatalf("applied = %d, want 3", len(fake.obs))
	}
}

func TestPollerRequiresClientAndStore(t *testing.T) {
	hits := &goldenHits{}
	srv := goldenServer(t, hits, nil)
	c := testClient(t, srv, nil)
	if _, err := (&Poller{Store: &fakeApplier{}}).Poll(context.Background(), testUser, testPassword); err == nil {
		t.Fatal("poll without client succeeded, want error")
	}
	if _, err := (&Poller{Client: c}).Poll(context.Background(), testUser, testPassword); err == nil {
		t.Fatal("poll without store succeeded, want error")
	}
}

func TestVerifyPinDirect(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	t.Cleanup(srv.Close)
	c := testClient(t, srv, nil)
	leaf := srv.Certificate().Raw
	if err := c.verifyPin([][]byte{leaf}, nil); err != nil {
		t.Fatalf("exact pin rejected its own leaf: %v", err)
	}
	if err := c.verifyPin(nil, nil); err == nil {
		t.Fatal("empty chain accepted, want error")
	}
}
