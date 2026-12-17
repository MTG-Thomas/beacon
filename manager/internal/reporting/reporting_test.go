package reporting

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
)

// --- fakes -----------------------------------------------------------------

// fakeLister is a recording store.Lister fake: deterministic
// org-scoped pages like the real ports, recording every call.
type fakeLister struct {
	mu    sync.Mutex
	nodes []inventory.Node
	calls []listCall
	err   error
}

type listCall struct {
	org    string
	offset int
	limit  int
}

func newFakeLister(nodes []inventory.Node) *fakeLister {
	return &fakeLister{nodes: append([]inventory.Node(nil), nodes...)}
}

func (f *fakeLister) List(_ context.Context, org string, offset, limit int) ([]inventory.Node, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, listCall{org: org, offset: offset, limit: limit})
	if f.err != nil {
		return nil, 0, f.err
	}
	var scoped []inventory.Node
	for _, n := range f.nodes {
		if org == "" || n.Key.Org == org {
			scoped = append(scoped, n)
		}
	}
	total := len(scoped)
	if offset >= total {
		return nil, total, nil
	}
	end := total
	if limit > 0 && offset+limit < end {
		end = offset + limit
	}
	return append([]inventory.Node(nil), scoped[offset:end]...), total, nil
}

func (f *fakeLister) recorded() []listCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]listCall(nil), f.calls...)
}

var reportTestTime = time.Date(2026, 12, 10, 12, 30, 0, 0, time.UTC)

func reportNode(instance, org, id, name, typ, reachability string) inventory.Node {
	return inventory.Node{
		Key:           inventory.Key{Instance: instance, Org: org, NodeID: id},
		Name:          name,
		IP:            "198.51.100.10",
		Model:         "CBS350-8P-SIM",
		Type:          typ,
		Reachability:  reachability,
		Health:        "ok",
		Labels:        map[string]string{"secret-ish": "must-not-export"},
		SchemaVersion: "v1",
		Source:        "synthetic-fixture",
		LastSeen:      reportTestTime,
	}
}

// recordingObserver is a RunObserver fake counting outcomes.
type recordingObserver struct {
	mu sync.Mutex
	m  map[string]int
}

func (o *recordingObserver) ObserveReportRun(outcome string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.m == nil {
		o.m = make(map[string]int)
	}
	o.m[outcome]++
}

func (o *recordingObserver) count(outcome string) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.m[outcome]
}

func (o *recordingObserver) total() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	n := 0
	for _, v := range o.m {
		n += v
	}
	return n
}

// captureServer records every webhook attempt (body, signature,
// content type) and replies with a scripted status sequence.
type captureServer struct {
	mu        sync.Mutex
	statuses  []int // per-attempt; last repeats when exhausted
	delay     time.Duration
	block     chan struct{} // when set, handlers wait for close or request ctx
	bodies    [][]byte
	sigs      []string
	cts       []string
	inFlight  int
	maxConc   int
	entered   chan struct{}
	enterOnce sync.Once
}

func newCaptureServer() *captureServer {
	return &captureServer{statuses: []int{http.StatusOK}, entered: make(chan struct{})}
}

func (s *captureServer) handler(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	s.bodies = append(s.bodies, body)
	s.sigs = append(s.sigs, r.Header.Get(SignatureHeader))
	s.cts = append(s.cts, r.Header.Get("Content-Type"))
	s.inFlight++
	if s.inFlight > s.maxConc {
		s.maxConc = s.inFlight
	}
	attempt := len(s.bodies)
	status := s.statuses[len(s.statuses)-1]
	if attempt <= len(s.statuses) {
		status = s.statuses[attempt-1]
	}
	delay := s.delay
	block := s.block
	s.mu.Unlock()

	s.enterOnce.Do(func() { close(s.entered) })
	if delay > 0 {
		time.Sleep(delay)
	}
	if block != nil {
		select {
		case <-block:
		case <-r.Context().Done():
			// Client went away (timeout/stop): still answer so the
			// test server can drain.
		}
	}

	s.mu.Lock()
	s.inFlight--
	s.mu.Unlock()
	w.WriteHeader(status)
}

func (s *captureServer) server(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(s.handler))
	t.Cleanup(srv.Close)
	return srv
}

func (s *captureServer) attempts() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.bodies)
}

func (s *captureServer) body(i int) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.bodies[i]...)
}

func (s *captureServer) sig(i int) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sigs[i]
}

func (s *captureServer) maxConcurrent() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.maxConc
}

func testReporter(t *testing.T, cfg Config) *Reporter {
	t.Helper()
	rep, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return rep
}

// fastRetry keeps backoff out of the way of test wall time.
func fastRetry(cfg *Config) {
	cfg.MaxAttempts = 3
	cfg.BaseBackoff = time.Millisecond
	cfg.MaxBackoff = 5 * time.Millisecond
}

// --- payload shape -----------------------------------------------------------

func TestPayloadGolden(t *testing.T) {
	// Insertion order reversed on purpose: rows must come out in
	// (instance, org, node-id) order like the CSV export.
	lister := newFakeLister([]inventory.Node{
		reportNode("lab-sim", "org-sim", "node-002", "beacon-sim-002", "router", "unreachable"),
		reportNode("lab-sim", "org-sim", "node-001", "beacon-sim-001", "switch", "reachable"),
	})
	payload, err := BuildPayload(context.Background(), lister, "org-sim", 0, 500, "", reportTestTime)
	if err != nil {
		t.Fatalf("BuildPayload: %v", err)
	}
	body, err := payload.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	want := `{"schema_version":"beacon.report.inventory/v1","generated_at":"2026-12-10T12:30:00Z","instance":"lab-sim","org_scope":"org-sim","counts":{"nodes":2,"by_type":{"router":1,"switch":1},"by_reachability":{"reachable":1,"unreachable":1}},"nodes":[{"instance":"lab-sim","org_id":"org-sim","node_id":"node-001","name":"beacon-sim-001","ip":"198.51.100.10","model":"CBS350-8P-SIM","type":"switch","reachability":"reachable","health":"ok","last_seen":"2026-12-10T12:30:00Z","schema_version":"v1","source":"synthetic-fixture"},{"instance":"lab-sim","org_id":"org-sim","node_id":"node-002","name":"beacon-sim-002","ip":"198.51.100.10","model":"CBS350-8P-SIM","type":"router","reachability":"unreachable","health":"ok","last_seen":"2026-12-10T12:30:00Z","schema_version":"v1","source":"synthetic-fixture"}]}`
	if string(body) != want {
		t.Fatalf("payload golden mismatch:\n got %s\nwant %s", body, want)
	}
	if strings.Contains(string(body), "must-not-export") || strings.Contains(string(body), "secret-ish") {
		t.Error("payload leaked labels")
	}
	for _, call := range lister.recorded() {
		if call.org != "org-sim" {
			t.Errorf("lister called with org %q, want org-sim", call.org)
		}
		if call.limit != 500 {
			t.Errorf("lister page limit = %d, want bounded 500", call.limit)
		}
	}
}

func TestPayloadTruncation(t *testing.T) {
	lister := newFakeLister([]inventory.Node{
		reportNode("lab-sim", "org-sim", "node-001", "a", "switch", "reachable"),
		reportNode("lab-sim", "org-sim", "node-002", "b", "switch", "reachable"),
		reportNode("lab-sim", "org-sim", "node-003", "c", "router", "unreachable"),
		reportNode("lab-sim", "org-sim", "node-004", "d", "router", "unreachable"),
	})
	// Cap 2 with page size 3: paging must keep going for counts even
	// after retention stops.
	payload, err := BuildPayload(context.Background(), lister, "", 2, 3, "", reportTestTime)
	if err != nil {
		t.Fatalf("BuildPayload: %v", err)
	}
	if !payload.Truncated {
		t.Fatalf("payload not truncated: %+v", payload)
	}
	if len(payload.Nodes) != 0 {
		t.Fatalf("truncated payload carries %d rows, want 0", len(payload.Nodes))
	}
	if payload.Counts.Nodes != 4 || payload.Counts.ByType["switch"] != 2 || payload.Counts.ByType["router"] != 2 ||
		payload.Counts.ByReachability["reachable"] != 2 || payload.Counts.ByReachability["unreachable"] != 2 {
		t.Fatalf("truncated counts = %+v, want full-scope counts over 4 nodes", payload.Counts)
	}
	body, _ := payload.Marshal()
	if !strings.Contains(string(body), `"truncated":true`) {
		t.Errorf("truncated payload missing flag: %s", body)
	}
	if !strings.Contains(string(body), `"nodes":[]`) {
		t.Errorf("truncated payload must carry an empty nodes array: %s", body)
	}
	for _, id := range []string{"node-001", "node-004"} {
		if strings.Contains(string(body), id) {
			t.Errorf("truncated payload leaked row %q: %s", id, body)
		}
	}

	// Exactly at the cap is not truncated.
	atCap, err := BuildPayload(context.Background(), newFakeLister(lister.nodes), "", 4, 500, "", reportTestTime)
	if err != nil {
		t.Fatal(err)
	}
	if atCap.Truncated || len(atCap.Nodes) != 4 {
		t.Fatalf("at-cap payload truncated=%v rows=%d, want false/4", atCap.Truncated, len(atCap.Nodes))
	}
	if b, _ := atCap.Marshal(); strings.Contains(string(b), "truncated") {
		t.Errorf("non-truncated payload must omit the flag: %s", b)
	}
}

func TestPayloadEmptyAndInstanceDerivation(t *testing.T) {
	empty, err := BuildPayload(context.Background(), newFakeLister(nil), "", 0, 500, "", reportTestTime)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := empty.Marshal()
	want := `{"schema_version":"beacon.report.inventory/v1","generated_at":"2026-12-10T12:30:00Z","instance":"","org_scope":"","counts":{"nodes":0,"by_type":{},"by_reachability":{}},"nodes":[]}`
	if string(body) != want {
		t.Fatalf("empty payload = %s\nwant %s", body, want)
	}

	// Mixed instances: top-level instance stays empty; rows keep theirs.
	mixed, err := BuildPayload(context.Background(), newFakeLister([]inventory.Node{
		reportNode("lab-a", "org-sim", "node-001", "a", "switch", "reachable"),
		reportNode("lab-b", "org-sim", "node-002", "b", "switch", "reachable"),
	}), "", 0, 500, "", reportTestTime)
	if err != nil {
		t.Fatal(err)
	}
	if mixed.Instance != "" {
		t.Errorf("mixed-instance payload Instance = %q, want empty", mixed.Instance)
	}

	// Explicit instance wins over derivation.
	explicit, err := BuildPayload(context.Background(), newFakeLister([]inventory.Node{
		reportNode("lab-a", "org-sim", "node-001", "a", "switch", "reachable"),
	}), "", 0, 500, "manager-01", reportTestTime)
	if err != nil {
		t.Fatal(err)
	}
	if explicit.Instance != "manager-01" {
		t.Errorf("explicit Instance = %q, want manager-01", explicit.Instance)
	}
}

func TestPayloadOrgScopingAndZeroLastSeen(t *testing.T) {
	n := reportNode("lab-sim", "org-sim", "node-001", "never-seen", "switch", "reachable")
	n.LastSeen = time.Time{}
	lister := newFakeLister([]inventory.Node{
		n,
		reportNode("lab-sim", "org-other", "node-009", "other", "switch", "reachable"),
	})
	payload, err := BuildPayload(context.Background(), lister, "org-sim", 0, 500, "", reportTestTime)
	if err != nil {
		t.Fatal(err)
	}
	if payload.Counts.Nodes != 1 || len(payload.Nodes) != 1 {
		t.Fatalf("scoped payload = %+v, want 1 node", payload.Counts)
	}
	if payload.Nodes[0].LastSeen != "" {
		t.Errorf("zero last_seen rendered %q, want empty (CSV parity)", payload.Nodes[0].LastSeen)
	}
	if payload.OrgScope != "org-sim" {
		t.Errorf("OrgScope = %q, want org-sim", payload.OrgScope)
	}
}

// --- signing -----------------------------------------------------------------

func TestSignRecompute(t *testing.T) {
	secret := []byte("signing-secret-for-test-0123456789")
	body := []byte(`{"hello":"world"}`)
	got := Sign(secret, body)
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if got != want {
		t.Fatalf("Sign = %q, want %q", got, want)
	}
	if Sign(nil, body) != "" {
		t.Error("empty secret must yield no signature")
	}
	if Sign(secret, []byte(`{"hello":"other"}`)) == got {
		t.Error("signature must cover the exact body bytes")
	}
}

func TestLoadSecretFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret.txt")
	if err := os.WriteFile(path, []byte("file-secret-value-0123456789\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := LoadSecretFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "file-secret-value-0123456789" {
		t.Fatalf("secret = %q, want trimmed file content", got)
	}

	empty := filepath.Join(dir, "empty.txt")
	if err := os.WriteFile(empty, []byte("  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSecretFile(empty); err == nil {
		t.Error("empty secret file must be an error (never silently unsigned)")
	}
	if _, err := LoadSecretFile(filepath.Join(dir, "missing.txt")); err == nil {
		t.Error("missing secret file must be an error")
	}
}

// --- delivery: signature, retries, no-secret ---------------------------------

func TestDeliverySignsPayloadAndNeverLeaksSecrets(t *testing.T) {
	capSrv := newCaptureServer()
	capSrv.statuses = []int{400} // terminal failure: exercise the error log path too
	srv := capSrv.server(t)

	secret := []byte("signing-secret-DO-NOT-LEAK-0123456")
	var logMu sync.Mutex
	var logBuf strings.Builder
	lister := newFakeLister([]inventory.Node{
		reportNode("lab-sim", "org-sim", "node-001", "a", "switch", "reachable"),
	})
	cfg := Config{
		// The URL carries a token query on purpose: it must never
		// appear in logs (transport errors embed the full URL).
		URL:      srv.URL + "/webhook?access_token=URL-TOKEN-MUST-NOT-LEAK",
		Interval: time.Hour,
		Org:      "org-sim",
		Secret:   secret,
		Lister:   lister,
		Now:      func() time.Time { return reportTestTime },
		Logger: func(format string, args ...any) {
			logMu.Lock()
			defer logMu.Unlock()
			fmt.Fprintf(&logBuf, format+"\n", args...)
		},
	}
	fastRetry(&cfg)
	obs := &recordingObserver{}
	cfg.Observer = obs
	rep := testReporter(t, cfg)

	if outcome := rep.RunOnce(context.Background()); outcome != OutcomeError {
		t.Fatalf("outcome = %q, want error (400)", outcome)
	}
	if n := capSrv.attempts(); n != 1 {
		t.Fatalf("attempts = %d, want 1 (4xx is terminal)", n)
	}
	// Recompute the expected signature over the captured body bytes.
	body := capSrv.body(0)
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if got := capSrv.sig(0); got != wantSig {
		t.Fatalf("signature header = %q, want recomputed %q", got, wantSig)
	}
	capSrv.mu.Lock()
	ct := capSrv.cts[0]
	capSrv.mu.Unlock()
	if ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	var payload Payload
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("decode sent payload: %v", err)
	}
	if payload.OrgScope != "org-sim" || payload.Counts.Nodes != 1 {
		t.Fatalf("sent payload scope/counts wrong: %+v", payload)
	}
	if obs.count(OutcomeError) != 1 {
		t.Fatalf("observer error count = %d, want 1", obs.count(OutcomeError))
	}

	logMu.Lock()
	logs := logBuf.String()
	logMu.Unlock()
	for _, banned := range []string{
		"URL-TOKEN-MUST-NOT-LEAK", "signing-secret-DO-NOT-LEAK", wantSig,
		"must-not-export", "secret-ish", srv.URL,
	} {
		if strings.Contains(logs, banned) {
			t.Errorf("log output leaked %q:\n%s", banned, logs)
		}
	}
	if !strings.Contains(logs, "status=400") {
		t.Errorf("log output must carry the status code, got %q", logs)
	}
	if strings.Contains(string(body), "must-not-export") {
		t.Error("sent payload leaked labels")
	}
}

func TestDeliveryUnsignedWhenNoSecret(t *testing.T) {
	capSrv := newCaptureServer()
	srv := capSrv.server(t)
	cfg := Config{
		URL: srv.URL, Interval: time.Hour, Lister: newFakeLister(nil),
		Now: func() time.Time { return reportTestTime },
	}
	fastRetry(&cfg)
	rep := testReporter(t, cfg)
	if outcome := rep.RunOnce(context.Background()); outcome != OutcomeOK {
		t.Fatalf("outcome = %q, want ok", outcome)
	}
	if sig := capSrv.sig(0); sig != "" {
		t.Errorf("unsigned delivery sent signature %q", sig)
	}
}

func TestRetryOn5xxThenSuccess(t *testing.T) {
	capSrv := newCaptureServer()
	capSrv.statuses = []int{500, 502, 200}
	srv := capSrv.server(t)
	cfg := Config{
		URL: srv.URL, Interval: time.Hour, Secret: []byte("retry-secret-0123456789-abcd"),
		Lister: newFakeLister([]inventory.Node{
			reportNode("lab-sim", "org-sim", "node-001", "a", "switch", "reachable"),
		}),
		Now: func() time.Time { return reportTestTime },
	}
	fastRetry(&cfg)
	obs := &recordingObserver{}
	cfg.Observer = obs
	rep := testReporter(t, cfg)

	if outcome := rep.RunOnce(context.Background()); outcome != OutcomeOK {
		t.Fatalf("outcome = %q, want ok after 5xx retries", outcome)
	}
	if n := capSrv.attempts(); n != 3 {
		t.Fatalf("attempts = %d, want 3 (500, 502, 200)", n)
	}
	// Retries resend the identical signed body.
	for i := 1; i < 3; i++ {
		if string(capSrv.body(i)) != string(capSrv.body(0)) {
			t.Errorf("attempt %d body differs from attempt 0", i)
		}
		if capSrv.sig(i) != capSrv.sig(0) {
			t.Errorf("attempt %d signature differs from attempt 0", i)
		}
	}
	if obs.count(OutcomeOK) != 1 || obs.total() != 1 {
		t.Errorf("observer counts ok=%d total=%d, want exactly one ok for the run", obs.count(OutcomeOK), obs.total())
	}
}

func TestNoRetryOn4xx(t *testing.T) {
	for _, status := range []int{400, 401, 404, 422} {
		capSrv := newCaptureServer()
		capSrv.statuses = []int{status}
		srv := capSrv.server(t)
		cfg := Config{
			URL: srv.URL, Interval: time.Hour, Lister: newFakeLister(nil),
			Now: func() time.Time { return reportTestTime },
		}
		fastRetry(&cfg)
		rep := testReporter(t, cfg)
		if outcome := rep.RunOnce(context.Background()); outcome != OutcomeError {
			t.Fatalf("status %d: outcome = %q, want error", status, outcome)
		}
		if n := capSrv.attempts(); n != 1 {
			t.Errorf("status %d: attempts = %d, want exactly 1 (no retry on 4xx)", status, n)
		}
	}
}

func TestRetryExhaustedOnPersistent5xx(t *testing.T) {
	capSrv := newCaptureServer()
	capSrv.statuses = []int{503}
	srv := capSrv.server(t)
	cfg := Config{
		URL: srv.URL, Interval: time.Hour, Lister: newFakeLister(nil),
		Now: func() time.Time { return reportTestTime },
	}
	fastRetry(&cfg)
	cfg.MaxAttempts = 4
	rep := testReporter(t, cfg)
	if outcome := rep.RunOnce(context.Background()); outcome != OutcomeError {
		t.Fatalf("outcome = %q, want error after exhausting retries", outcome)
	}
	if n := capSrv.attempts(); n != 4 {
		t.Fatalf("attempts = %d, want MaxAttempts=4", n)
	}
}

func TestRetryOnTimeout(t *testing.T) {
	capSrv := newCaptureServer()
	capSrv.delay = 250 * time.Millisecond // longer than the per-attempt timeout
	srv := capSrv.server(t)
	cfg := Config{
		URL: srv.URL, Interval: time.Hour, Lister: newFakeLister(nil),
		HTTPTimeout: 20 * time.Millisecond,
		Now:         func() time.Time { return reportTestTime },
	}
	fastRetry(&cfg)
	rep := testReporter(t, cfg)
	start := time.Now()
	if outcome := rep.RunOnce(context.Background()); outcome != OutcomeError {
		t.Fatalf("outcome = %q, want error (all attempts time out)", outcome)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("timed-out run took %v, want bounded by per-attempt timeouts + backoff", elapsed)
	}
	if n := capSrv.attempts(); n != 3 {
		t.Fatalf("attempts = %d, want 3 retried timeouts", n)
	}
}

func TestRedirectNotFollowed(t *testing.T) {
	// A redirect must not leak the signed POST to another origin:
	// 3xx is terminal (counts as an error, no retry, no follow).
	var hits int
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		if r.URL.Path == "/target" {
			_, _ = w.Write([]byte("leaked"))
			return
		}
		w.Header().Set("Location", "/target")
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	cfg := Config{
		URL: srv.URL + "/webhook", Interval: time.Hour, Lister: newFakeLister(nil),
		Secret: []byte("redirect-secret-0123456789"),
		Now:    func() time.Time { return reportTestTime },
	}
	fastRetry(&cfg)
	rep := testReporter(t, cfg)
	if outcome := rep.RunOnce(context.Background()); outcome != OutcomeError {
		t.Fatalf("outcome = %q, want error (redirect is terminal)", outcome)
	}
	mu.Lock()
	defer mu.Unlock()
	if hits != 1 {
		t.Fatalf("server hits = %d, want exactly 1 (redirect not followed)", hits)
	}
}

func TestListerErrorIsSanitizedAndNotSent(t *testing.T) {
	capSrv := newCaptureServer()
	srv := capSrv.server(t)
	lister := newFakeLister(nil)
	lister.err = errors.New("pgx: dial postgres://user:hunter2@db.internal/beacon")
	var logBuf strings.Builder
	cfg := Config{
		URL: srv.URL, Interval: time.Hour, Lister: lister,
		Now: func() time.Time { return reportTestTime },
		Logger: func(format string, args ...any) {
			fmt.Fprintf(&logBuf, format+"\n", args...)
		},
	}
	fastRetry(&cfg)
	rep := testReporter(t, cfg)
	if outcome := rep.RunOnce(context.Background()); outcome != OutcomeError {
		t.Fatalf("outcome = %q, want error", outcome)
	}
	if n := capSrv.attempts(); n != 0 {
		t.Fatalf("attempts = %d, want 0 (build failure sends nothing)", n)
	}
	for _, banned := range []string{"hunter2", "postgres://", "db.internal"} {
		if strings.Contains(logBuf.String(), banned) {
			t.Errorf("log leaked store error %q:\n%s", banned, logBuf.String())
		}
	}
	// BuildPayload's own error is sanitized too.
	if _, err := BuildPayload(context.Background(), lister, "", 0, 500, "", reportTestTime); err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("BuildPayload error = %v, want sanitized non-nil", err)
	}
}

// --- overlap / disabled / scheduler -------------------------------------------

func TestOverlapSkipsAndCounts(t *testing.T) {
	capSrv := newCaptureServer()
	capSrv.block = make(chan struct{})
	srv := capSrv.server(t)
	obs := &recordingObserver{}
	cfg := Config{
		URL: srv.URL, Interval: time.Hour, Lister: newFakeLister(nil),
		Observer: obs,
		Now:      func() time.Time { return reportTestTime },
	}
	fastRetry(&cfg)
	rep := testReporter(t, cfg)

	released := false
	release := func() {
		if !released {
			close(capSrv.block)
			released = true
		}
	}
	defer release()

	first := make(chan string, 1)
	go func() { first <- rep.RunOnce(context.Background()) }()

	select {
	case <-capSrv.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("first delivery never reached the server")
	}

	// Second run while the first is blocked in-flight: skipped
	// immediately, counted, and never reaches the server.
	if outcome := rep.RunOnce(context.Background()); outcome != OutcomeSkipped {
		t.Fatalf("overlapping outcome = %q, want skipped", outcome)
	}
	if rep.Skipped() != 1 {
		t.Fatalf("Skipped() = %d, want 1", rep.Skipped())
	}
	if obs.count(OutcomeSkipped) != 1 {
		t.Fatalf("observer skipped = %d, want 1", obs.count(OutcomeSkipped))
	}
	if n := capSrv.attempts(); n != 1 {
		t.Fatalf("attempts during overlap = %d, want 1", n)
	}

	release()
	select {
	case outcome := <-first:
		if outcome != OutcomeOK {
			t.Fatalf("first outcome = %q, want ok", outcome)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first delivery never finished")
	}
	if maxConc := capSrv.maxConcurrent(); maxConc != 1 {
		t.Fatalf("max concurrent deliveries = %d, want 1", maxConc)
	}
	if obs.count(OutcomeOK) != 1 {
		t.Fatalf("observer ok = %d, want 1", obs.count(OutcomeOK))
	}
}

func TestDisabledIsNoOp(t *testing.T) {
	obs := &recordingObserver{}
	// No URL and no lister: construction must still succeed.
	rep, err := New(Config{Observer: obs})
	if err != nil {
		t.Fatalf("New disabled: %v", err)
	}
	if rep.Enabled() {
		t.Fatal("reporter with empty URL must be disabled")
	}
	if outcome := rep.RunOnce(context.Background()); outcome != OutcomeDisabled {
		t.Fatalf("disabled RunOnce = %q, want disabled", outcome)
	}
	if err := rep.Start(context.Background()); err != nil {
		t.Fatalf("disabled Start: %v", err)
	}
	if rep.Running() {
		t.Fatal("disabled reporter must not run a loop")
	}
	rep.Stop() // idempotent no-op
	rep.Stop()
	if obs.total() != 0 {
		t.Fatalf("disabled reporter observed %d runs, want 0", obs.total())
	}
	if rep.Skipped() != 0 {
		t.Fatalf("disabled Skipped() = %d, want 0", rep.Skipped())
	}
}

func TestSchedulerStopsCleanly(t *testing.T) {
	capSrv := newCaptureServer()
	srv := capSrv.server(t)
	cfg := Config{
		URL: srv.URL, Interval: 5 * time.Millisecond, Lister: newFakeLister(nil),
		Now: func() time.Time { return reportTestTime },
	}
	fastRetry(&cfg)
	rep := testReporter(t, cfg)
	if err := rep.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if !rep.Running() {
		t.Fatal("reporter not running after Start")
	}
	if err := rep.Start(context.Background()); err == nil {
		t.Error("second Start must error (already running)")
	}

	deadline := time.Now().Add(5 * time.Second)
	for capSrv.attempts() < 3 {
		if time.Now().After(deadline) {
			t.Fatalf("scheduler made only %d attempts, want >=3 ticks", capSrv.attempts())
		}
		time.Sleep(time.Millisecond)
	}

	rep.Stop()
	if rep.Running() {
		t.Fatal("reporter still running after Stop")
	}
	// Stop waited for in-flight runs: the count is now stable.
	atStop := capSrv.attempts()
	time.Sleep(50 * time.Millisecond)
	if n := capSrv.attempts(); n != atStop {
		t.Fatalf("attempts after Stop = %d, want stable %d (loop stopped cleanly)", n, atStop)
	}
	rep.Stop() // idempotent
	if maxConc := capSrv.maxConcurrent(); maxConc != 1 {
		t.Fatalf("max concurrent = %d, want 1 (scheduler runs never overlap)", maxConc)
	}
	// Restart after Stop works (checkpoints-free ticker).
	if err := rep.Start(context.Background()); err != nil {
		t.Fatalf("restart Start: %v", err)
	}
	rep.Stop()
}

func TestSchedulerContextCancelStops(t *testing.T) {
	capSrv := newCaptureServer()
	srv := capSrv.server(t)
	cfg := Config{
		URL: srv.URL, Interval: 5 * time.Millisecond, Lister: newFakeLister(nil),
		Now: func() time.Time { return reportTestTime },
	}
	fastRetry(&cfg)
	rep := testReporter(t, cfg)
	ctx, cancel := context.WithCancel(context.Background())
	if err := rep.Start(ctx); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for capSrv.attempts() < 2 {
		if time.Now().After(deadline) {
			t.Fatal("scheduler never ticked before cancel")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	// Stop after ctx cancel must still return promptly and leave a
	// stable attempt count (loop and in-flight runs drained).
	done := make(chan struct{})
	go func() { rep.Stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop hung after context cancel")
	}
	atStop := capSrv.attempts()
	time.Sleep(30 * time.Millisecond)
	if n := capSrv.attempts(); n != atStop {
		t.Fatalf("attempts grew after cancel+Stop: %d -> %d", atStop, n)
	}
}

// --- configuration validation --------------------------------------------------

func TestNewValidation(t *testing.T) {
	lister := newFakeLister(nil)
	cases := []struct {
		name string
		cfg  Config
	}{
		{"relative url", Config{URL: "not-a-url", Lister: lister}},
		{"bad scheme", Config{URL: "ftp://bifrost.example/hook", Lister: lister}},
		{"missing host", Config{URL: "https:///hook", Lister: lister}},
		{"embedded credentials", Config{URL: "https://user:pass@bifrost.example/hook", Lister: lister}},
		{"negative interval", Config{URL: "https://bifrost.example/hook", Interval: -time.Minute, Lister: lister}},
		{"missing lister", Config{URL: "https://bifrost.example/hook"}},
		{"too many attempts", Config{URL: "https://bifrost.example/hook", Lister: lister, MaxAttempts: maxAttemptsCap + 1}},
	}
	for _, tc := range cases {
		if _, err := New(tc.cfg); err == nil {
			t.Errorf("%s: New succeeded, want error", tc.name)
		}
	}
	// Validation errors must never echo a credentialed URL.
	_, err := New(Config{URL: "https://user:passSECRET@bifrost.example/hook", Lister: lister})
	if err != nil && strings.Contains(err.Error(), "passSECRET") {
		t.Errorf("validation error leaked URL credentials: %v", err)
	}

	// Defaults: interval 15m and attempts 3 when only a URL is set.
	rep := testReporter(t, Config{URL: "https://bifrost.example/hook", Lister: lister})
	if rep.Interval() != DefaultInterval {
		t.Errorf("default Interval() = %v, want %v", rep.Interval(), DefaultInterval)
	}
	if rep.maxAttempts != DefaultMaxAttempts {
		t.Errorf("default maxAttempts = %d, want %d", rep.maxAttempts, DefaultMaxAttempts)
	}
	if rep.timeout != DefaultHTTPTimeout {
		t.Errorf("default timeout = %v, want %v", rep.timeout, DefaultHTTPTimeout)
	}
	// Padded/whitespace URLs are trimmed, not rejected.
	padded := testReporter(t, Config{URL: "  https://bifrost.example/hook  ", Lister: lister})
	if !padded.Enabled() {
		t.Error("whitespace-padded valid URL must enable the reporter")
	}
}

func TestBackoffBounded(t *testing.T) {
	rep := testReporter(t, Config{
		URL: "https://bifrost.example/hook", Lister: newFakeLister(nil),
		BaseBackoff: 100 * time.Millisecond, MaxBackoff: 250 * time.Millisecond, MaxAttempts: 6,
	})
	want := []time.Duration{100 * time.Millisecond, 200 * time.Millisecond, 250 * time.Millisecond, 250 * time.Millisecond}
	for i, w := range want {
		if got := rep.backoff(i + 1); got != w {
			t.Errorf("backoff(%d) = %v, want %v", i+1, got, w)
		}
	}
}
