package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
	"github.com/MTG-Thomas/beacon/manager/internal/northbound"
	"github.com/MTG-Thomas/beacon/manager/internal/store"
	"github.com/MTG-Thomas/beacon/manager/internal/topology"
)

// decodeHealthBody parses one /healthz body into the wire shape.
func decodeHealthBody(t *testing.T, body []byte) healthResponse {
	t.Helper()
	var resp healthResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("healthz body is not JSON: %v (%q)", err, body)
	}
	return resp
}

// getHealth issues one unauthenticated /healthz request (no
// Authorization header anywhere: the route is public by contract).
func getHealth(t *testing.T, h http.Handler) (int, healthResponse, []byte) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	body := rec.Body.Bytes()
	return rec.Code, decodeHealthBody(t, body), body
}

// fakeClock is a mutex-guarded manual clock for TTL assertions.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// countingLister is a health fake with only the Lister port (deliberately
// no NodeCounter): it records every List call so tests can prove the
// health handler never scans per request.
type countingLister struct {
	mu         sync.Mutex
	pingErr    error
	listTotal  int
	listErr    error
	listCalls  int
	lastOffset int
	lastLimit  int
}

func (f *countingLister) Ping(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.pingErr
}

func (f *countingLister) List(_ context.Context, _ string, offset, limit int) ([]inventory.Node, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listCalls++
	f.lastOffset = offset
	f.lastLimit = limit
	return nil, f.listTotal, f.listErr
}

func (f *countingLister) setPingErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pingErr = err
}

func (f *countingLister) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.listCalls
}

// countingCounter is a postgres-shaped health fake with the cheap
// NodeCounter port: it records every count refresh.
type countingCounter struct {
	mu         sync.Mutex
	pingErr    error
	nodes      int64
	countCalls int
}

func (f *countingCounter) Ping(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.pingErr
}

func (f *countingCounter) NodeCount(ctx context.Context) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.countCalls++
	return f.nodes, nil
}

func (f *countingCounter) setPingErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pingErr = err
}

func (f *countingCounter) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.countCalls
}

func TestLivenessIndependentOfReadiness(t *testing.T) {
	store := &countingLister{pingErr: errors.New("offline")}
	mux := buildMux(muxDeps{store: store, backend: backendPostgres})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/livez", nil))
	if rec.Code != http.StatusNoContent || store.listCalls != 0 {
		t.Fatalf("livez = %d, store reads = %d", rec.Code, store.listCalls)
	}
	if code, resp, _ := getHealth(t, mux); code != http.StatusServiceUnavailable || resp.StoreOK {
		t.Fatalf("healthz = %d %+v while store offline", code, resp)
	}
}

func TestHealthzMemoryBackendViaMux(t *testing.T) {
	mem := store.NewMemory()
	ctx := context.Background()
	for _, id := range []string{"node-001", "node-002"} {
		n := inventory.Node{
			Key:  inventory.Key{Instance: "lab", Org: "org-1", NodeID: id},
			Name: id,
		}
		if err := mem.Upsert(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	mux := buildMux(muxDeps{
		store: mem, topo: topology.NewStore(),
		keys: map[string][]byte{}, log: northbound.NewMemoryLog(),
	})

	code, resp, body := getHealth(t, mux)
	if code != http.StatusOK {
		t.Fatalf("healthz = %d, want 200 (%s)", code, body)
	}
	if resp.Status != "ok" || resp.Backend != "memory" || !resp.StoreOK || resp.Nodes != 2 || resp.CallhomeConnections != 0 {
		t.Fatalf("healthz resp = %+v, want ok/memory/true/2/0", resp)
	}
	// Additive contract: the historical field is still first, and all
	// new fields are present in the raw JSON.
	if !strings.HasPrefix(string(body), `{"status":"ok"`) {
		t.Fatalf("healthz body lost historical prefix: %q", body)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"status", "backend", "store_ok", "nodes", "callhome_connections"} {
		if _, ok := raw[k]; !ok {
			t.Errorf("healthz body missing additive field %q: %s", k, body)
		}
	}
	// Any method answers (historical mux behavior) and stays
	// side-effect free: the count does not move.
	req := httptest.NewRequest(http.MethodPost, "/healthz", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST healthz = %d, want 200", rec.Code)
	}
	if n, err := mem.NodeCount(ctx); err != nil || n != 2 {
		t.Fatalf("after probes NodeCount = %d,%v, want 2 (side-effect free)", n, err)
	}
}

func TestHealthzPostgresFakeOKAndFailing(t *testing.T) {
	fake := &countingCounter{nodes: 4}
	h := newHealthHandler(healthConfig{
		Backend: backendPostgres,
		Pinger:  fake,
		Counter: fake,
		Conns:   func() int { return 2 },
	})

	code, resp, _ := getHealth(t, h)
	if code != http.StatusOK {
		t.Fatalf("ok fake = %d, want 200", code)
	}
	if resp.Status != "ok" || resp.Backend != "postgres" || !resp.StoreOK || resp.Nodes != 4 || resp.CallhomeConnections != 2 {
		t.Fatalf("ok resp = %+v, want ok/postgres/true/4/2", resp)
	}

	fake.setPingErr(errors.New("boom"))
	code, resp, body := getHealth(t, h)
	if code != http.StatusServiceUnavailable {
		t.Fatalf("failing fake = %d, want 503 (%s)", code, body)
	}
	if resp.Status != "unhealthy" || resp.Backend != "postgres" || resp.StoreOK || resp.Nodes != 4 || resp.CallhomeConnections != 2 {
		t.Fatalf("failing resp = %+v, want unhealthy/postgres/false/4/2", resp)
	}
	// The failure body keeps the additive fields (a probe can still
	// tell which backend failed and its last known size).
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"status", "backend", "store_ok", "nodes", "callhome_connections"} {
		if _, ok := raw[k]; !ok {
			t.Errorf("503 body missing field %q: %s", k, body)
		}
	}

	fake.setPingErr(nil)
	code, resp, _ = getHealth(t, h)
	if code != http.StatusOK || !resp.StoreOK || resp.Status != "ok" {
		t.Fatalf("recovered fake = %d %+v, want 200 ok", code, resp)
	}
}

func TestHealthzNoScanPerRequest(t *testing.T) {
	t.Run("lister fallback is TTL cached and bounded", func(t *testing.T) {
		clk := &fakeClock{t: time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)}
		fake := &countingLister{listTotal: 42}
		h := newHealthHandler(healthConfig{
			Backend: "memory",
			Pinger:  fake,
			Lister:  fake,
			TTL:     time.Minute,
			Now:     clk.now,
		})
		for i := 0; i < 25; i++ {
			code, resp, _ := getHealth(t, h)
			if code != http.StatusOK || resp.Nodes != 42 {
				t.Fatalf("request %d = %d %+v, want 200 nodes=42", i, code, resp)
			}
		}
		if got := fake.calls(); got != 1 {
			t.Fatalf("List calls after 25 probes = %d, want exactly 1 (TTL cache)", got)
		}
		fake.mu.Lock()
		off, lim := fake.lastOffset, fake.lastLimit
		fake.mu.Unlock()
		if off != 0 || lim != 1 {
			t.Fatalf("List page = offset %d limit %d, want bounded 0/1", off, lim)
		}
		clk.advance(2 * time.Minute)
		if code, _, _ := getHealth(t, h); code != http.StatusOK {
			t.Fatalf("post-TTL probe = %d, want 200", code)
		}
		if got := fake.calls(); got != 2 {
			t.Fatalf("List calls after TTL expiry = %d, want 2 (one refresh)", got)
		}
	})

	t.Run("counter port wins and is TTL cached", func(t *testing.T) {
		clk := &fakeClock{t: time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)}
		counter := &countingCounter{nodes: 7}
		lister := &countingLister{listTotal: 999}
		h := newHealthHandler(healthConfig{
			Backend: "postgres",
			Pinger:  counter,
			Counter: counter,
			Lister:  lister,
			TTL:     time.Minute,
			Now:     clk.now,
		})
		for i := 0; i < 25; i++ {
			code, resp, _ := getHealth(t, h)
			if code != http.StatusOK || resp.Nodes != 7 {
				t.Fatalf("request %d = %d %+v, want 200 nodes=7", i, code, resp)
			}
		}
		if got := counter.calls(); got != 1 {
			t.Fatalf("NodeCount calls after 25 probes = %d, want exactly 1", got)
		}
		if got := lister.calls(); got != 0 {
			t.Fatalf("List calls = %d, want 0 (counter port must win)", got)
		}
	})
}

func TestHealthzConcurrentProbes(t *testing.T) {
	clk := &fakeClock{t: time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)}
	fake := &countingCounter{nodes: 3}
	h := newHealthHandler(healthConfig{
		Backend: "postgres",
		Pinger:  fake,
		Counter: fake,
		Conns:   func() int { return 1 },
		TTL:     time.Minute,
		Now:     clk.now,
	})

	const workers = 64
	results := make(chan string, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			results <- rec.Body.String()
		}()
	}
	wg.Wait()
	close(results)
	for body := range results {
		var resp healthResponse
		if err := json.Unmarshal([]byte(body), &resp); err != nil {
			t.Fatalf("concurrent body not JSON: %v (%q)", err, body)
		}
		if resp.Status != "ok" || resp.Backend != "postgres" || !resp.StoreOK || resp.Nodes != 3 || resp.CallhomeConnections != 1 {
			t.Fatalf("concurrent resp = %+v (%s)", resp, body)
		}
	}
	if got := fake.calls(); got != 1 {
		t.Fatalf("count refreshes under concurrency = %d, want 1 (herd collapsed by TTL cache)", got)
	}
}

func TestStartupLogLineShape(t *testing.T) {
	line := startupLogLine(startupInfo{
		backend:      backendPostgres,
		callhomeAddr: "127.0.0.1:2069",
		nodes:        7,
		keys:         2,
		targets:      3,
	}, "127.0.0.1:8080", "")
	want := "beacon-manager startup backend=postgres addr=127.0.0.1:8080 tls_addr=- callhome_addr=127.0.0.1:2069 nodes=7 keys=2 targets=3\n"
	if line != want {
		t.Fatalf("startup line = %q, want %q", line, want)
	}
	line = startupLogLine(startupInfo{}, "127.0.0.1:9999", "127.0.0.1:8443")
	if !strings.Contains(line, "backend=memory") || !strings.Contains(line, "tls_addr=127.0.0.1:8443") || !strings.Contains(line, "callhome_addr=-") {
		t.Fatalf("defaulted startup line = %q", line)
	}
}

// lockedBuffer makes serveBoth's output safe to poll from a test.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func TestServeBothEmitsSingleStartupLine(t *testing.T) {
	mux := buildMux(muxDeps{
		store: store.NewMemory(), topo: topology.NewStore(),
		keys: map[string][]byte{}, log: northbound.NewMemoryLog(),
	})
	out := &lockedBuffer{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serveBoth(ctx, mux, "127.0.0.1:0", "", "", "",
			startupInfo{backend: backendMemory, nodes: 3, keys: 1, targets: 0}, out, nil)
	}()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) && !strings.Contains(out.String(), "beacon-manager startup ") {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serveBoth: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serveBoth did not shut down")
	}

	text := out.String()
	if strings.Count(text, "beacon-manager startup ") != 1 {
		t.Fatalf("want exactly one startup line, got %q", text)
	}
	if strings.Contains(text, "listening on") {
		t.Fatalf("startup output kept ad-hoc listening lines: %q", text)
	}
	for _, want := range []string{
		"backend=memory", "addr=127.0.0.1:", "tls_addr=-",
		"callhome_addr=-", "nodes=3", "keys=1", "targets=0",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("startup line missing %q: %q", want, text)
		}
	}
	// No secret-shaped material can ride the line: the inputs carry
	// counts and addresses only, asserted here against the obvious
	// leak markers.
	for _, banned := range []string{"PRIVATE KEY", "BEGIN", "postgres://", "secret"} {
		if strings.Contains(text, banned) {
			t.Errorf("startup line contains %q: %q", banned, text)
		}
	}
}
