package metrics

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
	"github.com/MTG-Thomas/beacon/manager/internal/store"
)

// manualClock is a mutex-guarded fake clock for TTL assertions.
type manualClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *manualClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *manualClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// countingCounter is a NodeCounter fake recording every refresh.
type countingCounter struct {
	mu         sync.Mutex
	nodes      int64
	err        error
	countCalls int
}

func (f *countingCounter) NodeCount(ctx context.Context) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.countCalls++
	return f.nodes, f.err
}

func (f *countingCounter) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.countCalls
}

func (f *countingCounter) set(nodes int64, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nodes, f.err = nodes, err
}

// countingLister is a Lister-only fake (no NodeCounter) recording calls.
type countingLister struct {
	mu        sync.Mutex
	total     int
	err       error
	calls     int
	lastOff   int
	lastLimit int
}

func (f *countingLister) List(_ context.Context, _ string, offset, limit int) ([]inventory.Node, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.lastOff, f.lastLimit = offset, limit
	return nil, f.total, f.err
}

func (f *countingLister) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// fakeStats is an OutboxStats fake (pgstore/memstore shape).
type fakeStats struct {
	mu    sync.Mutex
	stats store.Stats
	err   error
	calls int
}

func (f *fakeStats) Stats(ctx context.Context) (store.Stats, error) {
	if err := ctx.Err(); err != nil {
		return store.Stats{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.stats, f.err
}

func (f *fakeStats) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func scrape(t *testing.T, h http.Handler) (int, http.Header, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Header(), rec.Body.String()
}

// TestExpositionGolden pins the exact wire bytes for a fully wired
// handler: series order, HELP/TYPE lines, label spelling, and values.
func TestExpositionGolden(t *testing.T) {
	reg := NewRegistry()
	reg.ObserveDiscoveryPoll("c1200", "success")
	reg.ObserveDiscoveryPoll("c1200", "success")
	reg.ObserveDiscoveryPoll("c1200", "partial")
	reg.ObserveDiscoveryPoll("snmp", "failure")
	reg.ObserveDiscoveryPoll("snmp", "weird-outcome") // folds to error
	reg.ObserveDiscoveryPoll("other-kind", "ok")      // folds to unknown
	reg.ObserveReportRun("ok")
	reg.ObserveReportRun("ok")
	reg.ObserveReportRun("skipped")
	reg.ObserveReportRun("weird-outcome") // folds to error

	h := NewHandler(Config{
		Registry:      reg,
		Counter:       &countingCounter{nodes: 3},
		Outbox:        &fakeStats{stats: store.Stats{Pending: 5}},
		CallhomeConns: func() int { return 2 },
		RelaySessions: func() int { return 1 },
	})

	code, header, body := scrape(t, h)
	if code != http.StatusOK {
		t.Fatalf("GET /metrics = %d, want 200", code)
	}
	if ct := header.Get("Content-Type"); ct != "text/plain; version=0.0.4; charset=utf-8" {
		t.Fatalf("Content-Type = %q, want Prometheus text exposition type", ct)
	}
	want := `# HELP beacon_up 1 while the manager is serving metrics.
# TYPE beacon_up gauge
beacon_up 1
# HELP beacon_nodes Cached inventory node count.
# TYPE beacon_nodes gauge
beacon_nodes 3
# HELP beacon_callhome_connections Live callhome Connections (counted after agent-hello).
# TYPE beacon_callhome_connections gauge
beacon_callhome_connections 2
# HELP beacon_relay_sessions_active Relay Sessions bound on live callhome Connections.
# TYPE beacon_relay_sessions_active gauge
beacon_relay_sessions_active 1
# HELP beacon_outbox_pending Pending durable outbox events.
# TYPE beacon_outbox_pending gauge
beacon_outbox_pending 5
# HELP beacon_discovery_polls_total Completed discovery polls by kind and outcome.
# TYPE beacon_discovery_polls_total counter
beacon_discovery_polls_total{kind="c1200",outcome="ok"} 2
beacon_discovery_polls_total{kind="c1200",outcome="partial"} 1
beacon_discovery_polls_total{kind="c1200",outcome="error"} 0
beacon_discovery_polls_total{kind="snmp",outcome="ok"} 0
beacon_discovery_polls_total{kind="snmp",outcome="partial"} 0
beacon_discovery_polls_total{kind="snmp",outcome="error"} 2
beacon_discovery_polls_total{kind="unknown",outcome="ok"} 1
beacon_discovery_polls_total{kind="unknown",outcome="partial"} 0
beacon_discovery_polls_total{kind="unknown",outcome="error"} 0
# HELP beacon_report_runs_total Completed scheduled inventory report webhook runs by outcome.
# TYPE beacon_report_runs_total counter
beacon_report_runs_total{outcome="ok"} 2
beacon_report_runs_total{outcome="error"} 1
beacon_report_runs_total{outcome="skipped"} 1
`
	if body != want {
		t.Fatalf("exposition mismatch:\n--- got ---\n%s\n--- want ---\n%s", body, want)
	}
}

// TestCounterIncrementsAndFolding proves the registry counts each poll
// once and folds the discovery vocabulary (success/failure) onto the
// metric vocabulary (ok/error), with junk folding to error.
func TestCounterIncrementsAndFolding(t *testing.T) {
	reg := NewRegistry()
	reg.ObserveDiscoveryPoll("c1200", "ok")
	reg.ObserveDiscoveryPoll("c1200", "success")
	reg.ObserveDiscoveryPoll("c1200", "error")
	reg.ObserveDiscoveryPoll("c1200", "failure")
	reg.ObserveDiscoveryPoll("c1200", "partial")
	reg.ObserveDiscoveryPoll("c1200", "never") // never a poll outcome: error bucket
	reg.ObserveDiscoveryPoll("snmp", "")
	reg.ObserveDiscoveryPoll("", "ok")

	h := NewHandler(Config{Registry: reg})
	_, _, body := scrape(t, h)
	for _, want := range []string{
		`beacon_discovery_polls_total{kind="c1200",outcome="ok"} 2`,
		`beacon_discovery_polls_total{kind="c1200",outcome="partial"} 1`,
		`beacon_discovery_polls_total{kind="c1200",outcome="error"} 3`,
		`beacon_discovery_polls_total{kind="snmp",outcome="error"} 1`,
		`beacon_discovery_polls_total{kind="unknown",outcome="ok"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("body missing %q:\n%s", want, body)
		}
	}

	// A nil Registry observes as a no-op (disabled observability).
	var nilReg *Registry
	nilReg.ObserveDiscoveryPoll("c1200", "ok")
	nilReg.ObserveReportRun("ok")
}

// TestNodesCacheBehavior proves scrapes within the TTL collapse onto
// one store refresh (counter port and Stats alike), the List fallback
// is bounded to a one-row page, and a failed refresh keeps the stale
// value without rendering the error.
func TestNodesCacheBehavior(t *testing.T) {
	t.Run("counter and stats TTL cached", func(t *testing.T) {
		clk := &manualClock{t: time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)}
		counter := &countingCounter{nodes: 7}
		stats := &fakeStats{stats: store.Stats{Pending: 4}}
		lister := &countingLister{total: 999}
		h := NewHandler(Config{
			Registry: NewRegistry(), Counter: counter, Lister: lister, Outbox: stats,
			TTL: time.Minute, Now: clk.now,
		})
		for i := 0; i < 25; i++ {
			code, _, body := scrape(t, h)
			if code != http.StatusOK || !strings.Contains(body, "beacon_nodes 7\n") || !strings.Contains(body, "beacon_outbox_pending 4\n") {
				t.Fatalf("scrape %d = %d:\n%s", i, code, body)
			}
		}
		if got := counter.calls(); got != 1 {
			t.Fatalf("NodeCount calls after 25 scrapes = %d, want exactly 1 (TTL cache)", got)
		}
		if got := stats.callCount(); got != 1 {
			t.Fatalf("Stats calls after 25 scrapes = %d, want exactly 1 (TTL cache)", got)
		}
		if got := lister.callCount(); got != 0 {
			t.Fatalf("List calls = %d, want 0 (counter port must win)", got)
		}

		clk.advance(2 * time.Minute)
		if code, _, body := scrape(t, h); code != http.StatusOK || !strings.Contains(body, "beacon_nodes 7\n") {
			t.Fatalf("post-TTL scrape = %d:\n%s", code, body)
		}
		if got := counter.calls(); got != 2 {
			t.Fatalf("NodeCount calls after TTL expiry = %d, want 2 (one refresh)", got)
		}
		if got := stats.callCount(); got != 2 {
			t.Fatalf("Stats calls after TTL expiry = %d, want 2 (one refresh)", got)
		}
	})

	t.Run("lister fallback is TTL cached and bounded", func(t *testing.T) {
		clk := &manualClock{t: time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)}
		lister := &countingLister{total: 42}
		h := NewHandler(Config{Lister: lister, TTL: time.Minute, Now: clk.now})
		for i := 0; i < 10; i++ {
			if code, _, body := scrape(t, h); code != http.StatusOK || !strings.Contains(body, "beacon_nodes 42\n") {
				t.Fatalf("scrape %d = %d:\n%s", i, code, body)
			}
		}
		if got := lister.callCount(); got != 1 {
			t.Fatalf("List calls after 10 scrapes = %d, want exactly 1", got)
		}
		lister.mu.Lock()
		off, lim := lister.lastOff, lister.lastLimit
		lister.mu.Unlock()
		if off != 0 || lim != 1 {
			t.Fatalf("List page = offset %d limit %d, want bounded 0/1", off, lim)
		}
	})

	t.Run("failed refresh keeps stale value and leaks nothing", func(t *testing.T) {
		clk := &manualClock{t: time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)}
		counter := &countingCounter{nodes: 9}
		h := NewHandler(Config{Counter: counter, TTL: time.Minute, Now: clk.now})
		if _, _, body := scrape(t, h); !strings.Contains(body, "beacon_nodes 9\n") {
			t.Fatalf("first scrape missing beacon_nodes 9:\n%s", body)
		}
		counter.set(0, errors.New("pgstore: node count: dial secret-dsn"))
		clk.advance(2 * time.Minute)
		code, _, body := scrape(t, h)
		if code != http.StatusOK {
			t.Fatalf("scrape with dead store = %d, want 200 with stale cache", code)
		}
		if !strings.Contains(body, "beacon_nodes 9\n") {
			t.Fatalf("stale gauge lost after failed refresh:\n%s", body)
		}
		if strings.Contains(body, "secret") || strings.Contains(body, "pgstore") {
			t.Fatalf("fetch error leaked into exposition:\n%s", body)
		}
		// The failed attempt is stamped: an immediate re-scrape does
		// not retry the store.
		if _, _, _ = scrape(t, h); counter.calls() != 2 {
			t.Fatalf("NodeCount calls = %d, want 2 (failure stamped, no per-scrape retry)", counter.calls())
		}
	})
}

// TestNoSecretOrCardinalityLeaks: hostile observer inputs (device ids,
// org names, secrets in kind/outcome positions) and hostile store
// errors never reach the exposition, and the discovery series count
// stays at the closed 3x3 grid.
func TestNoSecretOrCardinalityLeaks(t *testing.T) {
	reg := NewRegistry()
	reg.ObserveDiscoveryPoll("org-secret-name", "device-aa-bb-cc")
	reg.ObserveDiscoveryPoll("Bearer abc123token", "postgres://u:p@host/db")
	reg.ObserveDiscoveryPoll("c1200", "ok")
	reg.ObserveReportRun("org-secret-name")
	reg.ObserveReportRun("skipped")

	counter := &countingCounter{err: errors.New("dial failed password=hunter2 node 00:11:22")}
	h := NewHandler(Config{
		Registry: reg,
		Counter:  counter,
		Outbox:   &fakeStats{err: errors.New("stats failed secret=hunter2")},
	})
	_, _, body := scrape(t, h)

	for _, banned := range []string{
		"org-secret-name", "device-aa-bb-cc", "abc123token", "postgres://",
		"hunter2", "00:11:22", "Bearer",
	} {
		if strings.Contains(body, banned) {
			t.Errorf("exposition contains %q:\n%s", banned, body)
		}
	}
	// Bounded grid: exactly nine discovery series, however hostile the inputs.
	if n := strings.Count(body, "beacon_discovery_polls_total{"); n != 9 {
		t.Errorf("discovery series = %d, want fixed 9 (3 kinds x 3 outcomes):\n%s", n, body)
	}
	// Bounded grid: exactly three report series (hostile outcome folds to error).
	if n := strings.Count(body, "beacon_report_runs_total{"); n != 3 {
		t.Errorf("report series = %d, want fixed 3 (ok/error/skipped):\n%s", n, body)
	}
	if !strings.Contains(body, "beacon_report_runs_total{outcome=\"error\"} 1\n") ||
		!strings.Contains(body, "beacon_report_runs_total{outcome=\"skipped\"} 1\n") {
		t.Errorf("hostile report outcomes did not fold/count as expected:\n%s", body)
	}
	// Never-succeeded gauges are omitted, not zero-rendered.
	if strings.Contains(body, "beacon_nodes") {
		t.Errorf("beacon_nodes rendered despite every fetch failing:\n%s", body)
	}
	if strings.Contains(body, "beacon_outbox_pending") {
		t.Errorf("beacon_outbox_pending rendered despite every fetch failing:\n%s", body)
	}
	// No relay port wired -> no relay gauge.
	if strings.Contains(body, "beacon_relay_sessions_active") {
		t.Errorf("relay gauge rendered without a relay port:\n%s", body)
	}
}

// TestConcurrentScrapes is race-detector fodder: concurrent scrapes and
// poll observations must stay consistent, and the herd collapses onto
// a single TTL refresh.
func TestConcurrentScrapes(t *testing.T) {
	clk := &manualClock{t: time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)}
	reg := NewRegistry()
	counter := &countingCounter{nodes: 3}
	h := NewHandler(Config{
		Registry:      reg,
		Counter:       counter,
		CallhomeConns: func() int { return 1 },
		RelaySessions: func() int { return 0 },
		TTL:           time.Minute,
		Now:           clk.now,
	})

	const scrapers = 32
	const observers = 32
	const perObserver = 20

	var wg sync.WaitGroup
	bodies := make(chan string, scrapers)
	for i := 0; i < scrapers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					bodies <- "status " + rec.Header().Get("Content-Type")
					return
				}
			}
			req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			bodies <- rec.Body.String()
		}()
	}
	for i := 0; i < observers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < perObserver; j++ {
				reg.ObserveDiscoveryPoll("c1200", "success")
			}
		}()
	}
	wg.Wait()
	close(bodies)
	for body := range bodies {
		if !strings.Contains(body, "beacon_up 1\n") || !strings.Contains(body, "beacon_nodes 3\n") {
			t.Fatalf("concurrent scrape body malformed:\n%s", body)
		}
	}
	if got := counter.calls(); got != 1 {
		t.Fatalf("NodeCount refreshes under concurrency = %d, want 1 (herd collapsed)", got)
	}

	// Every observation landed exactly once.
	_, _, body := scrape(t, h)
	want := "beacon_discovery_polls_total{kind=\"c1200\",outcome=\"ok\"} 640\n"
	if !strings.Contains(body, want) {
		t.Fatalf("final body missing %q:\n%s", want, body)
	}
}

// TestMethodNotAllowed: /metrics is GET-only.
func TestMethodNotAllowed(t *testing.T) {
	h := NewHandler(Config{Counter: &countingCounter{nodes: 1}})
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodHead} {
		req := httptest.NewRequest(method, "/metrics", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s /metrics = %d, want 405", method, rec.Code)
		}
		if allow := rec.Header().Get("Allow"); allow != http.MethodGet {
			t.Errorf("%s /metrics Allow = %q, want GET", method, allow)
		}
		if strings.Contains(rec.Body.String(), "beacon_up") {
			t.Errorf("%s /metrics rendered metrics on 405:\n%s", method, rec.Body.String())
		}
	}
}
