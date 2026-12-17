package discovery

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
	"github.com/MTG-Thomas/beacon/manager/internal/store"
)

func testObs(key inventory.Key) inventory.Observation {
	return inventory.Observation{
		Key:          key,
		Reachability: "reachable",
		Health:       "ok",
		LastSeen:     time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC),
	}
}

type memApplier struct {
	mu    sync.Mutex
	nodes map[inventory.Key]inventory.Node
}

func newMemApplier() *memApplier {
	return &memApplier{nodes: map[inventory.Key]inventory.Node{}}
}

func (m *memApplier) ApplyObservation(_ context.Context, obs inventory.Observation) (store.Event, error) {
	if err := obs.Validate(); err != nil {
		return store.Event{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	n := m.nodes[obs.Key].Apply(obs)
	m.nodes[obs.Key] = n
	return store.Event{OrderingKey: obs.Key.Canonical(), Kind: "node.upserted"}, nil
}

func (m *memApplier) get(k inventory.Key) (inventory.Node, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n, ok := m.nodes[k]
	return n, ok
}

func (m *memApplier) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.nodes)
}

type fakeSource struct {
	mu     sync.Mutex
	calls  int
	res    FetchResult
	err    error
	onCall func()
}

func (f *fakeSource) Fetch(ctx context.Context) (FetchResult, error) {
	if err := ctx.Err(); err != nil {
		return FetchResult{}, err
	}
	f.mu.Lock()
	f.calls++
	fn := f.onCall
	f.mu.Unlock()
	if fn != nil {
		fn()
	}
	return f.res, f.err
}

func (f *fakeSource) numCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func mkTarget(id, kind, addr string, interval time.Duration) Target {
	return Target{ID: id, Kind: Kind(kind), Address: addr, Instance: "lab", Org: "org1", Interval: interval}
}

func TestSuccessAdvancesCheckpoint(t *testing.T) {
	clk := NewManualClock(time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))
	ap := newMemApplier()
	k := inventory.Key{Instance: "lab", Org: "org1", NodeID: "n1"}
	src := &fakeSource{res: FetchResult{Observations: []inventory.Observation{testObs(k)}, Complete: true}}
	m, err := NewManager(ManagerConfig{
		Targets: []Target{mkTarget("t1", "c1200", "https://192.0.2.1", time.Minute)},
		Clock:   clk,
		Sources: func(Target) (Source, error) { return src, nil },
		Applier: ap,
	})
	if err != nil {
		t.Fatal(err)
	}
	m.PollOnce(context.Background())
	snap := m.Snapshot()
	if len(snap) != 1 || snap[0].Outcome != OutcomeSuccess {
		t.Fatalf("outcome = %+v, want success", snap)
	}
	if snap[0].Applied != 1 || snap[0].ConsecutiveFailures != 0 {
		t.Fatalf("status = %+v", snap[0])
	}
	cps := m.Checkpoints()
	if cps[0].LastCompleted.IsZero() || cps[0].LastApplied != 1 {
		t.Fatalf("checkpoint not advanced: %+v", cps[0])
	}
	if _, ok := ap.get(k); !ok {
		t.Fatal("observation was not applied")
	}
}

func TestPartialDoesNotAdvanceCheckpointAndDeletesNothing(t *testing.T) {
	clk := NewManualClock(time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))
	ap := newMemApplier()
	stale := inventory.Key{Instance: "lab", Org: "org1", NodeID: "stale"}
	fresh := inventory.Key{Instance: "lab", Org: "org1", NodeID: "fresh"}
	if _, err := ap.ApplyObservation(context.Background(), testObs(stale)); err != nil {
		t.Fatal(err)
	}
	// Partial poll omits the stale node entirely.
	src := &fakeSource{res: FetchResult{Observations: []inventory.Observation{testObs(fresh)}, Complete: false}}
	m, err := NewManager(ManagerConfig{
		Targets: []Target{mkTarget("t1", "snmp", "192.0.2.10", time.Minute)},
		Clock:   clk,
		Sources: func(Target) (Source, error) { return src, nil },
		Applier: ap,
	})
	if err != nil {
		t.Fatal(err)
	}
	m.PollOnce(context.Background())
	snap := m.Snapshot()
	if snap[0].Outcome != OutcomePartial {
		t.Fatalf("outcome = %q, want partial", snap[0].Outcome)
	}
	// Checkpoint must not advance on partial.
	cps := m.Checkpoints()
	if !cps[0].LastCompleted.IsZero() {
		t.Fatalf("partial poll advanced checkpoint: %+v", cps[0])
	}
	// Stale node must survive untouched: no delete, no mark-offline.
	st, ok := ap.get(stale)
	if !ok {
		t.Fatal("partial poll deleted a node it did not observe")
	}
	if st.Reachability != "reachable" || st.Health != "ok" {
		t.Fatalf("partial poll marked node offline: %+v", st)
	}
	if _, ok := ap.get(fresh); !ok {
		t.Fatal("partial observations were not applied")
	}
}

func TestFailureDoesNotAdvanceCheckpoint(t *testing.T) {
	clk := NewManualClock(time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))
	ap := newMemApplier()
	k := inventory.Key{Instance: "lab", Org: "org1", NodeID: "n1"}
	if _, err := ap.ApplyObservation(context.Background(), testObs(k)); err != nil {
		t.Fatal(err)
	}
	src := &fakeSource{err: errors.New("boom")}
	m, err := NewManager(ManagerConfig{
		Targets: []Target{mkTarget("t1", "c1200", "https://192.0.2.1", time.Minute)},
		Clock:   clk,
		Sources: func(Target) (Source, error) { return src, nil },
		Applier: ap,
	})
	if err != nil {
		t.Fatal(err)
	}
	m.PollOnce(context.Background())
	m.PollOnce(context.Background())
	snap := m.Snapshot()
	if snap[0].Outcome != OutcomeFailure || snap[0].ConsecutiveFailures != 2 {
		t.Fatalf("status = %+v, want failure x2", snap[0])
	}
	if !m.Checkpoints()[0].LastCompleted.IsZero() {
		t.Fatal("failed poll advanced checkpoint")
	}
	if _, ok := ap.get(k); !ok {
		t.Fatal("failed poll deleted existing node")
	}
}

func TestSuccessResetsConsecutiveFailures(t *testing.T) {
	clk := NewManualClock(time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))
	ap := newMemApplier()
	bad := &fakeSource{err: errors.New("down")}
	m, err := NewManager(ManagerConfig{
		Targets: []Target{mkTarget("t1", "c1200", "https://192.0.2.1", time.Minute)},
		Clock:   clk,
		Sources: func(Target) (Source, error) { return bad, nil },
		Applier: ap,
	})
	if err != nil {
		t.Fatal(err)
	}
	m.PollOnce(context.Background())
	good := &fakeSource{res: FetchResult{Complete: true}}
	m.mu.Lock()
	oldFactory := m.sources
	m.mu.Unlock()
	_ = oldFactory
	m.sources = func(Target) (Source, error) { return good, nil }
	m.PollOnce(context.Background())
	if got := m.Snapshot()[0].ConsecutiveFailures; got != 0 {
		t.Fatalf("consecutive failures = %d, want 0 after success", got)
	}
}

func TestDuplicateTargetIDsRejected(t *testing.T) {
	clk := NewManualClock(time.Now())
	_, err := NewManager(ManagerConfig{
		Targets: []Target{
			mkTarget("dup", "c1200", "https://192.0.2.1", time.Minute),
			mkTarget("dup", "snmp", "192.0.2.2", time.Minute),
		},
		Clock:   clk,
		Sources: func(Target) (Source, error) { return &fakeSource{}, nil },
		Applier: newMemApplier(),
	})
	if err == nil {
		t.Fatal("expected duplicate id error")
	}
}

func TestMalformedConfigRejected(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]string{
		"unknown kind":         `{"targets":[{"id":"a","kind":"sweep","address":"192.0.2.1","interval":"30s"}]}`,
		"missing address":      `{"targets":[{"id":"a","kind":"snmp","interval":"30s"}]}`,
		"bad interval":         `{"targets":[{"id":"a","kind":"snmp","address":"192.0.2.1","interval":"soon"}]}`,
		"zero interval":        `{"targets":[{"id":"a","kind":"snmp","address":"192.0.2.1","interval":"0s"}]}`,
		"duplicate ids":        `{"targets":[{"id":"a","kind":"snmp","address":"192.0.2.1","interval":"30s"},{"id":"a","kind":"snmp","address":"192.0.2.2","interval":"30s"}]}`,
		"snmp cidr":            `{"targets":[{"id":"a","kind":"snmp","address":"192.0.2.0/24","interval":"30s"}]}`,
		"snmp list":            `{"targets":[{"id":"a","kind":"snmp","address":"192.0.2.1,192.0.2.2","interval":"30s"}]}`,
		"c1200 non-https":      `{"targets":[{"id":"a","kind":"c1200","address":"http://192.0.2.1","interval":"30s"}]}`,
		"c1200 path sweep":     `{"targets":[{"id":"a","kind":"c1200","address":"https://192.0.2.1/24","interval":"30s"}]}`,
		"empty targets":        `{"targets":[]}`,
		"unknown field":        `{"targets":[{"id":"a","kind":"snmp","address":"192.0.2.1","interval":"30s","subnet":"192.0.2.0/24"}]}`,
		"trailing garbage":     `{"targets":[{"id":"a","kind":"snmp","address":"192.0.2.1","interval":"30s"}]} extra`,
		"not json":             `this is not json`,
		"negative concurrency": `{"targets":[{"id":"a","kind":"snmp","address":"192.0.2.1","interval":"30s"}],"max_concurrency":-1}`,
	}
	for name, body := range cases {
		p := filepath.Join(dir, "cfg.json")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := LoadFile(p); err == nil {
			t.Errorf("%s: expected error, got nil", name)
		}
	}
}

func TestLoadFileOK(t *testing.T) {
	p := filepath.Join(t.TempDir(), "cfg.json")
	body := `{"targets":[
	  {"id":"b","kind":"snmp","address":"192.0.2.2","interval":"30s"},
	  {"id":"a","kind":"c1200","address":"https://192.0.2.1","interval":"1m"}
	],"max_concurrency":2}`
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	targets, cfg, err := LoadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 2 || cfg.MaxConcurrency != 2 {
		t.Fatalf("loaded = %+v %+v", targets, cfg)
	}
	for _, tg := range targets {
		if tg.Instance == "" || tg.Org == "" {
			t.Fatalf("instance/org not defaulted: %+v", tg)
		}
	}
}

func TestDeterministicOrderingSingleWorker(t *testing.T) {
	clk := NewManualClock(time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))
	var mu sync.Mutex
	var order []string
	factory := func(tg Target) (Source, error) {
		fn := SNMPFetchFunc(func(ctx context.Context, _ Target) ([]inventory.Observation, bool, error) {
			mu.Lock()
			order = append(order, tg.ID)
			mu.Unlock()
			return nil, true, nil
		})
		return &SNMPSource{Target: tg, Fetcher: fn}, nil
	}
	// Wrap SNMPFetchFunc into Source adapters.
	srcFactory := factory
	targets := []Target{
		mkTarget("zebra", "snmp", "192.0.2.3", time.Minute),
		mkTarget("alpha", "snmp", "192.0.2.1", time.Minute),
		mkTarget("mid", "snmp", "192.0.2.2", time.Minute),
	}
	m, err := NewManager(ManagerConfig{Targets: targets, Clock: clk, Sources: srcFactory, Applier: newMemApplier(), MaxConcurrency: 1})
	if err != nil {
		t.Fatal(err)
	}
	// Targets must be sorted regardless of input order.
	got := m.Targets()
	if got[0].ID != "alpha" || got[1].ID != "mid" || got[2].ID != "zebra" {
		t.Fatalf("targets not sorted: %+v", got)
	}
	m.PollOnce(context.Background())
	mu.Lock()
	defer mu.Unlock()
	want := []string{"alpha", "mid", "zebra"}
	if fmt.Sprint(order) != fmt.Sprint(want) {
		t.Fatalf("dispatch order = %v, want %v", order, want)
	}
}

func TestBoundedConcurrency(t *testing.T) {
	clk := NewManualClock(time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))
	var current atomic.Int64
	var maxSeen atomic.Int64
	release := make(chan struct{})
	started := make(chan struct{}, 8)
	srcFactory := func(tg Target) (Source, error) {
		fn := SNMPFetchFunc(func(ctx context.Context, _ Target) ([]inventory.Observation, bool, error) {
			n := current.Add(1)
			for {
				old := maxSeen.Load()
				if n <= old || maxSeen.CompareAndSwap(old, n) {
					break
				}
			}
			started <- struct{}{}
			select {
			case <-ctx.Done():
				current.Add(-1)
				return nil, false, ctx.Err()
			case <-release:
				current.Add(-1)
				return nil, true, nil
			}
		})
		return &SNMPSource{Target: tg, Fetcher: fn}, nil
	}
	var targets []Target
	for i := 0; i < 6; i++ {
		targets = append(targets, mkTarget(fmt.Sprintf("t%02d", i), "snmp", fmt.Sprintf("192.0.2.%d", i+1), time.Minute))
	}
	m, err := NewManager(ManagerConfig{Targets: targets, Clock: clk, Sources: srcFactory, Applier: newMemApplier(), MaxConcurrency: 2})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { m.PollOnce(context.Background()); close(done) }()
	// Wait until 2 workers are inside Fetch, then prove no third enters.
	<-started
	<-started
	time.Sleep(50 * time.Millisecond)
	if got := maxSeen.Load(); got != 2 {
		// Allow for scheduling: max must never exceed 2.
		if got > 2 {
			t.Fatalf("concurrency = %d, want <= 2", got)
		}
	}
	select {
	case <-started:
		t.Fatal("third Fetch started with MaxConcurrency=2")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	<-done
	if got := maxSeen.Load(); got > 2 {
		t.Fatalf("max concurrency = %d, want <= 2", got)
	}
	// Determinism: sorted snapshot order.
	snap := m.Snapshot()
	ids := make([]string, len(snap))
	for i, s := range snap {
		ids[i] = s.TargetID
	}
	if !sort.StringsAreSorted(ids) {
		t.Fatalf("snapshot not sorted: %v", ids)
	}
}

func TestStartStopCleanAndRestartResumes(t *testing.T) {
	start := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	clk := NewManualClock(start)
	ap := newMemApplier()
	k := inventory.Key{Instance: "lab", Org: "org1", NodeID: "n1"}
	src := &fakeSource{res: FetchResult{Observations: []inventory.Observation{testObs(k)}, Complete: true}}
	m, err := NewManager(ManagerConfig{
		Targets: []Target{mkTarget("t1", "c1200", "https://192.0.2.1", time.Hour)},
		Clock:   clk,
		Sources: func(Target) (Source, error) { return src, nil },
		Applier: ap,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := m.Start(ctx); err != nil {
		t.Fatal(err)
	}
	// Initial immediate poll happens in background; wait for it.
	deadline := time.Now().Add(2 * time.Second)
	for src.numCalls() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if src.numCalls() != 1 {
		t.Fatalf("calls = %d, want 1 after Start", src.numCalls())
	}
	if err := m.Start(ctx); err == nil {
		t.Fatal("second Start should fail")
	}
	m.Stop()
	m.Stop() // idempotent
	if m.Running() {
		t.Fatal("still running after Stop")
	}
	cpBefore := m.Checkpoints()[0]
	if cpBefore.LastCompleted.IsZero() {
		t.Fatal("checkpoint missing after first run")
	}
	// Restart resumes with checkpoint intact and polls again on demand.
	if err := m.Start(ctx); err != nil {
		t.Fatal(err)
	}
	m.PollOnce(context.Background())
	m.Stop()
	if got := src.numCalls(); got < 2 {
		t.Fatalf("calls = %d, want >= 2 after restart", got)
	}
	cpAfter := m.Checkpoints()[0]
	if cpAfter.LastCompleted.IsZero() {
		t.Fatal("checkpoint lost across restart")
	}
	if ap.count() != 1 {
		t.Fatalf("nodes = %d, want 1", ap.count())
	}
}

func TestContextCancelStopsLoop(t *testing.T) {
	block := make(chan struct{})
	srcFactory := func(tg Target) (Source, error) {
		fn := SNMPFetchFunc(func(ctx context.Context, _ Target) ([]inventory.Observation, bool, error) {
			select {
			case <-ctx.Done():
				return nil, false, ctx.Err()
			case <-block:
				return nil, true, nil
			}
		})
		return &SNMPSource{Target: tg, Fetcher: fn}, nil
	}
	m, err := NewManager(ManagerConfig{
		Targets: []Target{mkTarget("t1", "snmp", "192.0.2.1", 50*time.Millisecond)},
		Clock:   SystemClock{},
		Sources: srcFactory,
		Applier: newMemApplier(),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := m.Start(ctx); err != nil {
		t.Fatal(err)
	}
	cancel()
	done := make(chan struct{})
	go func() { m.Stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Stop did not return after context cancel (goroutine leak)")
	}
	close(block)
}

func TestFactoryErrorMarksFailureNotCrash(t *testing.T) {
	clk := NewManualClock(time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))
	m, err := NewManager(ManagerConfig{
		Targets: []Target{mkTarget("t1", "snmp", "192.0.2.1", time.Minute)},
		Clock:   clk,
		Sources: func(Target) (Source, error) { return nil, errors.New("no fetcher configured") },
		Applier: newMemApplier(),
	})
	if err != nil {
		t.Fatal(err)
	}
	m.PollOnce(context.Background())
	if got := m.Snapshot()[0].Outcome; got != OutcomeFailure {
		t.Fatalf("outcome = %q, want failure", got)
	}
}
