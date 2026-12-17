package discovery

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
	"github.com/MTG-Thomas/beacon/manager/internal/topology"
)

var neighborTime = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

// fakeNeighborSource is a test NeighborSource returning canned evidence.
type fakeNeighborSource struct {
	mu    sync.Mutex
	calls int
	obs   []topology.Observation
	err   error
	last  Target
}

func (f *fakeNeighborSource) Neighbors(ctx context.Context, target Target) ([]topology.Observation, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.last = target
	return f.obs, f.err
}

func (f *fakeNeighborSource) numCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// recordingSink is a test TopologySink capturing every ingested batch.
type recordingSink struct {
	mu      sync.Mutex
	batches [][]topology.Observation
	err     error
}

func (s *recordingSink) Ingest(obs []topology.Observation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := append([]topology.Observation(nil), obs...)
	s.batches = append(s.batches, cp)
	return s.err
}

func (s *recordingSink) numBatches() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.batches)
}

// neighborObs returns unscoped evidence: the poller must stamp the target
// scope (instance lab, org org1) before ingestion.
func neighborObs() []topology.Observation {
	return []topology.Observation{
		{
			LocalNode: "n1", LocalIface: "eth0",
			RemoteID: "n2", RemoteIface: "eth0",
			Protocol: topology.ProtocolLLDP, LastSeen: neighborTime,
		},
		{
			LocalNode: "n1", LocalIface: "eth1",
			RemoteID: "n3", RemoteIface: "eth0",
			Protocol: topology.ProtocolCDP, LastSeen: neighborTime,
		},
	}
}

func newTopoManager(t *testing.T, src Source, nbr NeighborSource, sink TopologySink) (*Manager, *memApplier) {
	t.Helper()
	ap := newMemApplier()
	m, err := NewManager(ManagerConfig{
		Targets:        []Target{mkTarget("t1", "snmp", "192.0.2.10", time.Minute)},
		Clock:          NewManualClock(neighborTime),
		Sources:        func(Target) (Source, error) { return src, nil },
		Applier:        ap,
		NeighborSource: nbr,
		TopologySink:   sink,
	})
	if err != nil {
		t.Fatal(err)
	}
	return m, ap
}

func completeInventorySource() *fakeSource {
	k := inventory.Key{Instance: "lab", Org: "org1", NodeID: "n1"}
	return &fakeSource{res: FetchResult{Observations: []inventory.Observation{testObs(k)}, Complete: true}}
}

func TestCompletedPollIngestsNeighbors(t *testing.T) {
	store := topology.NewStore()
	nbr := &fakeNeighborSource{obs: neighborObs()}
	m, _ := newTopoManager(t, completeInventorySource(), nbr, store)
	m.PollOnce(context.Background())

	if got := m.Snapshot()[0].Outcome; got != OutcomeSuccess {
		t.Fatalf("outcome = %q, want success (%+v)", got, m.Snapshot()[0])
	}
	if got := nbr.numCalls(); got != 1 {
		t.Fatalf("neighbor calls = %d, want 1 on completed poll", got)
	}
	snap := store.Snapshot("org1")
	if len(snap.Links) != 2 || len(snap.Nodes) != 3 {
		t.Fatalf("topology = %d nodes %d links, want 3/2: %+v", len(snap.Nodes), len(snap.Links), snap)
	}
	for _, l := range snap.Links {
		if l.Dangling {
			t.Fatalf("link should not dangle: %+v", l)
		}
	}
	if other := store.Snapshot("org-other"); len(other.Links) != 0 || len(other.Nodes) != 0 {
		t.Fatalf("org leak: %+v", other)
	}
	if cps := m.Checkpoints(); cps[0].LastCompleted.IsZero() {
		t.Fatal("completed poll did not advance checkpoint")
	}
}

func TestPartialPollIngestsNoNeighbors(t *testing.T) {
	sink := &recordingSink{}
	nbr := &fakeNeighborSource{obs: neighborObs()}
	k := inventory.Key{Instance: "lab", Org: "org1", NodeID: "n1"}
	src := &fakeSource{res: FetchResult{Observations: []inventory.Observation{testObs(k)}, Complete: false}}
	m, ap := newTopoManager(t, src, nbr, sink)
	m.PollOnce(context.Background())

	if got := m.Snapshot()[0].Outcome; got != OutcomePartial {
		t.Fatalf("outcome = %q, want partial", got)
	}
	if got := nbr.numCalls(); got != 0 {
		t.Fatalf("neighbor source consulted %d times on partial poll, want 0", got)
	}
	if got := sink.numBatches(); got != 0 {
		t.Fatalf("sink ingested %d batches on partial poll, want 0", got)
	}
	if _, ok := ap.get(k); !ok {
		t.Fatal("partial inventory observation was not applied")
	}
	if !m.Checkpoints()[0].LastCompleted.IsZero() {
		t.Fatal("partial poll advanced checkpoint")
	}
}

func TestFailedPollIngestsNoNeighbors(t *testing.T) {
	sink := &recordingSink{}
	nbr := &fakeNeighborSource{obs: neighborObs()}
	src := &fakeSource{err: errors.New("device down")}
	m, _ := newTopoManager(t, src, nbr, sink)
	m.PollOnce(context.Background())

	if got := m.Snapshot()[0].Outcome; got != OutcomeFailure {
		t.Fatalf("outcome = %q, want failure", got)
	}
	if got := nbr.numCalls(); got != 0 {
		t.Fatalf("neighbor source consulted %d times on failed poll, want 0", got)
	}
	if got := sink.numBatches(); got != 0 {
		t.Fatalf("sink ingested %d batches on failed poll, want 0", got)
	}
	if !m.Checkpoints()[0].LastCompleted.IsZero() {
		t.Fatal("failed poll advanced checkpoint")
	}
}

func TestNeighborFetchErrorFailsPollWithoutCheckpoint(t *testing.T) {
	store := topology.NewStore()
	nbr := &fakeNeighborSource{err: errors.New("lldp walk failed")}
	m, ap := newTopoManager(t, completeInventorySource(), nbr, store)
	m.PollOnce(context.Background())

	st := m.Snapshot()[0]
	if st.Outcome != OutcomeFailure {
		t.Fatalf("outcome = %q, want failure: %+v", st.Outcome, st)
	}
	if !m.Checkpoints()[0].LastCompleted.IsZero() {
		t.Fatal("neighbor-failed poll advanced checkpoint")
	}
	if snap := store.Snapshot("org1"); len(snap.Links) != 0 {
		t.Fatalf("failed neighbor fetch ingested: %+v", snap)
	}
	// Inventory upserts from before the failure stay (idempotent upserts).
	k := inventory.Key{Instance: "lab", Org: "org1", NodeID: "n1"}
	if _, ok := ap.get(k); !ok {
		t.Fatal("inventory observation missing after neighbor failure")
	}
}

func TestNeighborIngestErrorFailsPollWithoutCheckpoint(t *testing.T) {
	sink := &recordingSink{err: errors.New("store unavailable")}
	nbr := &fakeNeighborSource{obs: neighborObs()}
	m, _ := newTopoManager(t, completeInventorySource(), nbr, sink)
	m.PollOnce(context.Background())

	if got := m.Snapshot()[0].Outcome; got != OutcomeFailure {
		t.Fatalf("outcome = %q, want failure", got)
	}
	if got := sink.numBatches(); got != 1 {
		t.Fatalf("sink batches = %d, want 1 attempted ingest", got)
	}
	if !m.Checkpoints()[0].LastCompleted.IsZero() {
		t.Fatal("ingest-failed poll advanced checkpoint")
	}
}

func TestNeighborScopeMismatchRejected(t *testing.T) {
	store := topology.NewStore()
	mismatched := neighborObs()
	mismatched[1].Instance = "lab"
	mismatched[1].Org = "org-other"
	nbr := &fakeNeighborSource{obs: mismatched}
	m, _ := newTopoManager(t, completeInventorySource(), nbr, store)
	m.PollOnce(context.Background())

	if got := m.Snapshot()[0].Outcome; got != OutcomeFailure {
		t.Fatalf("outcome = %q, want failure on scope mismatch", got)
	}
	if snap := store.Snapshot("org1"); len(snap.Links) != 0 {
		t.Fatalf("mismatched batch partially ingested into org1: %+v", snap)
	}
	if snap := store.Snapshot("org-other"); len(snap.Links) != 0 {
		t.Fatalf("mismatched batch leaked into org-other: %+v", snap)
	}
}

func TestNeighborIngestionOptionalSkipsCleanly(t *testing.T) {
	t.Run("sink without source", func(t *testing.T) {
		store := topology.NewStore()
		m, _ := newTopoManager(t, completeInventorySource(), nil, store)
		m.PollOnce(context.Background())
		if got := m.Snapshot()[0].Outcome; got != OutcomeSuccess {
			t.Fatalf("outcome = %q, want success", got)
		}
		if snap := store.Snapshot("org1"); len(snap.Links) != 0 {
			t.Fatalf("ingested without a source: %+v", snap)
		}
	})
	t.Run("source without sink", func(t *testing.T) {
		nbr := &fakeNeighborSource{obs: neighborObs()}
		m, _ := newTopoManager(t, completeInventorySource(), nbr, nil)
		m.PollOnce(context.Background())
		if got := m.Snapshot()[0].Outcome; got != OutcomeSuccess {
			t.Fatalf("outcome = %q, want success", got)
		}
		if got := nbr.numCalls(); got != 0 {
			t.Fatalf("neighbor source fetched %d times with no sink, want 0", got)
		}
	})
	t.Run("neither configured", func(t *testing.T) {
		m, _ := newTopoManager(t, completeInventorySource(), nil, nil)
		m.PollOnce(context.Background())
		if got := m.Snapshot()[0].Outcome; got != OutcomeSuccess {
			t.Fatalf("outcome = %q, want success", got)
		}
	})
}

func TestNeighborFetchFuncAdapter(t *testing.T) {
	var fn NeighborFetchFunc = func(_ context.Context, target Target) ([]topology.Observation, error) {
		if target.ID != "t1" {
			t.Fatalf("target = %+v", target)
		}
		return neighborObs(), nil
	}
	sink := &recordingSink{}
	m, _ := newTopoManager(t, completeInventorySource(), fn, sink)
	m.PollOnce(context.Background())
	if got := sink.numBatches(); got != 1 {
		t.Fatalf("sink batches = %d, want 1", got)
	}
}
