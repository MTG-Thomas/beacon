package discovery

import (
	"context"
	"errors"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
)

// recordingObserver is a PollObserver fake capturing every event.
type recordingObserver struct {
	mu     sync.Mutex
	events []pollEvent
}

type pollEvent struct {
	kind    Kind
	outcome string
}

func (o *recordingObserver) ObservePoll(kind Kind, outcome string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.events = append(o.events, pollEvent{kind: kind, outcome: outcome})
}

func (o *recordingObserver) snapshot() []pollEvent {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make([]pollEvent, len(o.events))
	copy(out, o.events)
	sort.Slice(out, func(i, j int) bool {
		if out[i].kind != out[j].kind {
			return out[i].kind < out[j].kind
		}
		return out[i].outcome < out[j].outcome
	})
	return out
}

// TestObserverNotifiedOncePerPoll proves every poll completion path —
// success, partial, fetch failure, and source-factory failure —
// notifies the observer exactly once with the target kind and the
// Manager's outcome vocabulary, and that the observer sees nothing
// before any poll runs.
func TestObserverNotifiedOncePerPoll(t *testing.T) {
	clk := NewManualClock(time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))
	ap := newMemApplier()
	obs := &recordingObserver{}
	k := inventory.Key{Instance: "lab", Org: "org1", NodeID: "n1"}

	sources := map[string]*fakeSource{
		"ok-c1200":   {res: FetchResult{Observations: []inventory.Observation{testObs(k)}, Complete: true}},
		"part-snmp":  {res: FetchResult{Observations: []inventory.Observation{testObs(k)}, Complete: false}},
		"fail-c1200": {err: errors.New("device unreachable")},
	}
	factory := func(tg Target) (Source, error) {
		if tg.ID == "factory-snmp" {
			return nil, errors.New("no source wired")
		}
		return sources[tg.ID], nil
	}
	m, err := NewManager(ManagerConfig{
		Targets: []Target{
			mkTarget("ok-c1200", "c1200", "https://192.0.2.1", time.Minute),
			mkTarget("part-snmp", "snmp", "192.0.2.10", time.Minute),
			mkTarget("fail-c1200", "c1200", "https://192.0.2.2", time.Minute),
			mkTarget("factory-snmp", "snmp", "192.0.2.11", time.Minute),
		},
		Clock:    clk,
		Sources:  factory,
		Applier:  ap,
		Observer: obs,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := obs.snapshot(); len(got) != 0 {
		t.Fatalf("observer events before any poll = %v, want none", got)
	}

	m.PollOnce(context.Background())

	// snapshot() sorts by (kind, outcome); "failure" < "partial" < "success".
	want := []pollEvent{
		{kind: KindC1200, outcome: OutcomeFailure},
		{kind: KindC1200, outcome: OutcomeSuccess},
		{kind: KindSNMP, outcome: OutcomeFailure},
		{kind: KindSNMP, outcome: OutcomePartial},
	}
	got := obs.snapshot()
	if len(got) != len(want) {
		t.Fatalf("observer events = %v, want exactly %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("observer events = %v, want %v", got, want)
		}
	}

	// A second poll round counts again — exactly once per poll, never
	// zero or twice.
	m.PollOnce(context.Background())
	if got := obs.snapshot(); len(got) != 2*len(want) {
		t.Fatalf("observer events after two polls = %d, want %d", len(got), 2*len(want))
	}
}
