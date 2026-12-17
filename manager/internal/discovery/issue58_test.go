package discovery

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/c1200"
	"github.com/MTG-Thomas/beacon/manager/internal/topology"
)

// L5: discovery target validation reserves room for derived suffixes
// (same bound as the c1200 driver) so a long id fails at config load
// instead of failing every poll.
func TestL5TargetValidationReservesSuffixRoom(t *testing.T) {
	mk := func(id string) Target {
		return Target{ID: id, Kind: KindC1200, Address: "https://192.0.2.1", Instance: "lab", Org: "org1", Interval: time.Minute}
	}
	if err := mk(strings.Repeat("a", c1200.MaxTargetIDLen)).Validate(); err != nil {
		t.Fatalf("at-limit target id rejected: %v", err)
	}
	for _, n := range []int{c1200.MaxTargetIDLen + 1, 128} {
		err := mk(strings.Repeat("a", n)).Validate()
		if err == nil || !strings.Contains(err.Error(), "target id exceeds") {
			t.Fatalf("target id len %d accepted (err=%v), want fail-fast rejection", n, err)
		}
	}
}

// fakeAllClient is a counting C1200AllClient fake for cache-expiry tests.
type fakeAllClient struct {
	mu    sync.Mutex
	calls int
	res   c1200.AllResult
}

func (f *fakeAllClient) ReadAll(_ context.Context, _, _ string) (c1200.AllResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.res, nil
}

func (f *fakeAllClient) numCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func l6Source(f *fakeAllClient, now *time.Time, ttl time.Duration) *C1200Source {
	return &C1200Source{
		Target: Target{
			ID: c1200TestTargetID, Kind: KindC1200, Address: "https://192.0.2.1",
			Instance: "lab", Org: "org1", Interval: time.Minute,
			PinSHA256: strings.Repeat("a", 64),
		},
		Client:      f,
		User:        c1200TestUser,
		Password:    c1200TestPassword,
		Now:         func() time.Time { return *now },
		NeighborTTL: ttl,
	}
}

// L6: cached neighbor evidence expires for direct Neighbors calls;
// the poller path (Fetch immediately followed by Neighbors) still
// costs exactly one session.
func TestL6NeighborCacheExpires(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	fake := &fakeAllClient{res: c1200.AllResult{
		TopologyObservations: []topology.Observation{{
			Instance: "lab", Org: "org1", LocalNode: c1200TestTargetID,
			LocalIface: "gi2", RemoteID: "02000000006e", RemoteIface: "eth0",
			Protocol: topology.ProtocolLLDP, LastSeen: now,
		}},
	}}
	src := l6Source(fake, &now, time.Minute)

	// Direct calls: first reads, immediate second is cached, after TTL re-reads.
	if _, err := src.Neighbors(context.Background(), src.Target); err != nil {
		t.Fatal(err)
	}
	if got := fake.numCalls(); got != 1 {
		t.Fatalf("calls = %d, want 1 after first direct Neighbors", got)
	}
	if _, err := src.Neighbors(context.Background(), src.Target); err != nil {
		t.Fatal(err)
	}
	if got := fake.numCalls(); got != 1 {
		t.Fatalf("calls = %d, want 1 (fresh cache served)", got)
	}
	now = now.Add(2 * time.Minute)
	if _, err := src.Neighbors(context.Background(), src.Target); err != nil {
		t.Fatal(err)
	}
	if got := fake.numCalls(); got != 2 {
		t.Fatalf("calls = %d, want 2 (expired cache must re-read, never serve stale)", got)
	}

	// Poller path: Fetch then immediate Neighbors costs one session.
	if _, err := src.Fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	before := fake.numCalls()
	if _, err := src.Neighbors(context.Background(), src.Target); err != nil {
		t.Fatal(err)
	}
	if got := fake.numCalls(); got != before {
		t.Fatalf("poller Neighbors cost a second session: calls %d -> %d", before, got)
	}
}

// L6: with no explicit TTL the default bound applies.
func TestL6DefaultNeighborCacheTTL(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	fake := &fakeAllClient{res: c1200.AllResult{}}
	src := l6Source(fake, &now, 0) // zero selects DefaultNeighborCacheTTL
	if _, err := src.Neighbors(context.Background(), src.Target); err != nil {
		t.Fatal(err)
	}
	now = now.Add(DefaultNeighborCacheTTL / 2)
	if _, err := src.Neighbors(context.Background(), src.Target); err != nil {
		t.Fatal(err)
	}
	if got := fake.numCalls(); got != 1 {
		t.Fatalf("calls = %d, want 1 inside default TTL", got)
	}
	now = now.Add(DefaultNeighborCacheTTL) // now past expiry
	if _, err := src.Neighbors(context.Background(), src.Target); err != nil {
		t.Fatal(err)
	}
	if got := fake.numCalls(); got != 2 {
		t.Fatalf("calls = %d, want 2 past default TTL", got)
	}
}
