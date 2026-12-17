package memstore

import (
	"context"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
	"github.com/MTG-Thomas/beacon/manager/internal/store"
)

// manualClock is a deterministic clock for retry/lease assertions.
type manualClock struct {
	t time.Time
}

func (c *manualClock) now() time.Time { return c.t }
func (c *manualClock) advance(d time.Duration) {
	c.t = c.t.Add(d)
}

func testObs(key inventory.Key, i int, now time.Time) inventory.Observation {
	return inventory.Observation{
		Key:          key,
		Reachability: "reachable",
		Health:       "ok",
		Labels:       map[string]string{"i": string(rune('a' + i%26))},
		LastSeen:     now,
	}
}

func TestPingAndNodeCount(t *testing.T) {
	ctx := context.Background()
	h, err := Open(Config{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Ping(ctx); err != nil {
		t.Fatalf("Ping on open handle = %v, want nil (always-ok)", err)
	}
	if n, err := h.NodeCount(ctx); err != nil || n != 0 {
		t.Fatalf("NodeCount empty = %d,%v, want 0,nil", n, err)
	}
	now := time.Now().UTC()
	k1 := inventory.Key{Instance: "lab", Org: "org-1", NodeID: "node-1"}
	k2 := inventory.Key{Instance: "lab", Org: "org-1", NodeID: "node-2"}
	for _, k := range []inventory.Key{k1, k1, k2} {
		if _, err := h.ApplyObservation(ctx, testObs(k, 0, now)); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := h.NodeCount(ctx); err != nil || n != 2 {
		t.Fatalf("NodeCount = %d,%v, want 2,nil (distinct keys)", n, err)
	}
	// Health probes are side-effect free: no WAL growth is observable
	// here beyond Ping/NodeCount staying read-only by construction;
	// after Close both ports fail instead of reporting stale health.
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	if err := h.Ping(ctx); err == nil {
		t.Fatal("Ping after Close succeeded, want error")
	}
	if _, err := h.NodeCount(ctx); err == nil {
		t.Fatal("NodeCount after Close succeeded, want error")
	}

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	h2, err := Open(Config{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer h2.Close()
	if err := h2.Ping(canceled); err == nil {
		t.Fatal("Ping with canceled ctx succeeded, want error")
	}
	if _, err := h2.NodeCount(canceled); err == nil {
		t.Fatal("NodeCount with canceled ctx succeeded, want error")
	}
}

func TestKillRecoversCommittedWork(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	clk := &manualClock{t: time.Now().UTC().Truncate(time.Second)}

	h1, err := Open(Config{Dir: dir, Clock: clk.now})
	if err != nil {
		t.Fatal(err)
	}
	key := inventory.Key{Instance: "lab", Org: "org-1", NodeID: "node-1"}
	for i := 0; i < 5; i++ {
		if _, err := h1.ApplyObservation(ctx, testObs(key, i, clk.now())); err != nil {
			t.Fatal(err)
		}
	}
	claimed, err := h1.Claim(ctx, store.ClaimOpts{BatchSize: 5, Lease: time.Minute, Consumer: "c1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(claimed) != 5 {
		t.Fatalf("claimed = %d, want 5", len(claimed))
	}
	// Ack the first three, then die without Close: the kill -9 path.
	for _, ev := range claimed[:3] {
		if err := h1.Ack(ctx, ev.Seq); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := h1.MarkApplied(ctx, "c1", claimed[0].EventID); err != nil {
		t.Fatal(err)
	}
	h1.Kill()

	// A fresh handle on the same dir replays the WAL: committed rows
	// survive, in-memory claims do not.
	h2, err := Open(Config{Dir: dir, Clock: clk.now})
	if err != nil {
		t.Fatal(err)
	}
	defer h2.Close()
	n, err := h2.RequeueClaims(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("requeued = %d, want 0 (claims never hit the WAL)", n)
	}
	again, err := h2.Claim(ctx, store.ClaimOpts{BatchSize: 10, Lease: time.Minute, Consumer: "c2"})
	if err != nil {
		t.Fatal(err)
	}
	// 2 un-acked redelivered; the 3 acked stay done.
	if len(again) != 2 {
		t.Fatalf("reclaimed = %d, want 2", len(again))
	}
	if again[0].Seq != claimed[3].Seq || again[1].Seq != claimed[4].Seq {
		t.Fatalf("reclaimed wrong seqs: %d,%d", again[0].Seq, again[1].Seq)
	}
	node, err := h2.GetNode(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	if node.Version != 5 {
		t.Fatalf("node version = %d, want 5", node.Version)
	}
	if ok, err := h2.Applied(ctx, "c1", claimed[0].EventID); err != nil || !ok {
		t.Fatalf("ledger lost across kill: ok=%v err=%v", ok, err)
	}
}

func BenchmarkApplyObservation(b *testing.B) {
	ctx := context.Background()
	h, err := Open(Config{Dir: b.TempDir()})
	if err != nil {
		b.Fatal(err)
	}
	defer h.Close()
	key := inventory.Key{Instance: "lab", Org: "org-1", NodeID: "node-bench"}
	now := time.Now().UTC()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := h.ApplyObservation(ctx, testObs(key, i, now)); err != nil {
			b.Fatal(err)
		}
	}
}

func TestClaimRequiresExplicitBound(t *testing.T) {
	ctx := context.Background()
	h, err := Open(Config{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if _, err := h.Claim(ctx, store.ClaimOpts{BatchSize: 0, Consumer: "c"}); err == nil {
		t.Fatal("Claim(BatchSize=0) = nil, want explicit-bound error")
	}
}

func TestFailMovesToDeadAfterPolicy(t *testing.T) {
	ctx := context.Background()
	clk := &manualClock{t: time.Now().UTC().Truncate(time.Second)}
	h, err := Open(Config{Dir: t.TempDir(), Clock: clk.now})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	key := inventory.Key{Instance: "lab", Org: "org-1", NodeID: "node-9"}
	ev, err := h.ApplyObservation(ctx, testObs(key, 0, clk.now()))
	if err != nil {
		t.Fatal(err)
	}
	policy := store.RetryPolicy{MaxAttempts: 3, BaseDelay: time.Second, MaxDelay: time.Minute}
	for attempt := 1; attempt <= 3; attempt++ {
		state, attempts, err := h.Fail(ctx, ev.Seq, policy, "boom")
		if err != nil {
			t.Fatal(err)
		}
		if attempts != attempt {
			t.Fatalf("attempts = %d, want %d", attempts, attempt)
		}
		if attempt < 3 && state != store.StatePending {
			t.Fatalf("state after fail %d = %s, want pending", attempt, state)
		}
		if attempt == 3 && state != store.StateDead {
			t.Fatalf("state after fail 3 = %s, want dead", state)
		}
		clk.advance(time.Minute)
	}
	// Dead rows are never claimable again.
	got, err := h.Claim(ctx, store.ClaimOpts{BatchSize: 10, Lease: time.Minute, Consumer: "c"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("claimed dead row: %+v", got)
	}
}
