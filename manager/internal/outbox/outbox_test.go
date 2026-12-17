package outbox

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
	"github.com/MTG-Thomas/beacon/manager/internal/store"
	"github.com/MTG-Thomas/beacon/manager/internal/store/memstore"
)

type manualClock struct{ t time.Time }

func (c *manualClock) now() time.Time          { return c.t }
func (c *manualClock) advance(d time.Duration) { c.t = c.t.Add(d) }

func testKey(i int) inventory.Key {
	return inventory.Key{
		Instance: "lab",
		Org:      "org-1",
		NodeID:   fmt.Sprintf("node-%02d", i),
	}
}

func mustApply(t *testing.T, ctx context.Context, st store.Store, key inventory.Key, now time.Time) store.Event {
	t.Helper()
	ev, err := st.ApplyObservation(ctx, inventory.Observation{
		Key:          key,
		Reachability: "reachable",
		Health:       "ok",
		Labels:       map[string]string{"rack": "r1"},
		LastSeen:     now,
	})
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

// drain claims and processes until the queue is empty or iter caps out.
func drain(t *testing.T, ctx context.Context, st store.Store, c *Consumer, batch int) Result {
	t.Helper()
	var total Result
	for i := 0; i < 1000; i++ {
		b, err := st.Claim(ctx, store.ClaimOpts{BatchSize: batch, Lease: time.Minute, Consumer: "drain"})
		if err != nil {
			t.Fatal(err)
		}
		if len(b) == 0 {
			return total
		}
		r, err := c.Process(ctx, b)
		if err != nil {
			t.Fatal(err)
		}
		total.Applied += r.Applied
		total.Duplicates += r.Duplicates
		total.Stale += r.Stale
		total.Failed += r.Failed
	}
	t.Fatal("drain did not converge")
	return total
}

func pending(t *testing.T, ctx context.Context, st store.Store) int64 {
	t.Helper()
	s, err := st.Stats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return s.Pending
}

// Kill between ledger-mark and ack: the lost owner redelivers, the ledger
// plus the version guard keep visible effects to exactly one per key.
func TestKillRestartPreservesOncePerKey(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	clk := &manualClock{t: time.Now().UTC().Truncate(time.Second)}

	h1, err := memstore.Open(memstore.Config{Dir: dir, Clock: clk.now})
	if err != nil {
		t.Fatal(err)
	}
	const keys, perKey = 5, 10
	for k := 0; k < keys; k++ {
		for i := 0; i < perKey; i++ {
			mustApply(t, ctx, h1, testKey(k), clk.now())
		}
	}
	proj := &Projection{}

	first, err := h1.Claim(ctx, store.ClaimOpts{BatchSize: keys * perKey, Lease: time.Minute, Consumer: "c1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != keys*perKey {
		t.Fatalf("claimed = %d, want %d", len(first), keys*perKey)
	}
	// Apply + ledger-mark the first half, then die before any ack.
	for _, ev := range first[:25] {
		if !proj.Apply(ev) {
			t.Fatalf("fresh event %s did not advance", ev.EventID)
		}
		if first, err := h1.MarkApplied(ctx, "c1", ev.EventID); err != nil || !first {
			t.Fatalf("MarkApplied = %v,%v", first, err)
		}
	}
	h1.Kill() // no Close: models kill -9 with 25 claimed, 25 ledger-marked.

	h2, err := memstore.Open(memstore.Config{Dir: dir, Clock: clk.now})
	if err != nil {
		t.Fatal(err)
	}
	defer h2.Close()
	cons2 := NewConsumer(h2, "c1", store.RetryPolicy{MaxAttempts: 3}, proj)
	if _, err := h2.RequeueClaims(ctx); err != nil {
		t.Fatal(err)
	}
	res := drain(t, ctx, h2, cons2, 7)
	if res.Applied != 25 {
		t.Fatalf("post-kill applied = %d, want 25", res.Applied)
	}
	if res.Duplicates != 25 {
		t.Fatalf("post-kill duplicates = %d, want 25 (ledger hits re-acked)", res.Duplicates)
	}
	if got := proj.Advances(); got != keys*perKey {
		t.Fatalf("projection advances = %d, want %d: double-apply or loss", got, keys*perKey)
	}
	if got := proj.Keys(); got != keys {
		t.Fatalf("projected keys = %d, want %d", got, keys)
	}
	for k := 0; k < keys; k++ {
		snap, ok := proj.Get(testKey(k).Canonical())
		if !ok || snap.Version != perKey {
			t.Fatalf("key %d snapshot = %+v ok=%v, want version %d", k, snap, ok, perKey)
		}
	}
	if p := pending(t, ctx, h2); p != 0 {
		t.Fatalf("pending = %d, want 0", p)
	}
}

// At-least-once transport: delivering every event three times still applies
// each key effect exactly once.
func TestDuplicateDelivery(t *testing.T) {
	ctx := context.Background()
	h, err := memstore.Open(memstore.Config{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	now := time.Now().UTC()
	for k := 0; k < 4; k++ {
		for i := 0; i < 5; i++ {
			mustApply(t, ctx, h, testKey(k), now)
		}
	}
	proj := &Projection{}
	cons := NewConsumer(h, "dup", store.RetryPolicy{MaxAttempts: 3}, proj)
	batch, err := h.Claim(ctx, store.ClaimOpts{BatchSize: 20, Lease: time.Minute, Consumer: "dup"})
	if err != nil {
		t.Fatal(err)
	}
	for round := 0; round < 3; round++ {
		r, err := cons.Process(ctx, batch)
		if err != nil {
			t.Fatal(err)
		}
		if round == 0 && r.Applied != 20 {
			t.Fatalf("round 0 applied = %d, want 20", r.Applied)
		}
		if round > 0 && (r.Applied != 0 || r.Duplicates != 20) {
			t.Fatalf("round %d = %+v, want 0 applied / 20 duplicates", round, r)
		}
	}
	if got := proj.Advances(); got != 20 {
		t.Fatalf("advances = %d, want 20", got)
	}
}

// Reversed transport order still converges to per-key seq order: the
// consumer re-sequences within each ordering scope.
func TestReorderPreservesPerKeyOrder(t *testing.T) {
	ctx := context.Background()
	h, err := memstore.Open(memstore.Config{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	now := time.Now().UTC()
	const keys, perKey = 3, 10
	for i := 0; i < perKey; i++ {
		for k := 0; k < keys; k++ {
			mustApply(t, ctx, h, testKey(k), now)
		}
	}
	batch, err := h.Claim(ctx, store.ClaimOpts{BatchSize: keys * perKey, Lease: time.Minute, Consumer: "re"})
	if err != nil {
		t.Fatal(err)
	}
	// Worst-case transport: full reverse.
	for i, j := 0, len(batch)-1; i < j; i, j = i+1, j-1 {
		batch[i], batch[j] = batch[j], batch[i]
	}
	proj := &Projection{}
	cons := NewConsumer(h, "re", store.RetryPolicy{MaxAttempts: 3}, proj)
	seen := map[string][]uint64{}
	effect := func(_ context.Context, ev store.Event) error {
		seen[ev.OrderingKey] = append(seen[ev.OrderingKey], ev.Seq)
		proj.Apply(ev)
		return nil
	}
	r, err := cons.ProcessWithEffect(ctx, batch, effect)
	if err != nil {
		t.Fatal(err)
	}
	if r.Applied != keys*perKey {
		t.Fatalf("applied = %d, want %d", r.Applied, keys*perKey)
	}
	for key, seqs := range seen {
		if len(seqs) != perKey {
			t.Fatalf("key %q got %d effects, want %d", key, len(seqs), perKey)
		}
		for i := 1; i < len(seqs); i++ {
			if seqs[i] <= seqs[i-1] {
				t.Fatalf("key %q applied out of order: %v", key, seqs)
			}
		}
	}
}

// Poison message: two transient failures, then success; and a hard failure
// that rides the policy to dead-letter with attempts == MaxAttempts.
func TestRetryThenDeadLetter(t *testing.T) {
	ctx := context.Background()
	clk := &manualClock{t: time.Now().UTC().Truncate(time.Second)}
	h, err := memstore.Open(memstore.Config{Dir: t.TempDir(), Clock: clk.now})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	flaky := mustApply(t, ctx, h, testKey(0), clk.now())
	poison := mustApply(t, ctx, h, testKey(1), clk.now())

	policy := store.RetryPolicy{MaxAttempts: 3, BaseDelay: time.Second, MaxDelay: time.Minute}
	proj := &Projection{}
	cons := NewConsumer(h, "rt", policy, proj)
	fails := map[uint64]int{}
	effect := func(_ context.Context, ev store.Event) error {
		fails[ev.Seq]++
		switch ev.Seq {
		case flaky.Seq:
			if fails[ev.Seq] < 3 {
				return fmt.Errorf("transient %d", fails[ev.Seq])
			}
			proj.Apply(ev)
			return nil
		default:
			return fmt.Errorf("permanent")
		}
	}
	claim := func() []store.Event {
		b, err := h.Claim(ctx, store.ClaimOpts{BatchSize: 10, Lease: time.Minute, Consumer: "rt"})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	// Round 1: both fail (attempt 1). Round 2/3 after the backoff elapses.
	for round := 1; round <= 3; round++ {
		b := claim()
		if len(b) == 0 {
			t.Fatalf("round %d: nothing due, retry scheduling broken", round)
		}
		if _, err := cons.ProcessWithEffect(ctx, b, effect); err != nil {
			t.Fatal(err)
		}
		clk.advance(10 * time.Minute)
	}
	if fails[flaky.Seq] != 3 || fails[poison.Seq] != 3 {
		t.Fatalf("effect calls = %v, want 3 each (retry depth)", fails)
	}
	st, err := h.Stats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.Dead != 1 {
		t.Fatalf("dead = %d, want 1 (poison dead-lettered, flaky recovered)", st.Dead)
	}
	if got := proj.Advances(); got != 1 {
		t.Fatalf("advances = %d, want 1 (flaky only)", got)
	}
	// Success path recorded the ledger: redelivering the flaky event is a dup.
	known, err := h.Applied(ctx, "rt", flaky.EventID)
	if err != nil || !known {
		t.Fatalf("flaky ledger = %v,%v, want true,nil", known, err)
	}
}

// Independent subscriptions (different consumer ids) each receive every
// event; competing consumers (same id) share the ledger.
func TestConsumerGroups(t *testing.T) {
	ctx := context.Background()
	h, err := memstore.Open(memstore.Config{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	now := time.Now().UTC()
	for i := 0; i < 5; i++ {
		mustApply(t, ctx, h, testKey(0), now)
	}
	pA, pB := &Projection{}, &Projection{}
	cA := NewConsumer(h, "sub-a", store.RetryPolicy{MaxAttempts: 2}, pA)
	cB := NewConsumer(h, "sub-b", store.RetryPolicy{MaxAttempts: 2}, pB)
	batch, err := h.Claim(ctx, store.ClaimOpts{BatchSize: 5, Lease: time.Minute, Consumer: "fanout"})
	if err != nil {
		t.Fatal(err)
	}
	if r, err := cA.Process(ctx, batch); err != nil || r.Applied != 5 {
		t.Fatalf("sub-a = %+v,%v", r, err)
	}
	if r, err := cB.Process(ctx, batch); err != nil || r.Applied != 5 {
		t.Fatalf("sub-b = %+v,%v (independent subscription must get all)", r, err)
	}
	// Same id again: pure duplicates, re-acked.
	if r, err := cA.Process(ctx, batch); err != nil || r.Duplicates != 5 || r.Applied != 0 {
		t.Fatalf("sub-a replay = %+v,%v", r, err)
	}
}

// Retention: horizons delete terminal rows only; pending rows survive even
// a far-future horizon.
func TestRetentionPurge(t *testing.T) {
	ctx := context.Background()
	clk := &manualClock{t: time.Now().UTC().Truncate(time.Second)}
	h, err := memstore.Open(memstore.Config{Dir: t.TempDir(), Clock: clk.now})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	for i := 0; i < 10; i++ {
		mustApply(t, ctx, h, testKey(i%2), clk.now())
	}
	proj := &Projection{}
	cons := NewConsumer(h, "ret", store.RetryPolicy{MaxAttempts: 1}, proj)
	first, err := h.Claim(ctx, store.ClaimOpts{BatchSize: 8, Lease: time.Minute, Consumer: "ret"})
	if err != nil {
		t.Fatal(err)
	}
	boom := func(context.Context, store.Event) error { return fmt.Errorf("poison") }
	if _, err := cons.ProcessWithEffect(ctx, first, boom); err != nil {
		t.Fatal(err)
	}
	done, dead, err := h.Purge(ctx, store.PurgeOpts{
		DoneBefore: clk.now().Add(time.Hour),
		DeadBefore: clk.now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	if done != 0 || dead != 8 {
		t.Fatalf("purge = done %d dead %d, want 0/8", done, dead)
	}
	// A past horizon deletes nothing.
	done, dead, err = h.Purge(ctx, store.PurgeOpts{
		DoneBefore: clk.now().Add(-time.Hour),
		DeadBefore: clk.now().Add(-time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	if done != 0 || dead != 0 {
		t.Fatalf("past-horizon purge = %d/%d, want 0/0", done, dead)
	}
	if p := pending(t, ctx, h); p != 2 {
		t.Fatalf("pending = %d, want 2 survivors", p)
	}
}

func TestRetryPolicyDelay(t *testing.T) {
	p := store.RetryPolicy{MaxAttempts: 5, BaseDelay: time.Second, MaxDelay: 5 * time.Second}
	p.Validate()
	want := []time.Duration{0, 0, time.Second, 2 * time.Second, 4 * time.Second, 5 * time.Second}
	for attempt, w := range want {
		if got := p.Delay(attempt); got != w {
			t.Fatalf("Delay(%d) = %v, want %v", attempt, got, w)
		}
	}
}

func TestDispatcherRejectsUnbounded(t *testing.T) {
	h, err := memstore.Open(memstore.Config{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	for _, cfg := range []DispatcherConfig{
		{ConsumerID: "x", BatchSize: 0, MaxConcurrentKeys: 1},
		{ConsumerID: "x", BatchSize: 1, MaxConcurrentKeys: 0},
		{ConsumerID: "", BatchSize: 1, MaxConcurrentKeys: 1},
	} {
		if _, err := NewDispatcher(h, nil, store.RetryPolicy{}, cfg); err == nil {
			t.Fatalf("NewDispatcher(%+v) = nil, want bound error", cfg)
		}
	}
}

// countingStore observes peak concurrent Applied calls: the in-flight cap
// proof for dispatchBatch.
type countingStore struct {
	store.Store
	cur, max atomic.Int64
}

func (w *countingStore) Applied(ctx context.Context, consumer, eventID string) (bool, error) {
	c := w.cur.Add(1)
	for {
		m := w.max.Load()
		if c <= m || w.max.CompareAndSwap(m, c) {
			break
		}
	}
	defer w.cur.Add(-1)
	// Widen the race window so -race actually exercises overlap.
	time.Sleep(time.Millisecond)
	return w.Store.Applied(ctx, consumer, eventID)
}

func TestDispatcherDrainsWithBoundedInflight(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	base, err := memstore.Open(memstore.Config{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer base.Close()
	wrapped := &countingStore{Store: base}
	now := time.Now().UTC()
	const keys, perKey = 8, 5
	for k := 0; k < keys; k++ {
		for i := 0; i < perKey; i++ {
			mustApply(t, ctx, wrapped, testKey(k), now)
		}
	}
	proj := &Projection{}
	d, err := NewDispatcher(wrapped, proj, store.RetryPolicy{MaxAttempts: 3}, DispatcherConfig{
		ConsumerID:        "disp",
		BatchSize:         8,
		MaxConcurrentKeys: 2,
		PollInterval:      time.Millisecond,
		MaxPollInterval:   5 * time.Millisecond,
		Lease:             time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	runErr := make(chan error, 1)
	go func() { runErr <- d.Run(ctx) }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		s, err := wrapped.Stats(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if s.Pending == 0 && proj.Advances() == keys*perKey {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("dispatcher did not drain: pending=%d advances=%d", s.Pending, proj.Advances())
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if err := <-runErr; err != nil && err != context.Canceled {
		t.Fatal(err)
	}
	if m := wrapped.max.Load(); m > 2 {
		t.Fatalf("peak in-flight Applied = %d, exceeds MaxConcurrentKeys=2", m)
	}
	if got := proj.Keys(); got != keys {
		t.Fatalf("projected keys = %d, want %d", got, keys)
	}
	if d.Rounds() == 0 {
		t.Fatal("dispatcher ran zero claim rounds")
	}
}
