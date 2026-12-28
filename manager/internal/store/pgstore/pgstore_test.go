// Integration test for the Slice 4 Postgres slice. It runs only when
// BEACON_PG_DSN is set (CI postgres service container or a local
// `docker run postgres:17`); plain `go test ./...` skips it so unit gates
// never need a daemon.
package pgstore

import (
	"context"
	"errors"
	"fmt"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
	"github.com/MTG-Thomas/beacon/manager/internal/outbox"
	"github.com/MTG-Thomas/beacon/manager/internal/store"
	"github.com/MTG-Thomas/beacon/manager/internal/store/pgtest"
)

func TestInitialPing(t *testing.T) {
	dns := fmt.Errorf("lookup: %w", &net.DNSError{IsNotFound: true})
	auth := errors.New("authentication failed")
	for _, tc := range []struct {
		name string
		wait time.Duration
		errs []error
	}{
		{"disabled", 0, []error{dns}},
		{"service starting", time.Second, []error{dns, syscall.ECONNREFUSED, nil}},
		{"auth is terminal", time.Second, []error{auth}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls int
			err := initialPing(context.Background(), func(context.Context) error {
				calls++
				return tc.errs[calls-1]
			}, tc.wait, 0)
			if calls != len(tc.errs) || !errors.Is(err, tc.errs[len(tc.errs)-1]) {
				t.Fatalf("got %d calls, error %v", calls, err)
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	err := initialPing(ctx, func(context.Context) error {
		cancel()
		return dns
	}, time.Second, time.Minute)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected interrupted wait, got %v", err)
	}
}

// BenchmarkApplyObservationPG measures single-row write latency
// (node upsert + outbox insert, one commit) on real Postgres.
func BenchmarkApplyObservationPG(b *testing.B) {
	ctx := context.Background()
	s := openPG(b, ctx)
	now := time.Now().UTC()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := s.ApplyObservation(ctx, obs(key(0), now)); err != nil {
			b.Fatal(err)
		}
	}
}

func dsn(t testing.TB) string {
	t.Helper()
	return pgtest.DSN(t)
}

func openPG(t testing.TB, ctx context.Context) *Store {
	t.Helper()
	s, err := Open(ctx, dsn(t))
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if err := s.Truncate(ctx); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	return s
}

// TestPingFake proves the /healthz store_ok mapping inputs without a
// database: the ping seam reports ok, then fails, and Ping surfaces
// both. The real pool-Ping path is covered by the gated integration
// test below (BEACON_PG_DSN set in CI).
func TestPingFake(t *testing.T) {
	ctx := context.Background()
	ok := &Store{pingFn: func(context.Context) error { return nil }}
	if err := ok.Ping(ctx); err != nil {
		t.Fatalf("Ping with ok fake = %v, want nil", err)
	}
	boom := errors.New("boom")
	bad := &Store{pingFn: func(context.Context) error { return boom }}
	if err := bad.Ping(ctx); !errors.Is(err, boom) {
		t.Fatalf("Ping with failing fake = %v, want wrapped boom", err)
	}
	if err := (&Store{}).Ping(ctx); err == nil {
		t.Fatal("Ping with nil pool/fn succeeded, want error")
	}
	var _ store.Pinger = ok
	var _ store.NodeCounter = ok
	var _ store.OutboxStats = ok
}

// TestPostgresPingAndNodeCount is the gated real-pool counterpart:
// Ping ok and a cheap aggregate count against Postgres 17, then Ping
// fails after Close. Skips without BEACON_PG_DSN like the other legs.
func TestPostgresPingAndNodeCount(t *testing.T) {
	ctx := context.Background()
	s := openPG(t, ctx)
	if err := s.Ping(ctx); err != nil {
		t.Fatalf("Ping = %v, want nil", err)
	}
	if n, err := s.NodeCount(ctx); err != nil || n != 0 {
		t.Fatalf("NodeCount after truncate = %d,%v, want 0,nil", n, err)
	}
	now := time.Now().UTC()
	for _, k := range []int{0, 0, 1} {
		if _, err := s.ApplyObservation(ctx, obs(key(k), now)); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := s.NodeCount(ctx); err != nil || n != 2 {
		t.Fatalf("NodeCount = %d,%v, want 2,nil (distinct keys)", n, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Ping(ctx); err == nil {
		t.Fatal("Ping after Close succeeded, want error (store_ok=false path)")
	}
}

func obs(key inventory.Key, now time.Time) inventory.Observation {
	return inventory.Observation{
		Key:          key,
		Reachability: "reachable",
		Health:       "ok",
		Labels:       map[string]string{"rack": "r1"},
		LastSeen:     now,
	}
}

func key(i int) inventory.Key {
	return inventory.Key{Instance: "lab", Org: "org-1", NodeID: fmt.Sprintf("node-%02d", i)}
}

// waitFor polls cond until true or the timeout elapses.
func waitFor(t *testing.T, timeout time.Duration, msg string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting: %s", msg)
}

func TestPostgresInventoryOutbox(t *testing.T) {
	ctx := context.Background()
	s := openPG(t, ctx)
	now := time.Now().UTC().Truncate(time.Second)

	// Apply 30 observations across 3 keys; versions bump once per apply.
	for i := 0; i < 10; i++ {
		for k := 0; k < 3; k++ {
			if _, err := s.ApplyObservation(ctx, obs(key(k), now)); err != nil {
				t.Fatal(err)
			}
		}
	}
	for k := 0; k < 3; k++ {
		n, err := s.GetNode(ctx, key(k))
		if err != nil {
			t.Fatal(err)
		}
		if n.Version != 10 {
			t.Fatalf("node %d version = %d, want 10", k, n.Version)
		}
	}

	// Racing consumers get disjoint batches in seq order (SKIP LOCKED).
	type res struct {
		evs []store.Event
		err error
	}
	ch := make(chan res, 2)
	for i := 0; i < 2; i++ {
		go func(i int) {
			evs, err := s.Claim(ctx, store.ClaimOpts{BatchSize: 30, Lease: time.Minute, Consumer: fmt.Sprintf("race-%d", i)})
			ch <- res{evs, err}
		}(i)
	}
	r1, r2 := <-ch, <-ch
	if r1.err != nil || r2.err != nil {
		t.Fatalf("race claim: %v %v", r1.err, r2.err)
	}
	seen := map[uint64]int{}
	for _, ev := range append(r1.evs, r2.evs...) {
		seen[ev.Seq]++
	}
	if len(seen) != 30 {
		t.Fatalf("race claimed %d unique of 30 (%d+%d)", len(seen), len(r1.evs), len(r2.evs))
	}
	for seq, n := range seen {
		if n != 1 {
			t.Fatalf("seq %d claimed %d times", seq, n)
		}
	}
	if _, err := s.RequeueClaims(ctx); err != nil {
		t.Fatal(err)
	}
	// Park the bulk rows as done so the retry section works in isolation.
	bulk, err := s.Claim(ctx, claimOpts("bulk"))
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range bulk {
		if err := s.Ack(ctx, ev.Seq); err != nil {
			t.Fatal(err)
		}
	}
	retryEv, err := s.ApplyObservation(ctx, obs(key(9), now))
	if err != nil {
		t.Fatal(err)
	}

	// Retry scheduling: fail once, invisible until next_due, then due again.
	ev := mustClaimOne(t, ctx, s)
	if ev.Seq != retryEv.Seq {
		t.Fatalf("claimed seq %d, want retry row %d", ev.Seq, retryEv.Seq)
	}
	if _, _, err := s.Fail(ctx, ev.Seq, store.RetryPolicy{MaxAttempts: 2, BaseDelay: 100 * time.Millisecond}, "flaky"); err != nil {
		t.Fatal(err)
	}
	if b, err := s.Claim(ctx, claimOpts("immediate")); err != nil || len(b) != 0 {
		t.Fatalf("immediate reclaim = %d,%v, want 0 (backoff not elapsed)", len(b), err)
	}
	waitFor(t, 5*time.Second, "retry due", func() bool {
		b, err := s.Claim(ctx, claimOpts("retry"))
		return err == nil && len(b) == 1 && b[0].Seq == ev.Seq
	})
	// Second failure exhausts MaxAttempts=2 -> dead, never claimable.
	st, att, err := s.Fail(ctx, ev.Seq, store.RetryPolicy{MaxAttempts: 2, BaseDelay: time.Millisecond}, "hard")
	if err != nil {
		t.Fatal(err)
	}
	if st != store.StateDead || att != 2 {
		t.Fatalf("fail terminal = %s/%d, want dead/2", st, att)
	}
	if _, err := s.RequeueClaims(ctx); err != nil {
		t.Fatal(err)
	}
	if b, err := s.Claim(ctx, claimOpts("dead")); err != nil || len(b) != 0 {
		t.Fatalf("dead reclaim = %d,%v, want none", len(b), err)
	}

	// Ledger: first mark wins, second is a duplicate.
	first, err := s.MarkApplied(ctx, "sub", "evt-x")
	if err != nil || !first {
		t.Fatalf("MarkApplied = %v,%v", first, err)
	}
	again, err := s.MarkApplied(ctx, "sub", "evt-x")
	if err != nil || again {
		t.Fatalf("MarkApplied again = %v,%v", again, err)
	}
}

func claimOpts(c string) store.ClaimOpts {
	return store.ClaimOpts{BatchSize: 30, Lease: time.Minute, Consumer: c}
}

func mustClaimOne(t *testing.T, ctx context.Context, s *Store) store.Event {
	t.Helper()
	b, err := s.Claim(ctx, claimOpts("one"))
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != 1 {
		t.Fatalf("claimed %d, want exactly 1 (test isolation)", len(b))
	}
	return b[0]
}

// Restart: a closed pool (kill) loses only un-acked claims; reopen +
// RequeueClaims redelivers them and the ledger keeps effects once-per-key.
func TestPostgresKillRestart(t *testing.T) {
	ctx := context.Background()
	s := openPG(t, ctx)
	now := time.Now().UTC().Truncate(time.Second)
	for k := 0; k < 5; k++ {
		if _, err := s.ApplyObservation(ctx, obs(key(k), now)); err != nil {
			t.Fatal(err)
		}
	}
	batch, err := s.Claim(ctx, store.ClaimOpts{BatchSize: 5, Lease: time.Minute, Consumer: "c-restart"})
	if err != nil {
		t.Fatal(err)
	}
	if len(batch) != 5 {
		t.Fatalf("claimed = %d, want 5", len(batch))
	}
	_ = s.Close() // kill: no acks, pool gone.

	s2, err := Open(ctx, dsn(t)) // reopen also re-applies schema: idempotent.
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s2.Close() })
	n, err := s2.RequeueClaims(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n != 5 {
		t.Fatalf("requeued = %d, want 5", n)
	}
	proj := &outbox.Projection{}
	cons := outbox.NewConsumer(s2, "c-restart", store.RetryPolicy{MaxAttempts: 3}, proj)
	redelivered, err := s2.Claim(ctx, store.ClaimOpts{BatchSize: 5, Lease: time.Minute, Consumer: "c-restart"})
	if err != nil {
		t.Fatal(err)
	}
	if len(redelivered) != 5 {
		t.Fatalf("redelivered = %d, want 5", len(redelivered))
	}
	if r, err := cons.Process(ctx, redelivered); err != nil || r.Applied != 5 {
		t.Fatalf("process = %+v,%v", r, err)
	}
	// Same batch again: pure duplicates, still terminal.
	if r, err := cons.Process(ctx, redelivered); err != nil || r.Duplicates != 5 || r.Applied != 0 {
		t.Fatalf("replay = %+v,%v", r, err)
	}
	if got := proj.Advances(); got != 5 {
		t.Fatalf("advances = %d, want 5", got)
	}
	st, err := s2.Stats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.Pending != 0 || st.Done != 5 {
		t.Fatalf("stats = %+v, want 0 pending / 5 done", st)
	}
}

// Retention horizons delete terminal rows only.
func TestPostgresPurge(t *testing.T) {
	ctx := context.Background()
	s := openPG(t, ctx)
	now := time.Now().UTC().Truncate(time.Second)
	for k := 0; k < 4; k++ {
		if _, err := s.ApplyObservation(ctx, obs(key(k), now)); err != nil {
			t.Fatal(err)
		}
	}
	batch, err := s.Claim(ctx, claimOpts("purge"))
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range batch[:3] {
		if err := s.Ack(ctx, ev.Seq); err != nil {
			t.Fatal(err)
		}
	}
	future := now.Add(time.Hour)
	done, dead, err := s.Purge(ctx, store.PurgeOpts{DoneBefore: future, DeadBefore: future})
	if err != nil {
		t.Fatal(err)
	}
	if done != 3 || dead != 0 {
		t.Fatalf("purge = %d/%d, want 3/0", done, dead)
	}
	// The surviving row is still leased to "purge": restart recovery
	// releases it, proving purge and recovery compose.
	if _, err := s.RequeueClaims(ctx); err != nil {
		t.Fatal(err)
	}
	st, err := s.Stats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.Pending != 1 || st.Done != 0 {
		t.Fatalf("stats = %+v, want 1 pending / 0 done", st)
	}
	// Claim order is global seq order: the one leftover row is the max seq.
	rest, err := s.Claim(ctx, claimOpts("leftover"))
	if err != nil || len(rest) != 1 {
		t.Fatalf("leftover = %d,%v", len(rest), err)
	}
	max := batch[0].Seq
	for _, ev := range batch {
		if ev.Seq > max {
			max = ev.Seq
		}
	}
	if rest[0].Seq != max {
		t.Fatalf("leftover seq = %d, want max %d", rest[0].Seq, max)
	}
}

// LISTEN/NOTIFY fires one wakeup per insert; polling stays the
// correctness path (notifications are best-effort).
func TestPostgresNotify(t *testing.T) {
	dsn(t) // may wait, so before the timeout starts
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	s := openPG(t, ctx)
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `LISTEN outbox`); err != nil {
		t.Fatal(err)
	}
	ev, err := s.ApplyObservation(ctx, obs(key(7), time.Now().UTC()))
	if err != nil {
		t.Fatal(err)
	}
	notif, err := conn.Conn().WaitForNotification(ctx)
	if err != nil {
		t.Fatalf("wait notify: %v", err)
	}
	if notif.Channel != "outbox" || notif.Payload != fmt.Sprint(ev.Seq) {
		t.Fatalf("notify = %s/%s, want outbox/%d", notif.Channel, notif.Payload, ev.Seq)
	}
}
