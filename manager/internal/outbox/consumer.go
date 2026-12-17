// Package outbox implements idempotent consumers and a bounded dispatcher
// over a store.Store. Delivery is at-least-once (kills, duplicates, and
// reorders all happen); visible effects are once-per-key via the ledger +
// version-guarded projection pattern.
package outbox

import (
	"context"
	"errors"
	"hash/fnv"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/store"
)

// Projection is a version-guarded read model: Apply advances a key only
// when the event carries a newer version. Re-applied or stale events are
// no-ops, which is what makes redelivery after a kill converge to
// once-per-key visible effects.
type Projection struct {
	mu       sync.Mutex
	versions map[string]int64
	states   map[string]store.NodeSnapshot
	advances int64
}

// Apply folds ev into the projection. It reports whether the key advanced.
func (p *Projection) Apply(ev store.Event) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.versions == nil {
		p.versions = map[string]int64{}
		p.states = map[string]store.NodeSnapshot{}
	}
	if ev.Payload.Version <= p.versions[ev.OrderingKey] {
		return false
	}
	p.versions[ev.OrderingKey] = ev.Payload.Version
	p.states[ev.OrderingKey] = ev.Payload
	p.advances++
	return true
}

// Get returns the projected snapshot for an ordering key.
func (p *Projection) Get(orderingKey string) (store.NodeSnapshot, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	s, ok := p.states[orderingKey]
	return s, ok
}

// Advances counts real (non-duplicate, non-stale) applications.
func (p *Projection) Advances() int64 { return atomic.LoadInt64(&p.advances) }

// Keys counts distinct projected keys.
func (p *Projection) Keys() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.states)
}

// Consumer applies batches with exactly-once visible effects:
// ledger skip -> version-guarded apply -> ledger mark -> ack. The duplicate
// path still acks, closing the crash-between-mark-and-ack window.
type Consumer struct {
	st     store.Store
	id     string
	policy store.RetryPolicy
	proj   *Projection
}

// NewConsumer wires a consumer-group member: members sharing id share the
// ledger (competing consumers); different ids are independent subscriptions.
func NewConsumer(st store.Store, id string, policy store.RetryPolicy, proj *Projection) *Consumer {
	policy.Validate()
	if proj == nil {
		proj = &Projection{}
	}
	return &Consumer{st: st, id: id, policy: policy, proj: proj}
}

// Result summarizes one Process call.
type Result struct {
	Applied    int // effects that advanced the projection
	Duplicates int // ledger hits (also re-acked)
	Stale      int // version-guarded no-ops (reordered redelivery)
	Failed     int // moved to retry or dead-letter this round
}

// Process applies batch in per-key seq order regardless of input order
// (re-sequence buffer: ordering scope is one ordering key).
func (c *Consumer) Process(ctx context.Context, batch []store.Event) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	ordered := append([]store.Event(nil), batch...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Seq < ordered[j].Seq })
	var r Result
	for _, ev := range ordered {
		if err := ctx.Err(); err != nil {
			return r, err
		}
		known, err := c.st.Applied(ctx, c.id, ev.EventID)
		if err != nil {
			return r, err
		}
		if known {
			// Duplicate delivery: ensure terminal state and count it.
			if err := c.st.Ack(ctx, ev.Seq); err != nil {
				return r, err
			}
			r.Duplicates++
			continue
		}
		if !c.proj.Apply(ev) {
			// Stale redelivery (older version already projected).
			if _, err := c.st.MarkApplied(ctx, c.id, ev.EventID); err != nil {
				return r, err
			}
			if err := c.st.Ack(ctx, ev.Seq); err != nil {
				return r, err
			}
			r.Stale++
			continue
		}
		if _, err := c.st.MarkApplied(ctx, c.id, ev.EventID); err != nil {
			return r, err
		}
		if err := c.st.Ack(ctx, ev.Seq); err != nil {
			return r, err
		}
		r.Applied++
	}
	return r, nil
}

// ProcessWithEffect is Process where the effect is caller-supplied instead
// of the version-guarded projection. A failing effect retries via Fail
// (dead-letter after the policy is exhausted); the ledger still guards the
// success path. Use it to test retry depth and poison messages.
func (c *Consumer) ProcessWithEffect(ctx context.Context, batch []store.Event, effect func(context.Context, store.Event) error) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	ordered := append([]store.Event(nil), batch...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Seq < ordered[j].Seq })
	var r Result
	for _, ev := range ordered {
		if err := ctx.Err(); err != nil {
			return r, err
		}
		known, err := c.st.Applied(ctx, c.id, ev.EventID)
		if err != nil {
			return r, err
		}
		if known {
			if err := c.st.Ack(ctx, ev.Seq); err != nil {
				return r, err
			}
			r.Duplicates++
			continue
		}
		if err := effect(ctx, ev); err != nil {
			if _, _, ferr := c.st.Fail(ctx, ev.Seq, c.policy, err.Error()); ferr != nil {
				return r, ferr
			}
			r.Failed++
			continue
		}
		if _, err := c.st.MarkApplied(ctx, c.id, ev.EventID); err != nil {
			return r, err
		}
		if err := c.st.Ack(ctx, ev.Seq); err != nil {
			return r, err
		}
		r.Applied++
	}
	return r, nil
}

// DispatcherConfig bounds dispatch: the explicit backpressure model.
// Ingest (ApplyObservation) never blocks; dispatch is bounded here.
type DispatcherConfig struct {
	ConsumerID        string
	BatchSize         int           // claim limit per round; >= 1
	MaxConcurrentKeys int           // in-flight key-group cap; >= 1
	PollInterval      time.Duration // idle poll cadence
	MaxPollInterval   time.Duration // idle backoff cap
	Lease             time.Duration // claim lease
}

// Dispatcher claims due events and applies them with per-key serial order
// and cross-key parallelism capped by MaxConcurrentKeys.
type Dispatcher struct {
	st     store.Store
	cons   *Consumer
	cfg    DispatcherConfig
	depth  atomic.Int64
	rounds atomic.Int64
}

// NewDispatcher validates bounds explicitly: zero bounds are rejected so
// backpressure is always a conscious setting.
func NewDispatcher(st store.Store, proj *Projection, policy store.RetryPolicy, cfg DispatcherConfig) (*Dispatcher, error) {
	if cfg.BatchSize < 1 {
		return nil, errors.New("outbox: BatchSize must be >= 1")
	}
	if cfg.MaxConcurrentKeys < 1 {
		return nil, errors.New("outbox: MaxConcurrentKeys must be >= 1")
	}
	if cfg.ConsumerID == "" {
		return nil, errors.New("outbox: ConsumerID is empty")
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 50 * time.Millisecond
	}
	if cfg.MaxPollInterval <= 0 {
		cfg.MaxPollInterval = 2 * time.Second
	}
	if cfg.Lease <= 0 {
		cfg.Lease = time.Minute
	}
	return &Dispatcher{st: st, cons: NewConsumer(st, cfg.ConsumerID, policy, proj), cfg: cfg}, nil
}

// Depth returns the last observed pending count (Stats.Pending).
func (d *Dispatcher) Depth() int64 { return d.depth.Load() }

// Rounds counts claim rounds executed.
func (d *Dispatcher) Rounds() int64 { return d.rounds.Load() }

// Run dispatches until ctx ends. At (re)start it requeues orphaned claims
// so killed work is redelivered; the ledger keeps effects once-per-key.
func (d *Dispatcher) Run(ctx context.Context) error {
	if _, err := d.st.RequeueClaims(ctx); err != nil {
		return err
	}
	idle := d.cfg.PollInterval
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		stats, err := d.st.Stats(ctx)
		if err != nil {
			return err
		}
		d.depth.Store(stats.Pending)
		batch, err := d.st.Claim(ctx, store.ClaimOpts{
			BatchSize: d.cfg.BatchSize,
			Lease:     d.cfg.Lease,
			Consumer:  d.cfg.ConsumerID,
		})
		if err != nil {
			return err
		}
		d.rounds.Add(1)
		if len(batch) == 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(idle):
			}
			idle *= 2
			if idle > d.cfg.MaxPollInterval {
				idle = d.cfg.MaxPollInterval
			}
			continue
		}
		idle = d.cfg.PollInterval
		if err := d.dispatchBatch(ctx, batch); err != nil {
			return err
		}
	}
}

// dispatchBatch groups by ordering key (each group already seq-ordered
// because Claim returns global seq order) and runs groups with at most
// MaxConcurrentKeys in flight.
func (d *Dispatcher) dispatchBatch(ctx context.Context, batch []store.Event) error {
	groups := map[string][]store.Event{}
	order := []string{}
	for _, ev := range batch {
		if _, ok := groups[ev.OrderingKey]; !ok {
			order = append(order, ev.OrderingKey)
		}
		groups[ev.OrderingKey] = append(groups[ev.OrderingKey], ev)
	}
	sem := make(chan struct{}, d.cfg.MaxConcurrentKeys)
	var wg sync.WaitGroup
	errCh := make(chan error, len(order))
	for _, key := range order {
		if err := ctx.Err(); err != nil {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(k string) {
			defer wg.Done()
			defer func() { <-sem }()
			if _, err := d.cons.Process(ctx, groups[k]); err != nil && !errors.Is(err, context.Canceled) {
				errCh <- err
			}
		}(key)
	}
	wg.Wait()
	select {
	case err := <-errCh:
		return err
	default:
		return nil
	}
}

// ShardOf assigns an ordering key to one of n workers (documents how future
// multi-consumer scale-out preserves per-key order: same key, same worker).
func ShardOf(orderingKey string, n int) int {
	h := fnv.New32a()
	_, _ = h.Write([]byte(orderingKey))
	return int(h.Sum32() % uint32(n))
}
