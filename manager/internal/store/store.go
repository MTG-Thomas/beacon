// Package store defines the durable inventory-slice contract for Swarm
// Slice 4: one atomic unit (node upsert + exactly one outbox row), claim/ack
// with retry, idempotent-consumer ledger, retention purge, and explicit
// restart recovery. Implementations: memstore (WAL-file fake for unit and
// fault-injection tests) and pgstore (Postgres 17, gated integration test).
package store

import (
	"context"
	"errors"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
)

// Event states. Claimed is a transient lease, not a persisted state: rows
// stay pending while claimed and revert to claimable when the lease expires
// or when RequeueClaims runs at (re)start.
const (
	StatePending = "pending"
	StateDone    = "done"
	StateDead    = "dead" // exhausted RetryPolicy, kept for forensics until purged
)

// Sentinel errors.
var (
	ErrNotFound     = errors.New("store: not found")
	ErrBackpressure = errors.New("store: dispatch saturated")
)

// RetryPolicy bounds redelivery. Delays are deterministic exponential
// backoff so fault-injection tests need no sleeps: Delay is pure.
type RetryPolicy struct {
	MaxAttempts int           // total tries before dead-letter; >=1
	BaseDelay   time.Duration // delay after attempt 1
	MaxDelay    time.Duration // cap per-attempt delay
}

// Delay returns the wait before attempt n (1-based). Attempt 1 is immediate.
func (p RetryPolicy) Delay(attempt int) time.Duration {
	if attempt <= 1 || p.BaseDelay <= 0 {
		return 0
	}
	d := p.BaseDelay
	for i := 2; i < attempt; i++ {
		d *= 2
		if d >= p.MaxDelay && p.MaxDelay > 0 {
			return p.MaxDelay
		}
	}
	if p.MaxDelay > 0 && d > p.MaxDelay {
		return p.MaxDelay
	}
	return d
}

// Validate normalizes zero values to sane defaults.
func (p *RetryPolicy) Validate() {
	if p.MaxAttempts < 1 {
		p.MaxAttempts = 5
	}
	if p.BaseDelay <= 0 {
		p.BaseDelay = time.Second
	}
	if p.MaxDelay <= 0 {
		p.MaxDelay = 5 * time.Minute
	}
}

// Event is one durable outbox row.
type Event struct {
	Seq         uint64 // global order, assigned by the store
	EventID     string // idempotency key, unique
	OrderingKey string // inventory.Key.Canonical(): per-key FIFO scope
	Kind        string // e.g. "node.upserted"
	Payload     NodeSnapshot
	State       string
	Attempts    int
	LastError   string
	NextDue     time.Time
	CreatedAt   time.Time
}

// NodeSnapshot is the JSON payload of a node.upserted event.
type NodeSnapshot struct {
	Instance     string            `json:"instance"`
	Org          string            `json:"org"`
	NodeID       string            `json:"node_id"`
	Reachability string            `json:"reachability"`
	Health       string            `json:"health"`
	Labels       map[string]string `json:"labels,omitempty"`
	LastSeen     time.Time         `json:"last_seen"`
	Version      int64             `json:"version"`
}

// SnapshotOf renders the post-apply node as an event payload.
func SnapshotOf(n inventory.Node) NodeSnapshot {
	return NodeSnapshot{
		Instance:     n.Key.Instance,
		Org:          n.Key.Org,
		NodeID:       n.Key.NodeID,
		Reachability: n.Reachability,
		Health:       n.Health,
		Labels:       n.Labels,
		LastSeen:     n.LastSeen,
		Version:      n.Version,
	}
}

// ClaimOpts bounds one dispatch round: the backpressure surface.
type ClaimOpts struct {
	BatchSize int           // max rows per Claim; >0
	Lease     time.Duration // claim lease; un-acked rows become claimable after it
	Consumer  string        // owner tag recorded on the claim
}

// PurgeOpts bounds retention: only terminal rows older than the matching
// horizon are removed. Pending rows are never purged.
type PurgeOpts struct {
	DoneBefore time.Time // delete done rows created before this
	DeadBefore time.Time // delete dead rows created before this
}

// Stats exposes queue depth for backpressure signals and dashboards.
type Stats struct {
	Pending int64
	Done    int64
	Dead    int64
	Nodes   int64
}

// Store is the durable inventory-slice contract.
type Store interface {
	// ApplyObservation upserts the node and appends exactly one outbox
	// event atomically. It never dials a device.
	ApplyObservation(ctx context.Context, obs inventory.Observation) (Event, error)

	// Claim returns up to BatchSize due pending rows in seq order and
	// marks them claimed by Consumer. Rows are claimable when pending,
	// due (NextDue reached), and unclaimed or lease-expired.
	Claim(ctx context.Context, opts ClaimOpts) ([]Event, error)

	// Ack marks a claimed event done.
	Ack(ctx context.Context, seq uint64) error

	// Fail records an attempt. Attempts beyond the policy move the event
	// to dead with LastError kept; otherwise NextDue advances by the
	// policy delay. Returns the new state and attempts.
	Fail(ctx context.Context, seq uint64, policy RetryPolicy, errMsg string) (state string, attempts int, err error)

	// MarkApplied records (consumer, eventID) in the idempotency ledger.
	// It reports false when the entry already existed (duplicate delivery).
	MarkApplied(ctx context.Context, consumer, eventID string) (first bool, err error)

	// Applied reports whether (consumer, eventID) is in the ledger.
	Applied(ctx context.Context, consumer, eventID string) (bool, error)

	// RequeueClaims releases claimed-but-unacked rows back to claimable.
	// Runs at (re)start: any in-flight work from a dead owner is
	// redelivered at-least-once; the ledger keeps effects once-per-key.
	RequeueClaims(ctx context.Context) (int64, error)

	// Purge deletes terminal rows per PurgeOpts and reports counts.
	Purge(ctx context.Context, opts PurgeOpts) (done, dead int64, err error)

	// Stats returns queue depth counters.
	Stats(ctx context.Context) (Stats, error)

	// GetNode reads one node row (read-model probe for tests/UI).
	GetNode(ctx context.Context, key inventory.Key) (inventory.Node, error)

	// Close releases resources. A killed handle (no Close) must still
	// recover: committed Apply/Ack rows survive; claims do not.
	Close() error
}

// Lister serves deterministic org-scoped node pages for the read-only
// northbound. Implementations sort by (instance, org, node-id); empty org
// lists every organization. offset is zero-based; limit <= 0 selects the
// remaining rows. The total is the scoped inventory size before paging.
// A partial page never deletes: absence from a page is not absence.
type Lister interface {
	List(ctx context.Context, org string, offset, limit int) ([]inventory.Node, int, error)
}

// Pinger is the narrow health port behind GET /healthz: one bounded
// liveness probe of the backing store. It must be side-effect free (no
// writes, no device contact) and respect ctx cancellation. The Postgres
// implementation is a pool Ping; the in-memory implementations are
// always-ok while open.
type Pinger interface {
	Ping(ctx context.Context) error
}

// OutboxStats is the optional narrow port behind the metrics outbox
// gauge: implementations report durable queue depth via Stats.
// pgstore.Store and memstore.Handle satisfy it; the in-memory demo fake
// keeps no outbox and deliberately does not, so the gauge is omitted
// there. Side-effect free and ctx-respecting, like NodeCounter.
type OutboxStats interface {
	Stats(ctx context.Context) (Stats, error)
}

// NodeCounter is the optional cheap node-count port behind /healthz.
// Unlike List (which materializes a sorted page), NodeCount reports the
// total inventory size with an O(1) or index-only operation, so a health
// probe never triggers a full table scan. Implementations are
// side-effect free and respect ctx cancellation.
type NodeCounter interface {
	NodeCount(ctx context.Context) (int64, error)
}
