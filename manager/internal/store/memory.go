package store

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
)

// MemoryStore is the in-memory Lister fake for CI and unit tests. It keeps
// the same typed-node semantics as the durable path without any I/O:
// inventory.Inventory owns the locking; this wrapper only enforces context
// cancellation. The durable write path (memstore/pgstore) persists the same
// Node shape; this fake exists so read-model tests never need a database.
// It also implements the callhome applier port (ApplyObservation) so the
// accept side feeds inventory in memory without a database.
type MemoryStore struct {
	inv *inventory.Inventory

	mu      sync.Mutex
	nextSeq uint64
}

// NewMemory returns an empty fake.
func NewMemory() *MemoryStore {
	return &MemoryStore{inv: inventory.New()}
}

// Compile-time checks that the fake satisfies the read and health ports.
var (
	_ Lister      = (*MemoryStore)(nil)
	_ Pinger      = (*MemoryStore)(nil)
	_ NodeCounter = (*MemoryStore)(nil)
)

// Ping implements Pinger: the in-memory fake is always-ok unless the
// caller's context is already done. Side-effect free.
func (m *MemoryStore) Ping(ctx context.Context) error {
	return ctx.Err()
}

// NodeCount implements NodeCounter: the unscoped count is the inventory
// map length, so it is O(1) and never materializes a page. Side-effect
// free.
func (m *MemoryStore) NodeCount(ctx context.Context) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	return int64(m.inv.Count("")), nil
}

func (m *MemoryStore) Upsert(ctx context.Context, n inventory.Node) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return m.inv.Upsert(n)
}

func (m *MemoryStore) Get(ctx context.Context, k inventory.Key) (inventory.Node, error) {
	if err := ctx.Err(); err != nil {
		return inventory.Node{}, err
	}
	n, ok := m.inv.Get(k)
	if !ok {
		return inventory.Node{}, ErrNotFound
	}
	return n, nil
}

func (m *MemoryStore) List(ctx context.Context, org string, offset, limit int) ([]inventory.Node, int, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	page, total := m.inv.List(org, offset, limit)
	return page, total, nil
}

func (m *MemoryStore) Count(ctx context.Context, org string) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	return m.inv.Count(org), nil
}

// Snapshot exposes the deterministic sorted contents for replay-equality
// assertions in tests.
func (m *MemoryStore) Snapshot() []inventory.Node {
	return m.inv.Snapshot()
}

// ApplyObservation upserts the node and synthesizes the one outbox event
// the durable path would append. It never dials a device. The fake keeps
// no outbox queue; the event is returned for digest equality only.
func (m *MemoryStore) ApplyObservation(ctx context.Context, obs inventory.Observation) (Event, error) {
	if err := ctx.Err(); err != nil {
		return Event{}, err
	}
	if err := obs.Validate(); err != nil {
		return Event{}, err
	}
	n, _ := m.inv.Get(obs.Key)
	n = n.Apply(obs)
	if err := m.inv.Upsert(n); err != nil {
		return Event{}, err
	}
	m.mu.Lock()
	seq := m.nextSeq
	m.nextSeq++
	m.mu.Unlock()
	now := obs.LastSeen
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return Event{
		Seq:         seq,
		EventID:     fmt.Sprintf("evt-%010d", seq),
		OrderingKey: obs.Key.Canonical(),
		Kind:        "node.upserted",
		Payload:     SnapshotOf(n),
		State:       StatePending,
		NextDue:     now,
		CreatedAt:   now,
	}, nil
}
