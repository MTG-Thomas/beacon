package inventory

import (
	"sort"
	"sync"
)

// Inventory is a concurrency-safe, deterministic in-memory node registry.
// It performs no I/O and never dials devices: callers upsert observations
// replayed from fixtures or the probe control plane. It backs the unit-test
// fake (store.MemoryStore) and the deterministic replay proofs; the durable
// path (store.Store) persists the same Node shape in Postgres or the WAL.
//
// A partial poll must never delete or mark nodes offline. Inventory has no
// implicit delete: removals happen only through an explicit full
// reconciliation after every page has been completed.
type Inventory struct {
	mu    sync.RWMutex
	nodes map[Key]Node
}

// New returns an empty inventory.
func New() *Inventory {
	return &Inventory{nodes: make(map[Key]Node)}
}

// Upsert inserts or replaces the node with the same stable key.
// Repeated observations of the same key upsert the same record.
func (in *Inventory) Upsert(n Node) error {
	if err := n.Validate(); err != nil {
		return err
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	in.nodes[n.Key] = n
	return nil
}

// Replay upserts a batch in sorted key order so repeat runs produce
// identical inventory regardless of input order.
func (in *Inventory) Replay(nodes []Node) error {
	cp := append([]Node(nil), nodes...)
	sort.Slice(cp, func(i, j int) bool {
		ki, kj := cp[i].Key, cp[j].Key
		if ki.Instance != kj.Instance {
			return ki.Instance < kj.Instance
		}
		if ki.Org != kj.Org {
			return ki.Org < kj.Org
		}
		return ki.NodeID < kj.NodeID
	})
	for _, n := range cp {
		if err := in.Upsert(n); err != nil {
			return err
		}
	}
	return nil
}

// Get returns the node for k.
func (in *Inventory) Get(k Key) (Node, bool) {
	in.mu.RLock()
	defer in.mu.RUnlock()
	n, ok := in.nodes[k]
	return n, ok
}

// Count returns the number of nodes, optionally scoped to one org.
// Empty org counts every organization.
func (in *Inventory) Count(org string) int {
	in.mu.RLock()
	defer in.mu.RUnlock()
	if org == "" {
		return len(in.nodes)
	}
	n := 0
	for k := range in.nodes {
		if k.Org == org {
			n++
		}
	}
	return n
}

// Snapshot returns all nodes sorted by (instance, org, id). The order is
// stable across repeat runs and matches the northbound default sort.
func (in *Inventory) Snapshot() []Node {
	in.mu.RLock()
	defer in.mu.RUnlock()
	out := make([]Node, 0, len(in.nodes))
	for _, n := range in.nodes {
		out = append(out, n)
	}
	sortNodes(out)
	return out
}

// List returns the org-scoped, ID-sorted page [offset, offset+limit).
// Empty org lists every organization. offset is zero-based; limit <= 0
// selects the remaining rows. The total is the scoped inventory size
// before paging.
func (in *Inventory) List(org string, offset, limit int) (page []Node, total int) {
	all := in.Snapshot()
	if org != "" {
		filtered := all[:0:0]
		for _, n := range all {
			if n.Key.Org == org {
				filtered = append(filtered, n)
			}
		}
		all = filtered
	}
	total = len(all)
	if offset < 0 {
		offset = 0
	}
	if offset >= total {
		return nil, total
	}
	if limit <= 0 {
		limit = total - offset
	}
	end := offset + limit
	if end > total {
		end = total
	}
	return append([]Node(nil), all[offset:end]...), total
}

func sortNodes(nodes []Node) {
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].Key.Instance != nodes[j].Key.Instance {
			return nodes[i].Key.Instance < nodes[j].Key.Instance
		}
		if nodes[i].Key.Org != nodes[j].Key.Org {
			return nodes[i].Key.Org < nodes[j].Key.Org
		}
		return nodes[i].Key.NodeID < nodes[j].Key.NodeID
	})
}
