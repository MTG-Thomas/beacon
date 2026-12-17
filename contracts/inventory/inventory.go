// Package inventory implements the northbound poll-reconcile rule from
// the inventory API contract.
//
// Inventory pages carry page, size, total and data with zero-based pages
// and default sort by ID. The API documentation does not promise a
// transactionally consistent paginated snapshot, so: complete every page
// before advancing a checkpoint, and a partial poll must never delete
// devices or mark them offline. Repeated observations upsert the same
// stable records keyed by (instance, organization, node id).
package inventory

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
)

// Key is the stable inventory identity: instance, Beacon organization,
// Beacon node id. IP addresses alone are never stable device identity.
type Key struct {
	Instance string
	Org      string
	NodeID   string
}

// Node is a normalized source record. Empty Reachability or Health means
// the source did not report it; missing fields are preserved, never
// defaulted into a state change.
type Node struct {
	Key          Key
	IP           string
	Name         string
	Model        string
	Reachability string
	Health       string
}

// Page is one northbound inventory page.
type Page struct {
	Page  int
	Size  int
	Total int
	Data  []Node
}

// PagesComplete reports whether pages cover the whole snapshot: one
// agreed total, contiguous zero-based page numbers, and row counts that
// sum to the total. An empty inventory is a single empty page zero.
func PagesComplete(pages []Page) bool {
	if len(pages) == 0 {
		return false
	}
	total := pages[0].Total
	if total < 0 {
		return false
	}
	seen := make(map[int]bool, len(pages))
	sum := 0
	for _, p := range pages {
		if p.Total != total || p.Page < 0 || seen[p.Page] {
			return false
		}
		seen[p.Page] = true
		if total > 0 && p.Size <= 0 {
			return false
		}
		sum += len(p.Data)
	}
	for i := 0; i < len(pages); i++ {
		if !seen[i] {
			return false
		}
	}
	return sum == total
}

// Store is an in-memory inventory keyed by stable Key. It models the
// reconcile rule; durable storage arrives in a later slice.
type Store struct {
	nodes map[Key]Node
}

// NewStore returns an empty inventory.
func NewStore() *Store { return &Store{nodes: make(map[Key]Node)} }

// ApplyPoll merges every fetched page. When complete is false the merge
// is upsert-only: absent records are kept as-is, never deleted or marked
// offline. When complete is true, records absent from the poll are
// retired. It returns upserted and retired counts.
func (s *Store) ApplyPoll(pages []Page, complete bool) (upserted, retired int) {
	present := make(map[Key]bool)
	for _, p := range pages {
		for _, n := range p.Data {
			if !present[n.Key] {
				upserted++
			}
			present[n.Key] = true
			s.nodes[n.Key] = n
		}
	}
	if !complete {
		return upserted, 0
	}
	for k := range s.nodes {
		if !present[k] {
			delete(s.nodes, k)
			retired++
		}
	}
	return upserted, retired
}

// Get returns the record for k.
func (s *Store) Get(k Key) (Node, bool) {
	n, ok := s.nodes[k]
	return n, ok
}

// Len reports the record count.
func (s *Store) Len() int { return len(s.nodes) }

// Digest returns a stable hash of the full inventory for repeat-run
// equality checks: identical polls must produce identical digests.
func (s *Store) Digest() string {
	keys := make([]Key, 0, len(s.nodes))
	for k := range s.nodes {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].Instance != keys[j].Instance {
			return keys[i].Instance < keys[j].Instance
		}
		if keys[i].Org != keys[j].Org {
			return keys[i].Org < keys[j].Org
		}
		return keys[i].NodeID < keys[j].NodeID
	})
	ordered := make([]Node, 0, len(keys))
	for _, k := range keys {
		ordered = append(ordered, s.nodes[k])
	}
	b, _ := json.Marshal(ordered)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
