package enroll

import (
	"context"
	"sort"
	"sync"
	"time"
)

// MemoryStore is the in-memory Store for tests and the synthetic-first
// slice. DeleteNetwork revokes bound keys atomically so deleting a network
// stops new enrollments.
type MemoryStore struct {
	mu        sync.Mutex
	networks  map[string]Network
	keys      map[string]KeyRecord
	byNetwork map[string]string
}

// NewMemoryStore returns an empty store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		networks:  map[string]Network{},
		keys:      map[string]KeyRecord{},
		byNetwork: map[string]string{},
	}
}

// Compile-time check that the fake satisfies the narrow port.
var _ Store = (*MemoryStore)(nil)

func (m *MemoryStore) GetNetwork(_ context.Context, networkID string) (Network, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n, ok := m.networks[networkID]
	if !ok {
		return Network{}, ErrNotFound
	}
	return n, nil
}

func (m *MemoryStore) UpsertNetwork(_ context.Context, n Network) error {
	if err := ValidateNetwork(n); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.networks[n.ID] = n
	return nil
}

func (m *MemoryStore) DeleteNetwork(_ context.Context, networkID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.networks[networkID]; !ok {
		return ErrNotFound
	}
	delete(m.networks, networkID)
	if kid, ok := m.byNetwork[networkID]; ok {
		delete(m.keys, kid)
		delete(m.byNetwork, networkID)
	}
	return nil
}

func (m *MemoryStore) GetKey(_ context.Context, keyID string) (KeyRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.keys[keyID]
	if !ok {
		return KeyRecord{}, ErrNotFound
	}
	return k, nil
}

func (m *MemoryStore) GetKeyByNetwork(_ context.Context, networkID string) (KeyRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	kid, ok := m.byNetwork[networkID]
	if !ok {
		return KeyRecord{}, ErrNotFound
	}
	k, ok := m.keys[kid]
	if !ok {
		return KeyRecord{}, ErrNotFound
	}
	return k, nil
}

func (m *MemoryStore) PutKey(_ context.Context, k KeyRecord) error {
	if k.KeyID == "" || k.NetworkID == "" {
		return ErrInvalidNetwork
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.networks[k.NetworkID]; !ok {
		return ErrNotFound
	}
	if _, dup := m.keys[k.KeyID]; dup {
		return ErrInvalidNetwork
	}
	if _, dup := m.byNetwork[k.NetworkID]; dup {
		return ErrInvalidNetwork
	}
	m.keys[k.KeyID] = k
	m.byNetwork[k.NetworkID] = k.KeyID
	return nil
}

func (m *MemoryStore) DeleteKeysForNetwork(_ context.Context, networkID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if kid, ok := m.byNetwork[networkID]; ok {
		delete(m.keys, kid)
		delete(m.byNetwork, networkID)
	}
	return nil
}

// ListNetworks returns copies of every network sorted by ID. An empty org
// lists all organizations; a non-empty org filters to that org only, so a
// wrong org yields an empty list. Safe for concurrent use.
func (m *MemoryStore) ListNetworks(_ context.Context, org string) ([]Network, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Network, 0, len(m.networks))
	for _, n := range m.networks {
		if org != "" && n.OrgID != org {
			continue
		}
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// TouchKey records the last successful use of keyID. Unknown keys report
// ErrNotFound; callers treat the touch as best-effort bookkeeping.
func (m *MemoryStore) TouchKey(_ context.Context, keyID string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.keys[keyID]
	if !ok {
		return ErrNotFound
	}
	k.LastUsedAt = at.UTC()
	m.keys[keyID] = k
	return nil
}
