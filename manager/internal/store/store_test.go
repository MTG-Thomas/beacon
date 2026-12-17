package store

import (
	"context"
	"errors"
	"testing"

	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
)

func TestMemoryRoundTrip(t *testing.T) {
	ctx := context.Background()
	m := NewMemory()
	n := inventory.Node{Key: inventory.Key{Instance: "lab", Org: "org-1", NodeID: "node-001"}, Name: "sim-001"}
	if err := m.Upsert(ctx, n); err != nil {
		t.Fatal(err)
	}
	got, err := m.Get(ctx, n.Key)
	if err != nil || got.Name != "sim-001" {
		t.Fatalf("Get = %+v, %v", got, err)
	}
	if _, err := m.Get(ctx, inventory.Key{Instance: "lab", Org: "org-1", NodeID: "missing"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing Get = %v, want ErrNotFound", err)
	}
}

func TestMemoryListDeterministic(t *testing.T) {
	ctx := context.Background()
	m := NewMemory()
	// Insert out of order; List must still sort by ID.
	for _, id := range []string{"node-003", "node-001", "node-002"} {
		if err := m.Upsert(ctx, inventory.Node{Key: inventory.Key{Instance: "lab", Org: "org-1", NodeID: id}}); err != nil {
			t.Fatal(err)
		}
	}
	page, total, err := m.List(ctx, "org-1", 0, 10)
	if err != nil || total != 3 {
		t.Fatalf("List = %d, %v", total, err)
	}
	if page[0].Key.NodeID != "node-001" || page[2].Key.NodeID != "node-003" {
		t.Fatalf("unsorted page = %+v", page)
	}
	if err := m.Upsert(ctx, inventory.Node{}); err == nil {
		t.Fatal("expected validation error")
	}
}

func TestMemoryPingAndNodeCount(t *testing.T) {
	ctx := context.Background()
	m := NewMemory()
	if err := m.Ping(ctx); err != nil {
		t.Fatalf("Ping on empty fake = %v, want nil (always-ok)", err)
	}
	if n, err := m.NodeCount(ctx); err != nil || n != 0 {
		t.Fatalf("NodeCount empty = %d,%v, want 0,nil", n, err)
	}
	// Count tracks distinct keys: re-upserting one key does not inflate.
	for i := 0; i < 3; i++ {
		if err := m.Upsert(ctx, inventory.Node{Key: inventory.Key{Instance: "lab", Org: "o", NodeID: "n1"}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.Upsert(ctx, inventory.Node{Key: inventory.Key{Instance: "lab", Org: "o", NodeID: "n2"}}); err != nil {
		t.Fatal(err)
	}
	if n, err := m.NodeCount(ctx); err != nil || n != 2 {
		t.Fatalf("NodeCount = %d,%v, want 2,nil", n, err)
	}

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := m.Ping(canceled); err == nil {
		t.Fatal("Ping with canceled ctx succeeded, want error")
	}
	if _, err := m.NodeCount(canceled); err == nil {
		t.Fatal("NodeCount with canceled ctx succeeded, want error")
	}
	// Health ports are compile-time satisfied (also asserted in
	// memory.go); keep the test honest about the dynamic shape too.
	var _ Pinger = m
	var _ NodeCounter = m
}

func TestMemoryContextCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m := NewMemory()
	if err := m.Upsert(ctx, inventory.Node{Key: inventory.Key{Instance: "lab", Org: "o", NodeID: "n"}}); err == nil {
		t.Fatal("expected ctx error")
	}
}
