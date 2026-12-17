package pgstore

import (
	"context"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
)

// Display columns from the slice-3/4 union round-trip through Apply and
// GetNode, and List serves deterministic org-scoped pages. Runs only with
// BEACON_PG_DSN (openPG skips otherwise).
func TestDisplayRoundTripAndList(t *testing.T) {
	ctx := context.Background()
	s := openPG(t, ctx)
	now := time.Now().UTC().Truncate(time.Second)
	mkobs := func(id, org, name string) inventory.Observation {
		o := obs(key(0), now)
		o.Key = inventory.Key{Instance: "labpg", Org: org, NodeID: id}
		o.Name = name
		o.IP = "198.51.100.9"
		o.Model = "CBS350-8P-SIM"
		o.Type = "switch"
		o.SchemaVersion = "v1"
		o.Source = "synthetic-fixture"
		return o
	}
	for _, o := range []inventory.Observation{
		mkobs("node-002", "org-1", "second"),
		mkobs("node-001", "org-1", "first"),
		mkobs("node-001", "org-2", "other"),
	} {
		if _, err := s.ApplyObservation(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.GetNode(ctx, inventory.Key{Instance: "labpg", Org: "org-1", NodeID: "node-001"})
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "first" || got.Model != "CBS350-8P-SIM" || got.Source != "synthetic-fixture" {
		t.Fatalf("GetNode lost display fields: %+v", got)
	}
	page, total, err := s.List(ctx, "org-1", 0, 10)
	if err != nil || total != 2 {
		t.Fatalf("List = %d, %v; want total 2", total, err)
	}
	if page[0].Key.NodeID != "node-001" || page[0].Name != "first" {
		t.Fatalf("page[0] = %+v, want node-001/first", page[0])
	}
	page, total, err = s.List(ctx, "", 1, 1)
	if err != nil || total != 3 || len(page) != 1 || page[0].Key.NodeID != "node-002" {
		t.Fatalf("page = %+v total = %d, %v", page, total, err)
	}
	if _, total, err := s.List(ctx, "org-nope", 0, 10); err != nil || total != 0 {
		t.Fatalf("unknown org total = %d, %v; want 0", total, err)
	}
}
