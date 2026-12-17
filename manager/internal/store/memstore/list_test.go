package memstore

import (
	"context"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
)

// List serves deterministic (instance, org, node-id) pages over committed
// nodes, including display fields folded by Apply. Outbox/claim state is
// irrelevant to the read path.
func TestListServesDisplayFields(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	h, err := Open(Config{Dir: dir, Clock: func() time.Time { return time.Now().UTC() }})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	now := time.Now().UTC().Truncate(time.Second)
	obs := func(id, org, name string) inventory.Observation {
		return inventory.Observation{
			Key:          inventory.Key{Instance: "lab", Org: org, NodeID: id},
			Name:         name,
			IP:           "198.51.100.7",
			Model:        "CBS350-8P-SIM",
			Type:         "switch",
			Reachability: "reachable",
			Health:       "ok",
			LastSeen:     now,
		}
	}
	for _, o := range []inventory.Observation{
		obs("node-002", "org-1", "second"),
		obs("node-001", "org-1", "first"),
		obs("node-001", "org-2", "other"),
	} {
		if _, err := h.ApplyObservation(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	page, total, err := h.List(ctx, "org-1", 0, 10)
	if err != nil || total != 2 {
		t.Fatalf("List = %d, %v; want total 2", total, err)
	}
	if page[0].Key.NodeID != "node-001" || page[0].Name != "first" || page[0].Model != "CBS350-8P-SIM" {
		t.Fatalf("page[0] = %+v, want node-001/first with display fields", page[0])
	}
	page, total, err = h.List(ctx, "", 1, 1)
	if err != nil || total != 3 || len(page) != 1 || page[0].Key.NodeID != "node-002" || page[0].Key.Org != "org-1" {
		t.Fatalf("page = %+v total = %d, %v", page, total, err)
	}
	page, total, err = h.List(ctx, "org-nope", 0, 10)
	if err != nil || total != 0 || len(page) != 0 {
		t.Fatalf("unknown org = %+v total = %d, want empty", page, total)
	}
}
