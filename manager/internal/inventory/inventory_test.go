package inventory

import (
	"fmt"
	"reflect"
	"testing"
)

func TestUpsertAndGet(t *testing.T) {
	in := New()
	n := Node{Key: Key{Instance: "lab", Org: "org-1", NodeID: "node-001"}, Name: "sim-001", Type: "switch"}
	if err := in.Upsert(n); err != nil {
		t.Fatal(err)
	}
	got, ok := in.Get(n.Key)
	if !ok || got.Name != "sim-001" {
		t.Fatalf("Get = %+v, %v", got, ok)
	}
	if err := in.Upsert(Node{}); err == nil {
		t.Fatal("expected validation error for empty key")
	}
}

func TestReplayDeterministic(t *testing.T) {
	mk := func(id string) Node {
		return Node{Key: Key{Instance: "lab", Org: "org-1", NodeID: id}, Name: id}
	}
	a := []Node{mk("node-003"), mk("node-001"), mk("node-002")}
	b := []Node{mk("node-002"), mk("node-003"), mk("node-001")}
	ia, ib := New(), New()
	if err := ia.Replay(a); err != nil {
		t.Fatal(err)
	}
	if err := ib.Replay(b); err != nil {
		t.Fatal(err)
	}
	sa, sb := ia.Snapshot(), ib.Snapshot()
	if len(sa) != 3 || len(sb) != 3 {
		t.Fatalf("snapshots = %d, %d", len(sa), len(sb))
	}
	for i := range sa {
		if !reflect.DeepEqual(sa[i], sb[i]) {
			t.Fatalf("order differs at %d: %+v vs %+v", i, sa[i], sb[i])
		}
	}
	// Repeated replay of the same fixtures is idempotent.
	if err := ia.Replay(a); err != nil {
		t.Fatal(err)
	}
	if got := ia.Count(""); got != 3 {
		t.Fatalf("Count = %d, want 3", got)
	}
}

func TestListOrgScopingAndPaging(t *testing.T) {
	in := New()
	for i := 1; i <= 5; i++ {
		org := "org-1"
		if i > 3 {
			org = "org-2"
		}
		if err := in.Upsert(Node{
			Key: Key{Instance: "lab", Org: org, NodeID: fmt.Sprintf("node-%03d", i)},
		}); err != nil {
			t.Fatal(err)
		}
	}
	if got := in.Count("org-1"); got != 3 {
		t.Fatalf("Count(org-1) = %d, want 3", got)
	}
	page, total := in.List("org-1", 0, 2)
	if total != 3 || len(page) != 2 || page[0].Key.NodeID != "node-001" {
		t.Fatalf("page = %+v total = %d", page, total)
	}
	page, total = in.List("org-1", 2, 2)
	if total != 3 || len(page) != 1 || page[0].Key.NodeID != "node-003" {
		t.Fatalf("second page = %+v total = %d", page, total)
	}
	// Wrong org filters to empty without leaking other orgs.
	page, total = in.List("org-unknown", 0, 10)
	if total != 0 || len(page) != 0 {
		t.Fatalf("unknown org = %+v total = %d, want empty", page, total)
	}
	// Offset past the end returns empty with the true total.
	page, total = in.List("", 99, 10)
	if total != 5 || len(page) != 0 {
		t.Fatalf("past-end = %+v total = %d", page, total)
	}
}

func TestPartialPollMustNotDelete(t *testing.T) {
	in := New()
	if err := in.Replay([]Node{
		{Key: Key{Instance: "lab", Org: "org-1", NodeID: "node-001"}},
		{Key: Key{Instance: "lab", Org: "org-1", NodeID: "node-002"}},
	}); err != nil {
		t.Fatal(err)
	}
	// A partial page observes only node-001; inventory must keep node-002
	// until a full poll completes. List never deletes.
	page, total := in.List("org-1", 0, 1)
	if total != 2 || len(page) != 1 {
		t.Fatalf("partial page = %+v total = %d", page, total)
	}
	if _, ok := in.Get(Key{Instance: "lab", Org: "org-1", NodeID: "node-002"}); !ok {
		t.Fatal("partial poll deleted node-002")
	}
}
