package inventory

import (
	"testing"
)

func node(instance, org, id string) Node {
	return Node{
		Key:          Key{Instance: instance, Org: org, NodeID: id},
		IP:           "192.0.2." + id,
		Name:         "synthetic-" + id,
		Model:        "synthetic-model",
		Reachability: "reachable",
		Health:       "ok",
	}
}

func TestCompletePollReconciles(t *testing.T) {
	s := NewStore()
	a, b := node("i", "o", "1"), node("i", "o", "2")
	before := s.Digest()

	pages := []Page{{Page: 0, Size: 2, Total: 2, Data: []Node{a, b}}}
	if !PagesComplete(pages) {
		t.Fatal("full pages not recognized as complete")
	}
	if up, retired := s.ApplyPoll(pages, true); up != 2 || retired != 0 || s.Len() != 2 {
		t.Fatalf("up=%d retired=%d len=%d", up, retired, s.Len())
	}
	after := s.Digest()
	if after == before {
		t.Fatal("digest did not change")
	}

	// Repeat runs converge: same input, same digest.
	again := NewStore()
	again.ApplyPoll(pages, true)
	if again.Digest() != after {
		t.Fatal("repeat poll diverged")
	}

	// A complete poll that drops b retires exactly b.
	drop := []Page{{Page: 0, Size: 1, Total: 1, Data: []Node{a}}}
	if !PagesComplete(drop) {
		t.Fatal("single full page not complete")
	}
	if up, retired := s.ApplyPoll(drop, true); up != 1 || retired != 1 || s.Len() != 1 {
		t.Fatalf("up=%d retired=%d len=%d", up, retired, s.Len())
	}
	if _, ok := s.Get(b.Key); ok {
		t.Fatal("retired node retained")
	}
	if got, ok := s.Get(a.Key); !ok || got.Name != "synthetic-1" {
		t.Fatalf("survivor lost: %+v %v", got, ok)
	}
}

func TestPartialPollMustNotDelete(t *testing.T) {
	s := NewStore()
	a, b := node("i", "o", "1"), node("i", "o", "2")
	s.ApplyPoll([]Page{{Page: 0, Size: 2, Total: 2, Data: []Node{a, b}}}, true)
	pinned := s.Digest()

	// Page 1 of 2 never arrived: the poll is partial even though page 0
	// alone looks self-consistent.
	partial := []Page{{Page: 0, Size: 1, Total: 2, Data: []Node{a}}}
	if PagesComplete(partial) {
		t.Fatal("partial poll judged complete")
	}
	if up, retired := s.ApplyPoll(partial, false); up != 1 || retired != 0 {
		t.Fatalf("partial apply: up=%d retired=%d", up, retired)
	}
	if s.Len() != 2 {
		t.Fatalf("partial poll deleted records: len=%d", s.Len())
	}
	if _, ok := s.Get(b.Key); !ok {
		t.Fatal("unseen node deleted by partial poll")
	}
	if s.Digest() != pinned {
		t.Fatal("partial poll mutated retained records")
	}

	// Completing the poll afterwards converges to the same digest as a
	// single complete poll would have.
	s.ApplyPoll([]Page{{Page: 0, Size: 1, Total: 2, Data: []Node{a}}, {Page: 1, Size: 1, Total: 2, Data: []Node{b}}}, true)
	if s.Digest() != pinned {
		t.Fatal("completed poll diverged")
	}
}

func TestPagingShape(t *testing.T) {
	// Zero-based pages: a two-page inventory starts at page 0.
	pages := []Page{
		{Page: 0, Size: 1, Total: 2, Data: []Node{node("i", "o", "1")}},
		{Page: 1, Size: 1, Total: 2, Data: []Node{node("i", "o", "2")}},
	}
	if !PagesComplete(pages) {
		t.Fatal("paged inventory not complete")
	}
	// Empty inventory is one empty page zero, not zero pages.
	if !PagesComplete([]Page{{Page: 0, Size: 0, Total: 0}}) {
		t.Fatal("empty inventory not complete")
	}
	for _, bad := range [][]Page{
		nil,
		{},
		{{Page: 1, Size: 1, Total: 1, Data: []Node{node("i", "o", "1")}}}, // must start at 0
		{
			{Page: 0, Size: 1, Total: 2, Data: []Node{node("i", "o", "1")}},
			{Page: 2, Size: 1, Total: 2, Data: []Node{node("i", "o", "2")}}, // gap
		},
		{
			{Page: 0, Size: 1, Total: 2, Data: []Node{node("i", "o", "1")}},
			{Page: 1, Size: 1, Total: 3, Data: []Node{node("i", "o", "2")}}, // total drift
		},
		{
			{Page: 0, Size: 1, Total: 2, Data: []Node{node("i", "o", "1")}}, // short
		},
	} {
		if PagesComplete(bad) {
			t.Fatalf("bad paging judged complete: %+v", bad)
		}
	}
}

func TestMissingFieldsPreserved(t *testing.T) {
	s := NewStore()
	sparse := Node{Key: Key{Instance: "i", Org: "o", NodeID: "9"}, IP: "192.0.2.9"}
	s.ApplyPoll([]Page{{Page: 0, Size: 1, Total: 1, Data: []Node{sparse}}}, true)
	got, ok := s.Get(sparse.Key)
	if !ok {
		t.Fatal("sparse node lost")
	}
	if got.Name != "" || got.Reachability != "" || got.Health != "" {
		t.Fatalf("missing fields defaulted: %+v", got)
	}
}
