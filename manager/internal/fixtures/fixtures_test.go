package fixtures

import (
	"reflect"
	"strings"
	"testing"
)

func TestNodesSynthetic(t *testing.T) {
	nodes := Nodes25()
	if len(nodes) != 25 {
		t.Fatalf("Nodes25 = %d, want 25", len(nodes))
	}
	seen := make(map[string]bool)
	for _, n := range nodes {
		if err := n.Validate(); err != nil {
			t.Fatalf("invalid node %+v: %v", n, err)
		}
		if n.Source != "synthetic-fixture" {
			t.Fatalf("node %+v missing synthetic provenance", n)
		}
		// Synthetic TEST-NET-2 only, never real addresses.
		if !strings.HasPrefix(n.IP, "198.51.100.") {
			t.Fatalf("non-synthetic IP %q", n.IP)
		}
		k := n.Key.String()
		if seen[k] {
			t.Fatalf("duplicate key %s", k)
		}
		seen[k] = true
	}
	again := Nodes("lab-sim", "org-sim", 25)
	for i := range nodes {
		if !reflect.DeepEqual(nodes[i], again[i]) {
			t.Fatalf("fixtures not deterministic at %d", i)
		}
	}
}
