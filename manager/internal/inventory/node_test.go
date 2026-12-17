package inventory

import (
	"testing"
	"time"
)

func TestKeyValidate(t *testing.T) {
	good := Key{Instance: "lab", Org: "org-1", NodeID: "node-1"}
	if err := good.Validate(); err != nil {
		t.Fatalf("Validate(good) = %v", err)
	}
	if good.Canonical() == "" {
		t.Fatal("Canonical() is empty")
	}
	bad := []Key{
		{},
		{Instance: "lab", Org: "org-1"},
		{Instance: string(make([]byte, MaxKeyPartLen+1)), Org: "o", NodeID: "n"},
		{Instance: "a\x1fb", Org: "o", NodeID: "n"},
	}
	for i, k := range bad {
		if err := k.Validate(); err == nil {
			t.Fatalf("Validate(bad[%d]) = nil, want error", i)
		}
	}
}

func TestObservationValidateAndApply(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	obs := Observation{
		Key:          Key{Instance: "lab", Org: "org-1", NodeID: "node-1"},
		Reachability: "reachable",
		Health:       "ok",
		Labels:       map[string]string{"role": "switch"},
		LastSeen:     now,
	}
	if err := obs.Validate(); err != nil {
		t.Fatalf("Validate = %v", err)
	}
	var n Node
	n = n.Apply(obs)
	n = n.Apply(obs)
	if n.Version != 2 {
		t.Fatalf("Version = %d, want 2 (one bump per observation)", n.Version)
	}
	if n.Reachability != "reachable" || n.Health != "ok" {
		t.Fatalf("Apply lost fields: %+v", n)
	}
	// Mutating the source map must not mutate the node.
	obs.Labels["role"] = "router"
	if n.Labels["role"] != "switch" {
		t.Fatalf("Labels aliased source map: %v", n.Labels)
	}
}
