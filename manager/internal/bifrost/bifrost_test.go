package bifrost

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
	"github.com/MTG-Thomas/beacon/manager/internal/northbound"
)

var fixedTime = time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)

const testSecret = "synthetic-test-secret-32-bytes!!!"

func fullNode(id string) inventory.Node {
	return inventory.Node{
		Key:           inventory.Key{Instance: "source-instance", Org: "source-org", NodeID: id},
		Name:          id + "-name",
		IP:            "198.51.100.10",
		Model:         "CBS350-8P-SIM",
		Type:          "switch",
		Reachability:  "reachable",
		Health:        "ok",
		SchemaVersion: "v1",
		Source:        "synthetic-fixture",
		LastSeen:      fixedTime,
	}
}

func TestNormalizeMapsOrgInstanceAndPreservesFields(t *testing.T) {
	page := northbound.Page{
		Page: 2, Size: 1, Total: 7,
		Data: []inventory.Node{fullNode("node-001")},
	}
	got := Normalize("manager-instance-A", "bifrost-org-42", "beacon-org-7", page)
	if len(got) != 1 {
		t.Fatalf("Normalize returned %d observations, want 1: %+v", len(got), got)
	}
	o := got[0]
	wantKey := InventoryKey{InstanceID: "manager-instance-A", BeaconOrgID: "beacon-org-7", BeaconNodeID: "node-001"}
	if o.Key() != wantKey {
		t.Fatalf("key = %+v, want %+v (instance/beacon-org from mapping, not source record)", o.Key(), wantKey)
	}
	if o.BifrostOrgID != "bifrost-org-42" {
		t.Fatalf("BifrostOrgID = %q, want bifrost-org-42", o.BifrostOrgID)
	}
	if o.SourceType != SourceTypeBeaconNode {
		t.Fatalf("SourceType = %q, want %q", o.SourceType, SourceTypeBeaconNode)
	}
	if o.Type != "switch" || o.Name != "node-001-name" || o.IP != "198.51.100.10" ||
		o.Model != "CBS350-8P-SIM" || o.Reachability != "reachable" || o.Health != "ok" {
		t.Fatalf("preserved fields wrong: %+v", o)
	}
	if o.ObservedAt == nil || !o.ObservedAt.Equal(fixedTime) {
		t.Fatalf("ObservedAt = %v, want source last-seen %v", o.ObservedAt, fixedTime)
	}
	if o.SchemaVersion != SchemaVersion {
		t.Fatalf("SchemaVersion = %q, want %q", o.SchemaVersion, SchemaVersion)
	}
	if o.Provenance.Source != SourceBeaconNorthbound || o.Provenance.Page != 2 || o.Provenance.SourceSchemaVersion != "v1" {
		t.Fatalf("Provenance = %+v", o.Provenance)
	}
	if err := o.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

func TestNormalizeMissingFieldsStayMissing(t *testing.T) {
	minimal := inventory.Node{
		Key: inventory.Key{Instance: "source-instance", Org: "source-org", NodeID: "node-min"},
	}
	page := northbound.Page{Page: 0, Size: 1, Total: 1, Data: []inventory.Node{minimal}}
	got := Normalize("inst-1", "bifrost-org-1", "beacon-org-1", page)
	if len(got) != 1 {
		t.Fatalf("Normalize returned %d observations, want 1", len(got))
	}
	o := got[0]
	if o.Name != "" || o.IP != "" || o.Model != "" || o.Type != "" || o.Reachability != "" || o.Health != "" {
		t.Fatalf("missing fields were fabricated: %+v", o)
	}
	if o.ObservedAt != nil {
		t.Fatalf("ObservedAt = %v, want nil (missing stays missing)", o.ObservedAt)
	}
	if o.Provenance.SourceSchemaVersion != "" {
		t.Fatalf("SourceSchemaVersion = %q, want empty", o.Provenance.SourceSchemaVersion)
	}
	raw, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	for _, absent := range []string{`"name":`, `"ip":`, `"model":`, `"type":`, `"reachability":`, `"health":`, `"observedAt":`, `"sourceSchemaVersion":`} {
		if strings.Contains(string(raw), absent) {
			t.Fatalf("JSON %s contains %s; missing fields must be omitted", raw, absent)
		}
	}
	// Identity and provenance are always present.
	for _, present := range []string{`"instanceId":"inst-1"`, `"beaconOrgId":"beacon-org-1"`, `"beaconNodeId":"node-min"`, `"bifrostOrgId":"bifrost-org-1"`, `"sourceType":"beacon-node"`, `"schemaVersion":"` + SchemaVersion + `"`} {
		if !strings.Contains(string(raw), present) {
			t.Fatalf("JSON %s missing %s", raw, present)
		}
	}
}

func TestNormalizeSkipsEmptyNodeIDAndDuplicatesWithinPage(t *testing.T) {
	dup := fullNode("node-001")
	dup.Name = "dup-name"
	page := northbound.Page{
		Page: 0, Size: 3, Total: 3,
		Data: []inventory.Node{
			{Key: inventory.Key{Instance: "s", Org: "o"}}, // empty node id: skipped
			fullNode("node-001"),
			dup, // duplicate within page: first occurrence wins
		},
	}
	got := Normalize("inst-1", "bifrost-org-1", "beacon-org-1", page)
	if len(got) != 1 || got[0].Name != "node-001-name" {
		t.Fatalf("got %+v, want single first node-001", got)
	}
}

func TestNormalizeRejectsIncompleteMapping(t *testing.T) {
	page := northbound.Page{Page: 0, Size: 1, Total: 1, Data: []inventory.Node{fullNode("node-001")}}
	for name, ids := range map[string][3]string{
		"empty instance":      {"", "bifrost-org-1", "beacon-org-1"},
		"empty bifrost org":   {"inst-1", "", "beacon-org-1"},
		"empty beacon org":    {"inst-1", "bifrost-org-1", ""},
		"whitespace instance": {"  ", "bifrost-org-1", "beacon-org-1"},
	} {
		if got := Normalize(ids[0], ids[1], ids[2], page); len(got) != 0 {
			t.Errorf("%s: got %d observations, want 0 (fail closed)", name, len(got))
		}
	}
	// Empty page is a valid empty result, not an error.
	if got := Normalize("inst-1", "bifrost-org-1", "beacon-org-1", northbound.Page{Page: 0, Size: 50, Total: 0}); len(got) != 0 {
		t.Fatalf("empty page: got %d observations, want 0", len(got))
	}
}

func TestNormalizeAtOverridesObservedAt(t *testing.T) {
	page := northbound.Page{Page: 0, Size: 1, Total: 1, Data: []inventory.Node{fullNode("node-001")}}
	pollTime := fixedTime.Add(2 * time.Hour)
	got := NormalizeAt("inst-1", "bifrost-org-1", "beacon-org-1", pollTime, page)
	if len(got) != 1 || got[0].ObservedAt == nil || !got[0].ObservedAt.Equal(pollTime) {
		t.Fatalf("got %+v, want ObservedAt = poll time %v", got, pollTime)
	}
}
