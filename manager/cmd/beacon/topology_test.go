package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/northbound"
	"github.com/MTG-Thomas/beacon/manager/internal/store"
	"github.com/MTG-Thomas/beacon/manager/internal/topology"
)

// TestSharedTopologyStoreServedByMux proves the cmd/beacon wiring shape:
// one topology store is shared between the discovery sink and the
// northbound handler, so links ingested into it are served by
// GET /api/v2/topology through the real mux.
func TestSharedTopologyStoreServedByMux(t *testing.T) {
	keys, tok := testKeys(t)
	topoStore := topology.NewStore()
	mux := buildMux(muxDeps{
		store: store.NewMemory(), topo: topoStore,
		keys: keys, log: northbound.NewMemoryLog(),
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	seen := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	obs := []topology.Observation{
		{Instance: "lab", Org: "org1", LocalNode: "n1", LocalIface: "eth0", RemoteID: "n2", RemoteIface: "eth0", Protocol: topology.ProtocolLLDP, LastSeen: seen},
		{Instance: "lab", Org: "org1", LocalNode: "n2", LocalIface: "eth1", RemoteID: "n3", RemoteIface: "eth0", Protocol: topology.ProtocolCDP, LastSeen: seen},
	}

	get := func(org string) (int, topology.Topology) {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v2/topology", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		if org != "" {
			req.Header.Set("X-Ctx-Org-Id", org)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var body topology.Topology
		if resp.StatusCode == http.StatusOK {
			if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
		}
		return resp.StatusCode, body
	}

	if code, topo := get("org1"); code != http.StatusOK || len(topo.Links) != 0 {
		t.Fatalf("pre-ingest = %d %+v, want 200 empty", code, topo)
	}
	if err := topoStore.Ingest(obs); err != nil {
		t.Fatal(err)
	}
	code, topo := get("org1")
	if code != http.StatusOK || len(topo.Links) != 2 || len(topo.Nodes) != 3 {
		t.Fatalf("post-ingest = %d %+v, want 200 with 3 nodes/2 links", code, topo)
	}
	for _, l := range topo.Links {
		if l.Dangling {
			t.Fatalf("link should not dangle: %+v", l)
		}
	}
	if code, topo := get("org-other"); code != http.StatusOK || len(topo.Links) != 0 || len(topo.Nodes) != 0 {
		t.Fatalf("wrong-org = %d %+v, want 200 empty", code, topo)
	}
}
