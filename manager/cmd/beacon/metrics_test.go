package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
	"github.com/MTG-Thomas/beacon/manager/internal/metrics"
	"github.com/MTG-Thomas/beacon/manager/internal/northbound"
	"github.com/MTG-Thomas/beacon/manager/internal/store"
	"github.com/MTG-Thomas/beacon/manager/internal/topology"
)

// TestMetricsViaMux proves buildMux mounts the unauthenticated
// /metrics surface beside /healthz on the standard mux: the registry
// passed in muxDeps is the one rendered (discovery poll increments
// wired through the observer adapter show up), live gauges come from
// the callhome/relay ports, the in-memory fake (no outbox Stats port)
// omits beacon_outbox_pending, and non-GET is 405.
func TestMetricsViaMux(t *testing.T) {
	mem := store.NewMemory()
	ctx := context.Background()
	for _, id := range []string{"node-001", "node-002"} {
		n := inventory.Node{
			Key:  inventory.Key{Instance: "lab", Org: "org-1", NodeID: id},
			Name: id,
		}
		if err := mem.Upsert(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	reg := metrics.NewRegistry()
	reg.ObserveDiscoveryPoll("snmp", "success")
	reg.ObserveReportRun("ok")

	mux := buildMux(muxDeps{
		store: mem, topo: topology.NewStore(),
		keys: map[string][]byte{}, log: northbound.NewMemoryLog(),
		callhomeConns: func() int { return 4 },
		metricsReg:    reg,
		relaySessions: func() int { return 1 },
	})

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /metrics via mux = %d, want 200:\n%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{
		"beacon_up 1\n",
		"beacon_nodes 2\n",
		"beacon_callhome_connections 4\n",
		"beacon_relay_sessions_active 1\n",
		`beacon_discovery_polls_total{kind="snmp",outcome="ok"} 1`,
		`beacon_report_runs_total{outcome="ok"} 1`,
		`beacon_report_runs_total{outcome="skipped"} 0`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("mux /metrics missing %q:\n%s", want, body)
		}
	}
	// The in-memory demo fake keeps no outbox, so the gauge is omitted
	// rather than faked as zero (pgstore/memstore Stats wire it).
	if strings.Contains(body, "beacon_outbox_pending") {
		t.Errorf("beacon_outbox_pending rendered for a store without Stats:\n%s", body)
	}
	// No device ids, org names, or node names can ride the exposition.
	for _, banned := range []string{"node-001", "org-1", "lab-admin"} {
		if strings.Contains(body, banned) {
			t.Errorf("mux /metrics leaked %q:\n%s", banned, body)
		}
	}

	req = httptest.NewRequest(http.MethodPost, "/metrics", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /metrics via mux = %d, want 405", rec.Code)
	}
	if allow := rec.Header().Get("Allow"); allow != http.MethodGet {
		t.Fatalf("POST /metrics Allow = %q, want GET", allow)
	}
}
