package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/store"
	"github.com/MTG-Thomas/beacon/manager/internal/topology"
)

func TestDiscoverRequiresConfigPath(t *testing.T) {
	mem := store.NewMemory()
	var out bytes.Buffer
	if _, err := startDiscoverManager(context.Background(), mem, topology.NewStore(), nil, "", 0, &out); err == nil ||
		!strings.Contains(err.Error(), "discover-config") {
		t.Fatalf("expected discover-config error, got %v", err)
	}
}

func TestDiscoverRejectsMalformedConfig(t *testing.T) {
	p := filepath.Join(t.TempDir(), "discover.json")
	if err := os.WriteFile(p, []byte(`{"targets":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	mem := store.NewMemory()
	var out bytes.Buffer
	if _, err := startDiscoverManager(context.Background(), mem, topology.NewStore(), nil, p, 0, &out); err == nil {
		t.Fatal("expected malformed config error")
	}
}

func TestDiscoverSNMPOnlyStartsWithoutDialing(t *testing.T) {
	p := filepath.Join(t.TempDir(), "discover.json")
	body := `{"targets":[{"id":"snmp-1","kind":"snmp","address":"192.0.2.10","instance":"lab","org":"org1","interval":"1h"}],"max_concurrency":1}`
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	mem := store.NewMemory()
	topo := topology.NewStore()
	var out bytes.Buffer
	m, err := startDiscoverManager(context.Background(), mem, topo, nil, p, 0, &out)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Stop()
	if !m.Running() {
		t.Fatal("discover manager not running")
	}
	// The background loop polls immediately; wait for the first outcome.
	deadline := time.Now().Add(2 * time.Second)
	for {
		got := m.Snapshot()
		if len(got) == 1 && got[0].Outcome != "never" {
			if got[0].TargetID != "snmp-1" {
				t.Fatalf("snapshot = %+v", got)
			}
			// SNMP stub fails closed without dialing: outcome is failure, checkpoint untouched.
			if got[0].Outcome != "failure" {
				t.Fatalf("outcome = %q, want failure (stub, no dial)", got[0].Outcome)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for first poll: %+v", m.Snapshot())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !m.Checkpoints()[0].LastCompleted.IsZero() {
		t.Fatal("checkpoint advanced on failed stub poll")
	}
	// No neighbor source is wired for this kind: ingestion skips cleanly
	// and the shared topology store stays empty.
	if snap := topo.Snapshot("org1"); len(snap.Links) != 0 || len(snap.Nodes) != 0 {
		t.Fatalf("topology = %+v, want empty", snap)
	}
}
