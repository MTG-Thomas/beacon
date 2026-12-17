package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/store"
	"github.com/MTG-Thomas/beacon/manager/internal/topology"
)

const (
	discoverC1200User     = "synthetic-user"
	discoverC1200Password = "synthetic-password-0123456789"
	discoverC1200TargetID = "c1200-pilot-01"
)

func discoverC1200Fixture(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "internal", "c1200", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

type discoverC1200Hits struct {
	mu     sync.Mutex
	login  int
	logout int
	wcd    int
}

func (h *discoverC1200Hits) snapshot() (login, logout, wcd int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.login, h.logout, h.wcd
}

// newDiscoverC1200Device is a synthetic loopback TLS C1200 serving the
// live-shape fixtures (system, 3-interface full list, IPv4, LLDP, CDP,
// ARP) behind the login session cookie.
func newDiscoverC1200Device(t *testing.T, hits *discoverC1200Hits) *httptest.Server {
	t.Helper()
	bodies := []struct{ key, body string }{
		{"SystemGlobalSetting", discoverC1200Fixture(t, "live-system-shape.xml")},
		{"FullInterfaceList", discoverC1200Fixture(t, "live-interfaces-shape.xml")},
		{"IPv4InterfaceList", discoverC1200Fixture(t, "live-wcd-shape.xml")},
		{"LLDPMEDNeighborList", discoverC1200Fixture(t, "live-lldp-shape.xml")},
		{"CDPNeighborList", discoverC1200Fixture(t, "live-cdp-shape.xml")},
		{"ARPList", discoverC1200Fixture(t, "live-arp-shape.xml")},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/System.xml", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch q.Get("action") {
		case "login":
			hits.mu.Lock()
			hits.login++
			hits.mu.Unlock()
			if q.Get("user") != discoverC1200User || q.Get("password") != discoverC1200Password {
				w.Header().Set("Content-Type", "application/xml")
				_, _ = w.Write([]byte(discoverC1200Fixture(t, "status-fail.xml")))
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "c1200sess", Value: "synthetic-session", Path: "/"})
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(discoverC1200Fixture(t, "login.xml")))
		case "logout":
			hits.mu.Lock()
			hits.logout++
			hits.mu.Unlock()
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(discoverC1200Fixture(t, "logout.xml")))
		default:
			http.Error(w, "unknown action", http.StatusBadRequest)
		}
	})
	mux.HandleFunc("/wcd", func(w http.ResponseWriter, r *http.Request) {
		hits.mu.Lock()
		hits.wcd++
		hits.mu.Unlock()
		if _, err := r.Cookie("c1200sess"); err != nil {
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(discoverC1200Fixture(t, "status-fail.xml")))
			return
		}
		for _, b := range bodies {
			if strings.Contains(r.URL.RawQuery, b.key) {
				w.Header().Set("Content-Type", "application/xml")
				_, _ = w.Write([]byte(b.body))
				return
			}
		}
		http.Error(w, "unknown wcd query", http.StatusBadRequest)
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func discoverC1200Pin(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	sum := sha256.Sum256(srv.Certificate().Raw)
	return hex.EncodeToString(sum[:])
}

func writeDiscoverC1200Config(t *testing.T, srv *httptest.Server, pin string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "discover.json")
	body := fmt.Sprintf(`{"targets":[{"id":%q,"kind":"c1200","address":%q,"instance":"lab","org":"org1","interval":"1h","pin_sha256":%q}],"max_concurrency":1}`,
		discoverC1200TargetID, srv.URL, pin)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDiscoverC1200RequiresPinAtStartup(t *testing.T) {
	t.Setenv("C1200_USER", discoverC1200User)
	t.Setenv("C1200_PASSWORD", discoverC1200Password)
	hits := &discoverC1200Hits{}
	srv := newDiscoverC1200Device(t, hits)
	p := writeDiscoverC1200Config(t, srv, "")
	var out bytes.Buffer
	mem := store.NewMemory()
	if _, err := startDiscoverManager(context.Background(), mem, topology.NewStore(), nil, p, 0, &out); err == nil ||
		!strings.Contains(err.Error(), "pin_sha256") {
		t.Fatalf("expected pin_sha256 startup rejection, got %v", err)
	} else if strings.Contains(err.Error(), discoverC1200Password) {
		t.Fatalf("startup error leaks credentials: %q", err)
	}
	if login, _, _ := hits.snapshot(); login != 0 {
		t.Fatalf("login hits = %d, want 0 (rejected before dialing)", login)
	}
}

func TestDiscoverC1200RequiresEnvCredentialsAtStartup(t *testing.T) {
	t.Setenv("C1200_USER", "")
	t.Setenv("C1200_PASSWORD", "")
	hits := &discoverC1200Hits{}
	srv := newDiscoverC1200Device(t, hits)
	p := writeDiscoverC1200Config(t, srv, discoverC1200Pin(t, srv))
	var out bytes.Buffer
	mem := store.NewMemory()
	if _, err := startDiscoverManager(context.Background(), mem, topology.NewStore(), nil, p, 0, &out); err == nil ||
		!strings.Contains(err.Error(), "C1200_USER") {
		t.Fatalf("expected env-credential startup rejection, got %v", err)
	}
	if login, _, _ := hits.snapshot(); login != 0 {
		t.Fatalf("login hits = %d, want 0 (rejected before dialing)", login)
	}
}

// TestDiscoverC1200EndToEnd proves the cmd wiring shape: a configured
// c1200 target polls through the shared bound source (one session), the
// durable store gains device+interface nodes, and the shared topology
// store gains the neighbor links from the same completed poll.
func TestDiscoverC1200EndToEnd(t *testing.T) {
	t.Setenv("C1200_USER", discoverC1200User)
	t.Setenv("C1200_PASSWORD", discoverC1200Password)
	hits := &discoverC1200Hits{}
	srv := newDiscoverC1200Device(t, hits)
	p := writeDiscoverC1200Config(t, srv, discoverC1200Pin(t, srv))

	mem := store.NewMemory()
	topoSink := topology.NewStore()
	var out bytes.Buffer
	m, err := startDiscoverManager(context.Background(), mem, topoSink, nil, p, 0, &out)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Stop()

	deadline := time.Now().Add(5 * time.Second)
	for {
		snap := m.Snapshot()
		if len(snap) == 1 && snap[0].Outcome == "success" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for successful c1200 poll: %+v", snap)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if cps := m.Checkpoints(); len(cps) != 1 || cps[0].LastCompleted.IsZero() {
		t.Fatalf("checkpoint = %+v, want advanced", cps)
	}
	nodes, total, err := mem.List(context.Background(), "org1", 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	// Device + 3 fixture interfaces + 2 IPv4-only entries (live IPv4
	// names match no full-list name) = 6 merged observations.
	if total != 6 {
		t.Fatalf("stored nodes = %d, want 6 (%+v)", total, nodes)
	}
	found := false
	for _, n := range nodes {
		if n.Key.NodeID == discoverC1200TargetID && n.Name == "switch-lab" {
			found = true
		}
		if s := fmt.Sprintf("%+v", n); strings.Contains(s, discoverC1200User) || strings.Contains(s, discoverC1200Password) {
			t.Fatalf("stored node leaks credentials: %+v", n)
		}
	}
	if !found {
		t.Fatalf("device node (switch-lab) missing from %+v", nodes)
	}
	// LLDP+CDP links only: SVI ARP rows are excluded from topology by
	// decision (M4), so dangling stays a physical-evidence signal.
	if snap := topoSink.Snapshot("org1"); len(snap.Links) != 2 {
		t.Fatalf("topology links = %d, want 2 (%+v)", len(snap.Links), snap.Links)
	}
	login, logout, wcd := hits.snapshot()
	if login != 1 || logout != 1 || wcd != 6 {
		t.Fatalf("hits login=%d wcd=%d logout=%d, want 1/6/1 (one session)", login, wcd, logout)
	}
}
