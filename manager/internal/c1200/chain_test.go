package c1200

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/store/memstore"
)

// TestChainLiveShapePollToNorthbound proves the whole read chain locally:
// C1200 driver (TLS) -> live-shape XML -> Poller -> durable-ish memstore ->
// northbound /api/v2/nodes. It uses the REAL observed response structure
// (sanitized values), a synthetic loopback TLS server, and no hardware.
func TestChainLiveShapePollToNorthbound(t *testing.T) {
	dir := t.TempDir()
	st, err := memstore.Open(memstore.Config{Dir: dir, Clock: func() time.Time { return time.Now().UTC() }})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	login, err := os.ReadFile("testdata/login.xml")
	if err != nil {
		t.Fatal(err)
	}
	logout, err := os.ReadFile("testdata/logout.xml")
	if err != nil {
		t.Fatal(err)
	}
	wcd, err := os.ReadFile("testdata/live-wcd-shape.xml")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/System.xml", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("action") {
		case "login":
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write(login)
		case "logout":
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write(logout)
		default:
			http.NotFound(w, r)
		}
	})
	mux.HandleFunc("/wcd", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		_, _ = w.Write(wcd)
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	client, err := New(Config{
		BaseURL:        srv.URL,
		TargetID:       "lab-c1200-01",
		Instance:       "lab",
		Org:            "org-live",
		TrustBootstrap: true,
		Now:            func() time.Time { return time.Unix(1765420000, 0).UTC() },
	})
	if err != nil {
		t.Fatal(err)
	}
	p := &Poller{Client: client, Store: st}
	sum, err := p.Poll(context.Background(), "synthetic-user", "synthetic-pass")
	if err != nil {
		t.Fatalf("Poll = %v", err)
	}
	if sum.Interfaces != 2 || sum.Applied != 3 || !sum.LoggedOut {
		t.Fatalf("summary = %+v, want 2 interfaces, 3 applied, logged out", sum)
	}
	if sum.ObservedPinSHA256 != client.ObservedPinSHA256() || len(sum.ObservedPinSHA256) != 64 {
		t.Fatalf("pin = %q", sum.ObservedPinSHA256)
	}

	// The polled inventory is org-scoped and complete.
	page, total, err := st.List(context.Background(), "org-live", 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if total != 3 || len(page) != 3 {
		t.Fatalf("List = %d/%d, want 3 nodes (device + 2 interfaces)", len(page), total)
	}
	var device, vlan *int
	for i, n := range page {
		switch n.Key.NodeID {
		case "lab-c1200-01":
			device = &i
			if n.Model != "Cisco C1200" || n.IP != "169.254.0.1" {
				t.Fatalf("device row = %+v", n)
			}
		case "lab-c1200-01/ipv4/VLAN1":
			vlan = &i
			if n.IP != "192.0.2.79" {
				t.Fatalf("VLAN1 IP = %q", n.IP)
			}
		}
	}
	if device == nil || vlan == nil {
		b, _ := json.Marshal(page)
		t.Fatalf("missing device or VLAN1 node: %s", b)
	}
}
