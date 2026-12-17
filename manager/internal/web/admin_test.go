package web

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/northbound"
	"github.com/MTG-Thomas/beacon/manager/internal/store"
)

// fakeAdminSources serve fixed admin rows with the same org filtering
// the production adapters promise (networks filtered by the org
// argument; probes filtered by the page handler on ProbeInfo.Org).
type fakeAdminSources struct {
	mu       sync.Mutex
	networks []northbound.NetworkInfo
	probes   []northbound.ProbeInfo
	err      error
}

func (f *fakeAdminSources) ListNetworks(_ context.Context, org string) ([]northbound.NetworkInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	out := []northbound.NetworkInfo{}
	for _, n := range f.networks {
		if org == "" || n.Org == org {
			out = append(out, n)
		}
	}
	return out, nil
}

func (f *fakeAdminSources) ActiveProbes(_ context.Context) ([]northbound.ProbeInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	out := make([]northbound.ProbeInfo, len(f.probes))
	copy(out, f.probes)
	return out, nil
}

func adminUIHandler(t *testing.T) http.Handler {
	t.Helper()
	created := time.Date(2026, 12, 9, 1, 2, 3, 0, time.UTC)
	fake := &fakeAdminSources{
		networks: []northbound.NetworkInfo{
			{ID: "net-001", Name: "HQ", Org: "org-sim", KeyID: "ak-001", KeyState: northbound.KeyStateActive, KeyCreatedAt: &created},
			{ID: "net-002", Name: "Lab", Org: "org-sim", KeyState: northbound.KeyStateAbsent},
			{ID: "net-003", Name: "Other", Org: "org-other", KeyID: "ak-003", KeyState: northbound.KeyStateActive, KeyCreatedAt: &created},
		},
		probes: []northbound.ProbeInfo{
			{ProbeID: "aa:01", NodeID: "aa:01", NetworkID: "net-001", Org: "org-sim", ConnectedAt: created, RemoteIP: "198.51.100.9", Services: []northbound.ProbeService{{Type: "netconf", Protocol: "TCP", Port: 830}}},
			{ProbeID: "bb:02", NodeID: "bb:02", NetworkID: "net-003", Org: "org-other", ConnectedAt: created, RemoteIP: "198.51.100.10", Services: []northbound.ProbeService{}},
		},
	}
	return HandlerWithAdmin(store.NewMemory(), fake, fake)
}

func TestNetworksPageGolden(t *testing.T) {
	h := adminUIHandler(t)
	code, body, _ := get(t, h, "/networks?org=org-sim&page=0&size=1", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /networks = %d (%s)", code, body)
	}
	for _, want := range []string{
		"<table", "<caption>", `scope="col"`, "net-001", "HQ", "ak-001", "active",
		`"page":0`, `"size":1`, `"total":2`, "Beacon Networks",
		`aria-label="Pagination"`, `href="#main"`, `id="main"`, `<main`, `role="status"`, "/healthz",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("networks page missing %q", want)
		}
	}
	if strings.Contains(body, "net-002") {
		t.Error("page 0 size 1 leaked net-002")
	}
	if strings.Contains(body, "net-003") || strings.Contains(body, "ak-003") {
		t.Error("org-sim page leaked org-other network")
	}
	for _, banned := range []string{`<script src`, `<img`, `src="http`, `href="http`} {
		if strings.Contains(body, banned) {
			t.Errorf("networks page must not fetch externals, found %q", banned)
		}
	}
	// Absent key state + timestamps render on page 2.
	code, body, _ = get(t, h, "/networks?org=org-sim&page=1&size=1", nil)
	if code != http.StatusOK || !strings.Contains(body, "net-002") || !strings.Contains(body, "absent") {
		t.Fatalf("page 1 = %d %s", code, body)
	}
}

func TestProbesPageGolden(t *testing.T) {
	h := adminUIHandler(t)
	code, body, _ := get(t, h, "/probes", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /probes = %d (%s)", code, body)
	}
	for _, want := range []string{
		"<table", "<caption>", "aa:01", "net-001", "org-sim", "198.51.100.9", "netconf",
		`"total":2`, "Active Probes", `id="main"`, `role="status"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("probes page missing %q", want)
		}
	}
	if strings.Contains(body, "198.51.100.9:") {
		t.Error("probes page leaked a remote port")
	}
	// Header org scope keeps only that org's probes.
	code, body, _ = get(t, h, "/probes", map[string]string{"X-Ctx-Org-Id": "org-other"})
	if code != http.StatusOK || !strings.Contains(body, `"total":1`) || strings.Contains(body, "aa:01") {
		t.Fatalf("scoped probes = %d %s", code, body)
	}
	if !strings.Contains(body, "bb:02") {
		t.Error("scoped probes missing org-other probe")
	}
}

func TestAdminPagesEmptyStates(t *testing.T) {
	h := HandlerWithAdmin(store.NewMemory(), &fakeAdminSources{}, &fakeAdminSources{})
	code, body, _ := get(t, h, "/networks", nil)
	if code != http.StatusOK || !strings.Contains(body, "No Beacon Networks in this inventory") {
		t.Fatalf("empty networks = %d %s", code, body)
	}
	code, body, _ = get(t, h, "/probes", nil)
	if code != http.StatusOK || !strings.Contains(body, "No active Probes.") {
		t.Fatalf("empty probes = %d %s", code, body)
	}
	// Wrong org: empty state, no leak.
	h2 := adminUIHandler(t)
	code, body, _ = get(t, h2, "/networks?org=org-unknown", nil)
	if code != http.StatusOK || !strings.Contains(body, "No Beacon Networks in this organization") || strings.Contains(body, "net-001") {
		t.Fatalf("wrong-org networks = %d %s", code, body)
	}
	code, body, _ = get(t, h2, "/probes?org=org-unknown", nil)
	if code != http.StatusOK || !strings.Contains(body, "No active Probes in this organization") || strings.Contains(body, "aa:01") {
		t.Fatalf("wrong-org probes = %d %s", code, body)
	}
}

func TestAdminPagesErrorsBoundsAndTokens(t *testing.T) {
	h := adminUIHandler(t)
	// Query tokens rejected.
	for _, target := range []string{"/networks?token=abc", "/probes?token=abc"} {
		if code, _, _ := get(t, h, target, nil); code != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", target, code)
		}
	}
	// Bounded paging.
	for _, target := range []string{"/networks?page=-1", "/networks?size=0", "/probes?size=1000", "/probes?page=9999"} {
		if code, _, _ := get(t, h, target, nil); code != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", target, code)
		}
	}
	// Method allowlist.
	for _, p := range []string{"/networks", "/probes"} {
		req := httptest.NewRequest(http.MethodPost, p, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("POST %s = %d, want 405", p, rec.Code)
		}
	}
	// Nil sources -> error state (500 page, not a blank).
	hn := Handler(store.NewMemory())
	for _, p := range []string{"/networks", "/probes"} {
		if code, _, _ := get(t, hn, p, nil); code != http.StatusInternalServerError {
			t.Errorf("nil-source %s = %d, want 500", p, code)
		}
	}
	// Failing sources -> error state without cause leakage.
	hf := HandlerWithAdmin(store.NewMemory(), &fakeAdminSources{err: errors.New("boom-cause")}, &fakeAdminSources{err: errors.New("boom-cause")})
	for _, p := range []string{"/networks", "/probes"} {
		code, body, _ := get(t, hf, p, nil)
		if code != http.StatusInternalServerError || strings.Contains(body, "boom-cause") {
			t.Errorf("failing %s = %d %s", p, code, body)
		}
	}
}

func TestAdminPagesPartialAndNoSecret(t *testing.T) {
	h := adminUIHandler(t)
	for target, frag := range map[string]string{"/networks?org=org-sim&size=1&partial=1": `id="networks-table"`, "/probes?partial=1": `id="probes-table"`} {
		code, body, _ := get(t, h, target, map[string]string{"HX-Request": "true"})
		if code != http.StatusOK || !strings.Contains(body, frag) {
			t.Errorf("%s = %d missing fragment %s", target, code, frag)
		}
		if strings.Contains(body, "<html") {
			t.Errorf("%s partial must not render full layout", target)
		}
		if strings.Contains(body, "access-key-secret") {
			t.Error("admin page leaked a secret field")
		}
	}
	// Full pages: key ids render, secret material never does.
	for _, p := range []string{"/networks", "/probes"} {
		_, body, _ := get(t, h, p, nil)
		if strings.Contains(body, "access-key-secret") || strings.Contains(body, "SecretHash") {
			t.Errorf("%s leaked secret material", p)
		}
	}
}

// TestAdminPagesConcurrentReads is race-detector fodder over the UI mux.
func TestAdminPagesConcurrentReads(t *testing.T) {
	h := adminUIHandler(t)
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for _, p := range []string{"/networks", "/probes", "/nodes"} {
				req := httptest.NewRequest(http.MethodGet, p, nil)
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Errorf("GET %s = %d", p, rec.Code)
					return
				}
				_, _ = io.ReadAll(rec.Result().Body)
			}
		}()
	}
	wg.Wait()
}
