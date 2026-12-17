package web

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/MTG-Thomas/beacon/manager/internal/fixtures"
	"github.com/MTG-Thomas/beacon/manager/internal/store"
)

func seedLister(t *testing.T) store.Lister {
	t.Helper()
	st := store.NewMemory()
	ctx := context.Background()
	for _, n := range fixtures.Nodes("lab-sim", "org-sim", 5) {
		if err := st.Upsert(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range fixtures.Nodes("lab-sim", "org-other", 2) {
		if err := st.Upsert(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	return st
}

func get(t *testing.T, h http.Handler, target string, headers map[string]string) (int, string, http.Header) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	resp := rec.Result()
	defer resp.Body.Close()
	buf, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(buf), resp.Header
}

func TestNodesListGolden(t *testing.T) {
	h := Handler(seedLister(t))
	code, body, hdr := get(t, h, "/nodes?org=org-sim&page=0&size=2", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /nodes = %d, want 200", code)
	}
	if ct := hdr.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("Content-Type = %q, want text/html", ct)
	}
	for _, want := range []string{
		"<table", "<caption>", `scope="col"`, "node-001", "node-002",
		`"page":0`, `"size":2`, `"total":5`,
		`aria-label="Pagination"`, `href="#main"`, `id="main"`, "<main",
		`role="status"`, "/healthz", "hx-get",
		`href="/api/v2/reports/inventory.csv"`, "Download inventory (CSV)",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("nodes list missing %q", want)
		}
	}
	if strings.Contains(body, "node-003") {
		t.Error("page 0 size 2 leaked node-003")
	}
	// No external fetches: no remote src/href, no bundled JS runtime.
	for _, banned := range []string{`<script src`, `<img`, `src="http`, `href="http`} {
		if strings.Contains(body, banned) {
			t.Errorf("nodes list must not fetch externals, found %q", banned)
		}
	}
}

func TestNodesListSecondPage(t *testing.T) {
	h := Handler(seedLister(t))
	code, body, _ := get(t, h, "/nodes?org=org-sim&page=1&size=2", nil)
	if code != http.StatusOK {
		t.Fatalf("page 1 = %d, want 200", code)
	}
	if !strings.Contains(body, "node-003") || !strings.Contains(body, `"page":1`) {
		t.Error("second page missing node-003 or page meta")
	}
	if strings.Contains(body, "node-001") {
		t.Error("second page leaked node-001")
	}
}

func TestNodesHeaderOrgScoping(t *testing.T) {
	h := Handler(seedLister(t))
	code, body, _ := get(t, h, "/nodes?page=0&size=50", map[string]string{"X-Ctx-Org-Id": "org-other"})
	if code != http.StatusOK {
		t.Fatalf("scoped GET = %d, want 200", code)
	}
	if !strings.Contains(body, `"total":2`) {
		t.Errorf("scoped list missing total 2: %s", body)
	}
	if strings.Contains(body, "node-003") && strings.Contains(body, "org-sim") {
		// org-sim nodes must not render when scoped to org-other.
		t.Error("header scoping leaked org-sim nodes")
	}
}

func TestNodesQueryOrgScoping(t *testing.T) {
	h := Handler(seedLister(t))
	code, body, _ := get(t, h, "/nodes?org=org-other&page=0&size=50", nil)
	if code != http.StatusOK {
		t.Fatalf("query-org GET = %d, want 200", code)
	}
	if !strings.Contains(body, `"total":2`) {
		t.Error("query org scoping missing total 2")
	}
}

func TestNodesHeaderBeatsQuery(t *testing.T) {
	h := Handler(seedLister(t))
	_, body, _ := get(t, h, "/nodes?org=org-sim&page=0&size=50", map[string]string{"X-Ctx-Org-Id": "org-other"})
	if !strings.Contains(body, `"total":2`) {
		t.Error("header org must win over ?org= query")
	}
}

func TestNodesEmptyInventory(t *testing.T) {
	h := Handler(store.NewMemory())
	code, body, _ := get(t, h, "/nodes", nil)
	if code != http.StatusOK {
		t.Fatalf("empty GET = %d, want 200", code)
	}
	if !strings.Contains(body, "No nodes in this inventory") || !strings.Contains(body, `"total":0`) {
		t.Error("empty inventory must render the empty state with total 0")
	}
}

func TestNodesWrongOrgEmpty(t *testing.T) {
	h := Handler(seedLister(t))
	code, body, _ := get(t, h, "/nodes?org=org-unknown", nil)
	if code != http.StatusOK {
		t.Fatalf("wrong-org GET = %d, want 200 empty", code)
	}
	if !strings.Contains(body, "No nodes in this organization") || !strings.Contains(body, `"total":0`) {
		t.Error("wrong org must render an empty state with total 0")
	}
	for _, leaked := range []string{"node-001", "beacon-sim-001"} {
		if strings.Contains(body, leaked) {
			t.Errorf("wrong-org page leaked %q", leaked)
		}
	}
}

func TestNodeDetailGolden(t *testing.T) {
	h := Handler(seedLister(t))
	code, body, _ := get(t, h, "/nodes/detail?instance=lab-sim&org=org-sim&node-id=node-001", nil)
	if code != http.StatusOK {
		t.Fatalf("detail GET = %d, want 200", code)
	}
	for _, want := range []string{
		"<dl", "Reachability", "reachable", "Health", "Back to nodes", `id="node-meta"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("detail missing %q", want)
		}
	}
	if strings.Contains(body, "<pre") {
		t.Error("detail must never render raw dump blocks")
	}
}

func TestNodeDetailNotFound(t *testing.T) {
	h := Handler(seedLister(t))
	code, _, _ := get(t, h, "/nodes/detail?instance=lab-sim&org=org-sim&node-id=node-999", nil)
	if code != http.StatusNotFound {
		t.Fatalf("missing node = %d, want 404", code)
	}
}

func TestNodeDetailWrongOrg(t *testing.T) {
	h := Handler(seedLister(t))
	code, _, _ := get(t, h, "/nodes/detail?instance=lab-sim&org=org-sim&node-id=node-001",
		map[string]string{"X-Ctx-Org-Id": "org-other"})
	if code != http.StatusNotFound {
		t.Fatalf("cross-org detail = %d, want 404", code)
	}
}

func TestNodeDetailMissingParam(t *testing.T) {
	h := Handler(seedLister(t))
	for _, target := range []string{
		"/nodes/detail?org=org-sim&node-id=node-001",
		"/nodes/detail?instance=lab-sim&node-id=node-001",
		"/nodes/detail?instance=lab-sim&org=org-sim",
	} {
		code, _, _ := get(t, h, target, nil)
		if code != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", target, code)
		}
	}
}

func TestHealthz(t *testing.T) {
	h := Handler(seedLister(t))
	code, body, hdr := get(t, h, "/healthz", nil)
	if code != http.StatusOK {
		t.Fatalf("healthz = %d, want 200", code)
	}
	if !strings.Contains(body, `"status":"ok"`) {
		t.Errorf("healthz body = %q, want status ok", body)
	}
	if ct := hdr.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("healthz Content-Type = %q", ct)
	}
}

func TestSemanticHTMLBasics(t *testing.T) {
	h := Handler(seedLister(t))
	_, listBody, _ := get(t, h, "/nodes?org=org-sim&size=2", nil)
	_, detailBody, _ := get(t, h, "/nodes/detail?instance=lab-sim&org=org-sim&node-id=node-001", nil)
	for name, body := range map[string]string{"list": listBody, "detail": detailBody} {
		for _, want := range []string{
			`<html lang="en">`, "<main", `href="#main"`, "<nav", "<h1",
			`role="status"`, "/healthz",
		} {
			if !strings.Contains(body, want) {
				t.Errorf("%s page missing semantic %q", name, want)
			}
		}
	}
	if !strings.Contains(listBody, "<table") || !strings.Contains(listBody, "<caption>") {
		t.Error("list page must use a captioned table")
	}
	if !strings.Contains(detailBody, "<dl") || !strings.Contains(detailBody, "<dt>") {
		t.Error("detail page must use a definition list")
	}
}

func TestStaticCSS(t *testing.T) {
	h := Handler(seedLister(t))
	code, body, hdr := get(t, h, "/static/beacon.css", nil)
	if code != http.StatusOK {
		t.Fatalf("css = %d, want 200", code)
	}
	if ct := hdr.Get("Content-Type"); !strings.HasPrefix(ct, "text/css") {
		t.Errorf("css Content-Type = %q", ct)
	}
	if strings.Contains(strings.ToLower(body), "cisco") {
		t.Error("stylesheet must contain no vendor references")
	}
}

func TestMethodAndPathAllowlist(t *testing.T) {
	h := Handler(seedLister(t))
	req := httptest.NewRequest(http.MethodPost, "/nodes", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /nodes = %d, want 405", rec.Code)
	}
	code, _, _ := get(t, h, "/no-such-path", nil)
	if code != http.StatusNotFound {
		t.Fatalf("unknown path = %d, want 404", code)
	}
}

func TestBoundedPages400(t *testing.T) {
	h := Handler(seedLister(t))
	for _, target := range []string{
		"/nodes?page=-1", "/nodes?size=0", "/nodes?size=1000", "/nodes?page=9999",
	} {
		code, _, _ := get(t, h, target, nil)
		if code != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", target, code)
		}
	}
}

func TestQueryTokenRejected(t *testing.T) {
	h := Handler(seedLister(t))
	for _, target := range []string{
		"/nodes?token=abc", "/nodes/detail?instance=lab-sim&org=org-sim&node-id=node-001&token=abc",
	} {
		code, _, _ := get(t, h, target, nil)
		if code != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", target, code)
		}
	}
}

func TestMountRegistersUIRoutes(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"status":"ok"}`+"\n")
	})
	Mount(mux, seedLister(t))
	code, body, _ := get(t, mux, "/nodes?org=org-sim&size=1", nil)
	if code != http.StatusOK {
		t.Fatalf("mounted /nodes = %d, want 200", code)
	}
	if !strings.Contains(body, `"total":5`) {
		t.Error("mounted handler missing total 5")
	}
	code, _, _ = get(t, mux, "/healthz", nil)
	if code != http.StatusOK {
		t.Fatalf("host /healthz after Mount = %d, want 200 (passthrough untouched)", code)
	}
}

func TestPartialFragment(t *testing.T) {
	h := Handler(seedLister(t))
	code, body, _ := get(t, h, "/nodes?org=org-sim&size=1&partial=1", map[string]string{"HX-Request": "true"})
	if code != http.StatusOK {
		t.Fatalf("partial = %d, want 200", code)
	}
	if !strings.Contains(body, `id="nodes-table"`) {
		t.Error("partial response must render the nodes-table fragment")
	}
	if strings.Contains(body, "<html") {
		t.Error("partial response must not render the full layout")
	}
}
