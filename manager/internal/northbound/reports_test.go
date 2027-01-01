package northbound

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
)

// exportFakeLister is a recording store.Lister fake: it serves deterministic
// org-scoped pages sorted by (instance, org, node-id) like the real ports,
// and records every (offset, limit) so tests can prove exports stream in
// bounded pages instead of one unbounded List.
type exportFakeLister struct {
	mu        sync.Mutex
	nodes     []inventory.Node
	total     int // >=0 overrides the reported scoped total
	calls     []exportListCall
	failAfter int // if >0, calls after this many fail
}

type exportListCall struct {
	org    string
	offset int
	limit  int
}

func newExportFakeLister(nodes []inventory.Node) *exportFakeLister {
	cp := append([]inventory.Node(nil), nodes...)
	sort.Slice(cp, func(i, j int) bool {
		ki, kj := cp[i].Key, cp[j].Key
		if ki.Instance != kj.Instance {
			return ki.Instance < kj.Instance
		}
		if ki.Org != kj.Org {
			return ki.Org < kj.Org
		}
		return ki.NodeID < kj.NodeID
	})
	return &exportFakeLister{nodes: cp, total: -1}
}

func (f *exportFakeLister) List(_ context.Context, org string, offset, limit int) ([]inventory.Node, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, exportListCall{org: org, offset: offset, limit: limit})
	if f.failAfter > 0 && len(f.calls) > f.failAfter {
		return nil, 0, fmt.Errorf("synthetic store failure")
	}
	var scoped []inventory.Node
	for _, n := range f.nodes {
		if org == "" || n.Key.Org == org {
			scoped = append(scoped, n)
		}
	}
	total := len(scoped)
	if f.total >= 0 {
		total = f.total
	}
	if offset >= len(scoped) {
		return nil, total, nil
	}
	end := len(scoped)
	if limit > 0 && offset+limit < end {
		end = offset + limit
	}
	return append([]inventory.Node(nil), scoped[offset:end]...), total, nil
}

func (f *exportFakeLister) recordedCalls() []exportListCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]exportListCall(nil), f.calls...)
}

var exportTestTime = time.Date(2026, 12, 10, 12, 30, 0, 0, time.UTC)

func exportNode(instance, org, id, name string) inventory.Node {
	return inventory.Node{
		Key:           inventory.Key{Instance: instance, Org: org, NodeID: id},
		Name:          name,
		IP:            "198.51.100.10",
		Model:         "CBS350-8P-SIM",
		Type:          "switch",
		Reachability:  "reachable",
		Health:        "ok",
		Labels:        map[string]string{"secret-ish": "must-not-export"},
		SchemaVersion: "v1",
		Source:        "synthetic-fixture",
		LastSeen:      exportTestTime,
	}
}

func exportTestServer(t *testing.T, lister *exportFakeLister, tune func(*Server)) (*Server, string) {
	t.Helper()
	keys, kid, secret := testKeys()
	now := time.Now()
	srv := &Server{Store: lister, Keys: keys, Now: func() time.Time { return now }}
	if tune != nil {
		tune(srv)
	}
	token, err := Sign(kid, secret, validClaims(now))
	if err != nil {
		t.Fatal(err)
	}
	return srv, token
}

func doExport(t *testing.T, srv *Server, method, target, token, org string) (int, string, http.Header) {
	t.Helper()
	req := httptest.NewRequest(method, target, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if org != "" {
		req.Header.Set("X-Ctx-Org-Id", org)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	resp := rec.Result()
	defer resp.Body.Close()
	var sb strings.Builder
	buf := make([]byte, 8192)
	for {
		n, err := resp.Body.Read(buf)
		sb.Write(buf[:n])
		if err != nil {
			break
		}
	}
	return resp.StatusCode, sb.String(), resp.Header
}

const exportCSVHeader = "instance,org_id,node_id,name,ip,model,type,reachability,health,last_seen,schema_version,source\n"

func TestInventoryCSVGolden(t *testing.T) {
	// Insertion order is reversed on purpose: output must follow the
	// Lister's (instance, org, node-id) order.
	fake := newExportFakeLister([]inventory.Node{
		exportNode("lab-sim", "org-sim", "node-002", "beacon-sim-002"),
		exportNode("lab-sim", "org-sim", "node-001", "beacon-sim-001"),
	})
	srv, token := exportTestServer(t, fake, nil)
	code, body, hdr := doExport(t, srv, http.MethodGet, "/api/v2/reports/inventory.csv", token, "org-sim")
	if code != http.StatusOK {
		t.Fatalf("CSV GET = %d, want 200 (body %q)", code, body)
	}
	want := exportCSVHeader +
		"lab-sim,org-sim,node-001,beacon-sim-001,198.51.100.10,CBS350-8P-SIM,switch,reachable,ok,2026-12-10T12:30:00Z,v1,synthetic-fixture\n" +
		"lab-sim,org-sim,node-002,beacon-sim-002,198.51.100.10,CBS350-8P-SIM,switch,reachable,ok,2026-12-10T12:30:00Z,v1,synthetic-fixture\n"
	if body != want {
		t.Fatalf("CSV body mismatch:\n got %q\nwant %q", body, want)
	}
	if ct := hdr.Get("Content-Type"); !strings.HasPrefix(ct, "text/csv") {
		t.Errorf("Content-Type = %q, want text/csv", ct)
	}
	if cd := hdr.Get("Content-Disposition"); cd != `attachment; filename="inventory.csv"` {
		t.Errorf("Content-Disposition = %q", cd)
	}
	// Labels never export.
	if strings.Contains(body, "must-not-export") || strings.Contains(body, "secret-ish") {
		t.Error("CSV export leaked labels")
	}
}

func TestInventoryCSVZeroLastSeenIsEmpty(t *testing.T) {
	n := exportNode("lab-sim", "org-sim", "node-001", "never-seen")
	n.LastSeen = time.Time{}
	fake := newExportFakeLister([]inventory.Node{n})
	srv, token := exportTestServer(t, fake, nil)
	code, body, _ := doExport(t, srv, http.MethodGet, "/api/v2/reports/inventory.csv", token, "")
	if code != http.StatusOK {
		t.Fatalf("CSV GET = %d, want 200", code)
	}
	if !strings.Contains(body, ",ok,,v1,") {
		t.Errorf("zero last_seen must render empty, body %q", body)
	}
}

func TestInventoryCSVEscaping(t *testing.T) {
	fake := newExportFakeLister([]inventory.Node{
		exportNode("lab-sim", "org-sim", "node-001", `edge, "quoted"
second line`),
	})
	srv, token := exportTestServer(t, fake, nil)
	code, body, _ := doExport(t, srv, http.MethodGet, "/api/v2/reports/inventory.csv", token, "")
	if code != http.StatusOK {
		t.Fatalf("CSV GET = %d, want 200", code)
	}
	// encoding/csv quoting: comma, quote and embedded newline force quotes,
	// embedded quotes double.
	wantQuoted := `"edge, ""quoted""` + "\n" + `second line"`
	if !strings.Contains(body, wantQuoted) {
		t.Fatalf("CSV escaping missing quoted name %q in %q", wantQuoted, body)
	}
	// And it must round-trip through a CSV reader as one field.
	r := csv.NewReader(strings.NewReader(body))
	recs, err := r.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 || recs[1][3] != "edge, \"quoted\"\nsecond line" {
		t.Fatalf("round-trip records = %v", recs)
	}
}

func TestInventoryJSONShape(t *testing.T) {
	n := exportNode("lab-sim", "org-sim", "node-001", "beacon-sim-001")
	n.LastSeen = time.Date(2026, 12, 10, 18, 15, 0, 123, time.FixedZone("east", 5*3600+45*60))
	n.Version = 42
	fake := newExportFakeLister([]inventory.Node{
		n,
		{Key: inventory.Key{Instance: "lab-sim", Org: "org-sim", NodeID: "node-002"}},
		exportNode("lab-sim", "org-other", "node-009", "other-org-node"),
	})
	srv, token := exportTestServer(t, fake, nil)
	code, body, hdr := doExport(t, srv, http.MethodGet, "/api/v2/reports/inventory.json", token, "org-sim")
	if code != http.StatusOK {
		t.Fatalf("JSON GET = %d, want 200 (body %q)", code, body)
	}
	if ct := hdr.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	if cd := hdr.Get("Content-Disposition"); cd != `attachment; filename="inventory.json"` {
		t.Errorf("Content-Disposition = %q", cd)
	}
	// Check the wire keys independently of the encoder's struct tags.
	var env struct {
		Total int               `json:"total"`
		Data  []json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &env); err != nil {
		t.Fatalf("decode JSON export: %v (body %q)", err, body)
	}
	want := []string{
		`{"instance":"lab-sim","org_id":"org-sim","node_id":"node-001","name":"beacon-sim-001","ip":"198.51.100.10","model":"CBS350-8P-SIM","type":"switch","reachability":"reachable","health":"ok","last_seen":"2026-12-10T12:30:00Z","schema_version":"v1","source":"synthetic-fixture"}`,
		`{"instance":"lab-sim","org_id":"org-sim","node_id":"node-002","name":"","ip":"","model":"","type":"","reachability":"","health":"","last_seen":"","schema_version":"","source":""}`,
	}
	if env.Total != len(want) || len(env.Data) != len(want) {
		t.Fatalf("total = %d with %d rows, want %d of each", env.Total, len(env.Data), len(want))
	}
	for i, row := range env.Data {
		if string(row) != want[i] {
			t.Errorf("row %d = %s, want %s", i, row, want[i])
		}
	}
	if strings.Contains(body, "must-not-export") {
		t.Error("JSON export leaked labels")
	}
}

func TestInventoryExportOrgScoping(t *testing.T) {
	fake := newExportFakeLister([]inventory.Node{
		exportNode("lab-sim", "org-sim", "node-001", "sim-node"),
		exportNode("lab-sim", "org-other", "node-001", "other-node"),
	})
	srv, token := exportTestServer(t, fake, nil)

	_, body, _ := doExport(t, srv, http.MethodGet, "/api/v2/reports/inventory.csv", token, "org-other")
	if !strings.Contains(body, "other-node") || strings.Contains(body, "sim-node") {
		t.Errorf("org-other CSV leaked or missed rows:\n%s", body)
	}
	for _, call := range fake.recordedCalls() {
		if call.org != "org-other" {
			t.Errorf("lister called with org %q, want org-other", call.org)
		}
	}

	// Wrong org is an empty export, never another org's data, never an error.
	code, body, _ := doExport(t, srv, http.MethodGet, "/api/v2/reports/inventory.csv", token, "org-unknown")
	if code != http.StatusOK || body != exportCSVHeader {
		t.Errorf("wrong-org CSV = %d %q, want 200 header-only", code, body)
	}
	code, body, _ = doExport(t, srv, http.MethodGet, "/api/v2/reports/inventory.json", token, "org-unknown")
	if code != http.StatusOK || body != "{\"total\":0,\"data\":[]}\n" {
		t.Errorf("wrong-org JSON = %d %q, want 200 empty envelope", code, body)
	}
}

func TestInventoryExportEmptyStates(t *testing.T) {
	fake := newExportFakeLister(nil)
	srv, token := exportTestServer(t, fake, nil)

	code, body, hdr := doExport(t, srv, http.MethodGet, "/api/v2/reports/inventory.csv", token, "")
	if code != http.StatusOK || body != exportCSVHeader {
		t.Errorf("empty CSV = %d %q, want 200 header-only", code, body)
	}
	if hdr.Get("Content-Disposition") == "" {
		t.Error("empty CSV must still set Content-Disposition")
	}
	code, body, _ = doExport(t, srv, http.MethodGet, "/api/v2/reports/inventory.json", token, "")
	if code != http.StatusOK || body != "{\"total\":0,\"data\":[]}\n" {
		t.Errorf("empty JSON = %d %q, want 200 empty data array", code, body)
	}
}

func TestInventoryExportAuth401s(t *testing.T) {
	fake := newExportFakeLister([]inventory.Node{
		exportNode("lab-sim", "org-sim", "node-001", "sim-node"),
	})
	srv, token := exportTestServer(t, fake, nil)
	_, kid, secret := testKeys()
	now := time.Now()

	badAudClaims := validClaims(now)
	badAudClaims.Aud = "evil.example.com"
	badAud, err := Sign(kid, secret, badAudClaims)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name   string
		target string
		token  string
	}{
		{"no-token csv", "/api/v2/reports/inventory.csv", ""},
		{"no-token json", "/api/v2/reports/inventory.json", ""},
		{"bad-aud csv", "/api/v2/reports/inventory.csv", badAud},
		{"bad-aud json", "/api/v2/reports/inventory.json", badAud},
		{"garbage-token csv", "/api/v2/reports/inventory.csv", "not-a-jwt"},
		{"query-token csv", "/api/v2/reports/inventory.csv?token=" + token, token},
		{"query-token json", "/api/v2/reports/inventory.json?token=" + token, token},
	}
	for _, tc := range cases {
		code, body, _ := doExport(t, srv, http.MethodGet, tc.target, tc.token, "")
		if code != http.StatusUnauthorized {
			t.Errorf("%s = %d, want 401 (body %q)", tc.name, code, body)
		}
	}
	if len(fake.recordedCalls()) != 0 {
		t.Errorf("unauthenticated export must never reach the lister, calls = %v", fake.recordedCalls())
	}
}

func TestInventoryExportRowCap(t *testing.T) {
	nodes := []inventory.Node{
		exportNode("lab-sim", "org-sim", "node-001", "a"),
		exportNode("lab-sim", "org-sim", "node-002", "b"),
		exportNode("lab-sim", "org-sim", "node-003", "c"),
		exportNode("lab-sim", "org-sim", "node-004", "d"),
	}
	for _, path := range []string{"/api/v2/reports/inventory.csv", "/api/v2/reports/inventory.json"} {
		fake := newExportFakeLister(nodes)
		srv, token := exportTestServer(t, fake, func(s *Server) { s.ExportMaxRows = 3 })
		code, body, hdr := doExport(t, srv, http.MethodGet, path, token, "")
		if code != http.StatusBadRequest {
			t.Errorf("%s over cap = %d, want 400 (body %q)", path, code, body)
		}
		if !strings.Contains(body, `"export-too-large"`) {
			t.Errorf("%s over cap body = %q, want export-too-large", path, body)
		}
		if strings.Contains(body, "node-001") {
			t.Errorf("%s over cap must not stream rows before failing: %q", path, body)
		}
		if cd := hdr.Get("Content-Disposition"); cd != "" {
			t.Errorf("%s over cap must not set download disposition, got %q", path, cd)
		}
		// Exactly at the cap is fine.
		fake2 := newExportFakeLister(nodes[:3])
		srv2, token2 := exportTestServer(t, fake2, func(s *Server) { s.ExportMaxRows = 3 })
		code, _, _ = doExport(t, srv2, http.MethodGet, path, token2, "")
		if code != http.StatusOK {
			t.Errorf("%s at cap = %d, want 200", path, code)
		}
	}
}

func TestInventoryExportMethodNotAllowed(t *testing.T) {
	fake := newExportFakeLister(nil)
	srv, token := exportTestServer(t, fake, nil)
	for _, path := range []string{"/api/v2/reports/inventory.csv", "/api/v2/reports/inventory.json"} {
		code, _, _ := doExport(t, srv, http.MethodPost, path, token, "")
		if code != http.StatusMethodNotAllowed {
			t.Errorf("POST %s = %d, want 405", path, code)
		}
	}
}

// flushCountingWriter proves the handler flushes per page instead of
// buffering the whole export in memory before writing.
type flushCountingWriter struct {
	hdr     http.Header
	code    int
	body    strings.Builder
	flushes int
	writes  int
}

func (w *flushCountingWriter) Header() http.Header {
	if w.hdr == nil {
		w.hdr = http.Header{}
	}
	return w.hdr
}
func (w *flushCountingWriter) Write(p []byte) (int, error) {
	w.writes++
	if w.code == 0 {
		w.code = http.StatusOK
	}
	return w.body.Write(p)
}
func (w *flushCountingWriter) WriteHeader(code int) { w.code = code }
func (w *flushCountingWriter) Flush()               { w.flushes++ }

func TestInventoryExportStreamsInPages(t *testing.T) {
	const total = 5000
	nodes := make([]inventory.Node, 0, total)
	for i := total - 1; i >= 0; i-- {
		nodes = append(nodes, exportNode("lab-sim", "org-sim",
			fmt.Sprintf("node-%05d", i), fmt.Sprintf("bulk-%05d", i)))
	}
	fake := newExportFakeLister(nodes)
	srv, token := exportTestServer(t, fake, nil)

	// Drive the handler directly with a flushing writer: through the mux
	// there is no buffering either, but this writer counts page flushes.
	req := httptest.NewRequest(http.MethodGet, "/api/v2/reports/inventory.csv", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-Ctx-Org-Id", "org-sim")
	w := &flushCountingWriter{hdr: http.Header{}}
	srv.handleInventoryCSV(w, req)
	if w.code != http.StatusOK {
		t.Fatalf("bulk CSV status = %d, want 200", w.code)
	}
	body := w.body.String()
	lines := strings.Count(body, "\n")
	if lines != total+1 {
		t.Errorf("bulk CSV lines = %d, want %d (header + rows)", lines, total+1)
	}
	if !strings.HasPrefix(body, exportCSVHeader) {
		t.Error("bulk CSV missing golden header")
	}
	if !strings.Contains(body, "bulk-00000") || !strings.Contains(body, "bulk-04999") {
		t.Error("bulk CSV missing first/last rows")
	}
	calls := fake.recordedCalls()
	if len(calls) < total/DefaultExportPageSize {
		t.Errorf("lister calls = %d, want >= %d pages", len(calls), total/DefaultExportPageSize)
	}
	for i, call := range calls {
		if call.limit != DefaultExportPageSize {
			t.Errorf("call %d limit = %d, want bounded page %d (never unbounded)", i, call.limit, DefaultExportPageSize)
		}
		if call.offset != i*DefaultExportPageSize {
			t.Errorf("call %d offset = %d, want %d", i, call.offset, i*DefaultExportPageSize)
		}
		if call.org != "org-sim" {
			t.Errorf("call %d org = %q, want org-sim", i, call.org)
		}
	}
	if w.flushes == 0 {
		t.Error("export handler never flushed: not streaming")
	}
}

func TestInventoryExportStoreErrorBeforeHeaders(t *testing.T) {
	srv, token := exportTestServer(t, newExportFakeLister(nil), nil)
	srv.Store = errExportFakeLister{}
	code, body, _ := doExport(t, srv, http.MethodGet, "/api/v2/reports/inventory.csv", token, "")
	if code != http.StatusInternalServerError || !strings.Contains(body, `"store-error"`) {
		t.Errorf("failing store CSV = %d %q, want 500 store-error", code, body)
	}
	code, body, _ = doExport(t, srv, http.MethodGet, "/api/v2/reports/inventory.json", token, "")
	if code != http.StatusInternalServerError || !strings.Contains(body, `"store-error"`) {
		t.Errorf("failing store JSON = %d %q, want 500 store-error", code, body)
	}
}

type errExportFakeLister struct{}

func (errExportFakeLister) List(context.Context, string, int, int) ([]inventory.Node, int, error) {
	return nil, 0, fmt.Errorf("synthetic store failure")
}

func TestInventoryExportTrailingSlashAndUnknownSibling(t *testing.T) {
	fake := newExportFakeLister([]inventory.Node{
		exportNode("lab-sim", "org-sim", "node-001", "a"),
	})
	srv, token := exportTestServer(t, fake, nil)
	for _, path := range []string{"/api/v2/reports/inventory.csv/", "/api/v2/reports/inventory.json/"} {
		code, _, _ := doExport(t, srv, http.MethodGet, path, token, "")
		if code != http.StatusOK {
			t.Errorf("GET %s = %d, want 200", path, code)
		}
	}
	for _, path := range []string{"/api/v2/reports/inventory.csv/extra", "/api/v2/reports/other.csv", "/api/v2/reports/"} {
		code, _, _ := doExport(t, srv, http.MethodGet, path, token, "")
		if code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", path, code)
		}
	}
}
