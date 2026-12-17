package bifrost

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/fixtures"
	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
	"github.com/MTG-Thomas/beacon/manager/internal/northbound"
	"github.com/MTG-Thomas/beacon/manager/internal/store"
)

// requestLog records what the fake northbound server saw, race-safely.
type requestLog struct {
	mu    sync.Mutex
	hits  int
	auths []string
	orgs  []string
}

func (l *requestLog) record(r *http.Request) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.hits++
	l.auths = append(l.auths, r.Header.Get("Authorization"))
	l.orgs = append(l.orgs, r.Header.Get("X-Ctx-Org-Id"))
}

func (l *requestLog) snapshot() (hits int, auths, orgs []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.hits, append([]string(nil), l.auths...), append([]string(nil), l.orgs...)
}

// fakeNodesServer serves predetermined northbound pages over httptest.
// failPage (>=0) answers HTTP 500 for that page. It stands in for the
// Beacon northbound API only; no live Bifrost is involved.
func fakeNodesServer(t *testing.T, pages []northbound.Page, failPage int, log *requestLog) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if log != nil {
			log.record(r)
		}
		if r.URL.Path != "/api/v2/nodes" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		page, err := strconv.Atoi(r.URL.Query().Get("page"))
		if err != nil || page < 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		size, err := strconv.Atoi(r.URL.Query().Get("size"))
		if err != nil || size < 1 {
			size = northbound.DefaultPageSize
		}
		if page == failPage {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"boom"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if page < len(pages) {
			_ = json.NewEncoder(w).Encode(pages[page])
			return
		}
		total := 0
		if len(pages) > 0 {
			total = pages[len(pages)-1].Total
		}
		_ = json.NewEncoder(w).Encode(northbound.Page{Page: page, Size: size, Total: total, Data: []inventory.Node{}})
	}))
	t.Cleanup(ts.Close)
	return ts
}

func newTestReader(baseURL string) *northbound.Reader {
	return &northbound.Reader{
		BaseURL: baseURL, OrgID: "org-sim",
		KeyID: "test-key-1", Secret: []byte(testSecret),
		Iss: "beacon-test", CID: "cid-stable-1", AppVer: "1.0.0",
		HTTP: northbound.NewHTTPClient(0),
		Now:  func() time.Time { return fixedTime },
	}
}

func testConnector(baseURL, beaconOrg string) *Connector {
	r := newTestReader(baseURL)
	r.OrgID = beaconOrg
	return &Connector{
		Reader:       r,
		InstanceID:   "bifrost-instance-1",
		BifrostOrgID: "bifrost-org-9",
		BeaconOrgID:  beaconOrg,
		Now:          func() time.Time { return fixedTime },
	}
}

func pageOf(page, size, total int, nodes ...inventory.Node) northbound.Page {
	if nodes == nil {
		nodes = []inventory.Node{}
	}
	return northbound.Page{Page: page, Size: size, Total: total, Data: nodes}
}

func TestPollMultiPageViaNorthboundServer(t *testing.T) {
	secret := []byte(testSecret)
	keys := map[string][]byte{"test-key-1": secret}
	st := store.NewMemory()
	ctx := context.Background()
	for _, n := range fixtures.Nodes("lab-sim", "org-sim", 7) {
		if err := st.Upsert(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	srv := &northbound.Server{Store: st, Keys: keys, Now: func() time.Time { return fixedTime }}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	c := testConnector(ts.URL, "org-sim")
	c.PageSize = 3

	res, err := c.Poll(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Complete || res.Partial || !res.CheckpointAdvance() {
		t.Fatalf("poll = complete:%v partial:%v, want complete non-partial", res.Complete, res.Partial)
	}
	if len(res.Observations) != 7 || res.PagesFetched != 3 || res.Total != 7 {
		t.Fatalf("poll observations=%d pages=%d total=%d, want 7/3/7", len(res.Observations), res.PagesFetched, res.Total)
	}
	for i, o := range res.Observations {
		wantID := "node-00" + strconv.Itoa(i+1)
		if o.BeaconNodeID != wantID || o.InstanceID != "bifrost-instance-1" || o.BeaconOrgID != "org-sim" || o.BifrostOrgID != "bifrost-org-9" {
			t.Fatalf("obs[%d] key = %+v bifrostOrg=%q, want %s under bifrost-instance-1/org-sim/bifrost-org-9", i, o.Key(), o.BifrostOrgID, wantID)
		}
		if o.ObservedAt == nil || !o.ObservedAt.Equal(fixedTime) {
			t.Fatalf("obs[%d] ObservedAt = %v, want poll time %v", i, o.ObservedAt, fixedTime)
		}
		wantPage := i / 3
		if o.Provenance.Page != wantPage {
			t.Fatalf("obs[%d] provenance page = %d, want %d", i, o.Provenance.Page, wantPage)
		}
	}

	known := []InventoryKey{
		{InstanceID: "bifrost-instance-1", BeaconOrgID: "org-sim", BeaconNodeID: "node-001"},
		{InstanceID: "bifrost-instance-1", BeaconOrgID: "org-sim", BeaconNodeID: "node-999"},
		{InstanceID: "bifrost-instance-1", BeaconOrgID: "org-sim", BeaconNodeID: "node-999"}, // duplicate known
		{}, // invalid known: ignored
	}
	rec, err := c.Reconcile(ctx, known)
	if err != nil {
		t.Fatal(err)
	}
	if !rec.Complete || rec.Partial || !rec.CheckpointAdvance || !rec.CanReconcileAbsence() {
		t.Fatalf("reconcile complete=%v partial=%v advance=%v", rec.Complete, rec.Partial, rec.CheckpointAdvance)
	}
	if len(rec.Present) != 7 {
		t.Fatalf("Present = %d, want 7", len(rec.Present))
	}
	if len(rec.Absent) != 1 || rec.Absent[0].BeaconNodeID != "node-999" {
		t.Fatalf("Absent = %+v, want only node-999", rec.Absent)
	}
}

func TestPollDeduplicatesAcrossPages(t *testing.T) {
	dup := fullNode("node-002")
	dup.Name = "dup-name"
	pages := []northbound.Page{
		pageOf(0, 2, 4, fullNode("node-001"), fullNode("node-002")),
		pageOf(1, 2, 4, dup, fullNode("node-003")),
		pageOf(2, 2, 4, fullNode("node-004")),
	}
	ts := fakeNodesServer(t, pages, -1, &requestLog{})
	c := testConnector(ts.URL, "org-sim")
	c.PageSize = 2

	res, err := c.Poll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !res.Complete || res.PagesFetched != 3 {
		t.Fatalf("poll complete=%v pages=%d, want complete/3 (result %+v)", res.Complete, res.PagesFetched, res)
	}
	if len(res.Observations) != 4 {
		t.Fatalf("observations = %d, want 4 unique", len(res.Observations))
	}
	if res.DuplicatesSkipped != 1 {
		t.Fatalf("DuplicatesSkipped = %d, want 1", res.DuplicatesSkipped)
	}
	// First occurrence wins.
	if res.Observations[1].BeaconNodeID != "node-002" || res.Observations[1].Name != "node-002-name" {
		t.Fatalf("node-002 observation = %+v, want first occurrence", res.Observations[1])
	}
}

func TestPollEmptyInventoryComplete(t *testing.T) {
	pages := []northbound.Page{pageOf(0, 50, 0)}
	ts := fakeNodesServer(t, pages, -1, &requestLog{})
	c := testConnector(ts.URL, "org-sim")

	known := []InventoryKey{
		{InstanceID: "bifrost-instance-1", BeaconOrgID: "org-sim", BeaconNodeID: "node-001"},
	}
	rec, err := c.Reconcile(context.Background(), known)
	if err != nil {
		t.Fatal(err)
	}
	if !rec.Complete || rec.Partial || !rec.CheckpointAdvance {
		t.Fatalf("empty poll must be complete and checkpoint-advancing: %+v", rec)
	}
	if len(rec.Observations) != 0 || len(rec.Present) != 0 {
		t.Fatalf("empty inventory: observations=%d present=%d, want 0/0", len(rec.Observations), len(rec.Present))
	}
	// Absence is reconciled only because the poll completed.
	if len(rec.Absent) != 1 || rec.Absent[0].BeaconNodeID != "node-001" {
		t.Fatalf("Absent = %+v, want node-001 from a complete empty poll", rec.Absent)
	}
}

func TestPollPartialFailureMidPaginationNoDelete(t *testing.T) {
	pages := []northbound.Page{
		pageOf(0, 2, 4, fullNode("node-001"), fullNode("node-002")),
		pageOf(1, 2, 4, fullNode("node-003"), fullNode("node-004")),
	}
	ts := fakeNodesServer(t, pages, 1, &requestLog{}) // page 1 fails with HTTP 500
	c := testConnector(ts.URL, "org-sim")
	c.PageSize = 2

	known := []InventoryKey{
		{InstanceID: "bifrost-instance-1", BeaconOrgID: "org-sim", BeaconNodeID: "node-001"},
		{InstanceID: "bifrost-instance-1", BeaconOrgID: "org-sim", BeaconNodeID: "node-003"},
		{InstanceID: "bifrost-instance-1", BeaconOrgID: "org-sim", BeaconNodeID: "node-004"},
	}
	rec, err := c.Reconcile(context.Background(), known)
	if err == nil {
		t.Fatal("partial poll: expected error, got nil")
	}
	if !rec.Partial || rec.Complete {
		t.Fatalf("reconcile partial=%v complete=%v, want explicit partial", rec.Partial, rec.Complete)
	}
	if rec.CheckpointAdvance || rec.CanReconcileAbsence() {
		t.Fatalf("partial poll must not advance checkpoint or reconcile absence")
	}
	if rec.Absent != nil {
		t.Fatalf("Absent = %+v, want nil on partial poll (no deletes)", rec.Absent)
	}
	if rec.PagesFetched != 1 || len(rec.Observations) != 2 || len(rec.Present) != 2 {
		t.Fatalf("pages=%d observations=%d present=%d, want 1/2/2 (page 0 only)", rec.PagesFetched, len(rec.Observations), len(rec.Present))
	}
	// Nothing is marked offline from a partial poll.
	for _, o := range rec.Observations {
		if o.Health == "offline" || o.Reachability == "unreachable" {
			t.Fatalf("partial poll fabricated offline state: %+v", o)
		}
	}
}

func TestPollNoSecretOrTokenInOutput(t *testing.T) {
	labeled := fullNode("node-001")
	labeled.Labels = map[string]string{
		"token":      "label-secret-token-value",
		"credential": "label-secret-credential-value",
	}
	pages := []northbound.Page{pageOf(0, 50, 1, labeled)}
	log := &requestLog{}
	ts := fakeNodesServer(t, pages, -1, log)
	c := testConnector(ts.URL, "org-sim")

	res, err := c.Poll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Observations) != 1 {
		t.Fatalf("observations = %d, want 1", len(res.Observations))
	}
	_, auths, orgs := log.snapshot()
	if len(auths) == 0 || !strings.HasPrefix(auths[0], "Bearer ") {
		t.Fatalf("fake server saw no bearer token; test cannot prove it absent from output")
	}
	if len(orgs) == 0 || orgs[0] != "org-sim" {
		t.Fatalf("fake server org header = %v, want [org-sim] (explicit Reader org scope)", orgs)
	}
	token := strings.TrimPrefix(auths[0], "Bearer ")
	raw, err := json.Marshal(res.Observations)
	if err != nil {
		t.Fatal(err)
	}
	// "synthetic-fixture" is the source node's own Source string, which
	// provenance does not carry over; labels are dropped too.
	for _, secret := range []string{testSecret, token, "label-secret-token-value", "label-secret-credential-value", "synthetic-fixture"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("normalized output %s leaks %q", raw, secret)
		}
	}
}

func TestPollRejectsCrossOriginRedirect(t *testing.T) {
	var evilHit atomic.Bool
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		evilHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer evil.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v2/nodes" {
			http.Redirect(w, r, evil.URL+"/steal", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer redirector.Close()

	c := testConnector(redirector.URL, "org-sim")
	res, err := c.Poll(context.Background())
	if err == nil {
		t.Fatal("cross-origin redirect: expected Poll error, got nil")
	}
	if !res.Partial || res.Complete || res.CheckpointAdvance() {
		t.Fatalf("cross-origin redirect poll = %+v, want explicit partial", res)
	}
	if evilHit.Load() {
		t.Fatal("cross-origin redirect reached the foreign origin")
	}
}

func TestPollBounds(t *testing.T) {
	t.Run("page size too large makes no requests", func(t *testing.T) {
		log := &requestLog{}
		ts := fakeNodesServer(t, []northbound.Page{pageOf(0, 50, 0)}, -1, log)
		c := testConnector(ts.URL, "org-sim")
		c.PageSize = northbound.MaxPageSize + 1
		res, err := c.Poll(context.Background())
		if err == nil || !res.Partial || res.Complete {
			t.Fatalf("err=%v result=%+v, want partial error", err, res)
		}
		if hits, _, _ := log.snapshot(); hits != 0 {
			t.Fatalf("fake server hits = %d, want 0 (rejected locally)", hits)
		}
	})

	t.Run("max pages exceeded is partial", func(t *testing.T) {
		pages := []northbound.Page{
			pageOf(0, 1, 99, fullNode("node-001")),
			pageOf(1, 1, 99, fullNode("node-002")),
			pageOf(2, 1, 99, fullNode("node-003")),
			pageOf(3, 1, 99, fullNode("node-004")),
			pageOf(4, 1, 99, fullNode("node-005")),
		}
		ts := fakeNodesServer(t, pages, -1, &requestLog{})
		c := testConnector(ts.URL, "org-sim")
		c.PageSize = 1
		c.MaxPages = 2
		res, err := c.Poll(context.Background())
		if err == nil || !res.Partial || res.Complete {
			t.Fatalf("err=%v result=%+v, want partial bound error", err, res)
		}
		if res.PagesFetched != 2 || len(res.Observations) != 2 {
			t.Fatalf("pages=%d observations=%d, want 2/2 at the bound", res.PagesFetched, len(res.Observations))
		}
	})

	t.Run("missing mapping makes no requests", func(t *testing.T) {
		log := &requestLog{}
		ts := fakeNodesServer(t, []northbound.Page{pageOf(0, 50, 0)}, -1, log)
		c := testConnector(ts.URL, "org-sim")
		c.BifrostOrgID = ""
		res, err := c.Poll(context.Background())
		if err == nil || !res.Partial {
			t.Fatalf("err=%v result=%+v, want partial error", err, res)
		}
		if hits, _, _ := log.snapshot(); hits != 0 {
			t.Fatalf("fake server hits = %d, want 0", hits)
		}
	})

	t.Run("nil reader is partial", func(t *testing.T) {
		c := &Connector{InstanceID: "i", BifrostOrgID: "b", BeaconOrgID: "o"}
		res, err := c.Poll(context.Background())
		if err == nil || !res.Partial || res.Complete {
			t.Fatalf("err=%v result=%+v, want partial error", err, res)
		}
	})
}

func TestPollContextTimeoutReportsPartial(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done() // block until the client gives up
	}))
	defer ts.Close()

	c := testConnector(ts.URL, "org-sim")
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	res, err := c.Poll(ctx)
	if err == nil || !res.Partial || res.Complete {
		t.Fatalf("err=%v result=%+v, want partial timeout", err, res)
	}
	if res.PagesFetched != 0 || len(res.Observations) != 0 {
		t.Fatalf("timed-out poll = %+v, want no pages/observations", res)
	}
}
