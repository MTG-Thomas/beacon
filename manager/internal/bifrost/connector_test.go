package bifrost

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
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

type pageHistory []northbound.Page

func (pages pageHistory) ListNodes(_ context.Context, page, _ int) (northbound.Page, error) {
	if page >= len(pages) {
		return northbound.Page{}, errors.New("unexpected extra page")
	}
	return pages[page], nil
}

func TestReconcileInsertBetweenCountAndRows(t *testing.T) {
	// A store can count c, then read the first row after a sorts ahead
	// of c. This one page is indistinguishable from a stable inventory of a.
	before := []inventory.Node{fullNode("c")}
	after := []inventory.Node{fullNode("a"), before[0]}
	pages := pageHistory{pageOf(0, 1, len(before), after[:1]...)}
	conn := NewConnector(pages, "inst", "bifrost", "org")
	conn.PageSize, conn.MaxPages = 1, 1
	known := []InventoryKey{{"inst", "org", "c"}}
	got, err := conn.Reconcile(t.Context(), known)
	if err != nil || !got.CanReconcileAbsence() || !slices.Equal(got.Absent, known) {
		t.Fatalf("expected one missing key from a complete page, absent=%v err=%v", got.Absent, err)
	}
	if !got.AbsenceNeedsConfirmation() {
		t.Fatal("c remained present between the count and the row query")
	}
}

func TestReconcileSameTotalMembershipChange(t *testing.T) {
	// With a page limit of two, no request spans b and d. A source can
	// serve abc for the prefix and bcd for the suffix, even on rereads.
	// Every page matches stable abd, yet c is present in both inventories.
	known := []InventoryKey{{"inst", "org", "c"}}
	for _, size := range []int{1, 2} {
		var pages pageHistory
		const stable = "abd"
		for start := 0; start < len(stable); start += size {
			source := "abc"
			if start >= 2 {
				source = "bcd"
			}
			end := min(start+size, len(source))
			if source[start:end] != stable[start:end] || len(source) != len(stable) || !strings.Contains(source, "c") {
				t.Fatal("invalid counterexample")
			}
			p := pageOf(len(pages), size, len(source))
			for _, id := range source[start:end] {
				p.Data = append(p.Data, fullNode(string(id)))
			}
			pages = append(pages, p)
		}
		conn := NewConnector(pages, "inst", "bifrost", "org")
		conn.PageSize, conn.MaxPages = size, len(pages)
		got, err := conn.Reconcile(t.Context(), known)
		if err != nil || !got.CanReconcileAbsence() || !slices.Equal(got.Absent, known) {
			t.Fatalf("size %d: lost the complete poll's candidate, absent=%v err=%v", size, got.Absent, err)
		}
		if !got.AbsenceNeedsConfirmation() {
			t.Errorf("size %d: c was present throughout the poll but missed between pages", size)
		}
		seen, err := conn.Reconcile(t.Context(), []InventoryKey{{"inst", "org", "a"}})
		if err != nil || !seen.CanReconcileAbsence() || len(seen.Absent) != 0 || seen.AbsenceNeedsConfirmation() {
			t.Errorf("size %d: no missing keys to confirm, absent=%v err=%v", size, seen.Absent, err)
		}
	}
}

func TestReconcileInventoryHistories(t *testing.T) {
	// The source has a, b and c. Only d actually disappeared. Replay every
	// ordering, including duplicates and a missing last row. Judge coverage
	// against the source identities, independently of the poll's counters.
	source := []string{"a", "b", "c"}
	var known []InventoryKey
	for _, id := range []string{"a", "b", "c", "d"} {
		known = append(known, InventoryKey{"inst", "org", id})
	}
	check := func(t *testing.T, first, second, last string) {
		pages := pageHistory{
			pageOf(0, 2, 3, fullNode(first), fullNode(second)),
			pageOf(1, 2, 3),
		}
		if last != "" {
			pages[1].Data = append(pages[1].Data, fullNode(last))
		}
		var want []InventoryKey
		for i, id := range source {
			if id == first || id == second || id == last {
				want = append(want, known[i])
			}
		}
		c := NewConnector(pages, "inst", "bifrost", "org")
		c.PageSize = 2
		got, err := c.Reconcile(t.Context(), known)
		if len(got.Present) != len(want) || got.PagesFetched != 2 {
			t.Fatalf("received %v in %d pages, want %v in two pages", got.Present, got.PagesFetched, want)
		}
		for _, key := range want {
			if !slices.Contains(got.Present, key) {
				t.Fatalf("missing %v from %v", key, got.Present)
			}
		}
		if len(want) < len(source) {
			assertPartialPoll(t, got, err)
		} else if err != nil || !got.CanReconcileAbsence() || !slices.Equal(got.Absent, known[3:]) {
			t.Fatalf("full inventory: absent=%v err=%v, want only d", got.Absent, err)
		}
	}
	for _, first := range source {
		for _, second := range source {
			for _, last := range []string{"a", "b", "c", ""} {
				t.Run(first+second+"-"+last, func(t *testing.T) {
					check(t, first, second, last)
				})
			}
		}
	}
}

func assertPartialPoll(t *testing.T, got ReconcileResult, err error) {
	t.Helper()
	if err == nil || !got.Partial || got.Complete || got.CheckpointAdvance || got.CanReconcileAbsence() || got.Absent != nil {
		t.Fatalf("incomplete inventory: complete=%v partial=%v advance=%v absent=%v err=%v",
			got.Complete, got.Partial, got.CheckpointAdvance, got.Absent, err)
	}
}

func TestReconcileInconsistentPages(t *testing.T) {
	a, b, c, d := fullNode("a"), fullNode("b"), fullNode("c"), fullNode("d")
	for name, pages := range map[string]pageHistory{
		"short first page": {pageOf(0, 2, 3, a)},
		"empty first page": {pageOf(0, 2, 3)},
		"over total":       {pageOf(0, 2, 1, a, b)},
		"zero with data":   {pageOf(0, 2, 0, a)},
		"zero size":        {pageOf(0, 0, 1, a)},
		"oversize":         {pageOf(0, 3, 3, a, b, c)},
		"invalid identity": {pageOf(0, 2, 1, fullNode(strings.Repeat("n", 129)))},
		"shrinking":        {pageOf(0, 2, 4, a, b), pageOf(1, 2, 3, c)},
		"growing":          {pageOf(0, 2, 3, a, b), pageOf(1, 2, 4, c, d)},
	} {
		t.Run(name, func(t *testing.T) {
			conn := NewConnector(pages, "inst", "bifrost", "org")
			conn.PageSize = 2
			got, err := conn.Reconcile(t.Context(), []InventoryKey{{"inst", "org", "unseen"}})
			assertPartialPoll(t, got, err)
			if got.PagesFetched != len(pages) || got.Total != pages[len(pages)-1].Total {
				t.Fatalf("lost paging evidence: pages=%d total=%d", got.PagesFetched, got.Total)
			}
		})
	}
}

type latePage struct{ cancel context.CancelFunc }

func (p latePage) ListNodes(context.Context, int, int) (northbound.Page, error) {
	p.cancel() // The reader finishes decoding after the caller has stopped waiting.
	return pageOf(0, 50, 1, fullNode("a")), nil
}

func TestReconcileLateFinalPage(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c := NewConnector(latePage{cancel}, "inst", "bifrost", "org")
	got, err := c.Reconcile(ctx, []InventoryKey{{"inst", "org", "unseen"}})
	assertPartialPoll(t, got, err)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("lost cancellation: %v", err)
	}
}

func TestReconcileMalformedInventory(t *testing.T) {
	for name, body := range map[string]string{
		"no page":       `{"size":2,"total":0,"data":[]}`,
		"null total":    `{"page":0,"size":2,"total":null,"data":[]}`,
		"missing total": `{"page":0,"size":2,"data":[]}`,
		"unidentified":  `{"page":0,"size":2,"total":0,"data":[{}]}`,
		"two responses": `{"page":0,"total":0,"data":[]} {"page":0,"total":1,"data":[{"node-id":"a"}]}`,
		"two totals":    `{"page":0,"size":2,"total":3,"total":0,"data":[]}`,
		"two arrays":    `{"page":0,"size":2,"total":0,"data":[{"node-id":"a"}],"data":[]}`,
		"misnamed data": `{"page":0,"size":2,"total":0,"Data":[{"node-id":"a"}]}`,
		"misnamed size": `{"page":0,"Size":0,"total":1,"data":[{"node-id":"b"}]}`,
		"mixed totals":  `{"page":0,"size":2,"Total":3,"total":0,"data":[]}`,
		"two node ids":  `{"page":0,"size":2,"total":1,"data":[{"node-id":"a","node-id":"b"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			ts := legacyServer(t, []string{body}, -1, nil)
			for name, reader := range map[string]PageReader{
				"typed": newTestReader(ts.URL),
				"dual":  testRunConfig(ts.URL).dualReader(),
			} {
				t.Run(name, func(t *testing.T) {
					c := NewConnector(reader, "inst", "bifrost", "org")
					got, err := c.Reconcile(t.Context(), []InventoryKey{{"inst", "org", "a"}})
					assertPartialPoll(t, got, err)
				})
			}
		})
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
	if rec.AbsenceNeedsConfirmation() {
		t.Fatal("an explicit zero total needs no further inventory pages")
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
