package bifrost

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/northbound"
)

// legacyCapture records what the fake legacy-shaped server saw.
type legacyCapture struct {
	mu     sync.Mutex
	hits   int
	tokens []string
	orgs   []string
}

func (c *legacyCapture) record(r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.hits++
	c.tokens = append(c.tokens, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	c.orgs = append(c.orgs, r.Header.Get("X-Ctx-Org-Id"))
}

func (c *legacyCapture) snapshot() (int, []string, []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits, append([]string(nil), c.tokens...), append([]string(nil), c.orgs...)
}

// legacyServer serves raw JSON paging bodies (not northbound.Page
// structs) so tests can include fields the rewrite never emits and
// shapes it would never produce. It verifies the bearer exactly as the
// rewrite does (northbound.Verify) and requires the org header, so a
// poll only completes if signing and scoping match northbound.Reader.
// failPage >= 0 answers HTTP 500 for that page.
func legacyServer(t *testing.T, pages []string, failPage int, capRec *legacyCapture) *httptest.Server {
	t.Helper()
	return legacyServerAt(t, pages, failPage, capRec, fixedTime)
}

func legacyServerAt(t *testing.T, pages []string, failPage int, capRec *legacyCapture, verifyAt time.Time) *httptest.Server {
	t.Helper()
	keys := map[string][]byte{"test-key-1": []byte(testSecret)}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if capRec != nil {
			capRec.record(r)
		}
		if r.URL.Path != "/api/v2/nodes" && r.URL.Path != "/api/v2/nodes/" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if _, err := northbound.Verify(token, keys, verifyAt); err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthenticated"}`))
			return
		}
		if r.Header.Get("X-Ctx-Org-Id") == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		page, err := strconv.Atoi(r.URL.Query().Get("page"))
		if err != nil || page < 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if page == failPage {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"boom"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if page < len(pages) {
			_, _ = w.Write([]byte(pages[page]))
			return
		}
		_, _ = w.Write([]byte(`{"page":` + strconv.Itoa(page) + `,"size":50,"total":0,"data":[]}`))
	}))
	t.Cleanup(ts.Close)
	return ts
}

func testRunConfig(baseURL string) RunConfig {
	return RunConfig{
		BaseURL:           baseURL,
		OrgID:             "legacy-org-7",
		InstanceID:        "parity-lab",
		KeyID:             "test-key-1",
		Secret:            []byte(testSecret),
		PageSize:          2,
		AllowInsecureHTTP: true, // httptest loopback only
		Now:               func() time.Time { return fixedTime },
	}
}

const legacyPage0 = `{"page":0,"size":2,"total":4,"data":[` +
	`{"instance":"legacy-inst","org":"legacy-org","node-id":"node-001","name":"sw1","ip":"198.51.100.1","model":"CBS350-8P","type":"switch","reachability":"reachable","health":"ok","schemaVersion":"v1","source":"legacy-beacon","labels":{"site":"lab"},"version":7,"lastSeen":"2026-12-10T09:00:00Z","firmware":"2.12.1","serialNumber":"SN-001","macAddress":"02:00:00:00:00:01"},` +
	`{"node-id":"node-002","type":"router"}` +
	`]}`

func assertNoSecrets(t *testing.T, surfaces ...string) {
	t.Helper()
	for _, s := range surfaces {
		if strings.Contains(s, testSecret) {
			t.Fatalf("surface leaks the access key secret: %s", s)
		}
	}
}

func TestPollLegacyShapedInventoryComplete(t *testing.T) {
	pages := []string{
		legacyPage0,
		`{"page":1,"size":2,"total":4,"data":[` +
			`{"node-id":"node-001","name":"dup-should-drop"},` +
			`{"node-id":"node-003","name":"sw3","ip":"198.51.100.3","type":"host","reachability":"reachable","health":"ok"}` +
			`]}`,
		`{"page":2,"size":2,"total":4,"data":[` +
			`{"node-id":"node-004","name":"sw4","type":"switch"},` +
			`{"node-id":"node-004","name":"within-page-dup"}` +
			`]}`,
	}
	capRec := &legacyCapture{}
	ts := legacyServer(t, pages, -1, capRec)

	res, err := testRunConfig(ts.URL).Poll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	sum := res.Summary
	if !sum.Complete || res.Partial {
		t.Fatalf("summary complete=%v partial=%v, want complete poll", sum.Complete, res.Partial)
	}
	// 4 unique nodes, 3 pages, 1 cross-page + 1 within-page duplicate dropped.
	if sum.Pages != 3 || sum.Nodes != 4 || sum.DuplicateIDsDropped != 2 {
		t.Fatalf("summary = %+v, want pages=3 nodes=4 duplicate_ids_dropped=2", sum)
	}
	if sum.TookMs != 0 {
		t.Fatalf("took_ms = %d, want 0 under the fixed test clock", sum.TookMs)
	}
	if !strings.HasPrefix(sum.Digest, "sha256:") || sum.Digest != Digest(res.Observations) {
		t.Fatalf("summary digest = %q, want sha256 over the observations", sum.Digest)
	}

	byID := map[string]Observation{}
	for _, o := range res.Observations {
		byID[o.BeaconNodeID] = o
	}
	if len(byID) != 4 {
		t.Fatalf("observations = %d unique, want 4", len(byID))
	}
	n1 := byID["node-001"]
	if n1.Name != "sw1" {
		t.Fatalf("node-001 name = %q, want first occurrence sw1", n1.Name)
	}
	if n1.InstanceID != "parity-lab" || n1.BeaconOrgID != "legacy-org-7" || n1.BifrostOrgID != "legacy-org-7" {
		t.Fatalf("node-001 key = %+v, want caller mapping (bifrost org defaults to --org)", n1.Key())
	}
	if n1.Type != "switch" || n1.Provenance.SourceSchemaVersion != "v1" {
		t.Fatalf("node-001 type/schema = %q/%q, want verbatim switch/v1", n1.Type, n1.Provenance.SourceSchemaVersion)
	}
	// Missing fields stay missing on the minimal legacy node.
	n2raw, err := json.Marshal(byID["node-002"])
	if err != nil {
		t.Fatal(err)
	}
	for _, absent := range []string{`"name":`, `"ip":`, `"model":`, `"reachability":`, `"health":`} {
		if strings.Contains(string(n2raw), absent) {
			t.Fatalf("node-002 JSON %s contains %s; missing must stay missing", n2raw, absent)
		}
	}
	if byID["node-002"].Type != "router" {
		t.Fatalf("node-002 type = %q, want router preserved verbatim", byID["node-002"].Type)
	}

	// Extra legacy fields, labels, and the unmapped source are ignored:
	// none of their values may appear in normalized output.
	raw, err := json.Marshal(res.Observations)
	if err != nil {
		t.Fatal(err)
	}
	for _, leaked := range []string{"firmware", "SN-001", "02:00:00:00:00:01", "legacy-beacon", `"labels"`} {
		if strings.Contains(string(raw), leaked) {
			t.Fatalf("normalized output contains unmapped legacy data %q: %s", leaked, raw)
		}
	}
	_, tokens, orgs := capRec.snapshot()
	if len(tokens) == 0 {
		t.Fatal("legacy fake saw no bearer token; cannot prove non-leakage")
	}
	for _, o := range orgs {
		if o != "legacy-org-7" {
			t.Fatalf("x-ctx-org-id = %q, want legacy-org-7 on every request", o)
		}
	}
	assertNoSecrets(t, string(raw), sum.Digest)
	for _, tok := range tokens {
		if strings.Contains(string(raw), tok) {
			t.Fatalf("normalized output leaks the signed token")
		}
	}
}

func TestPollPartialOnMidPaginationFailure(t *testing.T) {
	pages := []string{
		legacyPage0,
		`{"page":1,"size":2,"total":4,"data":[]}`, // never reached: HTTP 500
	}
	capRec := &legacyCapture{}
	ts := legacyServer(t, pages, 1, capRec)

	res, err := testRunConfig(ts.URL).Poll(context.Background())
	if err == nil {
		t.Fatal("partial poll: expected error, got nil")
	}
	if res.Summary.Complete || !res.Partial {
		t.Fatalf("summary complete=%v partial=%v, want explicit partial", res.Summary.Complete, res.Partial)
	}
	if res.Summary.Pages != 1 || res.Summary.Nodes != 2 {
		t.Fatalf("summary = %+v, want pages=1 nodes=2 (page 0 only)", res.Summary)
	}
	_, tokens, _ := capRec.snapshot()
	assertNoSecrets(t, err.Error())
	for _, tok := range tokens {
		if strings.Contains(err.Error(), tok) {
			t.Fatal("partial-poll error leaks the signed token")
		}
	}
}

func TestPollEmptyInventoryDigest(t *testing.T) {
	ts := legacyServer(t, []string{`{"page":0,"size":2,"total":0,"data":[]}`}, -1, &legacyCapture{})
	cfg := testRunConfig(ts.URL)
	cfg.PageSize = 50
	res, err := cfg.Poll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !res.Summary.Complete || res.Summary.Pages != 1 || res.Summary.Nodes != 0 {
		t.Fatalf("summary = %+v, want complete/1/0", res.Summary)
	}
	const emptyDigest = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if res.Summary.Digest != emptyDigest {
		t.Fatalf("empty digest = %q, want %q", res.Summary.Digest, emptyDigest)
	}
}

func TestDigestStableAcrossPageOrderAndPollTime(t *testing.T) {
	node := func(id, name string) string {
		return `{"node-id":"` + id + `","name":"` + name + `","type":"switch","reachability":"reachable","health":"ok"}`
	}
	// Same inventory, different grouping/order and different poll time.
	tsA := legacyServer(t, []string{
		`{"page":0,"size":2,"total":3,"data":[` + node("node-001", "a") + `,` + node("node-002", "b") + `]}`,
		`{"page":1,"size":2,"total":3,"data":[` + node("node-003", "c") + `]}`,
	}, -1, &legacyCapture{})
	tsB := legacyServerAt(t, []string{
		`{"page":0,"size":2,"total":3,"data":[` + node("node-003", "c") + `,` + node("node-001", "a") + `]}`,
		`{"page":1,"size":2,"total":3,"data":[` + node("node-002", "b") + `]}`,
	}, -1, &legacyCapture{}, fixedTime.Add(3*time.Hour))

	resA, err := testRunConfig(tsA.URL).Poll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	cfgB := testRunConfig(tsB.URL)
	cfgB.Now = func() time.Time { return fixedTime.Add(3 * time.Hour) }
	resB, err := cfgB.Poll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !resA.Summary.Complete || !resB.Summary.Complete {
		t.Fatalf("both polls must complete: %+v / %+v", resA.Summary, resB.Summary)
	}
	if resA.Summary.Digest != resB.Summary.Digest {
		t.Fatalf("digests differ across page order/poll time:\n A=%s\n B=%s", resA.Summary.Digest, resB.Summary.Digest)
	}
	// A changed field must change the digest (digest is content, not identity only).
	changed := append([]Observation(nil), resA.Observations...)
	changed[0].Name += "-changed"
	if Digest(changed) == resA.Summary.Digest {
		t.Fatal("digest did not change when a carried field changed")
	}
}

func TestMappingErrorsNameTheField(t *testing.T) {
	cases := []struct {
		name string
		page string
		want string
	}{
		{"ip numeric", `{"page":0,"size":1,"total":1,"data":[{"node-id":"n1","ip":123}]}`, `"ip"`},
		{"type array", `{"page":0,"size":1,"total":1,"data":[{"node-id":"n1","type":["switch"]}]}`, `"type"`},
		{"identity under id", `{"page":0,"size":1,"total":1,"data":[{"id":"n1","name":"x"}]}`, `"id"`},
		{"identity under nodeId", `{"page":0,"size":1,"total":1,"data":[{"nodeId":"n1"}]}`, `"nodeId"`},
		{"missing identity", `{"page":0,"size":1,"total":1,"data":[{"name":"x"}]}`, `"node-id"`},
		{"node-id numeric", `{"page":0,"size":1,"total":1,"data":[{"node-id":42}]}`, `"node-id"`},
		{"lastSeen numeric", `{"page":0,"size":1,"total":1,"data":[{"node-id":"n1","lastSeen":1798000000}]}`, `"lastSeen"`},
		{"lastSeen unparseable", `{"page":0,"size":1,"total":1,"data":[{"node-id":"n1","lastSeen":"last tuesday"}]}`, `"lastSeen"`},
		{"total string", `{"page":0,"size":1,"total":"1","data":[{"node-id":"n1"}]}`, `"total"`},
		{"missing data nonempty", `{"page":0,"size":1,"total":3}`, `"data"`},
		{"data object", `{"page":0,"size":1,"total":1,"data":{"node-id":"n1"}}`, `"data"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			capRec := &legacyCapture{}
			ts := legacyServer(t, []string{tc.page}, -1, capRec)
			cfg := testRunConfig(ts.URL)
			cfg.PageSize = 1
			res, err := cfg.Poll(context.Background())
			if err == nil {
				t.Fatalf("expected mapping error, got complete result %+v", res.Summary)
			}
			if !strings.Contains(err.Error(), "mapping error") || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want mapping error naming field %s", err.Error(), tc.want)
			}
			if res.Summary.Complete {
				t.Fatalf("mapping-error poll must not report complete: %+v", res.Summary)
			}
			_, tokens, _ := capRec.snapshot()
			assertNoSecrets(t, err.Error())
			for _, tok := range tokens {
				if strings.Contains(err.Error(), tok) {
					t.Fatal("mapping error leaks the signed token")
				}
			}
		})
	}
}

func TestHTTPRefusedUnlessAllowed(t *testing.T) {
	capRec := &legacyCapture{}
	ts := legacyServer(t, []string{`{"page":0,"size":50,"total":0,"data":[]}`}, -1, capRec)

	cfg := testRunConfig(ts.URL)
	cfg.AllowInsecureHTTP = false
	cfg.PageSize = 50
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "allow-insecure-http") {
		t.Fatalf("Validate error = %v, want http refusal naming --allow-insecure-http", err)
	}
	if _, err := cfg.Poll(context.Background()); err == nil {
		t.Fatal("http poll without the lab flag: expected refusal, got success")
	}
	if hits, _, _ := capRec.snapshot(); hits != 0 {
		t.Fatalf("refused http poll reached the server %d times, want 0", hits)
	}
}

func TestDualReaderRejectsCrossOriginRedirect(t *testing.T) {
	var evilMu sync.Mutex
	evilHits := 0
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		evilMu.Lock()
		evilHits++
		evilMu.Unlock()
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

	cfg := testRunConfig(redirector.URL)
	cfg.PageSize = 50
	res, err := cfg.Poll(context.Background())
	if err == nil {
		t.Fatal("cross-origin redirect: expected Poll error, got nil")
	}
	if res.Summary.Complete || !res.Partial {
		t.Fatalf("cross-origin poll summary=%+v partial=%v, want incomplete partial", res.Summary, res.Partial)
	}
	evilMu.Lock()
	defer evilMu.Unlock()
	if evilHits != 0 {
		t.Fatal("cross-origin redirect reached the foreign origin")
	}
}

func TestDualReaderSameOriginRedirectResigns(t *testing.T) {
	keys := map[string][]byte{"test-key-1": []byte(testSecret)}
	var mu sync.Mutex
	var slashAuths []string
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/nodes":
			http.Redirect(w, r, "/api/v2/nodes/?"+r.URL.RawQuery, http.StatusFound)
			return
		case "/api/v2/nodes/":
			mu.Lock()
			slashAuths = append(slashAuths, r.Header.Get("Authorization"))
			mu.Unlock()
			token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if _, err := northbound.Verify(token, keys, fixedTime); err != nil {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"page":0,"size":50,"total":0,"data":[]}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	cfg := testRunConfig(srv.URL)
	cfg.PageSize = 50
	res, err := cfg.Poll(context.Background())
	if err != nil {
		t.Fatalf("same-origin trailing-slash redirect must poll successfully: %v", err)
	}
	if !res.Summary.Complete {
		t.Fatalf("summary = %+v, want complete after same-origin redirect", res.Summary)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(slashAuths) == 0 || !strings.HasPrefix(slashAuths[0], "Bearer ") {
		t.Fatalf("redirected request lost the bearer; auths=%v", slashAuths)
	}
}
