package northbound

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/fixtures"
	"github.com/MTG-Thomas/beacon/manager/internal/store"
	"github.com/MTG-Thomas/beacon/manager/internal/topology"
)

func testTopoServer(t *testing.T, now time.Time) (*Server, string, *topology.Store) {
	t.Helper()
	keys, kid, secret := testKeys()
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
	ts := topology.NewStore()
	for _, o := range fixtures.Neighbors("lab-sim", "org-sim", 5) {
		if err := ts.Apply(o); err != nil {
			t.Fatal(err)
		}
	}
	for _, o := range fixtures.Neighbors("lab-sim", "org-other", 2) {
		if err := ts.Apply(o); err != nil {
			t.Fatal(err)
		}
	}
	srv := &Server{Store: st, Topo: ts, Keys: keys, Now: func() time.Time { return now }}
	token, err := Sign(kid, secret, validClaims(now))
	if err != nil {
		t.Fatal(err)
	}
	return srv, token, ts
}

func getTopo(t *testing.T, ts *httptest.Server, token, org, target string) (int, TopologyPage) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, ts.URL+target, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if org != "" {
		req.Header.Set("X-Ctx-Org-Id", org)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var p TopologyPage
	if resp.StatusCode == http.StatusOK {
		if err := json.NewDecoder(resp.Body).Decode(&p); err != nil {
			t.Fatal(err)
		}
	}
	return resp.StatusCode, p
}

func TestTopologyAllowlistedGet200(t *testing.T) {
	now := time.Now()
	srv, token, _ := testTopoServer(t, now)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	for _, target := range []string{"/api/v2/topology", "/api/v2/topology/"} {
		code, p := getTopo(t, ts, token, "org-sim", target)
		if code != http.StatusOK {
			t.Fatalf("%s = %d, want 200", target, code)
		}
		// Ring of 5: 5 links, 5 nodes, sorted.
		if len(p.Links) != 5 || len(p.Nodes) != 5 {
			t.Fatalf("%s nodes=%d links=%d, want 5/5", target, len(p.Nodes), len(p.Links))
		}
		for i := 1; i < len(p.Nodes); i++ {
			if p.Nodes[i-1].ID > p.Nodes[i].ID {
				t.Fatalf("%s nodes unsorted", target)
			}
		}
		for i := 1; i < len(p.Links); i++ {
			if p.Links[i-1].ID > p.Links[i].ID {
				t.Fatalf("%s links unsorted", target)
			}
		}
		for _, l := range p.Links {
			if l.Protocol == "" || len(l.Protocols) == 0 || l.Evidence == 0 {
				t.Fatalf("%s link missing evidence: %+v", target, l)
			}
		}
	}
}

func TestTopologyOrgScoping(t *testing.T) {
	now := time.Now()
	srv, token, _ := testTopoServer(t, now)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	code, p := getTopo(t, ts, token, "org-other", "/api/v2/topology")
	// Ring of 2 over one pair: 2 nodes, 1 canonical link (both directions merged).
	if code != http.StatusOK || len(p.Links) != 1 || len(p.Nodes) != 2 {
		t.Fatalf("org-other = %d %+v, want 2 nodes/1 link", code, p)
	}
	for _, l := range p.Links {
		if !strings.Contains(l.ID, "/org-other/") {
			t.Fatalf("org-other leaked cross-org link %q", l.ID)
		}
	}
	code, p = getTopo(t, ts, token, "org-unknown", "/api/v2/topology")
	if code != http.StatusOK || len(p.Links) != 0 || len(p.Nodes) != 0 {
		t.Fatalf("wrong-org = %d %+v, want 200 empty", code, p)
	}
	if p.Nodes == nil || p.Links == nil {
		t.Fatal("empty topology must serialize as [] not null")
	}
}

func TestTopologyNilStoreEmpty(t *testing.T) {
	now := time.Now()
	keys, kid, secret := testKeys()
	st := store.NewMemory()
	srv := &Server{Store: st, Keys: keys, Now: func() time.Time { return now }}
	token, err := Sign(kid, secret, validClaims(now))
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	code, p := getTopo(t, ts, token, "org-sim", "/api/v2/topology")
	if code != http.StatusOK || len(p.Links) != 0 || len(p.Nodes) != 0 {
		t.Fatalf("nil topo = %d %+v, want 200 empty", code, p)
	}
	if p.Nodes == nil || p.Links == nil {
		t.Fatal("nil topo must serialize as [] not null")
	}
}

func TestTopologyAuthMatrix(t *testing.T) {
	now := time.Now()
	srv, token, _ := testTopoServer(t, now)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	keys, kid, secret := testKeys()
	_ = keys
	expiredClaims := validClaims(now)
	expiredClaims.Exp = now.Add(-time.Minute).Unix()
	expired, err := Sign(kid, secret, expiredClaims)
	if err != nil {
		t.Fatal(err)
	}

	dot := strings.LastIndexByte(token, '.')
	badSig := token[:dot+1] + "A" + token[dot+2:]
	if badSig == token {
		badSig = token[:dot+1] + "B" + token[dot+2:]
	}

	cases := map[string]struct {
		token  string
		method string
		target string
		want   int
	}{
		"no-token":      {token: "", method: http.MethodGet, target: "/api/v2/topology", want: http.StatusUnauthorized},
		"bad-sig":       {token: badSig, method: http.MethodGet, target: "/api/v2/topology", want: http.StatusUnauthorized},
		"expired":       {token: expired, method: http.MethodGet, target: "/api/v2/topology", want: http.StatusUnauthorized},
		"query-token":   {token: token, method: http.MethodGet, target: "/api/v2/topology?token=" + token, want: http.StatusUnauthorized},
		"post":          {token: token, method: http.MethodPost, target: "/api/v2/topology", want: http.StatusMethodNotAllowed},
		"unknown-path":  {token: token, method: http.MethodGet, target: "/api/v2/topolog", want: http.StatusNotFound},
		"no-bearer-kit": {token: token, method: http.MethodGet, target: "/api/v2/topology/", want: http.StatusOK},
	}
	_ = keys
	for name, c := range cases {
		req, _ := http.NewRequest(c.method, ts.URL+c.target, nil)
		if c.token != "" {
			req.Header.Set("Authorization", "Bearer "+c.token)
		}
		if name == "no-token" {
			req.Header.Del("Authorization")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != c.want {
			t.Errorf("%s = %d, want %d", name, resp.StatusCode, c.want)
		}
	}
}

func TestTopologyBoundedSize(t *testing.T) {
	now := time.Now()
	srv, token, _ := testTopoServer(t, now)
	// org-sim holds 5 links: cap below that and the snapshot must fail
	// closed instead of serializing an unbounded map.
	srv.TopoMaxLinks = 2
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	if code, _ := getTopo(t, ts, token, "org-sim", "/api/v2/topology"); code != http.StatusBadRequest {
		t.Fatalf("over-link-cap = %d, want 400", code)
	}
	srv.TopoMaxLinks = 0
	srv.TopoMaxNodes = 2
	if code, _ := getTopo(t, ts, token, "org-sim", "/api/v2/topology"); code != http.StatusBadRequest {
		t.Fatalf("over-node-cap = %d, want 400", code)
	}
}

func TestTopologyServesIngestedLinks(t *testing.T) {
	now := time.Now()
	keys, kid, secret := testKeys()
	st := store.NewMemory()
	ts := topology.NewStore()
	srv := &Server{Store: st, Topo: ts, Keys: keys, Now: func() time.Time { return now }}
	token, err := Sign(kid, secret, validClaims(now))
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := httptest.NewServer(srv.Handler())
	defer httpSrv.Close()

	// Nothing ingested yet: empty topology.
	code, p := getTopo(t, httpSrv, token, "org-sim", "/api/v2/topology")
	if code != http.StatusOK || len(p.Links) != 0 {
		t.Fatalf("pre-ingest = %d %+v, want 200 empty", code, p)
	}
	// Ingest through the store the handler snapshots: the next GET serves
	// the links, scoped to their org.
	if err := ts.Ingest(fixtures.Neighbors("lab-sim", "org-sim", 3)); err != nil {
		t.Fatal(err)
	}
	code, p = getTopo(t, httpSrv, token, "org-sim", "/api/v2/topology")
	if code != http.StatusOK || len(p.Links) != 3 || len(p.Nodes) != 3 {
		t.Fatalf("post-ingest = %d %+v, want 200 with 3 nodes/3 links", code, p)
	}
	code, p = getTopo(t, httpSrv, token, "org-other", "/api/v2/topology")
	if code != http.StatusOK || len(p.Links) != 0 || len(p.Nodes) != 0 {
		t.Fatalf("wrong-org = %d %+v, want 200 empty", code, p)
	}
}

func TestTopologyReaderRoundTrip(t *testing.T) {
	now := time.Now()
	srv, _, _ := testTopoServer(t, now)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	_, kid, secret := testKeys()
	r := &Reader{
		BaseURL: ts.URL, OrgID: "org-sim",
		KeyID: kid, Secret: secret,
		Iss: "beacon-test", CID: "cid-stable-1", AppVer: "1.0.0",
		HTTP: NewHTTPClient(0), Now: func() time.Time { return now },
	}
	p, err := r.GetTopology(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Links) != 5 || len(p.Nodes) != 5 {
		t.Fatalf("reader topology = %d nodes %d links, want 5/5", len(p.Nodes), len(p.Links))
	}
}

func TestNodesRouteUnchanged(t *testing.T) {
	// The topology slice must leave the existing nodes route byte-identical:
	// same envelope keys, same paging, same default sort.
	now := time.Now()
	srv, token, _ := testTopoServer(t, now)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v2/nodes?page=0&size=2", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("nodes GET = %d, want 200", resp.StatusCode)
	}
	var raw map[string]json.RawMessage
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"page", "size", "total", "data"} {
		if _, ok := raw[k]; !ok {
			t.Fatalf("nodes envelope lost key %q: %v", k, raw)
		}
	}
	if len(raw) != 4 {
		t.Fatalf("nodes envelope changed: %v", raw)
	}
}
