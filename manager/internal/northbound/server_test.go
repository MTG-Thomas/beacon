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
)

func testServer(t *testing.T, now time.Time) (*Server, string) {
	t.Helper()
	keys, kid, secret := testKeys()
	st := store.NewMemory()
	ctx := context.Background()
	for _, n := range fixtures.Nodes("lab-sim", "org-sim", 5) {
		if err := st.Upsert(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	// Second org proves scoping.
	for _, n := range fixtures.Nodes("lab-sim", "org-other", 2) {
		if err := st.Upsert(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	srv := &Server{Store: st, Keys: keys, Now: func() time.Time { return now }}
	token, err := Sign(kid, secret, validClaims(now))
	if err != nil {
		t.Fatal(err)
	}
	return srv, token
}

func TestAllowlistedGet200(t *testing.T) {
	now := time.Now()
	srv, token := testServer(t, now)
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
		t.Fatalf("GET = %d, want 200", resp.StatusCode)
	}
	var p Page
	if err := json.NewDecoder(resp.Body).Decode(&p); err != nil {
		t.Fatal(err)
	}
	if p.Page != 0 || p.Size != 2 || p.Total != 7 || len(p.Data) != 2 {
		t.Fatalf("page = %+v", p)
	}
	// Default sort is by ID.
	if p.Data[0].Key.NodeID > p.Data[1].Key.NodeID {
		t.Fatalf("unsorted data = %+v", p.Data)
	}
}

func TestUnauthenticated401(t *testing.T) {
	now := time.Now()
	srv, _ := testServer(t, now)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	resp, err := http.Get(ts.URL + "/api/v2/nodes")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no-token GET = %d, want 401", resp.StatusCode)
	}
}

func TestBadSig401(t *testing.T) {
	now := time.Now()
	srv, token := testServer(t, now)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	bad := func() string {
		// Tamper the FIRST signature character (see TestVerifyRejects):
		// a last-char swap is a no-op ~1/16 of the time.
		dot := strings.LastIndexByte(token, '.')
		rep := byte('A')
		if token[dot+1] == 'A' {
			rep = 'B'
		}
		return token[:dot+1] + string(rep) + token[dot+2:]
	}()
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v2/nodes", nil)
	req.Header.Set("Authorization", "Bearer "+bad)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad-sig GET = %d, want 401", resp.StatusCode)
	}
}

func TestWrongOrgFiltered(t *testing.T) {
	now := time.Now()
	srv, token := testServer(t, now)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v2/nodes?page=0&size=50", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-Ctx-Org-Id", "org-unknown")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("wrong-org GET = %d, want 200 empty", resp.StatusCode)
	}
	var p Page
	if err := json.NewDecoder(resp.Body).Decode(&p); err != nil {
		t.Fatal(err)
	}
	if p.Total != 0 || len(p.Data) != 0 {
		t.Fatalf("wrong-org leaked %+v", p)
	}
}

func TestOrgScoping(t *testing.T) {
	now := time.Now()
	srv, token := testServer(t, now)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v2/nodes?page=0&size=50", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-Ctx-Org-Id", "org-other")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var p Page
	if err := json.NewDecoder(resp.Body).Decode(&p); err != nil {
		t.Fatal(err)
	}
	if p.Total != 2 {
		t.Fatalf("org-other total = %d, want 2", p.Total)
	}
	for _, n := range p.Data {
		if n.Key.Org != "org-other" {
			t.Fatalf("leaked org %+v", n)
		}
	}
}

func TestQueryTokenRejected(t *testing.T) {
	now := time.Now()
	srv, token := testServer(t, now)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	// Even with a valid header, a query-string token must fail closed.
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v2/nodes?token="+token, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("query-token GET = %d, want 401", resp.StatusCode)
	}
}

func TestMethodAndPathAllowlist(t *testing.T) {
	now := time.Now()
	srv, token := testServer(t, now)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v2/nodes", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST = %d, want 405", resp.StatusCode)
	}
	resp2, err := http.Get(ts.URL + "/api/v2/unknown")
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown path = %d, want 404", resp2.StatusCode)
	}
}

func TestBoundedPages(t *testing.T) {
	now := time.Now()
	srv, token := testServer(t, now)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	for _, target := range []string{
		"/api/v2/nodes?page=-1",
		"/api/v2/nodes?size=0",
		"/api/v2/nodes?size=1000",
		"/api/v2/nodes?page=9999",
		"/api/v2/nodes?sort=evil",
	} {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+target, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", target, resp.StatusCode)
		}
	}
}
