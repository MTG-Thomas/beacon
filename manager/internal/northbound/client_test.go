package northbound

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/fixtures"
	"github.com/MTG-Thomas/beacon/manager/internal/store"
)

func TestReaderListAndListAll(t *testing.T) {
	now := time.Now()
	keys, kid, secret := testKeys()
	st := store.NewMemory()
	ctx := context.Background()
	for _, n := range fixtures.Nodes("lab-sim", "org-sim", 7) {
		if err := st.Upsert(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	srv := &Server{Store: st, Keys: keys, Now: func() time.Time { return now }}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	r := &Reader{
		BaseURL: ts.URL, OrgID: "org-sim",
		KeyID: kid, Secret: secret,
		Iss: "beacon-test", CID: "cid-stable-1", AppVer: "1.0.0",
		HTTP: NewHTTPClient(0), Now: func() time.Time { return now },
	}
	p, err := r.ListNodes(ctx, 0, 3)
	if err != nil {
		t.Fatal(err)
	}
	if p.Total != 7 || len(p.Data) != 3 || p.Data[0].Key.NodeID != "node-001" {
		t.Fatalf("page = %+v", p)
	}
	all, err := r.ListAll(ctx, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 7 {
		t.Fatalf("ListAll = %d, want 7", len(all))
	}
	for i := 1; i < len(all); i++ {
		if all[i-1].Key.NodeID > all[i].Key.NodeID {
			t.Fatalf("ListAll unsorted at %d", i)
		}
	}
}

func TestReaderRejectsCrossOriginRedirect(t *testing.T) {
	now := time.Now()
	keys, kid, secret := testKeys()
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer evil.Close()
	st := store.NewMemory()
	srv := &Server{Store: st, Keys: keys, Now: func() time.Time { return now }}
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v2/nodes" {
			http.Redirect(w, r, evil.URL+"/steal", http.StatusFound)
			return
		}
		srv.Handler().ServeHTTP(w, r)
	}))
	defer redirector.Close()

	r := &Reader{
		BaseURL: redirector.URL,
		KeyID:   kid, Secret: secret,
		Iss: "beacon-test", CID: "cid-stable-1", AppVer: "1.0.0",
		HTTP: NewHTTPClient(0), Now: func() time.Time { return now },
	}
	if _, err := r.ListNodes(context.Background(), 0, 10); err == nil {
		t.Fatal("expected cross-origin redirect rejection")
	}
}

func TestReaderBoundsSize(t *testing.T) {
	r := &Reader{}
	if _, err := r.ListNodes(context.Background(), 0, MaxPageSize+1); err == nil {
		t.Fatal("expected size bound error")
	}
	if _, err := r.ListNodes(context.Background(), -1, 10); err == nil {
		t.Fatal("expected negative page error")
	}
}
