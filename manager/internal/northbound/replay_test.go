package northbound

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/fixtures"
	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
	"github.com/MTG-Thomas/beacon/manager/internal/session"
	"github.com/MTG-Thomas/beacon/manager/internal/store"
)

// Boot empty, replay Slice-1-shaped fixtures, and prove repeat runs yield
// identical inventory snapshots and session event logs.
func TestReplayDeterministic(t *testing.T) {
	now := fixtures.FixedTime()
	replay := func() ([]inventory.Node, []session.Event) {
		st := store.NewMemory()
		reg := session.New(func() time.Time { return now })
		ctx := context.Background()
		for _, n := range fixtures.Nodes25() {
			if err := st.Upsert(ctx, n); err != nil {
				t.Fatal(err)
			}
		}
		if err := fixtures.ReplaySequence(reg, "02:00:5e:10:00:01", 3); err != nil {
			t.Fatal(err)
		}
		return st.Snapshot(), reg.Events()
	}
	nodesA, eventsA := replay()
	nodesB, eventsB := replay()
	if len(nodesA) != 25 || len(nodesB) != 25 {
		t.Fatalf("nodes = %d, %d; want 25 each", len(nodesA), len(nodesB))
	}
	for i := range nodesA {
		if !reflect.DeepEqual(nodesA[i], nodesB[i]) {
			t.Fatalf("node %d differs", i)
		}
	}
	if len(eventsA) == 0 || !reflect.DeepEqual(eventsA, eventsB) {
		t.Fatalf("session events differ:\n%s\nvs\n%s", toJSON(t, eventsA), toJSON(t, eventsB))
	}
}

func toJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// End-to-end: allowlisted GET serves the replayed 25 nodes with correct
// zero-based paging; wrong-org filters to empty; unauthenticated fails.
func TestEndToEnd25Nodes(t *testing.T) {
	now := time.Now()
	keys, kid, secret := testKeys()
	st := store.NewMemory()
	ctx := context.Background()
	for _, n := range fixtures.Nodes25() {
		if err := st.Upsert(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	srv := &Server{Store: st, Keys: keys, Now: func() time.Time { return now }}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	token, err := Sign(kid, secret, validClaims(now))
	if err != nil {
		t.Fatal(err)
	}
	get := func(org string, page, size int, withAuth bool) (int, Page) {
		req, _ := http.NewRequest(http.MethodGet,
			ts.URL+"/api/v2/nodes?page=0&size=0", nil)
		// Build the query explicitly to avoid fmt formatting issues.
		q := req.URL.Query()
		q.Set("page", strconv.Itoa(page))
		q.Set("size", strconv.Itoa(size))
		req.URL.RawQuery = q.Encode()
		if withAuth {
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
		var p Page
		if resp.StatusCode == http.StatusOK {
			if err := json.NewDecoder(resp.Body).Decode(&p); err != nil {
				t.Fatal(err)
			}
		}
		return resp.StatusCode, p
	}
	if code, _ := get("", 0, 10, false); code != http.StatusUnauthorized {
		t.Fatalf("no-auth = %d, want 401", code)
	}
	if code, p := get("org-sim", 0, 10, true); code != http.StatusOK || p.Total != 25 || len(p.Data) != 10 {
		t.Fatalf("page0 = %d %+v", code, p)
	}
	if code, p := get("org-sim", 2, 10, true); code != http.StatusOK || len(p.Data) != 5 || p.Data[0].Key.NodeID != "node-021" {
		t.Fatalf("page2 = %d %+v", code, p)
	}
	if code, p := get("org-nope", 0, 10, true); code != http.StatusOK || p.Total != 0 || len(p.Data) != 0 {
		t.Fatalf("wrong-org = %d %+v, want 200 empty", code, p)
	}
}
