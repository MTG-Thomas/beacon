package enroll

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"
)

// TestListNetworksOrgScopeAndSort covers the admin list read: sorted by
// id, empty org = all organizations, a set org filters, an unknown org
// is empty (never another org's rows).
func TestListNetworksOrgScopeAndSort(t *testing.T) {
	st := NewMemoryStore()
	ctx := context.Background()
	for _, n := range []Network{
		{ID: "net-b", Name: "B", OrgID: "org-sim"},
		{ID: "net-a", Name: "A", OrgID: "org-sim"},
		{ID: "net-c", Name: "C", OrgID: "org-other"},
	} {
		if err := st.UpsertNetwork(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	all, err := st.ListNetworks(ctx, "")
	if err != nil || len(all) != 3 || all[0].ID != "net-a" || all[1].ID != "net-b" || all[2].ID != "net-c" {
		t.Fatalf("all = %+v, %v", all, err)
	}
	sim, err := st.ListNetworks(ctx, "org-sim")
	if err != nil || len(sim) != 2 || sim[0].ID != "net-a" || sim[1].ID != "net-b" {
		t.Fatalf("org-sim = %+v, %v", sim, err)
	}
	none, err := st.ListNetworks(ctx, "org-unknown")
	if err != nil || len(none) != 0 {
		t.Fatalf("unknown org = %+v, %v; want empty", none, err)
	}
}

// TestVerifyTouchesLastUsed proves the last-used bookkeeping: unused at
// issuance, stamped on the first successful Verify, untouched by a
// failed Verify.
func TestVerifyTouchesLastUsed(t *testing.T) {
	st, _, iss := testSetup(t)
	ctx := context.Background()
	got, err := iss.Issue(ctx, "net-001", "org-sim", "admin-1", ExpectedProductID, "v1", "net-001")
	if err != nil {
		t.Fatal(err)
	}
	rec, err := st.GetKey(ctx, got.KeyID)
	if err != nil {
		t.Fatal(err)
	}
	if !rec.LastUsedAt.IsZero() {
		t.Fatalf("fresh key LastUsedAt = %v, want zero", rec.LastUsedAt)
	}
	if iss.Verify(ctx, got.KeyID, "wrong-secret") {
		t.Fatal("wrong secret verified")
	}
	rec, _ = st.GetKey(ctx, got.KeyID)
	if !rec.LastUsedAt.IsZero() {
		t.Fatalf("failed verify stamped LastUsedAt = %v", rec.LastUsedAt)
	}
	if !iss.Verify(ctx, got.KeyID, got.Secret) {
		t.Fatal("correct secret rejected")
	}
	rec, _ = st.GetKey(ctx, got.KeyID)
	// testSetup pins the issuer clock at Unix 1700000000.
	if rec.LastUsedAt.Unix() != 1700000000 {
		t.Fatalf("LastUsedAt = %v, want issuer now", rec.LastUsedAt)
	}
}

// TestTouchKeyUnknownIsNotFound: the touch is best-effort bookkeeping;
// an unknown key reports ErrNotFound and creates nothing.
func TestTouchKeyUnknownIsNotFound(t *testing.T) {
	st := NewMemoryStore()
	if err := st.TouchKey(context.Background(), "ak-nope", time.Now()); err != ErrNotFound {
		t.Fatalf("TouchKey err = %v, want ErrNotFound", err)
	}
}

// TestMemoryStoreConcurrentListTouch is race-detector fodder: concurrent
// upserts, lists, touches and issued-key reads must stay consistent.
func TestMemoryStoreConcurrentListTouch(t *testing.T) {
	st, _, iss := testSetup(t)
	ctx := context.Background()
	got, err := iss.Issue(ctx, "net-001", "org-sim", "admin-1", ExpectedProductID, "v1", "net-001")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				_ = st.UpsertNetwork(ctx, Network{ID: fmt.Sprintf("net-x-%d", n), Name: "X", OrgID: "org-sim"})
				_, _ = st.ListNetworks(ctx, "org-sim")
				_ = st.TouchKey(ctx, got.KeyID, time.Now())
				_, _ = st.GetKey(ctx, got.KeyID)
			}
		}(i)
	}
	wg.Wait()
	rec, err := st.GetKey(ctx, got.KeyID)
	if err != nil || rec.LastUsedAt.IsZero() {
		t.Fatalf("key after churn = %+v, %v", rec, err)
	}
}
