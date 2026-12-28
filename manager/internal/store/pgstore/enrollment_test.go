package pgstore

import (
	"context"
	"crypto/rand"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/enroll"
)

// Keep these tests independent of the inventory and outbox fixtures. Each
// run owns only the networks with its random prefix and never truncates.
func openEnrollmentPG(t *testing.T, ctx context.Context) *Store {
	t.Helper()
	s, err := Open(ctx, dsn(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestPostgresEnrollmentLifecycle(t *testing.T) {
	dsn(t) // may wait, so before the timeout starts
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	s := openEnrollmentPG(t, ctx)
	org := "enroll-" + rand.Text()
	n := enroll.Network{ID: org + "-b", Name: "East", OrgID: org}
	a := enroll.Network{ID: org + "-a", Name: "West", OrgID: org}
	for _, network := range []enroll.Network{n, a} {
		if err := s.UpsertNetwork(ctx, network); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = s.DeleteNetwork(ctx, network.ID) }()
	}
	ca, err := enroll.LoadCA([]byte("-----BEGIN CERTIFICATE-----\nsynthetic\n-----END CERTIFICATE-----\n"))
	if err != nil {
		t.Fatal(err)
	}
	created := time.Now().UTC().Truncate(time.Microsecond)
	now := created
	issuer := &enroll.Issuer{Store: s, CA: ca, Now: func() time.Time { return now }}
	issue := func() enroll.Issuance {
		t.Helper()
		out, err := issuer.Issue(ctx, n.ID, n.OrgID, "lab", enroll.ExpectedProductID, "v1", n.ID)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	first := issue()
	if !first.IsNew || first.Secret == "" || issuer.Verify(ctx, first.KeyID, "wrong") {
		t.Fatal("expected a new issuance and rejection of an incorrect secret")
	}
	k, err := s.GetKey(ctx, first.KeyID)
	if err != nil || k.CreatedBy != "lab" || !k.CreatedAt.Equal(created) || !k.NeverExpires ||
		!k.LastUsedAt.IsZero() || k.SecretHash != enroll.HashSecret(first.Secret) {
		t.Fatalf("unexpected initial key state: %v", err)
	}
	collision := k
	collision.NetworkID = a.ID
	collision.SecretHash = enroll.HashSecret(rand.Text())
	if err := s.PutKey(ctx, collision); !errors.Is(err, enroll.ErrInvalidNetwork) {
		t.Fatalf("key ID reused across networks: %v", err)
	}
	if _, err := s.GetKeyByNetwork(ctx, a.ID); !errors.Is(err, enroll.ErrNotFound) {
		t.Fatalf("unexpected key on second network: %v", err)
	}
	now = created.Add(time.Minute)
	if !issuer.Verify(ctx, first.KeyID, first.Secret) {
		t.Fatal("issued key did not verify")
	}
	if err := s.TouchKey(ctx, first.KeyID, created); err != nil {
		t.Fatal(err)
	}
	n.Name = "East renamed"
	if err := s.UpsertNetwork(ctx, n); err != nil {
		t.Fatal(err)
	}
	other := enroll.Network{ID: n.ID, Name: "New owner", OrgID: org + "-other"}
	if err := s.UpsertNetwork(ctx, other); !errors.Is(err, enroll.ErrInvalidOrg) {
		t.Fatalf("network owner change: %v", err)
	}
	if got, err := s.ListNetworks(ctx, org); err != nil || !slices.Equal(got, []enroll.Network{a, n}) {
		t.Fatalf("unexpected network list after rename: %v", err)
	}
	if got, err := s.ListNetworks(ctx, other.OrgID); err != nil || len(got) != 0 {
		t.Fatalf("unexpected network list for other org: %v", err)
	}

	// Close the pool and apply the migrations again, as on manager restart.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openEnrollmentPG(t, ctx)
	issuer.Store = s
	repeat := issue()
	if repeat.IsNew || repeat.KeyID != first.KeyID || repeat.Secret != "" {
		t.Fatal("reissuance replaced the key or disclosed a secret")
	}
	k.LastUsedAt = now
	if got, err := s.GetKeyByNetwork(ctx, n.ID); err != nil || got != k {
		t.Fatalf("key state or last use changed on restart: %v", err)
	}
	if !issuer.Verify(ctx, first.KeyID, first.Secret) {
		t.Fatal("issued key did not survive restart")
	}
	for range 2 {
		if err := issuer.RevokeNetwork(ctx, n.ID); err != nil {
			t.Fatal(err)
		}
	}
	if issuer.Verify(ctx, first.KeyID, first.Secret) {
		t.Fatal("revoked key still verifies")
	}
	next := issue()
	if !next.IsNew || next.KeyID == first.KeyID || next.Secret == "" {
		t.Fatal("expected a fresh key after revocation")
	}
	if err := s.DeleteNetwork(ctx, n.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetKey(ctx, next.KeyID); !errors.Is(err, enroll.ErrNotFound) {
		t.Fatalf("key after network deletion: %v", err)
	}
	if err := s.TouchKey(ctx, next.KeyID, now); !errors.Is(err, enroll.ErrNotFound) {
		t.Fatalf("touch after network deletion: %v", err)
	}
	if _, err := s.GetNetwork(ctx, n.ID); !errors.Is(err, enroll.ErrNotFound) {
		t.Fatalf("get after network deletion: %v", err)
	}
}

func TestPostgresEnrollmentConcurrentPut(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	s := openEnrollmentPG(t, ctx)
	n := enroll.Network{ID: rand.Text(), Name: "Lab", OrgID: rand.Text()}
	k := enroll.KeyRecord{NetworkID: n.ID, KeyID: rand.Text(), OrgID: n.OrgID, CreatedAt: time.Now().UTC().Truncate(time.Microsecond)}
	if err := s.PutKey(ctx, k); !errors.Is(err, enroll.ErrNotFound) {
		t.Fatalf("key without network: %v", err)
	}
	if err := s.UpsertNetwork(ctx, n); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.DeleteNetwork(ctx, n.ID) }()
	wrong := k
	wrong.OrgID = n.OrgID + "-other"
	if err := s.PutKey(ctx, wrong); !errors.Is(err, enroll.ErrInvalidOrg) {
		t.Fatalf("key with mismatched owner: %v", err)
	}

	type result struct {
		key enroll.KeyRecord
		err error
	}
	start := make(chan struct{})
	results := make(chan result, 8)
	for range cap(results) {
		candidate := k
		candidate.KeyID = rand.Text()
		candidate.SecretHash = enroll.HashSecret(rand.Text())
		go func() {
			<-start
			results <- result{candidate, s.PutKey(ctx, candidate)}
		}()
	}
	close(start)
	var winner enroll.KeyRecord
	for range cap(results) {
		r := <-results
		if r.err == nil && winner.KeyID == "" {
			winner = r.key
		} else if !errors.Is(r.err, enroll.ErrInvalidNetwork) {
			t.Errorf("expected a single winning insert and conflicts for the rest: %v", r.err)
		}
	}
	if got, err := s.GetKeyByNetwork(ctx, n.ID); winner.KeyID == "" || err != nil || got != winner {
		t.Fatalf("stored key differs from winning insert: %v", err)
	}
}
