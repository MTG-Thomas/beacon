package main

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/fixtures"
	"github.com/MTG-Thomas/beacon/manager/internal/store/pgstore"
)

// observationFromNode must carry every fixture display field into the
// durable observation; a dropped field would silently blank a pg column.
func TestObservationFromNode(t *testing.T) {
	n := fixtures.Nodes("lab-sim", "org-sim", 1)[0]
	o := observationFromNode(n)
	if o.Key != n.Key || o.Name != n.Name || o.IP != n.IP || o.Model != n.Model ||
		o.Type != n.Type || o.Reachability != n.Reachability || o.Health != n.Health ||
		o.SchemaVersion != n.SchemaVersion || o.Source != n.Source || !o.LastSeen.Equal(n.LastSeen) {
		t.Fatalf("observation lost fields:\nnode=%+v\nobs=%+v", n, o)
	}
	if err := o.Validate(); err != nil {
		t.Fatalf("seed observation invalid: %v", err)
	}
}

// Full seed path against real Postgres: fixtures -> ApplyObservation ->
// List serves them with display fields. Runs only with BEACON_PG_DSN
// (CI postgres service container); plain go test skips it.
func TestSeedAgainstPostgres(t *testing.T) {
	dsn := os.Getenv("BEACON_PG_DSN")
	if dsn == "" {
		t.Skip("BEACON_PG_DSN unset: unit gates run without Postgres")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s, err := pgstore.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if err := s.Truncate(ctx); err != nil {
		t.Fatal(err)
	}
	for _, n := range fixtures.Nodes("lab-seed", "org-seed", 3) {
		if _, err := s.ApplyObservation(ctx, observationFromNode(n)); err != nil {
			t.Fatal(err)
		}
	}
	page, total, err := s.List(ctx, "org-seed", 0, 10)
	if err != nil || total != 3 {
		t.Fatalf("List = %d, %v; want total 3", total, err)
	}
	if page[0].Key.NodeID != "node-001" || page[0].Name == "" || page[0].Model == "" {
		t.Fatalf("page[0] = %+v, want node-001 with display fields", page[0])
	}
}
