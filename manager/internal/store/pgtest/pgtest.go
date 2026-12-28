// Package pgtest gives tests the disposable PostgreSQL database.
package pgtest

import (
	"context"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

var lock struct {
	sync.Mutex
	conn *pgx.Conn // open until the process ends, which releases the lock
}

// DSN returns BEACON_PG_DSN, or skips the test when it is unset.
//
// The tests clear and count whole tables, and go test runs packages side by
// side. The first call therefore waits until no other test process uses the
// database, and keeps it until this process ends. Call DSN before starting the
// test's own timeout.
func DSN(t testing.TB) string {
	t.Helper()
	dsn := os.Getenv("BEACON_PG_DSN")
	if dsn == "" {
		t.Skip("BEACON_PG_DSN unset: unit gates run without Postgres")
	}
	lock.Lock()
	defer lock.Unlock()
	if lock.conn != nil {
		return dsn
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("connect to BEACON_PG_DSN: %v", err)
	}
	// pgstore migrations use the same first number with 1.
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock(1650811758, 2)"); err != nil {
		_ = conn.Close(context.Background())
		t.Fatalf("wait for the other tests that use BEACON_PG_DSN: %v", err)
	}
	lock.conn = conn
	return dsn
}
