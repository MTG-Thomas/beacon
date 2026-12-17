// Package pgstore is the Postgres 17 implementation of store.Store for
// Swarm Slice 4: nodes + durable outbox in one logical store, stdlib shape
// (database/sql-free: one maintained driver, jackc/pgx, does the wire and
// TLS work a hand-rolled client would get wrong). Schema lives in
// manager/migrations/001_inventory_outbox.sql and is embedded here so the
// binary and the migration can never drift.
package pgstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
	"github.com/MTG-Thomas/beacon/manager/internal/store"
	"github.com/MTG-Thomas/beacon/manager/migrations"
)

// Apply the embedded inventory and enrollment DDL idempotently in order.
var schemas = mustSchemas(
	"001_inventory_outbox.sql",
	"002_inventory_display.sql",
	"003_enroll_keys.sql",
	"004_enrollment_usage.sql",
	"005_fleet.sql",
)

func mustSchemas(names ...string) []string {
	out := make([]string, 0, len(names))
	for _, name := range names {
		buf, err := migrations.FS.ReadFile(name)
		if err != nil {
			panic(fmt.Sprintf("pgstore: embedded schema missing: %v", err))
		}
		out = append(out, string(buf))
	}
	return out
}

// Store implements store.Store on a pgx pool.
type Store struct {
	pool *pgxpool.Pool
	// pingFn is the health-probe seam: Open binds it to pool.Ping, and
	// unit tests bind a fake so ok/failing health is provable without a
	// database. Nil falls back to pool.Ping.
	pingFn func(ctx context.Context) error
}

// Compile-time checks that Store satisfies the health ports.
var (
	_ store.Pinger      = (*Store)(nil)
	_ store.NodeCounter = (*Store)(nil)
)

// Open connects, applies the embedded schema idempotently, and returns a
// handle. dsn example: "postgres://beacon@127.0.0.1:5432/beacon?sslmode=disable".
// Ephemeral environments use trust auth on loopback (no literals in the
// repo); production uses sslmode=verify-full with environment-supplied
// credentials. No secrets are logged or stored here.
func Open(ctx context.Context, dsn string) (*Store, error) {
	return OpenWithWait(ctx, dsn, 0)
}

// OpenWithWait allows a headless database Service to acquire its first
// ready endpoint. Only the initial ping waits, never a schema operation.
func OpenWithWait(ctx context.Context, dsn string, wait time.Duration) (*Store, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("pgstore: parse dsn: %w", err)
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("pgstore: connect: %w", err)
	}
	if err := initialPing(ctx, pool.Ping, wait, time.Second); err != nil {
		pool.Close()
		return nil, fmt.Errorf("pgstore: ping: %w", err)
	}
	if err := migrate(ctx, pool); err != nil {
		pool.Close()
		return nil, err
	}
	return &Store{pool: pool, pingFn: pool.Ping}, nil
}

func migrate(ctx context.Context, pool *pgxpool.Pool) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// Serialize competing cold starts, including 001's trigger replacement.
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(1650811758, 1)"); err != nil {
		return err
	}
	for i, schema := range schemas {
		if _, err := tx.Exec(ctx, schema); err != nil {
			return fmt.Errorf("pgstore: migrate %03d: %w", i+1, err)
		}
	}
	return tx.Commit(ctx)
}

func initialPing(ctx context.Context, ping func(context.Context) error, wait, interval time.Duration) error {
	if wait <= 0 {
		return ping(ctx)
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	for {
		err := ping(ctx)
		var dns *net.DNSError
		if !errors.As(err, &dns) && !errors.Is(err, syscall.ECONNREFUSED) {
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w (last ping: %v)", ctx.Err(), err)
		case <-time.After(interval):
		}
	}
}

// Compile-time check that Store satisfies the metrics outbox port
// (Stats below); the health ports are asserted in pgstore_test.go.
var _ store.OutboxStats = (*Store)(nil)

// Ping implements store.Pinger: one bounded pool Ping. Side-effect free
// (no writes); the caller bounds it with ctx.
func (s *Store) Ping(ctx context.Context) error {
	if s.pingFn != nil {
		if err := s.pingFn(ctx); err != nil {
			return fmt.Errorf("pgstore: ping: %w", err)
		}
		return nil
	}
	if s.pool == nil {
		return errors.New("pgstore: pool is nil")
	}
	if err := s.pool.Ping(ctx); err != nil {
		return fmt.Errorf("pgstore: ping: %w", err)
	}
	return nil
}

// NodeCount implements store.NodeCounter: a single aggregate over the
// nodes table (index-only where the planner allows), never a row scan
// into memory. The /healthz handler calls it at most once per cache TTL,
// not per request. Side-effect free.
func (s *Store) NodeCount(ctx context.Context) (int64, error) {
	var n int64
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM nodes`).Scan(&n); err != nil {
		return 0, fmt.Errorf("pgstore: node count: %w", err)
	}
	return n, nil
}

// Close releases the pool.
func (s *Store) Close() error {
	s.pool.Close()
	return nil
}

// Truncate wipes slice-4 tables. Tests only: restores a blank slate
// between cases without dropping the schema.
func (s *Store) Truncate(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, `TRUNCATE nodes, outbox, applied_events RESTART IDENTITY`)
	return err
}

// ApplyObservation implements store.Store atomically: node upsert + exactly
// one outbox row commit together, or neither does.
func (s *Store) ApplyObservation(ctx context.Context, obs inventory.Observation) (store.Event, error) {
	if err := obs.Validate(); err != nil {
		return store.Event{}, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return store.Event{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	ev, err := applyObservationTx(ctx, tx, obs)
	if err != nil {
		return store.Event{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return store.Event{}, fmt.Errorf("pgstore: commit: %w", err)
	}
	return ev, nil
}

func applyObservationTx(ctx context.Context, tx pgx.Tx, obs inventory.Observation) (store.Event, error) {
	labels, err := json.Marshal(obs.Labels)
	if err != nil {
		return store.Event{}, err
	}
	var n inventory.Node
	var version int64
	var lastSeen time.Time
	err = tx.QueryRow(ctx, `
INSERT INTO nodes(instance, org, node_id, reachability, health, labels, last_seen, version,
    name, ip, model, type, schema_version, source, updated_at)
VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7,1,$8,$9,$10,$11,$12,$13,now())
ON CONFLICT (instance, org, node_id) DO UPDATE SET
    reachability = EXCLUDED.reachability,
    health       = EXCLUDED.health,
    labels       = EXCLUDED.labels,
    last_seen    = EXCLUDED.last_seen,
    name         = EXCLUDED.name,
    ip           = EXCLUDED.ip,
    model        = EXCLUDED.model,
    type         = EXCLUDED.type,
    schema_version = EXCLUDED.schema_version,
    source       = EXCLUDED.source,
    version      = nodes.version + 1,
    updated_at   = now()
RETURNING reachability, health, labels::text, last_seen, version,
    name, ip, model, type, schema_version, source`,
		obs.Key.Instance, obs.Key.Org, obs.Key.NodeID,
		obs.Reachability, obs.Health, string(labels), obs.LastSeen.UTC(),
		obs.Name, obs.IP, obs.Model, obs.Type, obs.SchemaVersion, obs.Source,
	).Scan(&n.Reachability, &n.Health, &labels, &lastSeen, &version,
		&n.Name, &n.IP, &n.Model, &n.Type, &n.SchemaVersion, &n.Source)
	if err != nil {
		return store.Event{}, fmt.Errorf("pgstore: upsert node: %w", err)
	}
	n.Key = obs.Key
	n.LastSeen = lastSeen.UTC()
	n.Version = version
	if err := json.Unmarshal(labels, &n.Labels); err != nil {
		return store.Event{}, fmt.Errorf("pgstore: decode labels: %w", err)
	}

	var seq uint64
	if err := tx.QueryRow(ctx, `SELECT nextval('outbox_seq')`).Scan(&seq); err != nil {
		return store.Event{}, fmt.Errorf("pgstore: nextval: %w", err)
	}
	snap := store.SnapshotOf(n)
	payload, err := json.Marshal(snap)
	if err != nil {
		return store.Event{}, err
	}
	ev := store.Event{
		Seq:         seq,
		EventID:     fmt.Sprintf("evt-%010d", seq),
		OrderingKey: obs.Key.Canonical(),
		Kind:        "node.upserted",
		Payload:     snap,
		State:       store.StatePending,
	}
	if err := tx.QueryRow(ctx, `
INSERT INTO outbox(seq, event_id, ordering_key, kind, payload, state, next_due)
VALUES ($1,$2,$3,$4,$5::jsonb,$6,now())
RETURNING next_due, created_at`,
		ev.Seq, ev.EventID, ev.OrderingKey, ev.Kind, string(payload), ev.State,
	).Scan(&ev.NextDue, &ev.CreatedAt); err != nil {
		return store.Event{}, fmt.Errorf("pgstore: insert outbox: %w", err)
	}
	return ev, nil
}

// Claim implements store.Store: due pending rows in seq order, leased to
// Consumer. SKIP LOCKED keeps racing consumers disjoint.
func (s *Store) Claim(ctx context.Context, opts store.ClaimOpts) ([]store.Event, error) {
	if opts.BatchSize < 1 {
		return nil, errors.New("pgstore: BatchSize must be >= 1 (explicit backpressure bound)")
	}
	if opts.Consumer == "" {
		return nil, errors.New("pgstore: Consumer is empty")
	}
	lease := opts.Lease
	if lease <= 0 {
		lease = time.Minute
	}
	cutoff := time.Now().UTC().Add(-lease)
	rows, err := s.pool.Query(ctx, `
WITH due AS (
    SELECT seq FROM outbox
    WHERE state = 'pending' AND next_due <= now()
      AND (claimed_at IS NULL OR claimed_at < $2)
    ORDER BY seq LIMIT $1
    FOR UPDATE SKIP LOCKED
)
UPDATE outbox o SET claimed_at = now(), claimed_by = $3
FROM due WHERE o.seq = due.seq
RETURNING o.seq, o.event_id, o.ordering_key, o.kind, o.payload::text,
          o.state, o.attempts, o.last_error, o.next_due, o.created_at`,
		opts.BatchSize, cutoff, opts.Consumer)
	if err != nil {
		return nil, fmt.Errorf("pgstore: claim: %w", err)
	}
	defer rows.Close()
	var out []store.Event
	for rows.Next() {
		var ev store.Event
		var payload string
		if err := rows.Scan(&ev.Seq, &ev.EventID, &ev.OrderingKey, &ev.Kind,
			&payload, &ev.State, &ev.Attempts, &ev.LastError, &ev.NextDue, &ev.CreatedAt); err != nil {
			return nil, fmt.Errorf("pgstore: claim scan: %w", err)
		}
		if err := json.Unmarshal([]byte(payload), &ev.Payload); err != nil {
			return nil, fmt.Errorf("pgstore: claim payload: %w", err)
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

// Ack implements store.Store. Acking a done row is a no-op; acking a dead
// row is refused (forensics state).
func (s *Store) Ack(ctx context.Context, seq uint64) error {
	tag, err := s.pool.Exec(ctx,
		`UPDATE outbox SET state='done', claimed_at=NULL WHERE seq=$1 AND state='pending'`, seq)
	if err != nil {
		return fmt.Errorf("pgstore: ack: %w", err)
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	var state string
	err = s.pool.QueryRow(ctx, `SELECT state FROM outbox WHERE seq=$1`, seq).Scan(&state)
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("%w: seq %d", store.ErrNotFound, seq)
	}
	if err != nil {
		return fmt.Errorf("pgstore: ack state: %w", err)
	}
	if state == store.StateDone {
		return nil
	}
	return fmt.Errorf("pgstore: ack refused on %s seq %d", state, seq)
}

// Fail implements store.Store.
func (s *Store) Fail(ctx context.Context, seq uint64, policy store.RetryPolicy, errMsg string) (string, int, error) {
	policy.Validate()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var state string
	var attempts int
	err = tx.QueryRow(ctx, `SELECT state, attempts FROM outbox WHERE seq=$1 FOR UPDATE`, seq).
		Scan(&state, &attempts)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", 0, fmt.Errorf("%w: seq %d", store.ErrNotFound, seq)
	}
	if err != nil {
		return "", 0, fmt.Errorf("pgstore: fail lock: %w", err)
	}
	if state != store.StatePending {
		_ = tx.Rollback(ctx)
		return state, attempts, nil
	}
	attempts++
	newState := store.StatePending
	var nextDue time.Time
	if attempts >= policy.MaxAttempts {
		newState = store.StateDead
		nextDue = time.Now().UTC()
		if _, err := tx.Exec(ctx,
			`UPDATE outbox SET state=$2, attempts=$3, last_error=$4, claimed_at=NULL, claimed_by='' WHERE seq=$1`,
			seq, newState, attempts, errMsg); err != nil {
			return "", 0, fmt.Errorf("pgstore: fail dead: %w", err)
		}
	} else {
		// The claim is released: redelivery is governed purely by the
		// backoff horizon, never by the old lease.
		nextDue = time.Now().UTC().Add(policy.Delay(attempts + 1))
		if _, err := tx.Exec(ctx,
			`UPDATE outbox SET attempts=$2, last_error=$3, next_due=$4, claimed_at=NULL, claimed_by='' WHERE seq=$1`,
			seq, attempts, errMsg, nextDue); err != nil {
			return "", 0, fmt.Errorf("pgstore: fail retry: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return "", 0, fmt.Errorf("pgstore: fail commit: %w", err)
	}
	return newState, attempts, nil
}

// MarkApplied implements store.Store via INSERT ... ON CONFLICT DO NOTHING.
func (s *Store) MarkApplied(ctx context.Context, consumer, eventID string) (bool, error) {
	tag, err := s.pool.Exec(ctx,
		`INSERT INTO applied_events(consumer, event_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`,
		consumer, eventID)
	if err != nil {
		return false, fmt.Errorf("pgstore: ledger insert: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// Applied implements store.Store.
func (s *Store) Applied(ctx context.Context, consumer, eventID string) (bool, error) {
	var exists bool
	err := s.pool.QueryRow(ctx,
		`SELECT EXISTS(SELECT 1 FROM applied_events WHERE consumer=$1 AND event_id=$2)`,
		consumer, eventID).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("pgstore: ledger check: %w", err)
	}
	return exists, nil
}

// RequeueClaims implements store.Store: restart recovery that returns
// claimed-but-unacked rows to claimable.
func (s *Store) RequeueClaims(ctx context.Context) (int64, error) {
	tag, err := s.pool.Exec(ctx,
		`UPDATE outbox SET claimed_at=NULL, claimed_by='' WHERE state='pending' AND claimed_at IS NOT NULL`)
	if err != nil {
		return 0, fmt.Errorf("pgstore: requeue: %w", err)
	}
	return tag.RowsAffected(), nil
}

// Purge implements store.Store: terminal rows only, horizon-gated.
func (s *Store) Purge(ctx context.Context, opts store.PurgeOpts) (int64, int64, error) {
	done, err := s.pool.Exec(ctx,
		`DELETE FROM outbox WHERE state='done' AND created_at < $1`, opts.DoneBefore.UTC())
	if err != nil {
		return 0, 0, fmt.Errorf("pgstore: purge done: %w", err)
	}
	dead, err := s.pool.Exec(ctx,
		`DELETE FROM outbox WHERE state='dead' AND created_at < $1`, opts.DeadBefore.UTC())
	if err != nil {
		return done.RowsAffected(), 0, fmt.Errorf("pgstore: purge dead: %w", err)
	}
	return done.RowsAffected(), dead.RowsAffected(), nil
}

// Stats implements store.Store.
func (s *Store) Stats(ctx context.Context) (store.Stats, error) {
	var st store.Stats
	err := s.pool.QueryRow(ctx, `
SELECT count(*) FILTER (WHERE state='pending'),
       count(*) FILTER (WHERE state='done'),
       count(*) FILTER (WHERE state='dead')
FROM outbox`).Scan(&st.Pending, &st.Done, &st.Dead)
	if err != nil {
		return store.Stats{}, fmt.Errorf("pgstore: stats: %w", err)
	}
	err = s.pool.QueryRow(ctx, `SELECT count(*) FROM nodes`).Scan(&st.Nodes)
	if err != nil {
		return store.Stats{}, fmt.Errorf("pgstore: stats nodes: %w", err)
	}
	return st, nil
}

// GetNode implements store.Store.
func (s *Store) GetNode(ctx context.Context, key inventory.Key) (inventory.Node, error) {
	var n inventory.Node
	var labels string
	n.Key = key
	err := s.pool.QueryRow(ctx, `
SELECT reachability, health, labels::text, last_seen, version,
    name, ip, model, type, schema_version, source FROM nodes
WHERE instance=$1 AND org=$2 AND node_id=$3`,
		key.Instance, key.Org, key.NodeID,
	).Scan(&n.Reachability, &n.Health, &labels, &n.LastSeen, &n.Version,
		&n.Name, &n.IP, &n.Model, &n.Type, &n.SchemaVersion, &n.Source)
	if errors.Is(err, pgx.ErrNoRows) {
		return inventory.Node{}, fmt.Errorf("%w: node %v", store.ErrNotFound, key)
	}
	if err != nil {
		return inventory.Node{}, fmt.Errorf("pgstore: get node: %w", err)
	}
	n.LastSeen = n.LastSeen.UTC()
	if err := json.Unmarshal([]byte(labels), &n.Labels); err != nil {
		return inventory.Node{}, fmt.Errorf("pgstore: decode labels: %w", err)
	}
	return n, nil
}

// List implements store.Lister: deterministic (instance, org, node-id)
// pages for the read-only northbound. Empty org lists every organization.
func (s *Store) List(ctx context.Context, org string, offset, limit int) ([]inventory.Node, int, error) {
	var total int
	if org == "" {
		err := s.pool.QueryRow(ctx, `SELECT count(*) FROM nodes`).Scan(&total)
		if err != nil {
			return nil, 0, fmt.Errorf("pgstore: list count: %w", err)
		}
	} else {
		err := s.pool.QueryRow(ctx, `SELECT count(*) FROM nodes WHERE org=$1`, org).Scan(&total)
		if err != nil {
			return nil, 0, fmt.Errorf("pgstore: list count: %w", err)
		}
	}
	if offset < 0 {
		offset = 0
	}
	if offset >= total {
		return nil, total, nil
	}
	if limit <= 0 {
		limit = total - offset
	}
	const cols = `instance, org, node_id, reachability, health, labels::text, last_seen, version,
    name, ip, model, type, schema_version, source`
	var rows pgx.Rows
	var err error
	if org == "" {
		rows, err = s.pool.Query(ctx, `
SELECT `+cols+` FROM nodes ORDER BY instance, org, node_id LIMIT $1 OFFSET $2`,
			limit, offset)
	} else {
		rows, err = s.pool.Query(ctx, `
SELECT `+cols+` FROM nodes WHERE org=$1 ORDER BY instance, org, node_id LIMIT $2 OFFSET $3`,
			org, limit, offset)
	}
	if err != nil {
		return nil, 0, fmt.Errorf("pgstore: list query: %w", err)
	}
	defer rows.Close()
	var out []inventory.Node
	for rows.Next() {
		var n inventory.Node
		var labels string
		if err := rows.Scan(&n.Key.Instance, &n.Key.Org, &n.Key.NodeID,
			&n.Reachability, &n.Health, &labels, &n.LastSeen, &n.Version,
			&n.Name, &n.IP, &n.Model, &n.Type, &n.SchemaVersion, &n.Source); err != nil {
			return nil, 0, fmt.Errorf("pgstore: list scan: %w", err)
		}
		n.LastSeen = n.LastSeen.UTC()
		if err := json.Unmarshal([]byte(labels), &n.Labels); err != nil {
			return nil, 0, fmt.Errorf("pgstore: list labels: %w", err)
		}
		out = append(out, n)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return out, total, nil
}
