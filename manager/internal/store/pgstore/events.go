package pgstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/MTG-Thomas/beacon/manager/internal/store"
)

// This file adapts the durable Postgres outbox to the northbound SSE
// EventLog port: replay reads committed outbox rows (any state) in seq
// order, so a restart-driven reconnect replays proven history. Org scoping
// filters on the event payload's org; empty org reads every organization.

const eventCols = `seq, event_id, ordering_key, kind, payload::text, state, attempts, last_error, next_due, created_at`

func scanEvent(scan func(dest ...any) error) (store.Event, error) {
	var ev store.Event
	var payload string
	if err := scan(&ev.Seq, &ev.EventID, &ev.OrderingKey, &ev.Kind,
		&payload, &ev.State, &ev.Attempts, &ev.LastError, &ev.NextDue, &ev.CreatedAt); err != nil {
		return store.Event{}, err
	}
	if err := json.Unmarshal([]byte(payload), &ev.Payload); err != nil {
		return store.Event{}, fmt.Errorf("pgstore: event payload: %w", err)
	}
	return ev, nil
}

// EventsAfter returns up to limit org-scoped events with Seq > afterSeq in
// ascending seq order, plus whether more remain past the page.
func (s *Store) EventsAfter(ctx context.Context, org string, afterSeq int64, limit int) ([]store.Event, bool, error) {
	if limit < 1 {
		limit = 200
	}
	rows, err := s.pool.Query(ctx, `
SELECT `+eventCols+` FROM outbox
WHERE seq > $1 AND ($2 = '' OR payload->>'org' = $2)
ORDER BY seq LIMIT $3`, afterSeq, org, limit+1)
	if err != nil {
		return nil, false, fmt.Errorf("pgstore: events after: %w", err)
	}
	defer rows.Close()
	var out []store.Event
	for rows.Next() {
		ev, err := scanEvent(rows.Scan)
		if err != nil {
			return nil, false, err
		}
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	if len(out) > limit {
		return out[:limit], true, nil
	}
	return out, false, nil
}

// EventBySeq returns one org-scoped event, or store.ErrNotFound when the
// seq is unknown, purged, or outside the requested org.
func (s *Store) EventBySeq(ctx context.Context, org string, seq int64) (store.Event, error) {
	ev, err := scanEvent(func(dest ...any) error {
		return s.pool.QueryRow(ctx, `
SELECT `+eventCols+` FROM outbox
WHERE seq = $1 AND ($2 = '' OR payload->>'org' = $2)`, seq, org).Scan(dest...)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return store.Event{}, fmt.Errorf("%w: seq %d", store.ErrNotFound, seq)
	}
	if err != nil {
		return store.Event{}, fmt.Errorf("pgstore: event by seq: %w", err)
	}
	return ev, nil
}

// LatestSeq returns the newest org-scoped seq, or -1 when empty.
func (s *Store) LatestSeq(ctx context.Context, org string) (int64, error) {
	var seq *int64
	err := s.pool.QueryRow(ctx, `
SELECT MAX(seq) FROM outbox WHERE ($1 = '' OR payload->>'org' = $1)`, org).Scan(&seq)
	if err != nil {
		return -1, fmt.Errorf("pgstore: latest seq: %w", err)
	}
	if seq == nil {
		return -1, nil
	}
	return *seq, nil
}
