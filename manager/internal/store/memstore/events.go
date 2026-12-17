package memstore

import (
	"context"
	"fmt"
	"sort"

	"github.com/MTG-Thomas/beacon/manager/internal/store"
)

// This file adapts the durable WAL-backed Handle to the northbound SSE
// EventLog port: replay reads committed outbox rows (any state: pending,
// done, or dead) in seq order, so a restart-driven reconnect replays what
// the ledger already proved. Claims are irrelevant here; only committed rows
// read back. Read-only: no WAL record.

// EventsAfter returns up to limit org-scoped events with Seq > afterSeq in
// ascending seq order, plus whether more remain past the page.
func (h *Handle) EventsAfter(ctx context.Context, org string, afterSeq int64, limit int) ([]store.Event, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if limit < 1 {
		limit = 200
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil, false, fmt.Errorf("memstore: handle closed")
	}
	seqs := make([]uint64, 0, len(h.events))
	for seq, r := range h.events {
		if int64(seq) <= afterSeq {
			continue
		}
		if org != "" && r.ev.Payload.Org != org {
			continue
		}
		seqs = append(seqs, seq)
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
	hasMore := len(seqs) > limit
	if hasMore {
		seqs = seqs[:limit]
	}
	out := make([]store.Event, 0, len(seqs))
	for _, seq := range seqs {
		out = append(out, h.events[seq].ev)
	}
	return out, hasMore, nil
}

// EventBySeq returns one org-scoped event, or store.ErrNotFound when the
// seq is unknown, purged, or outside the requested org (no cross-org leak
// through Last-Event-ID).
func (h *Handle) EventBySeq(ctx context.Context, org string, seq int64) (store.Event, error) {
	if err := ctx.Err(); err != nil {
		return store.Event{}, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	r, ok := h.events[uint64(seq)]
	if !ok || seq < 0 {
		return store.Event{}, fmt.Errorf("%w: seq %d", store.ErrNotFound, seq)
	}
	if org != "" && r.ev.Payload.Org != org {
		return store.Event{}, fmt.Errorf("%w: seq %d", store.ErrNotFound, seq)
	}
	return r.ev, nil
}

// LatestSeq returns the newest org-scoped seq, or -1 when empty.
func (h *Handle) LatestSeq(ctx context.Context, org string) (int64, error) {
	if err := ctx.Err(); err != nil {
		return -1, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	latest := int64(-1)
	for seq, r := range h.events {
		if org != "" && r.ev.Payload.Org != org {
			continue
		}
		if int64(seq) > latest {
			latest = int64(seq)
		}
	}
	return latest, nil
}
