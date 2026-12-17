// Package memstore is a WAL-file-backed store.Store for unit and
// fault-injection tests. Every mutation is appended to dir/outbox.wal and
// fsynced before return, so abandoning a handle without Close models
// `kill -9`: committed Apply/Ack rows survive via replay, while in-memory
// claims (never WAL-logged) are redelivered after reopen. The idempotency
// ledger IS WAL-logged, so redelivery after a kill still applies once.
package memstore

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
	"github.com/MTG-Thomas/beacon/manager/internal/store"
)

// Config tunes a Handle. Clock defaults to time.Now; tests inject a manual
// clock for deterministic retry/backpressure assertions.
type Config struct {
	Dir   string
	Clock func() time.Time
}

// Open replays dir/outbox.wal (created when missing) and returns a handle.
func Open(cfg Config) (*Handle, error) {
	if cfg.Dir == "" {
		return nil, errors.New("memstore: Dir is empty")
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("memstore: mkdir: %w", err)
	}
	h := &Handle{clock: cfg.Clock, dir: cfg.Dir}
	if err := h.replay(); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(h.walPath(), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("memstore: open wal: %w", err)
	}
	h.f = f
	return h, nil
}

// Handle is a store.Store backed by an append-only WAL file.
type Handle struct {
	mu     sync.Mutex
	f      *os.File
	dir    string
	clock  func() time.Time
	closed bool

	nextSeq uint64
	nodes   map[inventory.Key]inventory.Node
	events  map[uint64]*eventRec
	ledger  map[string]map[string]bool // consumer -> eventID -> applied
	claims  map[uint64]claimRec
}

type eventRec struct {
	ev store.Event
}

type claimRec struct {
	consumer string
	at       time.Time
}

// walRecord is one fsynced mutation. Claims are intentionally absent:
// a claim is a lease, not a commit, so kills redeliver.
type walRecord struct {
	Type     string                `json:"type"` // apply|ack|fail|ledger|purge
	Seq      uint64                `json:"seq,omitempty"`
	Obs      inventory.Observation `json:"obs,omitempty"`
	Snapshot store.NodeSnapshot    `json:"snapshot,omitempty"`
	EventID  string                `json:"event_id,omitempty"`
	Ordering string                `json:"ordering,omitempty"`
	Kind     string                `json:"kind,omitempty"`
	Attempts int                   `json:"attempts,omitempty"`
	State    string                `json:"state,omitempty"`
	NextDue  time.Time             `json:"next_due,omitempty"`
	LastErr  string                `json:"last_err,omitempty"`
	Created  time.Time             `json:"created,omitempty"`
	Consumer string                `json:"consumer,omitempty"`
	DropSeqs []uint64              `json:"drop_seqs,omitempty"`
}

func (h *Handle) walPath() string { return filepath.Join(h.dir, "outbox.wal") }

func (h *Handle) now() time.Time { return h.clock() }

// appendLocked writes and fsyncs one record. Caller holds h.mu.
func (h *Handle) appendLocked(rec walRecord) error {
	if h.closed {
		return errors.New("memstore: handle closed")
	}
	buf, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	buf = append(buf, '\n')
	if _, err := h.f.Write(buf); err != nil {
		return fmt.Errorf("memstore: wal write: %w", err)
	}
	if err := h.f.Sync(); err != nil {
		return fmt.Errorf("memstore: wal fsync: %w", err)
	}
	return nil
}

func (h *Handle) replay() error {
	h.nodes = map[inventory.Key]inventory.Node{}
	h.events = map[uint64]*eventRec{}
	h.ledger = map[string]map[string]bool{}
	h.claims = map[uint64]claimRec{}
	f, err := os.Open(h.walPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("memstore: open wal for replay: %w", err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	var n uint64
	for sc.Scan() {
		var rec walRecord
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			return fmt.Errorf("memstore: corrupt wal: %w", err)
		}
		n++
		switch rec.Type {
		case "apply":
			node := h.nodes[rec.Obs.Key].Apply(rec.Obs)
			h.nodes[rec.Obs.Key] = node
			h.events[rec.Seq] = &eventRec{ev: store.Event{
				Seq: rec.Seq, EventID: rec.EventID, OrderingKey: rec.Ordering,
				Kind: rec.Kind, Payload: rec.Snapshot, State: store.StatePending,
				NextDue: rec.NextDue, CreatedAt: rec.Created,
			}}
			if rec.Seq >= h.nextSeq {
				h.nextSeq = rec.Seq + 1
			}
		case "ack":
			if r := h.events[rec.Seq]; r != nil {
				r.ev.State = store.StateDone
			}
		case "fail":
			if r := h.events[rec.Seq]; r != nil {
				r.ev.State = rec.State
				r.ev.Attempts = rec.Attempts
				r.ev.NextDue = rec.NextDue
				r.ev.LastError = rec.LastErr
			}
		case "ledger":
			m := h.ledger[rec.Consumer]
			if m == nil {
				m = map[string]bool{}
				h.ledger[rec.Consumer] = m
			}
			m[rec.EventID] = true
		case "purge":
			for _, seq := range rec.DropSeqs {
				delete(h.events, seq)
			}
		default:
			return fmt.Errorf("memstore: corrupt wal line %d: unknown type %q", n, rec.Type)
		}
	}
	return sc.Err()
}

// Kill models `kill -9`: the handle becomes unusable and its in-memory
// claims die with it. Committed WAL rows are untouched; like a dead
// process, the OS file descriptor is released on the way out.
func (h *Handle) Kill() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.closed {
		h.closed = true
		_ = h.f.Close()
	}
}

// Compile-time checks that Handle satisfies the health and metrics ports.
var (
	_ store.Pinger      = (*Handle)(nil)
	_ store.NodeCounter = (*Handle)(nil)
	_ store.OutboxStats = (*Handle)(nil)
)

// Ping implements store.Pinger: an open handle is always-ok; a closed or
// killed handle fails. Side-effect free (no WAL record).
func (h *Handle) Ping(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return errors.New("memstore: handle closed")
	}
	return nil
}

// NodeCount implements store.NodeCounter: the committed node map length
// under the handle lock, so it is O(1) and never materializes a page.
// Side-effect free (no WAL record).
func (h *Handle) NodeCount(ctx context.Context) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return 0, errors.New("memstore: handle closed")
	}
	return int64(len(h.nodes)), nil
}

// Close flushes and releases the WAL file.
func (h *Handle) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil
	}
	h.closed = true
	return h.f.Close()
}

// ApplyObservation implements store.Store: atomic node upsert + one event.
func (h *Handle) ApplyObservation(ctx context.Context, obs inventory.Observation) (store.Event, error) {
	if err := ctx.Err(); err != nil {
		return store.Event{}, err
	}
	if err := obs.Validate(); err != nil {
		return store.Event{}, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	seq := h.nextSeq
	h.nextSeq++
	now := h.now()
	node := h.nodes[obs.Key].Apply(obs)
	h.nodes[obs.Key] = node
	ev := store.Event{
		Seq:         seq,
		EventID:     fmt.Sprintf("evt-%010d", seq),
		OrderingKey: obs.Key.Canonical(),
		Kind:        "node.upserted",
		Payload:     store.SnapshotOf(node),
		State:       store.StatePending,
		NextDue:     now,
		CreatedAt:   now,
	}
	rec := walRecord{Type: "apply", Seq: seq, Obs: obs, Snapshot: ev.Payload,
		EventID: ev.EventID, Ordering: ev.OrderingKey, Kind: ev.Kind,
		NextDue: ev.NextDue, Created: ev.CreatedAt}
	if err := h.appendLocked(rec); err != nil {
		return store.Event{}, err
	}
	h.events[seq] = &eventRec{ev: ev}
	return ev, nil
}

// Claim implements store.Store in global seq order (per-key FIFO follows:
// same-key events always have ascending seq).
func (h *Handle) Claim(ctx context.Context, opts store.ClaimOpts) ([]store.Event, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if opts.BatchSize < 1 {
		return nil, errors.New("memstore: BatchSize must be >= 1 (explicit backpressure bound)")
	}
	if opts.Consumer == "" {
		return nil, errors.New("memstore: Consumer is empty")
	}
	lease := opts.Lease
	if lease <= 0 {
		lease = time.Minute
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil, errors.New("memstore: handle closed")
	}
	now := h.now()
	seqs := make([]uint64, 0, len(h.events))
	for seq, r := range h.events {
		if r.ev.State != store.StatePending || r.ev.NextDue.After(now) {
			continue
		}
		if c, ok := h.claims[seq]; ok && now.Sub(c.at) < lease {
			continue
		}
		seqs = append(seqs, seq)
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
	if len(seqs) > opts.BatchSize {
		seqs = seqs[:opts.BatchSize]
	}
	out := make([]store.Event, 0, len(seqs))
	for _, seq := range seqs {
		h.claims[seq] = claimRec{consumer: opts.Consumer, at: now}
		r := h.events[seq]
		out = append(out, r.ev)
	}
	return out, nil
}

// Ack implements store.Store. Acking a done row is a no-op (idempotent).
func (h *Handle) Ack(ctx context.Context, seq uint64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	r, ok := h.events[seq]
	if !ok {
		return fmt.Errorf("%w: seq %d", store.ErrNotFound, seq)
	}
	if r.ev.State == store.StateDone {
		return nil
	}
	if r.ev.State == store.StateDead {
		return fmt.Errorf("memstore: ack refused on dead seq %d", seq)
	}
	if err := h.appendLocked(walRecord{Type: "ack", Seq: seq}); err != nil {
		return err
	}
	r.ev.State = store.StateDone
	delete(h.claims, seq)
	return nil
}

// Fail implements store.Store.
func (h *Handle) Fail(ctx context.Context, seq uint64, policy store.RetryPolicy, errMsg string) (string, int, error) {
	if err := ctx.Err(); err != nil {
		return "", 0, err
	}
	policy.Validate()
	h.mu.Lock()
	defer h.mu.Unlock()
	r, ok := h.events[seq]
	if !ok {
		return "", 0, fmt.Errorf("%w: seq %d", store.ErrNotFound, seq)
	}
	if r.ev.State != store.StatePending {
		return r.ev.State, r.ev.Attempts, nil
	}
	r.ev.Attempts++
	r.ev.LastError = errMsg
	if r.ev.Attempts >= policy.MaxAttempts {
		r.ev.State = store.StateDead
	} else {
		r.ev.NextDue = h.now().Add(policy.Delay(r.ev.Attempts + 1))
	}
	rec := walRecord{Type: "fail", Seq: seq, Attempts: r.ev.Attempts,
		State: r.ev.State, NextDue: r.ev.NextDue, LastErr: errMsg}
	if err := h.appendLocked(rec); err != nil {
		return "", 0, err
	}
	// A failed attempt always releases the claim: redelivery is governed
	// purely by next_due (backoff), never by the old lease.
	delete(h.claims, seq)
	return r.ev.State, r.ev.Attempts, nil
}

// MarkApplied implements store.Store.
func (h *Handle) MarkApplied(ctx context.Context, consumer, eventID string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	m := h.ledger[consumer]
	if m != nil && m[eventID] {
		return false, nil
	}
	if err := h.appendLocked(walRecord{Type: "ledger", Consumer: consumer, EventID: eventID}); err != nil {
		return false, err
	}
	if m == nil {
		m = map[string]bool{}
		h.ledger[consumer] = m
	}
	m[eventID] = true
	return true, nil
}

// Applied implements store.Store.
func (h *Handle) Applied(ctx context.Context, consumer, eventID string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.ledger[consumer][eventID], nil
}

// RequeueClaims implements store.Store.
func (h *Handle) RequeueClaims(_ context.Context) (int64, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := int64(len(h.claims))
	h.claims = map[uint64]claimRec{}
	return n, nil
}

// Purge implements store.Store: terminal rows only, WAL-logged by seq.
func (h *Handle) Purge(ctx context.Context, opts store.PurgeOpts) (int64, int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, 0, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	var drop []uint64
	var done, dead int64
	for seq, r := range h.events {
		switch {
		case r.ev.State == store.StateDone && r.ev.CreatedAt.Before(opts.DoneBefore):
			drop = append(drop, seq)
			done++
		case r.ev.State == store.StateDead && r.ev.CreatedAt.Before(opts.DeadBefore):
			drop = append(drop, seq)
			dead++
		}
	}
	if len(drop) > 0 {
		sort.Slice(drop, func(i, j int) bool { return drop[i] < drop[j] })
		if err := h.appendLocked(walRecord{Type: "purge", DropSeqs: drop}); err != nil {
			return 0, 0, err
		}
		for _, seq := range drop {
			delete(h.events, seq)
			delete(h.claims, seq)
		}
	}
	return done, dead, nil
}

// Stats implements store.Store.
func (h *Handle) Stats(_ context.Context) (store.Stats, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	var s store.Stats
	for _, r := range h.events {
		switch r.ev.State {
		case store.StatePending:
			s.Pending++
		case store.StateDone:
			s.Done++
		case store.StateDead:
			s.Dead++
		}
	}
	s.Nodes = int64(len(h.nodes))
	return s, nil
}

// GetNode implements store.Store.
func (h *Handle) GetNode(_ context.Context, key inventory.Key) (inventory.Node, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	n, ok := h.nodes[key]
	if !ok {
		return inventory.Node{}, fmt.Errorf("%w: node %v", store.ErrNotFound, key)
	}
	return n, nil
}

// List implements store.Lister: deterministic (instance, org, node-id)
// pages over the committed node map. Claims and outbox state are
// irrelevant here; only nodes read back. Read-only: no WAL record.
func (h *Handle) List(ctx context.Context, org string, offset, limit int) ([]inventory.Node, int, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	all := make([]inventory.Node, 0, len(h.nodes))
	for _, n := range h.nodes {
		if org != "" && n.Key.Org != org {
			continue
		}
		all = append(all, n)
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].Key.Instance != all[j].Key.Instance {
			return all[i].Key.Instance < all[j].Key.Instance
		}
		if all[i].Key.Org != all[j].Key.Org {
			return all[i].Key.Org < all[j].Key.Org
		}
		return all[i].Key.NodeID < all[j].Key.NodeID
	})
	total := len(all)
	if offset < 0 {
		offset = 0
	}
	if offset >= total {
		return nil, total, nil
	}
	if limit <= 0 {
		limit = total - offset
	}
	end := offset + limit
	if end > total {
		end = total
	}
	return append([]inventory.Node(nil), all[offset:end]...), total, nil
}
