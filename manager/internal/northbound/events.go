package northbound

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/store"
)

// Northbound SSE stream: GET /api/v2/event-source.
//
// Contract:
//
//   - Authorization is identical to GET /api/v2/nodes: HS256 Bearer JWT with
//     kid/iss/stable-cid/appver/aud/iat/exp, aud frozen to
//     business-dashboard.cisco.com. No query-string tokens.
//   - Tenant scoping via explicit x-ctx-org-id; empty means every org.
//   - Transport is SSE: `id:` carries the stable event id (evt-%010d, ordered
//     by seq), `event:` carries the outbox kind (e.g. node.upserted), `data:`
//     carries the JSON payload. The stable connection id (cid) is the verified
//     JWT cid, echoed in the X-Connection-ID response header so reconnects
//     with the same key track the same subscription.
//   - Replay honors Last-Event-ID within the vendor limits: 60 minutes or
//     10,000 events, whichever binds first. A cursor older than either limit
//     (unknown, purged, too old, or too far behind) is answered with an
//     in-band `event: reset` carrying {"reason":"event-window-expired", ...}
//     followed by the live tail from the newest retained event. Rationale: a
//     documented 4xx would make stock EventSource clients retry forever with
//     the same stale cursor; the reset event tells the client to re-sync via
//     GET /api/v2/nodes (full pages before advancing the checkpoint, per the
//     Bifrost reader contract) and then continue on the same connection.
//   - Replay+live never double-delivers: the replay pages advance the cursor
//     before the live poller starts, and a per-connection sent-set skips any
//     overlap defensively.
//   - Bounded memory: replay pages in small chunks and the live path fans out
//     through a bounded per-connection queue (default 128 events). A slow
//     consumer that lets the queue fill is disconnected; it reconnects with
//     Last-Event-ID to resume. Memory per connection never grows with the
//     backlog.
//   - Keepalive comments (`: keepalive`) defeat idle timeouts; the handler
//     returns on client close or server shutdown (graceful close).
//
// Event sourcing: production wires the durable outbox (memstore.Handle or
// pgstore.Store, both implement EventLog) so a restart-driven reconnect can
// replay from committed rows. Unit tests inject MemoryLog (or any EventLog),
// so no database is needed.

const (
	// ReplayMaxAge is the vendor replay horizon: cursors older than this get
	// a reset event instead of history.
	ReplayMaxAge = 60 * time.Minute
	// ReplayMaxEvents is the vendor replay depth: cursors more than this many
	// events behind the tip get a reset event instead of history.
	ReplayMaxEvents = 10000

	// EventBufferSize bounds the per-connection live queue. A slow consumer
	// that fills it is disconnected (explicit policy, never unbounded).
	// 256 covers a full 200-event burst plus keepalive headroom, so a
	// legitimate fast consumer is never mistaken for a stalled one just
	// because it was scheduled a moment late (observed under -race CI).
	EventBufferSize = 256
	// EventPollInterval is the live tail poll cadence against the log.
	EventPollInterval = 200 * time.Millisecond
	// EventKeepaliveInterval is the SSE comment cadence. It must stay below
	// the server IdleTimeout (60s in cmd/beacon) so long-lived streams are
	// never reaped while healthy.
	EventKeepaliveInterval = 15 * time.Second

	// eventReplayPage bounds one replay round-trip; the full replay still
	// caps at ReplayMaxEvents.
	eventReplayPage = 500
	// eventLivePage bounds one live poll batch.
	eventLivePage = 200
	// sseRetryMillis advises stock clients when to retry after a drop.
	sseRetryMillis = 3000
)

// EventLog is the injectable SSE source port. memstore.Handle and
// pgstore.Store implement it over the durable outbox; MemoryLog implements
// it in memory for unit tests. Org scoping applies to every method: empty
// org reads every organization, and a seq lookup outside the requested org
// reports not-found (no cross-org leak through Last-Event-ID).
type EventLog interface {
	// EventsAfter returns up to limit events with Seq > afterSeq, scoped to
	// org and ordered by Seq ascending. hasMore reports whether further
	// events remain past the returned page.
	EventsAfter(ctx context.Context, org string, afterSeq int64, limit int) ([]store.Event, bool, error)
	// EventBySeq returns the single org-scoped event, or store.ErrNotFound
	// when unknown, purged, or outside the org.
	EventBySeq(ctx context.Context, org string, seq int64) (store.Event, error)
	// LatestSeq returns the newest org-scoped seq, or -1 when the log holds
	// nothing for the org.
	LatestSeq(ctx context.Context, org string) (int64, error)
}

// Compile-time port check for the in-memory fake.
var _ EventLog = (*MemoryLog)(nil)

// MemoryLog is an in-memory EventLog for unit tests and the loopback demo
// backend (which has no retained outbox). All methods are mutex-guarded and
// safe for concurrent writers; Seq order is append order.
type MemoryLog struct {
	mu     sync.Mutex
	now    func() time.Time
	events []store.Event
	next   uint64
}

// NewMemoryLog returns an empty log.
func NewMemoryLog() *MemoryLog { return &MemoryLog{} }

func (l *MemoryLog) clock() time.Time {
	if l.now != nil {
		return l.now()
	}
	return time.Now().UTC()
}

// AppendEvent stores a new event for the payload's org, assigning the next
// Seq/EventID. The payload's LastSeen defaults CreatedAt when set.
func (l *MemoryLog) AppendEvent(ctx context.Context, snap store.NodeSnapshot) (store.Event, error) {
	if err := ctx.Err(); err != nil {
		return store.Event{}, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	created := snap.LastSeen
	if created.IsZero() {
		created = l.clock()
	}
	ev := store.Event{
		Seq:         l.next,
		EventID:     FormatEventID(l.next),
		OrderingKey: fmt.Sprintf("%s/%s/%s", snap.Instance, snap.Org, snap.NodeID),
		Kind:        "node.upserted",
		Payload:     snap,
		State:       store.StatePending,
		NextDue:     created,
		CreatedAt:   created,
	}
	l.next++
	l.events = append(l.events, ev)
	return ev, nil
}

// Publish stores an already-sequenced event (e.g. fanned out from a
// non-retaining store's ApplyObservation) without reassigning its identity.
// Publishes arrive in the store's seq order and reads preserve that order;
// duplicates by EventID are dropped so fan-out retries never double-retain.
func (l *MemoryLog) Publish(ctx context.Context, ev store.Event) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if ev.EventID == "" {
		return fmt.Errorf("northbound: publish requires an event id")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, e := range l.events {
		if e.EventID == ev.EventID {
			return nil
		}
	}
	l.events = append(l.events, ev)
	if ev.Seq >= l.next {
		l.next = ev.Seq + 1
	}
	return nil
}

// EventsAfter implements EventLog.
func (l *MemoryLog) EventsAfter(ctx context.Context, org string, afterSeq int64, limit int) ([]store.Event, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if limit < 1 {
		limit = eventLivePage
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []store.Event
	for _, ev := range l.events {
		if int64(ev.Seq) <= afterSeq {
			continue
		}
		if org != "" && ev.Payload.Org != org {
			continue
		}
		out = append(out, ev)
		if len(out) > limit {
			return append([]store.Event(nil), out[:limit]...), true, nil
		}
	}
	return out, false, nil
}

// EventBySeq implements EventLog.
func (l *MemoryLog) EventBySeq(ctx context.Context, org string, seq int64) (store.Event, error) {
	if err := ctx.Err(); err != nil {
		return store.Event{}, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, ev := range l.events {
		if int64(ev.Seq) != seq {
			continue
		}
		if org != "" && ev.Payload.Org != org {
			return store.Event{}, fmt.Errorf("%w: seq %d", store.ErrNotFound, seq)
		}
		return ev, nil
	}
	return store.Event{}, fmt.Errorf("%w: seq %d", store.ErrNotFound, seq)
}

// LatestSeq implements EventLog.
func (l *MemoryLog) LatestSeq(ctx context.Context, org string) (int64, error) {
	if err := ctx.Err(); err != nil {
		return -1, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	latest := int64(-1)
	for _, ev := range l.events {
		if org != "" && ev.Payload.Org != org {
			continue
		}
		if int64(ev.Seq) > latest {
			latest = int64(ev.Seq)
		}
	}
	return latest, nil
}

// FormatEventID renders the stable SSE id for a seq. Zero-padded so lexical
// order matches seq order.
func FormatEventID(seq uint64) string { return fmt.Sprintf("evt-%010d", seq) }

// ParseEventID parses an SSE Last-Event-ID back to its seq.
func ParseEventID(raw string) (int64, error) {
	s := strings.TrimSpace(raw)
	seqStr, ok := strings.CutPrefix(s, "evt-")
	if !ok || seqStr == "" {
		return 0, fmt.Errorf("northbound: malformed last-event-id")
	}
	for _, r := range seqStr {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("northbound: malformed last-event-id")
		}
	}
	n, err := strconv.ParseInt(seqStr, 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("northbound: malformed last-event-id")
	}
	return n, nil
}

func (s *Server) eventLog() EventLog {
	if s.Log != nil {
		return s.Log
	}
	if el, ok := s.Store.(EventLog); ok {
		return el
	}
	return nil
}

func (s *Server) pollInterval() time.Duration {
	if s.PollInterval > 0 {
		return s.PollInterval
	}
	return EventPollInterval
}

func (s *Server) keepaliveInterval() time.Duration {
	if s.KeepaliveInterval > 0 {
		return s.KeepaliveInterval
	}
	return EventKeepaliveInterval
}

func (s *Server) bufferSize() int {
	if s.BufferSize > 0 {
		return s.BufferSize
	}
	return EventBufferSize
}

func (s *Server) maxReplayAge() time.Duration {
	if s.MaxReplayAge > 0 {
		return s.MaxReplayAge
	}
	return ReplayMaxAge
}

func (s *Server) maxReplayEvents() int {
	if s.MaxReplayEvents > 0 {
		return s.MaxReplayEvents
	}
	return ReplayMaxEvents
}

// resetPayload is the in-band window-expiry signal. Latest is the org-scoped
// tip the client should resume from after a full /nodes re-sync.
type resetPayload struct {
	Reason string `json:"reason"`
	CID    string `json:"cid"`
	Latest string `json:"latest"`
}

func writeSSEEvent(w http.ResponseWriter, id, kind string, data []byte) {
	if kind == "" {
		kind = "message"
	}
	boundWrite(w)
	if id == "" {
		_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", kind, data)
		return
	}
	_, _ = fmt.Fprintf(w, "id: %s\nevent: %s\ndata: %s\n\n", id, kind, data)
}

func writeSSEComment(w http.ResponseWriter, comment string) {
	boundWrite(w)
	_, _ = fmt.Fprintf(w, ": %s\n\n", comment)
}

// boundWrite puts a best-effort deadline on the next write so a stalled
// consumer fails fast instead of wedging the handler goroutine until the
// TCP stack gives up. Unsupported writers (in-process test doubles) ignore
// it; the bounded queue plus slow-consumer disconnect remains the memory
// bound either way.
func boundWrite(w http.ResponseWriter) {
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(10 * time.Second))
}

// handleEventSource serves GET /api/v2/event-source as a bounded SSE stream.
// See the package contract above for auth, replay, dedupe, backpressure,
// keepalive, and shutdown behavior.
func (s *Server) handleEventSource(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method-not-allowed")
		return
	}
	// Query-string tokens are never accepted: the Authorization header is
	// the only bearer path (same rule as /api/v2/nodes).
	for _, k := range []string{"token", "access_token", "jwt", "access-token"} {
		if _, ok := r.URL.Query()[k]; ok {
			writeError(w, http.StatusUnauthorized, "unauthenticated")
			return
		}
	}
	auth := r.Header.Get("Authorization")
	token, ok := strings.CutPrefix(auth, "Bearer ")
	if !ok || strings.TrimSpace(token) == "" || strings.Contains(token, " ") {
		writeError(w, http.StatusUnauthorized, "unauthenticated")
		return
	}
	claims, err := Verify(strings.TrimSpace(token), s.Keys, s.now())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthenticated")
		return
	}
	org := strings.TrimSpace(r.Header.Get("X-Ctx-Org-Id"))
	log := s.eventLog()

	// Resolve the replay cursor before committing to 200: malformed cursors
	// are a documented 400; unresolvable cursors become an in-band reset.
	var (
		haveCursor bool
		cursorSeq  int64
	)
	if raw := strings.TrimSpace(r.Header.Get("Last-Event-ID")); raw != "" {
		seq, perr := ParseEventID(raw)
		if perr != nil {
			writeError(w, http.StatusBadRequest, "invalid-last-event-id")
			return
		}
		haveCursor = true
		cursorSeq = seq
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming-unsupported")
		return
	}

	// Fix the subscription tip BEFORE the client is told the stream is open.
	// Recording it after the header flush lets events written in between be
	// silently skipped as "pre-subscription" (observed as prefix loss under
	// concurrent writers).
	ctx := r.Context()
	now := s.now()
	latest := int64(-1)
	if log != nil {
		if seq, lerr := log.LatestSeq(ctx, org); lerr == nil {
			latest = seq
		} else if ctx.Err() != nil {
			return
		}
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache, no-store")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.Header().Set("X-Connection-ID", claims.CID)
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, "retry: %d\n\n", sseRetryMillis)
	flusher.Flush()

	sent := make(map[string]struct{})
	lastSeq := latest
	needReset := false

	switch {
	case !haveCursor:
		// New subscription: live tail only. Full state comes from
		// GET /api/v2/nodes; replaying retained history unprompted would
		// flood every fresh client with up to 10k events.
		lastSeq = latest
	case log == nil:
		// No retained history to honor the cursor with.
		needReset = true
		lastSeq = latest
	default:
		cursorEv, cerr := log.EventBySeq(ctx, org, cursorSeq)
		switch {
		case cerr != nil:
			// Unknown, purged, or cross-org cursor: continuity cannot be
			// proven, so reset instead of guessing.
			needReset = true
			lastSeq = latest
		case now.Sub(cursorEv.CreatedAt) > s.maxReplayAge():
			// Vendors bind replay to 60 minutes.
			needReset = true
			lastSeq = latest
		case latest-cursorSeq > int64(s.maxReplayEvents()):
			// Vendors bind replay to 10,000 events.
			needReset = true
			lastSeq = latest
		default:
			lastSeq = cursorSeq
		}
	}

	if needReset {
		latestID := ""
		if latest >= 0 {
			latestID = FormatEventID(uint64(latest))
		}
		payload, _ := json.Marshal(resetPayload{Reason: "event-window-expired", CID: claims.CID, Latest: latestID})
		// The reset carries the tip id so a client that honors it resumes
		// live without redelivering history.
		writeSSEEvent(w, latestID, "reset", payload)
		flusher.Flush()
		if ctx.Err() != nil {
			return
		}
	}

	// Producer phase: replay pages to the pre-live tip, then the live tail,
	// all through the bounded queue. The queue-full path is a grace window,
	// not an instant verdict: a draining consumer frees space within one
	// poll interval, while a stalled one frees nothing and trips the
	// slow-consumer disconnect. Either way memory stays bounded by the queue
	// plus one batch. Cursors advance only on successful enqueue, so
	// replay+live never double-delivers; the consumer's sent-set skips any
	// overlap defensively.
	liveCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	pending := make(chan store.Event, s.bufferSize())
	go func() {
		seq := lastSeq
		// enqueue delivers one event or reports the stream dead. A full
		// queue grants one poll interval of grace for a draining consumer
		// before declaring it slow.
		enqueue := func(ev store.Event) bool {
			select {
			case <-liveCtx.Done():
				return false
			case pending <- ev:
				if int64(ev.Seq) > seq {
					seq = int64(ev.Seq)
				}
				return true
			default:
			}
			timer := time.NewTimer(s.pollInterval())
			defer timer.Stop()
			select {
			case <-liveCtx.Done():
				return false
			case pending <- ev:
				if int64(ev.Seq) > seq {
					seq = int64(ev.Seq)
				}
				return true
			case <-timer.C:
				cancel()
				return false
			}
		}
		if log != nil {
			total := 0
			for seq < latest {
				if liveCtx.Err() != nil {
					return
				}
				page, _, err := log.EventsAfter(liveCtx, org, seq, eventReplayPage)
				if err != nil {
					return
				}
				if len(page) == 0 {
					break
				}
				for _, ev := range page {
					if total >= s.maxReplayEvents() {
						break
					}
					if !enqueue(ev) {
						return
					}
					total++
				}
				if len(page) < eventReplayPage {
					break
				}
			}
		}
		ticker := time.NewTicker(s.pollInterval())
		defer ticker.Stop()
		for {
			select {
			case <-liveCtx.Done():
				return
			case <-ticker.C:
			}
			if log == nil {
				continue
			}
			batch, _, err := log.EventsAfter(liveCtx, org, seq, eventLivePage)
			if err != nil {
				if liveCtx.Err() != nil {
					return
				}
				continue
			}
			for _, ev := range batch {
				if !enqueue(ev) {
					return
				}
			}
		}
	}()

	keepalive := time.NewTicker(s.keepaliveInterval())
	defer keepalive.Stop()
	for {
		select {
		case <-ctx.Done():
			cancel()
			return
		case <-liveCtx.Done():
			// Producer ended (slow consumer or shutdown): close the stream
			// so the client reconnects with its cursor. Drain nothing more;
			// delivered ids stay delivered, undelivered stay past the cursor.
			return
		case ev := <-pending:
			if _, dup := sent[ev.EventID]; dup {
				continue
			}
			data, merr := json.Marshal(ev.Payload)
			if merr != nil {
				continue
			}
			writeSSEEvent(w, ev.EventID, ev.Kind, data)
			flusher.Flush()
			sent[ev.EventID] = struct{}{}
			if int64(ev.Seq) > lastSeq {
				lastSeq = int64(ev.Seq)
			}
		case <-keepalive.C:
			writeSSEComment(w, "keepalive")
			flusher.Flush()
		}
	}
}
