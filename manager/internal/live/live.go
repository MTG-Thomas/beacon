// Package live reads an assigned switch on request through its site agent.
//
// The agent keeps one HTTPS poll open. Refresh answers that poll with the name
// of a switch and waits for the agent's observation, which passes the same
// checks as a scheduled one before it is stored.
package live

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/agentwire"
	"github.com/MTG-Thomas/beacon/manager/internal/fleet"
)

var (
	ErrUnassigned = errors.New("live: no agent serves this switch")
	ErrOffline    = errors.New("live: the site agent is not connected")
	ErrTimeout    = errors.New("live: the site agent did not answer in time")
	ErrLogin      = errors.New("live: the switch login is missing or was refused")
	ErrFailed     = errors.New("live: the switch could not be read")
	// ErrOlder means the switch was read, but a reading with a later time is
	// already stored. A wrong clock at the site can cause that.
	ErrOlder = errors.New("live: a later reading is already stored")
)

const (
	answerWithin = 30 * time.Second
	// A second request this soon gets the reading that just arrived.
	repeatAfter = 3 * time.Second
	// An agent reconnects at once after each poll.
	reconnectWithin = 5 * time.Second
	// Far more signed requests than one agent makes in the replay window.
	maxReplays = 10_000
	pruneEvery = 10 * time.Second
)

// Intake stores one observation that an agent collected for an assigned switch.
type Intake interface {
	AcceptLive(ctx context.Context, key fleet.Key, run string, asked time.Time, raw []byte) error
}

// Hub matches refresh requests with connected agents.
type Hub struct {
	intake Intake
	now    func() time.Time
	hold   time.Duration
	answer time.Duration

	onShutdown sync.Once

	mu      sync.Mutex
	stopped bool
	agents  map[string]*agent
	routes  map[fleet.Key]*agent
}

type agent struct {
	key     ed25519.PublicKey
	queue   []*job
	open    map[fleet.Key]*job
	done    map[fleet.Key]time.Time
	replays map[string]time.Time
	pruned  time.Time
	wake    chan struct{}
	// drop ends the current poll. Only the newest connection can take a job, so
	// one that died without closing cannot swallow it.
	drop     context.CancelFunc
	polls    uint64
	lastSeen time.Time
}

type job struct {
	wire  agentwire.Job
	key   fleet.Key
	asked time.Time
	timer *time.Timer
	done  chan struct{}
	err   error
}

// New returns nil when the manifest declares no agents.
func New(intake Intake, agents []fleet.Agent) *Hub {
	if len(agents) == 0 {
		return nil
	}
	h := &Hub{
		intake: intake, now: time.Now, hold: agentwire.Hold, answer: answerWithin,
		agents: map[string]*agent{}, routes: map[fleet.Key]*agent{},
	}
	for _, a := range agents {
		entry := &agent{
			key: a.PublicKey, open: map[fleet.Key]*job{}, done: map[fleet.Key]time.Time{},
			replays: map[string]time.Time{}, wake: make(chan struct{}, 1),
		}
		h.agents[a.ID] = entry
		for _, k := range a.Targets {
			h.routes[k] = entry
		}
	}
	return h
}

// An agent that reads as many switches as it can pauses its polls meanwhile,
// but never for longer than one read may take.
func (a *agent) online(now time.Time) bool {
	quiet := reconnectWithin
	if len(a.open) > 0 {
		quiet += answerWithin
	}
	return a.drop != nil || now.Sub(a.lastSeen) < quiet
}

// Online reports whether an agent serves the switch and is connected now.
func (h *Hub) Online(key fleet.Key) (assigned, online bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	a := h.routes[key]
	return a != nil, a != nil && a.online(h.now())
}

// Refresh reads one switch now and returns once the reading is stored.
// Simultaneous requests for a switch share a single read.
func (h *Hub) Refresh(ctx context.Context, key fleet.Key) error {
	j, err := h.request(key)
	if j == nil {
		return err
	}
	select {
	case <-j.done:
		return j.err
	case <-ctx.Done():
		return ErrTimeout
	}
}

func (h *Hub) request(key fleet.Key) (*job, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	a, now := h.routes[key], h.now()
	switch {
	case a == nil:
		return nil, ErrUnassigned
	case a.open[key] != nil:
		return a.open[key], nil
	case now.Sub(a.done[key]) < repeatAfter:
		return nil, nil
	case h.stopped || !a.online(now):
		return nil, ErrOffline
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return nil, ErrFailed
	}
	j := &job{
		wire: agentwire.Job{ID: hex.EncodeToString(id), Site: key.Site, Target: key.Target},
		key:  key, asked: now, done: make(chan struct{}),
	}
	j.timer = time.AfterFunc(h.answer, func() { h.finish(a, j, ErrTimeout) })
	a.open[key] = j
	a.queue = append(a.queue, j)
	a.signal()
	return j, nil
}

func (a *agent) signal() {
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

// finish is safe to repeat. The first outcome wins.
func (h *Hub) finish(a *agent, j *job, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if a.open[j.key] != j {
		return
	}
	delete(a.open, j.key)
	for i, queued := range a.queue {
		if queued == j {
			a.queue = append(a.queue[:i], a.queue[i+1:]...)
			break
		}
	}
	j.timer.Stop()
	if err == nil {
		a.done[j.key] = h.now()
	}
	j.err = err
	close(j.done)
}

// ServeHTTP is the agents' only endpoint. Every request is signed with a key
// enrolled for that agent, so a proxy in front of it is never trusted.
func (h *Hub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.TLS == nil || r.URL.Path != agentwire.Path || r.URL.RawQuery != "" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	a, req, ok := h.authenticate(w, r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	switch req.Op {
	case agentwire.OpPoll:
		h.poll(w, r, a)
	case agentwire.OpResult:
		h.result(w, r, a, req)
	default:
		http.Error(w, "unknown operation", http.StatusBadRequest)
	}
}

func (h *Hub) authenticate(w http.ResponseWriter, r *http.Request) (*agent, agentwire.Request, bool) {
	var req agentwire.Request
	header := func(name string) string {
		if v := r.Header.Values(name); len(v) == 1 {
			return v[0]
		}
		return ""
	}
	id := header(agentwire.HeaderAgent)
	a := h.agents[id] // the map never changes after New
	if a == nil {
		return nil, req, false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, agentwire.MaxBody))
	stamp, signature := header(agentwire.HeaderTime), header(agentwire.HeaderSignature)
	now := h.now()
	if err != nil || !agentwire.Verify(a.key, id, stamp, signature, body, now) {
		return nil, req, false
	}
	return a, req, h.unused(a, stamp, now) && json.Unmarshal(body, &req) == nil
}

// unused accepts each signed time once.
func (h *Hub) unused(a *agent, stamp string, now time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if now.Sub(a.pruned) >= pruneEvery {
		a.pruned = now
		for used, until := range a.replays {
			if now.After(until) {
				delete(a.replays, used)
			}
		}
	}
	if _, replayed := a.replays[stamp]; replayed || len(a.replays) >= maxReplays {
		return false
	}
	a.replays[stamp] = now.Add(2 * agentwire.MaxSkew)
	a.lastSeen = now
	return true
}

// stop ends the idle polls and the refreshes, because a shutdown waits for open
// requests and accepts no new one that could bring a reading.
func (h *Hub) stop() {
	h.mu.Lock()
	h.stopped = true
	open := map[*job]*agent{}
	for _, a := range h.agents {
		if a.drop != nil {
			a.drop()
		}
		for _, j := range a.open {
			open[j] = a
		}
	}
	h.mu.Unlock()
	for j, a := range open {
		h.finish(a, j, ErrOffline)
	}
}

func (h *Hub) poll(w http.ResponseWriter, r *http.Request, a *agent) {
	// The server's read timeout covers the whole request, and cancels a handler
	// that outlives it. The body is already read, so lift it for this wait.
	_ = http.NewResponseController(w).SetReadDeadline(time.Time{})
	if srv, ok := r.Context().Value(http.ServerContextKey).(*http.Server); ok {
		h.onShutdown.Do(func() { srv.RegisterOnShutdown(h.stop) })
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.hold)
	defer cancel()

	h.mu.Lock()
	if h.stopped {
		h.mu.Unlock()
		http.Error(w, "shutting down", http.StatusServiceUnavailable)
		return
	}
	a.polls++
	mine := a.polls
	if a.drop != nil {
		a.drop()
	}
	a.drop = cancel
	h.mu.Unlock()

	j := h.take(ctx, a, mine)

	h.mu.Lock()
	displaced := a.polls != mine
	if !displaced {
		a.drop, a.lastSeen = nil, h.now()
	}
	h.mu.Unlock()
	if displaced && j == nil {
		// Two processes with one identity would otherwise take turns nonstop.
		http.Error(w, "replaced by a newer connection", http.StatusConflict)
		return
	}
	if j == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(j.wire)
}

// take waits for a job. Only the newest poll of an agent may have one.
func (h *Hub) take(ctx context.Context, a *agent, mine uint64) *job {
	for {
		h.mu.Lock()
		if a.polls != mine {
			a.signal() // this wait may have consumed the newer poll's signal
			h.mu.Unlock()
			return nil
		}
		if ctx.Err() == nil && len(a.queue) > 0 {
			j := a.queue[0]
			a.queue = a.queue[1:]
			h.mu.Unlock()
			return j
		}
		h.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil
		case <-a.wake:
		}
	}
}

func (h *Hub) result(w http.ResponseWriter, r *http.Request, a *agent, req agentwire.Request) {
	var j *job
	h.mu.Lock()
	for _, open := range a.open {
		if open.wire.ID == req.Job {
			j = open
		}
	}
	h.mu.Unlock()
	if j == nil {
		http.Error(w, "no such open request", http.StatusGone)
		return
	}
	if req.Refused != "" {
		err := ErrFailed
		switch req.Refused {
		case agentwire.RefusedNoLogin, agentwire.RefusedLogin:
			err = ErrLogin
		case agentwire.RefusedUnassigned:
			err = ErrUnassigned
		}
		h.finish(a, j, err)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	switch err := h.intake.AcceptLive(r.Context(), j.key, "live-"+j.wire.ID, j.asked, req.Observation); {
	case errors.Is(err, fleet.ErrSuperseded):
		h.finish(a, j, ErrOlder)
	case err != nil:
		h.finish(a, j, ErrFailed)
		http.Error(w, "observation refused", http.StatusUnprocessableEntity)
		return
	default:
		h.finish(a, j, nil)
	}
	w.WriteHeader(http.StatusNoContent)
}
