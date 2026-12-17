// GET /healthz for the manager binary: unauthenticated, side-effect
// free, and additive over the historical {"status":"ok"} shape so
// existing clients keep working. Healthy responses are
//
//	{"status":"ok","backend":"memory","store_ok":true,"nodes":3,
//	 "callhome_connections":0}
//
// When the backing store fails its Ping the same shape returns
// status "unhealthy" with store_ok false and HTTP 503; every other
// case is 200. The node count is served from a short-TTL cache fed by
// the store's cheap NodeCounter port (falling back to a bounded
// one-row List total for stores without one), so a health probe never
// triggers a full table scan per request. Concurrent probes collapse
// onto a single refresh under the handler mutex.
package main

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/store"
	"github.com/MTG-Thomas/beacon/manager/internal/store/pgstore"
)

// Health timing bounds. The TTL caps count refreshes at one per
// interval even under a probe storm; the timeout bounds one probe's
// store work (Ping plus a possible count refresh) so a dead store
// answers 503 promptly instead of hanging a listener goroutine.
const (
	defaultHealthTTL     = 5 * time.Second
	defaultHealthTimeout = 3 * time.Second
)

// healthResponse is the wire shape. Field order is the historical
// status first, then the additive fields; clients must ignore fields
// they do not know.
type healthResponse struct {
	Status              string `json:"status"`
	Backend             string `json:"backend"`
	StoreOK             bool   `json:"store_ok"`
	Nodes               int64  `json:"nodes"`
	CallhomeConnections int    `json:"callhome_connections"`
}

// healthConfig wires one health handler. Every port is optional: a nil
// Pinger means "nothing to probe" (reported ok), a nil Counter falls
// back to a bounded Lister total, and a nil Conns reports zero callhome
// Connections. Backend defaults to "memory" when empty.
type healthConfig struct {
	Backend string
	Pinger  store.Pinger
	Counter store.NodeCounter
	Lister  store.Lister
	Conns   func() int
	TTL     time.Duration
	Timeout time.Duration
	Now     func() time.Time
}

type healthHandler struct {
	backend string
	pinger  store.Pinger
	counter store.NodeCounter
	lister  store.Lister
	conns   func() int
	ttl     time.Duration
	timeout time.Duration
	now     func() time.Time

	mu       sync.Mutex
	nodes    int64
	nodesAt  time.Time
	hasNodes bool
}

func newHealthHandler(cfg healthConfig) *healthHandler {
	h := &healthHandler{
		backend: cfg.Backend,
		pinger:  cfg.Pinger,
		counter: cfg.Counter,
		lister:  cfg.Lister,
		conns:   cfg.Conns,
		ttl:     cfg.TTL,
		timeout: cfg.Timeout,
		now:     cfg.Now,
	}
	if h.backend == "" {
		h.backend = backendMemory
	}
	if h.ttl <= 0 {
		h.ttl = defaultHealthTTL
	}
	if h.timeout <= 0 {
		h.timeout = defaultHealthTimeout
	}
	if h.now == nil {
		h.now = time.Now
	}
	return h
}

// healthBackend resolves the reported backend name: an explicit value
// (the serve path's tracked selection) wins; otherwise the concrete
// store type decides, defaulting to "memory" for test fakes.
func healthBackend(explicit string, st store.Lister) string {
	if b := strings.TrimSpace(explicit); b != "" {
		return b
	}
	switch st.(type) {
	case *pgstore.Store:
		return backendPostgres
	default:
		return backendMemory
	}
}

// ServeHTTP answers one health probe. It never authenticates, never
// writes to the store, and never dials a device: Ping and the count
// refresh are bounded reads inside one request-scoped timeout.
func (h *healthHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), h.timeout)
	defer cancel()

	storeOK := true
	if h.pinger != nil {
		if err := h.pinger.Ping(ctx); err != nil {
			storeOK = false
		}
	}

	resp := healthResponse{
		Status:  "ok",
		Backend: h.backend,
		StoreOK: storeOK,
		Nodes:   h.nodeCount(ctx),
	}
	if h.conns != nil {
		resp.CallhomeConnections = h.conns()
	}
	code := http.StatusOK
	if !storeOK {
		resp.Status = "unhealthy"
		code = http.StatusServiceUnavailable
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(resp)
}

// nodeCount returns the cached node total, refreshing it at most once
// per TTL. The mutex is held across a refresh so concurrent probes
// collapse onto one store read. A failed refresh keeps the stale total
// (or zero) and still stamps the attempt, so a down store is retried
// at most once per TTL rather than once per request.
func (h *healthHandler) nodeCount(ctx context.Context) int64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	if h.hasNodes && now.Sub(h.nodesAt) < h.ttl {
		return h.nodes
	}
	n, err := h.fetchCount(ctx)
	h.nodesAt = now
	if err == nil {
		h.nodes = n
		h.hasNodes = true
		return n
	}
	if h.hasNodes {
		return h.nodes
	}
	return 0
}

func (h *healthHandler) fetchCount(ctx context.Context) (int64, error) {
	if h.counter != nil {
		return h.counter.NodeCount(ctx)
	}
	if h.lister != nil {
		// Bounded one-row page: only the total is read, and the
		// TTL cache above keeps this off the per-request path.
		_, total, err := h.lister.List(ctx, "", 0, 1)
		return int64(total), err
	}
	return 0, nil
}

// startupNodeCount reads the node total once for the structured
// startup line, via the cheap counter when offered and a bounded
// one-row List otherwise. Errors yield 0: the line is diagnostic, and
// /healthz remains the authoritative health signal.
func startupNodeCount(ctx context.Context, st store.Lister) int64 {
	if st == nil {
		return 0
	}
	if c, ok := st.(store.NodeCounter); ok {
		if n, err := c.NodeCount(ctx); err == nil {
			return n
		}
	}
	_, total, err := st.List(ctx, "", 0, 1)
	if err != nil {
		return 0
	}
	return int64(total)
}
