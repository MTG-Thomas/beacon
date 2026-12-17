// Package metrics serves a minimal Prometheus-compatible exposition of
// manager state at GET /metrics, standard library only (no client
// library): a fixed set of series rendered in the Prometheus text
// exposition format by hand.
//
// The endpoint is unauthenticated by design — like /healthz it is a
// scrape surface for a monitoring system on the same host. The manager
// listener it rides on defaults to loopback (--addr 127.0.0.1:8080);
// exposing /metrics beyond loopback is the operator's job (a proxy or
// network policy in front of the manager), never a flag here.
//
// Series (all label values come from closed sets — never device ids,
// org names, target ids, addresses, or secrets, so cardinality is
// bounded by construction):
//
//	beacon_up                            gauge  1 while serving
//	beacon_nodes                         gauge  cached inventory count
//	beacon_callhome_connections          gauge  live callhome Connections
//	beacon_relay_sessions_active         gauge  bound relay sessions
//	                                     (omitted when no relay surface wired)
//	beacon_outbox_pending                gauge  pending durable outbox rows
//	                                     (omitted when the store has no Stats)
//	beacon_discovery_polls_total{kind,outcome}
//	                                     counter, kind in {c1200,snmp,unknown},
//	                                     outcome in {ok,partial,error}
//	beacon_report_runs_total{outcome}  counter (scheduled inventory
//	                                     report webhook to Bifrost),
//	                                     outcome in {ok,error,skipped}
//
// Discovery poll counters are incremented by the discovery Manager
// through its PollObserver port at poll completion via a Registry;
// gauges are sampled at scrape time from the same cheap ports /healthz
// uses. Node and outbox counts are served from a short-TTL cache fed
// by the store's NodeCount/Stats ports (bounded one-row List fallback),
// so a scrape storm never becomes a per-request store scan. Fetch
// errors are never rendered: a failed refresh keeps the last good
// value, and a never-succeeded gauge is omitted rather than reported
// as a confident zero.
package metrics

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/store"
)

// Scrape timing bounds, mirroring /healthz: the TTL caps store refreshes
// at one per interval even under a scrape storm; the timeout bounds one
// scrape's store work so a dead store answers (with the cached/omitted
// gauges) promptly instead of hanging a listener goroutine.
const (
	defaultMetricsTTL     = 5 * time.Second
	defaultMetricsTimeout = 3 * time.Second
)

// expositionContentType is the Prometheus text exposition media type.
const expositionContentType = "text/plain; version=0.0.4; charset=utf-8"

// Closed label vocabularies. The index of each entry is its slot in the
// counter array; anything outside these sets folds into the trailing
// "unknown"/"error" bucket, so an unexpected caller can never grow
// cardinality or leak a string into the exposition.
var (
	pollKinds      = [3]string{"c1200", "snmp", "unknown"}
	pollOutcomes   = [3]string{"ok", "partial", "error"}
	reportOutcomes = [3]string{"ok", "error", "skipped"}
)

const (
	pollKindOther    = 2 // unknown
	pollOutcomeError = 2 // error (and every unrecognized outcome)
)

// Registry holds the cumulative discovery poll and report run
// counters. The arrays are preallocated and indexed by
// closed-vocabulary slots, so observing a poll is one atomic
// increment with no allocation and no map. Safe for concurrent use;
// the zero value is ready (NewRegistry is the explicit constructor).
type Registry struct {
	polls   [len(pollKinds)][len(pollOutcomes)]atomic.Uint64
	reports [len(reportOutcomes)]atomic.Uint64
}

// NewRegistry returns an empty counter registry.
func NewRegistry() *Registry { return &Registry{} }

// ObserveDiscoveryPoll increments one poll counter. kind/outcome are
// normalized into the closed vocabularies: the discovery Manager's
// outcomes "success"/"failure" map to "ok"/"error" (the metric
// vocabulary is also accepted directly), and any other kind or outcome
// folds into the "unknown"/"error" bucket. The raw strings are never
// retained or rendered. A nil Registry is a no-op.
func (r *Registry) ObserveDiscoveryPoll(kind, outcome string) {
	if r == nil {
		return
	}
	r.polls[pollKindIndex(kind)][pollOutcomeIndex(outcome)].Add(1)
}

func pollKindIndex(kind string) int {
	switch kind {
	case "c1200":
		return 0
	case "snmp":
		return 1
	default:
		return pollKindOther
	}
}

func pollOutcomeIndex(outcome string) int {
	switch outcome {
	case "ok", "success":
		return 0
	case "partial":
		return 1
	default:
		// "error", "failure", and anything unrecognized.
		return pollOutcomeError
	}
}

// ObserveReportRun increments one scheduled-report run counter.
// outcome is normalized into the closed vocabulary {ok,error,
// skipped}: anything unrecognized folds into "error" (the reporting
// package's "disabled" no-op is never observed at all). The raw
// string is never retained or rendered. A nil Registry is a no-op.
func (r *Registry) ObserveReportRun(outcome string) {
	if r == nil {
		return
	}
	r.reports[reportOutcomeIndex(outcome)].Add(1)
}

func reportOutcomeIndex(outcome string) int {
	switch outcome {
	case "ok":
		return 0
	case "skipped":
		return 2
	default:
		// "error" and every unrecognized outcome.
		return 1
	}
}

func (r *Registry) snapshotPolls() [len(pollKinds)][len(pollOutcomes)]uint64 {
	var out [len(pollKinds)][len(pollOutcomes)]uint64
	for k := range pollKinds {
		for o := range pollOutcomes {
			out[k][o] = r.polls[k][o].Load()
		}
	}
	return out
}

func (r *Registry) snapshotReports() [len(reportOutcomes)]uint64 {
	var out [len(reportOutcomes)]uint64
	for i := range reportOutcomes {
		out[i] = r.reports[i].Load()
	}
	return out
}

// Config wires one metrics handler. Every port is optional: a nil
// Counter falls back to a bounded Lister total; a nil Lister (and nil
// Counter) omits beacon_nodes; a nil Outbox omits beacon_outbox_pending;
// nil CallhomeConns reports zero connections; a nil RelaySessions omits
// beacon_relay_sessions_active (no relay surface wired); a nil Registry
// starts with zero poll counters.
type Config struct {
	Registry      *Registry
	Counter       store.NodeCounter
	Lister        store.Lister
	Outbox        store.OutboxStats
	CallhomeConns func() int
	RelaySessions func() int
	TTL           time.Duration
	Timeout       time.Duration
	Now           func() time.Time
}

// snapshot is one rendered scrape. hasNodes/hasPending mark gauges that
// have ever been fetched successfully; hasRelay marks a wired relay
// port (a wired port reporting zero still renders).
type snapshot struct {
	nodes      int64
	hasNodes   bool
	pending    int64
	hasPending bool
	callhome   int64
	relay      int64
	hasRelay   bool
	polls      [len(pollKinds)][len(pollOutcomes)]uint64
	reports    [len(reportOutcomes)]uint64
}

// Handler serves GET /metrics. The node/outbox cache lives here (not on
// the Registry) because it is per-listener scrape state, exactly like
// the /healthz cache.
type Handler struct {
	reg     *Registry
	counter store.NodeCounter
	lister  store.Lister
	outbox  store.OutboxStats
	conns   func() int
	relay   func() int
	ttl     time.Duration
	timeout time.Duration
	now     func() time.Time

	mu         sync.Mutex
	nodes      int64
	hasNodes   bool
	pending    int64
	hasPending bool
	at         time.Time
	hasAt      bool
}

// NewHandler returns the /metrics handler for one mux.
func NewHandler(cfg Config) *Handler {
	reg := cfg.Registry
	if reg == nil {
		reg = NewRegistry()
	}
	h := &Handler{
		reg:     reg,
		counter: cfg.Counter,
		lister:  cfg.Lister,
		outbox:  cfg.Outbox,
		conns:   cfg.CallhomeConns,
		relay:   cfg.RelaySessions,
		ttl:     cfg.TTL,
		timeout: cfg.Timeout,
		now:     cfg.Now,
	}
	if h.ttl <= 0 {
		h.ttl = defaultMetricsTTL
	}
	if h.timeout <= 0 {
		h.timeout = defaultMetricsTimeout
	}
	if h.now == nil {
		h.now = time.Now
	}
	return h
}

// ServeHTTP renders one scrape. GET only: any other method is 405 with
// an Allow header and no metrics body. The handler never authenticates
// (see the package doc for the loopback exposure contract).
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.timeout)
	defer cancel()

	snap := h.snapshot(ctx)

	w.Header().Set("Content-Type", expositionContentType)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	bw := bufio.NewWriter(w)
	writeExposition(bw, snap)
	_ = bw.Flush()
}

// snapshot samples the cheap in-memory ports (atomic poll counters and
// the connection/relay gauges) outside the cache lock, then serves the
// cached store counts, refreshing them at most once per TTL.
func (h *Handler) snapshot(ctx context.Context) snapshot {
	snap := snapshot{
		polls:    h.reg.snapshotPolls(),
		reports:  h.reg.snapshotReports(),
		hasRelay: h.relay != nil,
	}
	if h.conns != nil {
		snap.callhome = nonneg(int64(h.conns()))
	}
	if h.relay != nil {
		snap.relay = nonneg(int64(h.relay()))
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	if !h.hasAt || now.Sub(h.at) >= h.ttl {
		h.refreshLocked(ctx, now)
	}
	snap.nodes, snap.hasNodes = h.nodes, h.hasNodes
	snap.pending, snap.hasPending = h.pending, h.hasPending
	return snap
}

// refreshLocked refetches the cached store gauges. The attempt is
// stamped before fetching, so a down store is retried at most once per
// TTL (like /healthz) and concurrent scrapes collapse onto this one
// refresh under h.mu. A failed fetch keeps the stale value; nothing
// about the failure (which may embed store internals) is rendered.
func (h *Handler) refreshLocked(ctx context.Context, now time.Time) {
	h.at = now
	h.hasAt = true
	if n, ok := h.fetchNodes(ctx); ok {
		h.nodes, h.hasNodes = n, true
	}
	if h.outbox != nil {
		if st, err := h.outbox.Stats(ctx); err == nil {
			h.pending, h.hasPending = st.Pending, true
		}
	}
}

func (h *Handler) fetchNodes(ctx context.Context) (int64, bool) {
	if h.counter != nil {
		n, err := h.counter.NodeCount(ctx)
		return nonneg(n), err == nil
	}
	if h.lister != nil {
		// Bounded one-row page: only the total is read, and the TTL
		// cache above keeps this off the per-request path.
		_, total, err := h.lister.List(ctx, "", 0, 1)
		return nonneg(int64(total)), err == nil
	}
	return 0, false
}

func nonneg(v int64) int64 {
	if v < 0 {
		return 0
	}
	return v
}

// writeExposition renders one snapshot in the Prometheus text
// exposition format, in a fixed series order so scrapes are diffable
// and golden-testable.
func writeExposition(w io.Writer, snap snapshot) {
	fmt.Fprint(w, "# HELP beacon_up 1 while the manager is serving metrics.\n")
	fmt.Fprint(w, "# TYPE beacon_up gauge\n")
	fmt.Fprint(w, "beacon_up 1\n")

	if snap.hasNodes {
		fmt.Fprint(w, "# HELP beacon_nodes Cached inventory node count.\n")
		fmt.Fprint(w, "# TYPE beacon_nodes gauge\n")
		fmt.Fprintf(w, "beacon_nodes %d\n", snap.nodes)
	}

	fmt.Fprint(w, "# HELP beacon_callhome_connections Live callhome Connections (counted after agent-hello).\n")
	fmt.Fprint(w, "# TYPE beacon_callhome_connections gauge\n")
	fmt.Fprintf(w, "beacon_callhome_connections %d\n", snap.callhome)

	if snap.hasRelay {
		fmt.Fprint(w, "# HELP beacon_relay_sessions_active Relay Sessions bound on live callhome Connections.\n")
		fmt.Fprint(w, "# TYPE beacon_relay_sessions_active gauge\n")
		fmt.Fprintf(w, "beacon_relay_sessions_active %d\n", snap.relay)
	}

	if snap.hasPending {
		fmt.Fprint(w, "# HELP beacon_outbox_pending Pending durable outbox events.\n")
		fmt.Fprint(w, "# TYPE beacon_outbox_pending gauge\n")
		fmt.Fprintf(w, "beacon_outbox_pending %d\n", snap.pending)
	}

	fmt.Fprint(w, "# HELP beacon_discovery_polls_total Completed discovery polls by kind and outcome.\n")
	fmt.Fprint(w, "# TYPE beacon_discovery_polls_total counter\n")
	for k, kind := range pollKinds {
		for o, outcome := range pollOutcomes {
			fmt.Fprintf(w, "beacon_discovery_polls_total{kind=%q,outcome=%q} %d\n", kind, outcome, snap.polls[k][o])
		}
	}

	fmt.Fprint(w, "# HELP beacon_report_runs_total Completed scheduled inventory report webhook runs by outcome.\n")
	fmt.Fprint(w, "# TYPE beacon_report_runs_total counter\n")
	for o, outcome := range reportOutcomes {
		fmt.Fprintf(w, "beacon_report_runs_total{outcome=%q} %d\n", outcome, snap.reports[o])
	}
}
