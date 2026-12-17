package northbound

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
	"github.com/MTG-Thomas/beacon/manager/internal/store"
	"github.com/MTG-Thomas/beacon/manager/internal/topology"
)

// Bounds for the read-only inventory API. They keep one poll cheap and
// prevent an unbounded response from exhausting the manager.
const (
	DefaultPageSize = 50
	MaxPageSize     = 100
	MaxPages        = 1000
	HandlerTimeout  = 10 * time.Second

	// MaxTopologyNodes and MaxTopologyLinks bound the read-only topology
	// snapshot: a scope that outgrows them answers 400
	// topology-too-large instead of serializing an unbounded map.
	MaxTopologyNodes = 1000
	MaxTopologyLinks = 2000
)

// Server serves the allowlisted read-only northbound API. It reads through
// the narrow store.Lister port so unit tests run against the in-memory
// fake while production wires the durable memstore/pgstore handle. The SSE
// stream (handleEventSource in events.go) reads through the injectable
// EventLog port: production sets Log to the durable outbox (or leaves it
// nil so a Store that implements EventLog is used directly); unit tests
// inject MemoryLog so no database is needed.
type Server struct {
	Store store.Lister
	Topo  TopologyStore
	Keys  map[string][]byte
	Now   func() time.Time

	// Networks is the read-only Beacon Network source behind
	// /api/v2/networks. Nil serves empty pages (like a nil Topo) so
	// nodes-only deployments keep working. It returns key metadata
	// only — never secret material (see admin.go).
	Networks NetworkStore
	// Probes is the active-callhome-Connection source behind
	// /api/v2/probes. Nil serves empty pages.
	Probes ProbeStore

	DefaultSize int
	MaxSize     int

	// Log is the SSE event source. Nil means: use Store when it implements
	// EventLog (memstore.Handle, pgstore.Store), else serve live-only.
	Log EventLog
	// PollInterval overrides EventPollInterval (live tail cadence).
	PollInterval time.Duration
	// KeepaliveInterval overrides EventKeepaliveInterval (SSE comments).
	KeepaliveInterval time.Duration
	// BufferSize overrides EventBufferSize (per-connection live queue).
	BufferSize int
	// MaxReplayAge overrides ReplayMaxAge (default 60m). Tests shrink it.
	MaxReplayAge time.Duration
	// MaxReplayEvents overrides ReplayMaxEvents (default 10000). Tests
	// shrink it to prove the window without appending 10k rows.
	MaxReplayEvents int

	TopoMaxNodes int
	TopoMaxLinks int

	// ExportMaxRows overrides DefaultExportMaxRows (default 100000):
	// scoped inventories above it are rejected export-too-large before
	// any download bytes. Tests shrink it to prove the cap without
	// inserting 100k rows.
	ExportMaxRows int
	// ExportPageSize overrides DefaultExportPageSize (default 500), the
	// internal Lister page size while streaming a report export.
	ExportPageSize int
}

// TopologyStore is the narrow read port for the topology slice: one
// org-scoped merged snapshot, mirroring the Lister scoping (empty org
// merges every organization, unknown orgs yield empty).
type TopologyStore interface {
	Snapshot(org string) topology.Topology
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Server) defaultSize() int {
	if s.DefaultSize > 0 {
		return s.DefaultSize
	}
	return DefaultPageSize
}

func (s *Server) maxSize() int {
	if s.MaxSize > 0 {
		return s.MaxSize
	}
	return MaxPageSize
}

func (s *Server) topoMaxNodes() int {
	if s.TopoMaxNodes > 0 {
		return s.TopoMaxNodes
	}
	return MaxTopologyNodes
}

func (s *Server) topoMaxLinks() int {
	if s.TopoMaxLinks > 0 {
		return s.TopoMaxLinks
	}
	return MaxTopologyLinks
}

// Handler returns the allowlisted mux. GET /api/v2/nodes, GET
// /api/v2/topology, GET /api/v2/networks (+ /{id} detail), GET
// /api/v2/probes, GET /api/v2/reports/inventory.csv and
// GET /api/v2/reports/inventory.json (see reports.go), and
// GET /api/v2/event-source (each with or without a
// trailing slash) are served; every other path or method gets a JSON
// 404/405 and never a redirect. The SSE stream is deliberately NOT behind
// TimeoutHandler: it is long-lived by design and bounded by keepalives,
// the per-connection queue, and client/server close instead.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/api/v2/nodes", http.TimeoutHandler(http.HandlerFunc(s.handleNodes), HandlerTimeout, `{"error":"timeout"}`))
	mux.Handle("/api/v2/nodes/", http.TimeoutHandler(http.HandlerFunc(s.handleNodes), HandlerTimeout, `{"error":"timeout"}`))
	mux.HandleFunc("/api/v2/event-source", s.handleEventSource)
	mux.HandleFunc("/api/v2/event-source/", s.handleEventSource)
	mux.Handle("/api/v2/topology", http.TimeoutHandler(http.HandlerFunc(s.handleTopology), HandlerTimeout, `{"error":"timeout"}`))
	mux.Handle("/api/v2/topology/", http.TimeoutHandler(http.HandlerFunc(s.handleTopology), HandlerTimeout, `{"error":"timeout"}`))
	mux.Handle("/api/v2/networks", http.TimeoutHandler(http.HandlerFunc(s.handleNetworks), HandlerTimeout, `{"error":"timeout"}`))
	mux.Handle("/api/v2/networks/", http.TimeoutHandler(http.HandlerFunc(s.handleNetworks), HandlerTimeout, `{"error":"timeout"}`))
	mux.Handle("/api/v2/probes", http.TimeoutHandler(http.HandlerFunc(s.handleProbes), HandlerTimeout, `{"error":"timeout"}`))
	mux.Handle("/api/v2/probes/", http.TimeoutHandler(http.HandlerFunc(s.handleProbes), HandlerTimeout, `{"error":"timeout"}`))
	// Reports are deliberately NOT behind TimeoutHandler: its
	// timeoutWriter buffers the whole body, which would defeat the
	// paged streaming (and reintroduce unbounded buffering) on a
	// 100k-row export. They are bounded instead by the row cap, the
	// per-page 5s Lister timeouts in reports.go, and client close —
	// the same reasoning as the SSE stream above.
	mux.HandleFunc("/api/v2/reports/inventory.csv", s.handleInventoryCSV)
	mux.HandleFunc("/api/v2/reports/inventory.csv/", s.handleInventoryCSV)
	mux.HandleFunc("/api/v2/reports/inventory.json", s.handleInventoryJSON)
	mux.HandleFunc("/api/v2/reports/inventory.json/", s.handleInventoryJSON)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h, pattern := mux.Handler(r)
		if pattern == "" {
			writeError(w, http.StatusNotFound, "not-found")
			return
		}
		h.ServeHTTP(w, r)
	})
}

type nodesResponse struct {
	Page  int              `json:"page"`
	Size  int              `json:"size"`
	Total int              `json:"total"`
	Data  []inventory.Node `json:"data"`
}

func writeError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// authorize enforces the shared read-only discipline for every
// /api/v2 GET handler: query-string tokens always fail closed, then the
// Authorization: Bearer HS256 JWT must verify (aud pinned inside
// Verify). It returns the tenant scope from x-ctx-org-id (empty means
// every accessible organization). On failure it has already written the
// 401 and the caller must return.
func (s *Server) authorize(w http.ResponseWriter, r *http.Request) (string, bool) {
	q := r.URL.Query()
	for _, k := range []string{"token", "access_token", "jwt", "access-token"} {
		if _, ok := q[k]; ok {
			writeError(w, http.StatusUnauthorized, "unauthenticated")
			return "", false
		}
	}
	auth := r.Header.Get("Authorization")
	token, ok := strings.CutPrefix(auth, "Bearer ")
	if !ok || strings.TrimSpace(token) == "" || strings.Contains(token, " ") {
		writeError(w, http.StatusUnauthorized, "unauthenticated")
		return "", false
	}
	if _, err := Verify(strings.TrimSpace(token), s.Keys, s.now()); err != nil {
		writeError(w, http.StatusUnauthorized, "unauthenticated")
		return "", false
	}
	return strings.TrimSpace(r.Header.Get("X-Ctx-Org-Id")), true
}

func (s *Server) handleNodes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method-not-allowed")
		return
	}
	// Query-string tokens are never accepted: the Authorization header
	// is the only bearer path.
	q := r.URL.Query()
	org, ok := s.authorize(w, r)
	if !ok {
		return
	}

	page, err := parsePage(q.Get("page"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid-page")
		return
	}
	size, err := parseSize(q.Get("size"), s.defaultSize(), s.maxSize())
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid-size")
		return
	}
	if page > MaxPages {
		writeError(w, http.StatusBadRequest, "page-out-of-range")
		return
	}
	sortParam := q.Get("sort")
	if sortParam == "" {
		sortParam = "id"
	}
	if sortParam != "id" && sortParam != "-id" {
		writeError(w, http.StatusBadRequest, "invalid-sort")
		return
	}
	nodeType := q.Get("type")

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	offset := page * size
	nodes, total, err := s.Store.List(ctx, org, offset, size)
	if err != nil {
		if ctx.Err() != nil {
			writeError(w, http.StatusServiceUnavailable, "timeout")
			return
		}
		writeError(w, http.StatusInternalServerError, "store-error")
		return
	}
	if nodeType != "" {
		filtered := nodes[:0:0]
		for _, n := range nodes {
			if n.Type == nodeType {
				filtered = append(filtered, n)
			}
		}
		nodes = filtered
	}
	if sortParam == "-id" {
		for i, j := 0, len(nodes)-1; i < j; i, j = i+1, j-1 {
			nodes[i], nodes[j] = nodes[j], nodes[i]
		}
	}
	if nodes == nil {
		nodes = []inventory.Node{}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(nodesResponse{Page: page, Size: size, Total: total, Data: nodes})
}

type topologyResponse struct {
	Nodes []topology.Node `json:"nodes"`
	Links []topology.Link `json:"links"`
}

// handleTopology serves GET /api/v2/topology with the same auth, scoping,
// and bounds discipline as /api/v2/nodes: HS256 bearer only (no query
// tokens), x-ctx-org-id scoping, no redirects, and a bounded snapshot. A
// nil Topo serves an empty topology so nodes-only deployments keep working.
func (s *Server) handleTopology(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method-not-allowed")
		return
	}
	org, ok := s.authorize(w, r)
	if !ok {
		return
	}

	var snap topology.Topology
	if s.Topo != nil {
		snap = s.Topo.Snapshot(org)
	} else {
		snap = topology.Topology{Org: org}
	}
	if snap.Nodes == nil {
		snap.Nodes = []topology.Node{}
	}
	if snap.Links == nil {
		snap.Links = []topology.Link{}
	}
	if len(snap.Nodes) > s.topoMaxNodes() || len(snap.Links) > s.topoMaxLinks() {
		writeError(w, http.StatusBadRequest, "topology-too-large")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(topologyResponse{Nodes: snap.Nodes, Links: snap.Links})
}

func parsePage(raw string) (int, error) {
	if raw == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0, errBadParam
	}
	return n, nil
}

func parseSize(raw string, def, max int) (int, error) {
	if raw == "" {
		return def, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > max {
		return 0, errBadParam
	}
	return n, nil
}

var errBadParam = errParam("bad parameter")

type errParam string

func (e errParam) Error() string { return string(e) }
