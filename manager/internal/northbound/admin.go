package northbound

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"time"
)

// Read-only admin surface (P3): Beacon Networks and active Probes.
//
// These handlers mirror the /api/v2/nodes discipline exactly — HS256
// Bearer only (no query tokens), x-ctx-org-id scoping, no redirects,
// bounded pages and timeouts — and they are strictly read-only: no
// writes, no issuance, and above all no key reveal. NetworkInfo carries
// the access-key id and timestamps only; the secret (and its hash)
// never enter these types, so they cannot be serialized by accident.

// Access-key states reported on the admin surface. A Beacon Network owns
// one Access Key: "active" means a
// live key record exists; "absent" means none does (never issued, or
// revoked — revocation deletes the key, so the two are indistinguishable
// here and both are flagged the same way).
const (
	KeyStateActive = "active"
	KeyStateAbsent = "absent"
)

// NetworkInfo is one Beacon Network row: identity plus key metadata.
// KeyCreatedAt/KeyLastUsedAt are omitted (not zero timestamps) when the
// enrollment store has no such record.
type NetworkInfo struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	Org           string     `json:"org"`
	KeyID         string     `json:"key_id"`
	KeyState      string     `json:"key_state"`
	KeyCreatedAt  *time.Time `json:"key_created_at,omitempty"`
	KeyLastUsedAt *time.Time `json:"key_last_used_at,omitempty"`
}

// NetworkDetail extends NetworkInfo with the Probe count enrolled into
// the network.
type NetworkDetail struct {
	NetworkInfo

	// ProbeCount is the number of distinct known Probes whose UDI sn
	// names this Beacon Network (session-registry scope, connected or
	// not). Zero when no probe source is wired.
	ProbeCount int `json:"probe_count"`
}

// ProbeService is one advertised service of an active Probe.
type ProbeService struct {
	Type       string `json:"type"`
	APIVersion string `json:"api_version,omitempty"`
	Address    string `json:"address,omitempty"`
	Port       int    `json:"port,omitempty"`
	Protocol   string `json:"protocol,omitempty"`
}

// ProbeInfo is one active callhome Connection span. RemoteIP is the
// peer IP only — the port is redacted at capture (callhome) and again
// defensively at the wire types here: this struct has no port-bearing
// address field at all.
type ProbeInfo struct {
	// ProbeID is the stable Probe identity (MAC from agent-hello).
	ProbeID string `json:"probe_id"`
	// NodeID is the inventory Probe Node id for the same Probe.
	NodeID      string         `json:"node_id"`
	NetworkID   string         `json:"network_id,omitempty"`
	Org         string         `json:"org,omitempty"`
	ConnectedAt time.Time      `json:"connected_at"`
	RemoteIP    string         `json:"remote_ip,omitempty"`
	Services    []ProbeService `json:"services"`
}

// NetworkStore is the narrow read port behind /api/v2/networks.
// ListNetworks returns every network visible in org (empty org = all
// organizations) sorted by id; GetNetwork resolves one id regardless
// of org (the handler applies tenant scoping so a cross-org detail is
// a plain 404). Implementations must never return secret material.
type NetworkStore interface {
	ListNetworks(ctx context.Context, org string) ([]NetworkInfo, error)
	GetNetwork(ctx context.Context, id string) (NetworkDetail, bool, error)
}

// ProbeStore is the narrow read port behind /api/v2/probes: a snapshot
// of currently-active callhome Connections. Org is resolved by the
// implementation (via the Probe's Beacon Network); the handler filters
// by it.
type ProbeStore interface {
	ActiveProbes(ctx context.Context) ([]ProbeInfo, error)
}

type networksResponse struct {
	Page  int           `json:"page"`
	Size  int           `json:"size"`
	Total int           `json:"total"`
	Data  []NetworkInfo `json:"data"`
}

type probesResponse struct {
	Page  int         `json:"page"`
	Size  int         `json:"size"`
	Total int         `json:"total"`
	Data  []ProbeInfo `json:"data"`
}

// parseAdminPaging applies the shared page/size/sort discipline and
// reports whether the request was accepted (errors already written).
func (s *Server) parseAdminPaging(w http.ResponseWriter, r *http.Request) (page, size int, descending bool, ok bool) {
	q := r.URL.Query()
	page, err := parsePage(q.Get("page"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid-page")
		return 0, 0, false, false
	}
	size, err = parseSize(q.Get("size"), s.defaultSize(), s.maxSize())
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid-size")
		return 0, 0, false, false
	}
	if page > MaxPages {
		writeError(w, http.StatusBadRequest, "page-out-of-range")
		return 0, 0, false, false
	}
	switch q.Get("sort") {
	case "", "id":
	case "-id":
		descending = true
	default:
		writeError(w, http.StatusBadRequest, "invalid-sort")
		return 0, 0, false, false
	}
	return page, size, descending, true
}

// handleNetworks serves GET /api/v2/networks (paged list) and
// GET /api/v2/networks/{id} (detail). The bare path and the trailing
// slash both serve the list; a single non-empty path segment after the
// prefix serves the detail; anything deeper is a JSON 404. No path
// ever redirects.
func (s *Server) handleNetworks(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method-not-allowed")
		return
	}
	org, ok := s.authorize(w, r)
	if !ok {
		return
	}
	id := networkIDFromPath(r.URL.Path)
	if id == "" {
		s.serveNetworkList(w, r, org)
		return
	}
	s.serveNetworkDetail(w, r, org, id)
}

// networkIDFromPath extracts the detail id: "" for the list path (with
// or without trailing slash), the single segment for a detail path, and
// a sentinel containing "/" for deeper unknown paths (answered 404).
func networkIDFromPath(path string) string {
	const prefix = "/api/v2/networks"
	rest := strings.TrimPrefix(path, prefix)
	rest = strings.TrimPrefix(rest, "/")
	rest = strings.TrimSuffix(rest, "/")
	return strings.TrimSpace(rest)
}

func (s *Server) serveNetworkList(w http.ResponseWriter, r *http.Request, org string) {
	page, size, descending, ok := s.parseAdminPaging(w, r)
	if !ok {
		return
	}
	var all []NetworkInfo
	if s.Networks != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		var err error
		all, err = s.Networks.ListNetworks(ctx, org)
		if err != nil {
			if ctx.Err() != nil {
				writeError(w, http.StatusServiceUnavailable, "timeout")
				return
			}
			writeError(w, http.StatusInternalServerError, "store-error")
			return
		}
	}
	if all == nil {
		all = []NetworkInfo{}
	}
	// Defensive sort: ports promise id order, but the wire contract is
	// sorted output regardless of the backing store.
	sorted := append([]NetworkInfo(nil), all...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })
	if descending {
		for i, j := 0, len(sorted)-1; i < j; i, j = i+1, j-1 {
			sorted[i], sorted[j] = sorted[j], sorted[i]
		}
	}
	total := len(sorted)
	pageData := pageSlice(sorted, page, size)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(networksResponse{Page: page, Size: size, Total: total, Data: pageData})
}

func (s *Server) serveNetworkDetail(w http.ResponseWriter, r *http.Request, org, id string) {
	if strings.Contains(id, "/") || len(id) > 128 {
		writeError(w, http.StatusNotFound, "not-found")
		return
	}
	if s.Networks == nil {
		writeError(w, http.StatusNotFound, "not-found")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	detail, found, err := s.Networks.GetNetwork(ctx, id)
	if err != nil {
		if ctx.Err() != nil {
			writeError(w, http.StatusServiceUnavailable, "timeout")
			return
		}
		writeError(w, http.StatusInternalServerError, "store-error")
		return
	}
	// Tenant scope: a network outside the requested org is
	// indistinguishable from a missing one (no cross-org oracle).
	if !found || (org != "" && detail.Org != org) {
		writeError(w, http.StatusNotFound, "not-found")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(detail)
}

// handleProbes serves GET /api/v2/probes: the org-scoped, paged list of
// active callhome Connections.
func (s *Server) handleProbes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method-not-allowed")
		return
	}
	org, ok := s.authorize(w, r)
	if !ok {
		return
	}
	// Deeper paths under /probes/ are unknown (no detail route).
	if rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v2/probes"), "/"); rest != "" {
		writeError(w, http.StatusNotFound, "not-found")
		return
	}
	page, size, descending, ok := s.parseAdminPaging(w, r)
	if !ok {
		return
	}
	var all []ProbeInfo
	if s.Probes != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		var err error
		all, err = s.Probes.ActiveProbes(ctx)
		if err != nil {
			if ctx.Err() != nil {
				writeError(w, http.StatusServiceUnavailable, "timeout")
				return
			}
			writeError(w, http.StatusInternalServerError, "store-error")
			return
		}
	}
	if all == nil {
		all = []ProbeInfo{}
	}
	filtered := make([]ProbeInfo, 0, len(all))
	for _, p := range all {
		if org != "" && p.Org != org {
			continue
		}
		if p.Services == nil {
			p.Services = []ProbeService{}
		}
		filtered = append(filtered, p)
	}
	sort.Slice(filtered, func(i, j int) bool { return filtered[i].ProbeID < filtered[j].ProbeID })
	if descending {
		for i, j := 0, len(filtered)-1; i < j; i, j = i+1, j-1 {
			filtered[i], filtered[j] = filtered[j], filtered[i]
		}
	}
	total := len(filtered)
	pageData := pageSlice(filtered, page, size)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(probesResponse{Page: page, Size: size, Total: total, Data: pageData})
}

// pageSlice returns the zero-based page window, always non-nil so the
// JSON data field is [] rather than null on empty pages.
func pageSlice[T any](all []T, page, size int) []T {
	start := page * size
	if start >= len(all) {
		return []T{}
	}
	end := start + size
	if end > len(all) {
		end = len(all)
	}
	out := make([]T, end-start)
	copy(out, all[start:end])
	return out
}
