package web

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
	"github.com/MTG-Thomas/beacon/manager/internal/northbound"
	"github.com/MTG-Thomas/beacon/manager/internal/store"
)

// UI paging bounds. They mirror the northbound discipline (bounded pages,
// zero-based, default sort by ID) with a smaller screen-friendly default.
const (
	defaultPageSize = 20
	maxPageSize     = 100
	maxPages        = 1000
	listTimeout     = 5 * time.Second
)

//go:embed templates/*.html static/*.css
var embedded embed.FS

// Distributors can point to the exact source for a modified build with -ldflags -X.
var sourceURL = "https://github.com/MTG-Thomas/beacon"

var (
	tmplOnce sync.Once
	tmpl     *template.Template
	tmplErr  error
	cssOnce  sync.Once
	cssBytes []byte
	cssErr   error
)

func templates() (*template.Template, error) {
	tmplOnce.Do(func() {
		tmpl, tmplErr = template.New("web").Funcs(template.FuncMap{
			"sourceURL": func() string { return sourceURL },
		}).ParseFS(embedded, "templates/*.html")
	})
	return tmpl, tmplErr
}

func serveSource(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	t, err := templates()
	if err != nil {
		http.Error(w, "Source page unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Referrer-Policy", "no-referrer")
	_ = t.ExecuteTemplate(w, "source", nil)
}

func css() ([]byte, error) {
	cssOnce.Do(func() {
		for _, path := range []string{"static/beacon.css", "static/faceplate.css"} {
			data, err := embedded.ReadFile(path)
			if err != nil {
				cssErr = err
				return
			}
			cssBytes = append(cssBytes, data...)
		}
	})
	return cssBytes, cssErr
}

// NetworkSource is the read-only Beacon Network port behind the
// /networks page. It matches northbound.NetworkStore's list method:
// implementations return key metadata only, never secret material.
type NetworkSource interface {
	ListNetworks(ctx context.Context, org string) ([]northbound.NetworkInfo, error)
}

// ProbeSource is the read-only active-Probe port behind /probes.
type ProbeSource interface {
	ActiveProbes(ctx context.Context) ([]northbound.ProbeInfo, error)
}

// handler serves the UI pages from a store.Lister read port plus the
// optional admin read ports. Nil admin sources render the error state
// on their pages (mirroring a nil lister on /nodes).
type handler struct {
	lister   store.Lister
	networks NetworkSource
	probes   ProbeSource
}

// Handler returns a self-contained mux for the slice-5 UI. Routes:
//
//	GET /               nodes list (same as /nodes)
//	GET /nodes          paged nodes list, org-scoped
//	GET /nodes/detail   one node: reachability/health, never raw config
//	GET /networks       paged Beacon Networks (key metadata, no secrets)
//	GET /probes         active callhome Probes (IPs only, no ports)
//	GET /fleet          site assignment overview (unconfigured in this standalone handler)
//	GET /static/beacon.css  fresh stylesheet, no vendor assets
//	GET /healthz        {"status":"ok"} passthrough-compatible shape
//
// Every other path or method gets 404/405 and never a redirect.
func Handler(lister store.Lister) http.Handler {
	return HandlerWithAdmin(lister, nil, nil)
}

// HandlerWithAdmin is Handler with the admin read ports wired: the
// /networks and /probes pages list through them (org-scoped like
// /nodes). Handler delegates here with nil sources.
func HandlerWithAdmin(lister store.Lister, networks NetworkSource, probes ProbeSource) http.Handler {
	h := &handler{lister: lister, networks: networks, probes: probes}
	mux := http.NewServeMux()
	mux.HandleFunc("/nodes/detail", h.serveDetail)
	mux.HandleFunc("/nodes", h.serveNodes)
	mux.HandleFunc("/networks", h.serveNetworks)
	mux.HandleFunc("/probes", h.serveProbes)
	MountFleet(mux, nil, nil)
	mux.HandleFunc("/static/beacon.css", serveCSS)
	mux.HandleFunc("/healthz", serveHealthz)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			h.serveError(w, r, http.StatusNotFound, "not found", "Unknown path.")
			return
		}
		h.serveNodes(w, r)
	})
	return mux
}

// Mount registers the UI routes onto an existing mux without touching the
// host's "/" or "/healthz": the manager binary keeps serving /healthz and
// the UI footer links to it as a passthrough. This is the wiring helper
// for the follow-up that mounts the UI into cmd/beacon.
func Mount(mux *http.ServeMux, lister store.Lister) {
	MountWithAdmin(mux, lister, nil, nil)
}

// MountWithAdmin is Mount with the admin read ports wired (see
// HandlerWithAdmin).
func MountWithAdmin(mux *http.ServeMux, lister store.Lister, networks NetworkSource, probes ProbeSource) {
	h := &handler{lister: lister, networks: networks, probes: probes}
	mux.HandleFunc("/nodes/detail", h.serveDetail)
	mux.HandleFunc("/nodes", h.serveNodes)
	mux.HandleFunc("/networks", h.serveNetworks)
	mux.HandleFunc("/probes", h.serveProbes)
	mux.HandleFunc("/static/beacon.css", serveCSS)
}

func serveHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, `{"error":"method-not-allowed"}`+"\n", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = fmt.Fprintln(w, `{"status":"ok"}`)
}

func serveCSS(w http.ResponseWriter, _ *http.Request) {
	buf, err := css()
	if err != nil {
		http.Error(w, "stylesheet unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = w.Write(buf)
}

// resolveOrg implements org scoping: the X-Ctx-Org-Id header wins when
// present (northbound parity); otherwise the ?org= query parameter
// applies. Empty means unscoped (every organization).
func resolveOrg(r *http.Request) string {
	if v := strings.TrimSpace(r.Header.Get("X-Ctx-Org-Id")); v != "" {
		return v
	}
	return strings.TrimSpace(r.URL.Query().Get("org"))
}

func rejectQueryToken(q url.Values) bool {
	for _, k := range []string{"token", "access_token", "jwt", "access-token"} {
		if _, ok := q[k]; ok {
			return true
		}
	}
	return false
}

func parsePaging(q url.Values) (page, size int, err error) {
	page = 0
	if raw := strings.TrimSpace(q.Get("page")); raw != "" {
		n, convErr := strconv.Atoi(raw)
		if convErr != nil || n < 0 || n > maxPages {
			return 0, 0, errBadPaging
		}
		page = n
	}
	size = defaultPageSize
	if raw := strings.TrimSpace(q.Get("size")); raw != "" {
		n, convErr := strconv.Atoi(raw)
		if convErr != nil || n < 1 || n > maxPageSize {
			return 0, 0, errBadPaging
		}
		size = n
	}
	return page, size, nil
}

type errString string

func (e errString) Error() string { return string(e) }

const errBadPaging = errString("invalid page or size")

type labelKV struct {
	Key   string
	Value string
}

type nodeRow struct {
	Instance      string
	Org           string
	NodeID        string
	Name          string
	IP            string
	Model         string
	Type          string
	Reachability  string
	Health        string
	Source        string
	SchemaVersion string
	LastSeen      string
	Version       int64
	Labels        []labelKV
	DetailURL     string
}

type nodesPageData struct {
	Title             string
	Org               string
	Page              int
	Size              int
	Total             int
	MetaJSON          template.JS
	DisplayPage       int
	DisplayTotalPages int
	HasPrev           bool
	HasNext           bool
	PrevURL           string
	NextURL           string
	PrevPartialURL    string
	NextPartialURL    string
	TablePartialURL   string
	Nodes             []nodeRow
}

type detailPageData struct {
	Title    string
	Org      string
	BackURL  string
	MetaJSON template.JS
	Node     nodeRow
}

type errorPageData struct {
	Title   string
	Code    int
	Message string
	Org     string
}

func detailURL(n inventory.Node) string {
	q := url.Values{}
	q.Set("instance", n.Key.Instance)
	q.Set("org", n.Key.Org)
	q.Set("node-id", n.Key.NodeID)
	return "/nodes/detail?" + q.Encode()
}

func pageURL(org string, page, size int, partial bool) string {
	q := url.Values{}
	if org != "" {
		q.Set("org", org)
	}
	q.Set("page", strconv.Itoa(page))
	q.Set("size", strconv.Itoa(size))
	if partial {
		q.Set("partial", "1")
	}
	return "/nodes?" + q.Encode()
}

func rowOf(n inventory.Node) nodeRow {
	labels := make([]labelKV, 0, len(n.Labels))
	for k, v := range n.Labels {
		labels = append(labels, labelKV{Key: k, Value: v})
	}
	sort.Slice(labels, func(i, j int) bool { return labels[i].Key < labels[j].Key })
	lastSeen := ""
	if !n.LastSeen.IsZero() {
		lastSeen = n.LastSeen.UTC().Format(time.RFC3339)
	}
	return nodeRow{
		Instance:      n.Key.Instance,
		Org:           n.Key.Org,
		NodeID:        n.Key.NodeID,
		Name:          n.Name,
		IP:            n.IP,
		Model:         n.Model,
		Type:          n.Type,
		Reachability:  n.Reachability,
		Health:        n.Health,
		Source:        n.Source,
		SchemaVersion: n.SchemaVersion,
		LastSeen:      lastSeen,
		Version:       n.Version,
		Labels:        labels,
		DetailURL:     detailURL(n),
	}
}

func (h *handler) serveError(w http.ResponseWriter, r *http.Request, code int, title, msg string) {
	t, err := templates()
	if err != nil {
		http.Error(w, "template unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = t.ExecuteTemplate(w, "error-page", errorPageData{
		Title:   title,
		Code:    code,
		Message: msg,
		Org:     resolveOrg(r),
	})
}

func (h *handler) serveNodes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		h.serveError(w, r, http.StatusMethodNotAllowed, "method not allowed", "Only GET is served here.")
		return
	}
	q := r.URL.Query()
	if rejectQueryToken(q) {
		h.serveError(w, r, http.StatusBadRequest, "bad request", "Query-string tokens are never accepted; use the Authorization header.")
		return
	}
	page, size, err := parsePaging(q)
	if err != nil {
		h.serveError(w, r, http.StatusBadRequest, "bad request", "Invalid page or size: page is 0..1000, size is 1..100.")
		return
	}
	if h.lister == nil {
		h.serveError(w, r, http.StatusInternalServerError, "store unavailable", "No inventory source is configured.")
		return
	}
	org := resolveOrg(r)
	ctx, cancel := context.WithTimeout(r.Context(), listTimeout)
	defer cancel()
	nodes, total, err := h.lister.List(ctx, org, page*size, size)
	if err != nil {
		h.serveError(w, r, http.StatusInternalServerError, "store error", "Inventory read failed.")
		return
	}
	if nodes == nil {
		nodes = []inventory.Node{}
	}
	rows := make([]nodeRow, 0, len(nodes))
	for _, n := range nodes {
		rows = append(rows, rowOf(n))
	}
	totalPages := 0
	if total > 0 {
		totalPages = (total + size - 1) / size
	}
	displayTotal := totalPages
	if displayTotal == 0 {
		displayTotal = 1
	}
	data := nodesPageData{
		Title:             "Nodes",
		Org:               org,
		Page:              page,
		Size:              size,
		Total:             total,
		MetaJSON:          template.JS(fmt.Sprintf(`{"page":%d,"size":%d,"total":%d}`, page, size, total)),
		DisplayPage:       page + 1,
		DisplayTotalPages: displayTotal,
		HasPrev:           page > 0,
		HasNext:           (page+1)*size < total,
		Nodes:             rows,
	}
	if data.HasPrev {
		data.PrevURL = pageURL(org, page-1, size, false)
		data.PrevPartialURL = pageURL(org, page-1, size, true)
	}
	if data.HasNext {
		data.NextURL = pageURL(org, page+1, size, false)
		data.NextPartialURL = pageURL(org, page+1, size, true)
	}
	data.TablePartialURL = pageURL(org, page, size, true)

	t, err := templates()
	if err != nil {
		http.Error(w, "template unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	// HTMX progressive enhancement: an HX-Request (or ?partial=1) swaps
	// only the table fragment; plain links load the full page.
	if r.Header.Get("HX-Request") != "" || strings.TrimSpace(q.Get("partial")) == "1" {
		_ = t.ExecuteTemplate(w, "nodes-partial", data)
		return
	}
	_ = t.ExecuteTemplate(w, "nodes-page", data)
}

func (h *handler) serveDetail(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		h.serveError(w, r, http.StatusMethodNotAllowed, "method not allowed", "Only GET is served here.")
		return
	}
	q := r.URL.Query()
	if rejectQueryToken(q) {
		h.serveError(w, r, http.StatusBadRequest, "bad request", "Query-string tokens are never accepted; use the Authorization header.")
		return
	}
	instance := strings.TrimSpace(q.Get("instance"))
	orgQ := strings.TrimSpace(q.Get("org"))
	nodeID := strings.TrimSpace(q.Get("node-id"))
	if nodeID == "" {
		nodeID = strings.TrimSpace(q.Get("node_id"))
	}
	if instance == "" || orgQ == "" || nodeID == "" {
		h.serveError(w, r, http.StatusBadRequest, "bad request", "Missing node identity: instance, org and node-id are required.")
		return
	}
	if h.lister == nil {
		h.serveError(w, r, http.StatusInternalServerError, "store unavailable", "No inventory source is configured.")
		return
	}
	// Org scoping matches the list view: the header wins when present.
	// A detail request for an org outside the scope is a 404 that leaks
	// nothing about other organizations.
	scopedOrg := resolveOrg(r)
	listOrg := scopedOrg
	if listOrg == "" {
		listOrg = orgQ
	}
	ctx, cancel := context.WithTimeout(r.Context(), listTimeout)
	defer cancel()
	candidates, _, err := h.lister.List(ctx, listOrg, 0, 0)
	if err != nil {
		h.serveError(w, r, http.StatusInternalServerError, "store error", "Inventory read failed.")
		return
	}
	var found *inventory.Node
	for i := range candidates {
		n := candidates[i]
		if n.Key.Instance == instance && n.Key.Org == orgQ && n.Key.NodeID == nodeID {
			found = &candidates[i]
			break
		}
	}
	if found == nil {
		h.serveError(w, r, http.StatusNotFound, "node not found", "No node with that identity is visible in this organization scope.")
		return
	}
	if scopedOrg != "" && found.Key.Org != scopedOrg {
		h.serveError(w, r, http.StatusNotFound, "node not found", "No node with that identity is visible in this organization scope.")
		return
	}
	t, err := templates()
	if err != nil {
		http.Error(w, "template unavailable", http.StatusInternalServerError)
		return
	}
	meta, err := json.Marshal(map[string]string{
		"instance": found.Key.Instance,
		"org":      found.Key.Org,
		"node_id":  found.Key.NodeID,
	})
	if err != nil {
		http.Error(w, "template unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = t.ExecuteTemplate(w, "detail-page", detailPageData{
		Title:    "Node " + found.Key.NodeID,
		Org:      scopedOrg,
		BackURL:  pageURL(scopedOrg, 0, defaultPageSize, false),
		MetaJSON: template.JS(meta),
		Node:     rowOf(*found),
	})
}

// --- Admin pages: Beacon Networks and active Probes (read-only) ---

type networkRow struct {
	ID            string
	Name          string
	Org           string
	KeyID         string
	KeyState      string
	KeyCreatedAt  string
	KeyLastUsedAt string
}

type networksPageData struct {
	Title             string
	Org               string
	Page              int
	Size              int
	Total             int
	MetaJSON          template.JS
	DisplayPage       int
	DisplayTotalPages int
	HasPrev           bool
	HasNext           bool
	PrevURL           string
	NextURL           string
	PrevPartialURL    string
	NextPartialURL    string
	TablePartialURL   string
	Networks          []networkRow
}

type probeRow struct {
	ProbeID     string
	NodeID      string
	NetworkID   string
	Org         string
	ConnectedAt string
	RemoteIP    string
	Services    []string
}

type probesPageData struct {
	Title             string
	Org               string
	Page              int
	Size              int
	Total             int
	MetaJSON          template.JS
	DisplayPage       int
	DisplayTotalPages int
	HasPrev           bool
	HasNext           bool
	PrevURL           string
	NextURL           string
	PrevPartialURL    string
	NextPartialURL    string
	TablePartialURL   string
	Probes            []probeRow
}

func fmtPtrTime(t *time.Time) string {
	if t == nil || t.IsZero() {
		return "—"
	}
	return t.UTC().Format(time.RFC3339)
}

func adminPageURL(base, org string, page, size int, partial bool) string {
	q := url.Values{}
	if org != "" {
		q.Set("org", org)
	}
	q.Set("page", strconv.Itoa(page))
	q.Set("size", strconv.Itoa(size))
	if partial {
		q.Set("partial", "1")
	}
	return base + "?" + q.Encode()
}

// pageOffsets mirrors serveNodes' paging arithmetic for a fully
// materialized admin list.
func pageOffsets(total, page, size int) (displayTotal, start, end int) {
	totalPages := 0
	if total > 0 {
		totalPages = (total + size - 1) / size
	}
	displayTotal = totalPages
	if displayTotal == 0 {
		displayTotal = 1
	}
	start = page * size
	if start > total {
		start = total
	}
	end = start + size
	if end > total {
		end = total
	}
	return displayTotal, start, end
}

func (h *handler) serveNetworks(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		h.serveError(w, r, http.StatusMethodNotAllowed, "method not allowed", "Only GET is served here.")
		return
	}
	q := r.URL.Query()
	if rejectQueryToken(q) {
		h.serveError(w, r, http.StatusBadRequest, "bad request", "Query-string tokens are never accepted; use the Authorization header.")
		return
	}
	page, size, err := parsePaging(q)
	if err != nil {
		h.serveError(w, r, http.StatusBadRequest, "bad request", "Invalid page or size: page is 0..1000, size is 1..100.")
		return
	}
	if h.networks == nil {
		h.serveError(w, r, http.StatusInternalServerError, "store unavailable", "No enrollment source is configured.")
		return
	}
	org := resolveOrg(r)
	ctx, cancel := context.WithTimeout(r.Context(), listTimeout)
	defer cancel()
	all, err := h.networks.ListNetworks(ctx, org)
	if err != nil {
		h.serveError(w, r, http.StatusInternalServerError, "store error", "Beacon Network read failed.")
		return
	}
	if all == nil {
		all = []northbound.NetworkInfo{}
	}
	total := len(all)
	displayTotal, start, end := pageOffsets(total, page, size)
	rows := make([]networkRow, 0, end-start)
	for _, n := range all[start:end] {
		rows = append(rows, networkRow{
			ID:            n.ID,
			Name:          n.Name,
			Org:           n.Org,
			KeyID:         n.KeyID,
			KeyState:      n.KeyState,
			KeyCreatedAt:  fmtPtrTime(n.KeyCreatedAt),
			KeyLastUsedAt: fmtPtrTime(n.KeyLastUsedAt),
		})
	}
	data := networksPageData{
		Title:             "Beacon Networks",
		Org:               org,
		Page:              page,
		Size:              size,
		Total:             total,
		MetaJSON:          template.JS(fmt.Sprintf(`{"page":%d,"size":%d,"total":%d}`, page, size, total)),
		DisplayPage:       page + 1,
		DisplayTotalPages: displayTotal,
		HasPrev:           page > 0,
		HasNext:           (page+1)*size < total,
		Networks:          rows,
	}
	if data.HasPrev {
		data.PrevURL = adminPageURL("/networks", org, page-1, size, false)
		data.PrevPartialURL = adminPageURL("/networks", org, page-1, size, true)
	}
	if data.HasNext {
		data.NextURL = adminPageURL("/networks", org, page+1, size, false)
		data.NextPartialURL = adminPageURL("/networks", org, page+1, size, true)
	}
	data.TablePartialURL = adminPageURL("/networks", org, page, size, true)

	t, err := templates()
	if err != nil {
		http.Error(w, "template unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if r.Header.Get("HX-Request") != "" || strings.TrimSpace(q.Get("partial")) == "1" {
		_ = t.ExecuteTemplate(w, "networks-partial", data)
		return
	}
	_ = t.ExecuteTemplate(w, "networks-page", data)
}

func probeServiceLabels(svcs []northbound.ProbeService) []string {
	out := make([]string, 0, len(svcs))
	for _, s := range svcs {
		label := s.Type
		if s.Protocol != "" {
			if label != "" {
				label += " "
			}
			label += s.Protocol
		}
		if s.Port != 0 {
			label += " " + strconv.Itoa(s.Port)
		}
		if label == "" {
			label = "—"
		}
		out = append(out, label)
	}
	return out
}

func (h *handler) serveProbes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		h.serveError(w, r, http.StatusMethodNotAllowed, "method not allowed", "Only GET is served here.")
		return
	}
	q := r.URL.Query()
	if rejectQueryToken(q) {
		h.serveError(w, r, http.StatusBadRequest, "bad request", "Query-string tokens are never accepted; use the Authorization header.")
		return
	}
	page, size, err := parsePaging(q)
	if err != nil {
		h.serveError(w, r, http.StatusBadRequest, "bad request", "Invalid page or size: page is 0..1000, size is 1..100.")
		return
	}
	if h.probes == nil {
		h.serveError(w, r, http.StatusInternalServerError, "store unavailable", "No probe source is configured.")
		return
	}
	org := resolveOrg(r)
	ctx, cancel := context.WithTimeout(r.Context(), listTimeout)
	defer cancel()
	all, err := h.probes.ActiveProbes(ctx)
	if err != nil {
		h.serveError(w, r, http.StatusInternalServerError, "store error", "Probe read failed.")
		return
	}
	if all == nil {
		all = []northbound.ProbeInfo{}
	}
	// UI org scope matches the API: a set org keeps only that org's
	// Probes (resolved via their Beacon Network by the source).
	scoped := all[:0]
	for _, p := range all {
		if org != "" && p.Org != org {
			continue
		}
		scoped = append(scoped, p)
	}
	total := len(scoped)
	displayTotal, start, end := pageOffsets(total, page, size)
	rows := make([]probeRow, 0, end-start)
	for _, p := range scoped[start:end] {
		connectedAt := ""
		if !p.ConnectedAt.IsZero() {
			connectedAt = p.ConnectedAt.UTC().Format(time.RFC3339)
		}
		rows = append(rows, probeRow{
			ProbeID:     p.ProbeID,
			NodeID:      p.NodeID,
			NetworkID:   p.NetworkID,
			Org:         p.Org,
			ConnectedAt: connectedAt,
			RemoteIP:    p.RemoteIP,
			Services:    probeServiceLabels(p.Services),
		})
	}
	data := probesPageData{
		Title:             "Active Probes",
		Org:               org,
		Page:              page,
		Size:              size,
		Total:             total,
		MetaJSON:          template.JS(fmt.Sprintf(`{"page":%d,"size":%d,"total":%d}`, page, size, total)),
		DisplayPage:       page + 1,
		DisplayTotalPages: displayTotal,
		HasPrev:           page > 0,
		HasNext:           (page+1)*size < total,
		Probes:            rows,
	}
	if data.HasPrev {
		data.PrevURL = adminPageURL("/probes", org, page-1, size, false)
		data.PrevPartialURL = adminPageURL("/probes", org, page-1, size, true)
	}
	if data.HasNext {
		data.NextURL = adminPageURL("/probes", org, page+1, size, false)
		data.NextPartialURL = adminPageURL("/probes", org, page+1, size, true)
	}
	data.TablePartialURL = adminPageURL("/probes", org, page, size, true)

	t, err := templates()
	if err != nil {
		http.Error(w, "template unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if r.Header.Get("HX-Request") != "" || strings.TrimSpace(q.Get("partial")) == "1" {
		_ = t.ExecuteTemplate(w, "probes-partial", data)
		return
	}
	_ = t.ExecuteTemplate(w, "probes-page", data)
}
