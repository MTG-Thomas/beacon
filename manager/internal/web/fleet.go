package web

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/MTG-Thomas/beacon/manager/internal/fleet"
	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
	"github.com/MTG-Thomas/beacon/manager/internal/live"
)

// FleetSource joins assigned switches and their latest observations. It never
// contacts a device in response to a page view.
type FleetSource interface {
	Fleet(ctx context.Context, org string, detail fleet.Key) ([]fleet.Device, error)
}

// LiveSource reads one assigned switch on request through its site agent.
type LiveSource interface {
	Online(fleet.Key) (assigned, online bool)
	Refresh(context.Context, fleet.Key) error
}

// MountFleet adds the read-only switch views alongside MountWithAdmin. A nil
// source keeps navigation usable when the manager has no site configuration.
// A nil live source leaves out the refresh button.
func MountFleet(mux *http.ServeMux, source FleetSource, agents LiveSource) {
	h := fleetHandler{source, agents}
	mux.Handle("/fleet", h)
	mux.Handle("/fleet/device", h)
	// A browser sends Origin or Sec-Fetch-Site with every cross-site form post.
	mux.Handle(refreshPath, http.NewCrossOriginProtection().Handler(http.HandlerFunc(h.refresh)))
	mux.HandleFunc("/fleet/source", serveSource)
}

const (
	refreshPath    = "/fleet/device/refresh"
	refreshTimeout = 35 * time.Second
)

// Outcomes of a refresh, shown once on the switch page it returns to.
var refreshNotes = map[string]string{
	"done":    "",
	"offline": "Couldn't refresh. The agent at this site isn't connected, so this is the last reading.",
	"login":   "Couldn't refresh. The agent has no working login for this switch, so this is the last reading.",
	"timeout": "Couldn't refresh. The switch took too long to answer, so this is the last reading.",
	"failed":  "Couldn't refresh. The switch couldn't be read, so this is the last reading.",
	"older":   "Beacon already has a reading with a later time, so this page shows that one. Check the clocks at this site if this repeats.",
}

type fleetHandler struct {
	source FleetSource
	live   LiveSource
}

// refresh waits for the new reading and then returns to the switch page. The
// page has no script, so the browser's own progress indicator covers the wait.
func (h fleetHandler) refresh(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "Use the refresh button on a switch page.", http.StatusMethodNotAllowed)
		return
	}
	q, ok := fleetQuery(r.URL.RawQuery, true)
	if !ok || q.Has("sample") || len(r.Header.Values("X-Ctx-Org-Id")) > 1 {
		http.Error(w, "Invalid switch identity.", http.StatusBadRequest)
		return
	}
	key := fleet.Key{Site: q.Get("site"), Target: q.Get("target")}
	if h.source == nil || h.live == nil || q.Get("org") != resolveOrg(r) || !h.assigned(r.Context(), q.Get("org"), key) {
		http.Error(w, "This switch has no live refresh.", http.StatusNotFound)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), refreshTimeout)
	defer cancel()
	outcome := "failed"
	switch err := h.live.Refresh(ctx, key); {
	case err == nil:
		outcome = "done"
	case errors.Is(err, live.ErrOffline):
		outcome = "offline"
	case errors.Is(err, live.ErrLogin):
		outcome = "login"
	case errors.Is(err, live.ErrTimeout):
		outcome = "timeout"
	case errors.Is(err, live.ErrOlder):
		outcome = "older"
	}
	q.Set("refresh", outcome)
	w.Header().Set("Location", "/fleet/device?"+q.Encode())
	w.WriteHeader(http.StatusSeeOther)
}

// assigned confirms that the organization owns the switch before contacting it.
func (h fleetHandler) assigned(ctx context.Context, org string, key fleet.Key) bool {
	if ok, _ := h.live.Online(key); !ok {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, listTimeout)
	defer cancel()
	devices, err := h.source.Fleet(ctx, org, key)
	return err == nil && slices.ContainsFunc(devices, func(d fleet.Device) bool {
		return d.Org == org && d.Site == key.Site && d.TargetID == key.Target
	})
}

type fleetRow struct {
	*fleet.Device
	DetailURL string
}

type fleetPage struct {
	Title, Message                 string
	Org                            string
	Locked, IsError, Setup, Sample bool
	Filters                        url.Values
	Orgs                           map[string]bool
	Sites                          map[string]string
	Rows                           []fleetRow
	Device                         *fleetDetail
	Total, First, Last             int
	Stale, Pending, Drift          int
	Attention                      int
	AttentionURL                   string
	PrevURL, NextURL, FirstURL     string
	BackURL, ClearURL              string
	// RefreshURL is empty when no agent serves the switch.
	RefreshURL, RefreshNote string
	AgentOnline             bool
}

// Parse the entire query so malformed or duplicate parameters cannot silently
// drop scope. Only the fields below can be carried into links or forms.
func fleetQuery(raw string, detail bool) (url.Values, bool) {
	q, err := url.ParseQuery(raw)
	if err != nil {
		return nil, false
	}
	for k, values := range q {
		v := values[0]
		if len(values) != 1 || utf8.RuneCountInString(v) > inventory.MaxKeyPartLen ||
			!utf8.ValidString(v) || strings.IndexFunc(v, unicode.IsControl) >= 0 {
			return nil, false
		}
		switch k {
		case "org", "site", "target":
			if v != strings.TrimSpace(v) || k == "target" && !detail {
				return nil, false
			}
		case "q", "page", "size":
		case "attention", "sample":
			if v != "1" {
				return nil, false
			}
		case "status":
			if !slices.Contains([]string{"", "fresh", "stale", "pending"}, v) {
				return nil, false
			}
		case "drift":
			if !slices.Contains([]string{"", "match", "drift", "unknown", "unmanaged"}, v) {
				return nil, false
			}
		case "refresh":
			if _, known := refreshNotes[v]; !detail || !known {
				return nil, false
			}
		case "from":
			if !detail || !slices.Contains([]string{"all", "org", "site"}, v) {
				return nil, false
			}
		default:
			return nil, false
		}
		if v == "" {
			q.Del(k)
		}
	}
	if detail && (q.Get("org") == "" || q.Get("site") == "" || q.Get("target") == "") {
		return nil, false
	}
	return q, true
}

func fleetURL(q url.Values) string {
	if len(q) == 0 {
		return "/fleet"
	}
	return "/fleet?" + q.Encode()
}

// A detail URL always contains the complete identity, even from an
// unfiltered list. Record which filters to restore without a redirect URL.
func fleetDetailURL(q url.Values, d *fleet.Device) string {
	link := maps.Clone(q)
	switch {
	case !q.Has("site") && !q.Has("org"):
		link.Set("from", "all")
	case !q.Has("site"):
		link.Set("from", "org")
	case !q.Has("org"):
		link.Set("from", "site")
	}
	link.Set("org", d.Org)
	link.Set("site", d.Site)
	link.Set("target", d.TargetID)
	return "/fleet/device?" + link.Encode()
}

func fleetBackURL(q url.Values, locked bool) string {
	link := maps.Clone(q)
	from := link.Get("from")
	if !locked && (from == "all" || from == "site") {
		link.Del("org")
	}
	if from == "all" || from == "org" {
		link.Del("site")
	}
	link.Del("from")
	link.Del("target")
	link.Del("refresh")
	return fleetURL(link)
}

func (h fleetHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "Use GET to view the fleet.", http.StatusMethodNotAllowed)
		return
	}
	detail := r.URL.Path == "/fleet/device"
	q, ok := fleetQuery(r.URL.RawQuery, detail)
	page, size, err := parsePaging(q)
	if !ok || err != nil || len(r.Header.Values("X-Ctx-Org-Id")) > 1 {
		http.Error(w, "Invalid fleet filters or switch identity.", http.StatusBadRequest)
		return
	}
	p := fleetPage{Title: "Switch fleet", Org: resolveOrg(r), Filters: q}
	p.Locked = strings.TrimSpace(r.Header.Get("X-Ctx-Org-Id")) != ""
	p.Sample = q.Has("sample")
	if p.Sample && (p.Locked || h.source != nil) {
		http.Error(w, "Sample fleet unavailable.", http.StatusBadRequest)
		return
	}
	if detail && q.Get("org") != p.Org {
		p.BackURL = fleetURL(url.Values{"org": {p.Org}})
		p.missing(w)
		return
	}
	if p.Org != "" {
		q.Set("org", p.Org)
	}
	p.BackURL = fleetBackURL(q, p.Locked)
	if p.Sample {
		// h is a value receiver. A sample request cannot change the live source.
		h.source = exampleFleet{}
	} else if h.source == nil {
		p.Setup = true
		p.render(w, http.StatusOK)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), listTimeout)
	defer cancel()
	var key fleet.Key
	if detail {
		key = fleet.Key{Site: q.Get("site"), Target: q.Get("target")}
	}
	devices, err := h.source.Fleet(ctx, p.Org, key)
	if err != nil {
		p.Title, p.Message = "Fleet unavailable", "Beacon could not read site data. Try again in a moment."
		p.render(w, http.StatusInternalServerError)
		return
	}
	if detail {
		for i := range devices {
			d := &devices[i]
			if d.Org == p.Org && d.Site == q.Get("site") && d.TargetID == q.Get("target") {
				p.Device = deviceDetail(d)
				p.Title = d.TargetID
				p.RefreshNote = refreshNotes[q.Get("refresh")]
				if h.live != nil && !p.Sample {
					assigned, online := h.live.Online(key)
					if assigned {
						link := maps.Clone(q)
						link.Del("refresh")
						p.RefreshURL, p.AgentOnline = refreshPath+"?"+link.Encode(), online
					}
				}
				p.render(w, http.StatusOK)
				return
			}
		}
		p.missing(w)
		return
	}
	p.list(devices, page, size)
	p.render(w, http.StatusOK)
}

func (p *fleetPage) missing(w http.ResponseWriter) {
	p.Title, p.Message = "Switch not found", "This switch is unavailable in the selected organization and site."
	p.render(w, http.StatusNotFound)
}

func (p *fleetPage) render(w http.ResponseWriter, code int) {
	p.IsError = code >= http.StatusBadRequest
	t, err := templates()
	var buf bytes.Buffer
	if err != nil || t.ExecuteTemplate(&buf, "fleet-page", p) != nil {
		http.Error(w, "Fleet view unavailable.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	_, _ = w.Write(buf.Bytes())
}

func matchesFleetFilters(d *fleet.Device, q url.Values, search string) bool {
	if q.Has("site") && d.Site != q.Get("site") ||
		q.Has("status") && d.Status != q.Get("status") ||
		q.Has("drift") && d.Drift != q.Get("drift") {
		return false
	}
	if search == "" {
		return true
	}
	return slices.ContainsFunc([]string{
		d.Org, d.Site, d.SiteName, d.TargetID, d.Name, d.Model, d.IP, d.Serial, d.Template,
	}, func(v string) bool { return strings.Contains(strings.ToLower(v), search) })
}

func (p *fleetPage) list(devices []fleet.Device, page, size int) {
	q := p.Filters
	p.Orgs = make(map[string]bool)
	p.Sites = make(map[string]string)
	if site := q.Get("site"); site != "" {
		p.Sites[site] = ""
	}
	search := strings.ToLower(strings.TrimSpace(q.Get("q")))
	var matches []*fleet.Device
	for i := range devices {
		d := &devices[i]
		if p.Org != "" && d.Org != p.Org {
			continue
		}
		p.Orgs[d.Org] = true
		p.Sites[d.Site] = d.SiteName
		if !matchesFleetFilters(d, q, search) {
			continue
		}
		if d.Status == "stale" || d.Drift == "drift" {
			p.Attention++
		} else if q.Has("attention") {
			continue
		}
		if d.Status == "stale" {
			p.Stale++
		}
		if d.Status == "pending" {
			p.Pending++
		}
		if d.Drift == "drift" {
			p.Drift++
		}
		matches = append(matches, d)
	}
	slices.SortFunc(matches, func(a, b *fleet.Device) int {
		return cmp.Or(cmp.Compare(a.Org, b.Org), cmp.Compare(a.Site, b.Site), cmp.Compare(a.TargetID, b.TargetID))
	})
	p.Total = len(matches)
	start := min(page*size, p.Total)
	p.First, p.Last = start+1, min(start+size, p.Total)
	for _, d := range matches[start:p.Last] {
		p.Rows = append(p.Rows, fleetRow{Device: d, DetailURL: fleetDetailURL(q, d)})
	}
	link := maps.Clone(q)
	if page > 0 && len(p.Rows) > 0 {
		link.Set("page", strconv.Itoa(page-1))
		p.PrevURL = fleetURL(link)
	}
	if p.Last < p.Total && page < maxPages {
		link.Set("page", strconv.Itoa(page+1))
		p.NextURL = fleetURL(link)
	}
	link.Del("page")
	p.FirstURL = fleetURL(link)
	if q.Has("attention") {
		link.Del("attention")
	} else {
		link.Set("attention", "1")
	}
	p.AttentionURL = fleetURL(link)
	link.Del("attention")
	link.Del("q")
	link.Del("status")
	link.Del("drift")
	p.ClearURL = fleetURL(link)
}
