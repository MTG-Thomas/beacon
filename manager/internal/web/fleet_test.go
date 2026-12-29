package web

import (
	"context"
	"errors"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/fleet"
	"github.com/MTG-Thomas/beacon/manager/internal/live"
	"github.com/MTG-Thomas/beacon/manager/internal/portstate"
)

type testFleet struct {
	org     string
	devices []fleet.Device
	err     error
}

func (s *testFleet) Fleet(ctx context.Context, org string, _ fleet.Key) ([]fleet.Device, error) {
	if _, ok := ctx.Deadline(); !ok {
		return nil, errors.New("missing read deadline")
	}
	s.org = org
	// Deliberately return extra rows so a faulty source cannot mask scope errors.
	return s.devices, s.err
}

func fleetMux(s FleetSource) http.Handler {
	mux := http.NewServeMux()
	MountFleet(mux, s, nil)
	return mux
}

func sampleFleet() *testFleet {
	sw := fleet.Device{
		Org: "acme", Site: "east", SiteName: "East branch", TargetID: "edge-1",
		IP: "192.0.2.1", Model: "C1200-24P-4G", Serial: "TEST-001", Protocol: "c1200-xml",
		Name: "closet <one>", ExpectedName: "switch-a", Template: "Branch",
		Firmware: "4.1.3.36", ExpectedFirmware: "4.1.6.2", Drift: "drift", Status: "fresh",
		ObservedAt: time.Date(2026, 9, 15, 10, 11, 12, 0, time.UTC), Verified: true,
		Ports: []fleet.Port{{Name: "Gi1", Status: "up"}, {Name: "Gi2"}, {Name: "Gi3", Status: "down"}},
	}
	sw.Capability.Direct = true
	sw.Capability.Reason = "Cisco lists direct management. Beacon compatibility is unverified."
	other := sw
	other.Org, other.Name, other.Serial = "other", "unrelated", "HIDDEN"
	return &testFleet{devices: []fleet.Device{sw, other, {
		Org: "acme", Site: "west", SiteName: "West branch", TargetID: "edge-1",
		Serial: "TEST-002", Protocol: "direct", Status: "pending", Drift: "unknown",
	}}}
}

func TestFleetScopeAndDetail(t *testing.T) {
	s := sampleFleet()
	h := fleetMux(s)
	hdr := map[string]string{"X-Ctx-Org-Id": "acme"}
	path := "/fleet?org=other&site=east&q=Closet+%3Cone%3E&status=fresh&drift=drift&size=1"
	code, body, headers := get(t, h, path, hdr)
	if code != 200 || headers.Get("Cache-Control") != "no-store" || s.org != "acme" ||
		strings.Contains(body, "HIDDEN") || strings.Contains(body, "TEST-002") ||
		strings.Contains(body, "closet <one>") || !strings.Contains(body, "closet &lt;one&gt;") {
		t.Fatalf("scoped fleet = %d %s", code, body)
	}
	link := regexp.MustCompile(`href="(/fleet/device\?[^"]+)"`).FindStringSubmatch(body)
	if link == nil {
		t.Fatalf("missing detail link in %s", body)
	}
	code, detail, _ := get(t, h, html.UnescapeString(link[1]), hdr)
	if code != 200 || strings.Contains(detail, "HIDDEN") || strings.Contains(detail, "TEST-002") {
		t.Fatalf("detail = %d %s", code, detail)
	}
	for _, want := range []string{"East branch", "C1200-24P-4G", "TEST-001", "Verified", "Fresh", "Drift",
		"2026-09-15T10:11:12Z", "Intended", "Observed", "switch-a", "closet &lt;one&gt;", "4.1.3.36", "4.1.6.2",
		"Gi1", "Gi2", "Gi3", "Unknown", "Up", "Down", "unverified", "Back to fleet"} {
		if !strings.Contains(detail, want) {
			t.Errorf("missing detail %q", want)
		}
	}
	back := regexp.MustCompile(`href="(/fleet\?[^"]+)">[^<]*Back to fleet`).FindStringSubmatch(detail)
	if back == nil {
		t.Fatalf("missing return link in %s", detail)
	}
	u, err := url.Parse(html.UnescapeString(back[1]))
	if err != nil || u.Query().Encode() != "drift=drift&org=acme&q=Closet+%3Cone%3E&site=east&size=1&status=fresh" {
		t.Errorf("unexpected return link %v, %v", u, err)
	}
}

func TestFleetStaleAndPendingEvidence(t *testing.T) {
	s := sampleFleet()
	s.devices[0].Status, s.devices[0].Drift = "stale", "unknown"
	h := fleetMux(s)
	code, body, _ := get(t, h, "/fleet/device?org=acme&site=east&target=edge-1", nil)
	if code != 200 || !strings.Contains(body, "Current reachability is unknown") || !strings.Contains(body, "Gi1") ||
		strings.Contains(body, "offline") || strings.Contains(body, ">Drift<") {
		t.Fatalf("stale observation = %d %s", code, body)
	}
	code, body, _ = get(t, h, "/fleet/device?org=acme&site=west&target=edge-1", nil)
	if code != 200 || !strings.Contains(body, "Direct claim") || !strings.Contains(body, "No port observations") ||
		!strings.Contains(body, "Unverified") || strings.Contains(body, "datetime=") || strings.Contains(body, ">Listed<") {
		t.Fatalf("direct claim = %d %s", code, body)
	}
}

func TestFleetLegacyPorts(t *testing.T) {
	s := sampleFleet()
	s.devices[0].Ports = append(s.devices[0].Ports, fleet.Port{Name: "lag1", Status: "up"})
	code, body, _ := get(t, fleetMux(s), "/fleet/device?org=acme&site=east&target=edge-1", nil)
	if code != 200 || !strings.Contains(body, "lag1") || !strings.Contains(body, "Reported status") || strings.Contains(body, "CBD") ||
		strings.Contains(body, "Physical ports") || strings.Contains(body, "<details") {
		t.Errorf("legacy status must not imply operational links or port kinds: %d %s", code, body)
	}
}

func TestFleetPortDetails(t *testing.T) {
	s := sampleFleet()
	s.devices[0].Status = "stale"
	s.devices[0].Ports = []fleet.Port{
		{Name: "lag2", Status: "down", Details: &portstate.Details{IfIndex: 1002, Kind: "lag", AutoNegotiate: new(true)}},
		{Name: "gi10", Status: "unknown", Details: &portstate.Details{IfIndex: 10, Kind: "physical", Admin: "up"}},
		{Name: "gi2", Status: "up", Details: &portstate.Details{
			IfIndex: 2, Kind: "physical", Admin: "up", SpeedMbps: new(uint32(100)), Duplex: "full",
			ConfiguredSpeedMbps: new(uint32(1000)), ConfiguredDuplex: "auto", AutoNegotiate: new(false),
			Mode: "trunk", PVID: 20, Tagged: []uint16{1, 2, 3, 8, 4094}, Untagged: []uint16{20}, LAG: "lag2",
			PoE: &portstate.PoE{Admin: "enabled", State: "searching", PowerMW: new(uint32), LimitMW: new(uint32(15400)), Class: new(uint8), Priority: "high"},
			Counters: &portstate.Counters{
				RxBytes: new(^uint64(0)), TxBytes: new(uint64(1)), RxPackets: new(uint64(2)), TxPackets: new(uint64(3)),
				RxErrors: new(uint64), TxErrors: new(uint64(4)), RxDiscards: new(uint64(5)),
			},
		}},
	}
	code, body, _ := get(t, fleetMux(s), "/fleet/device?org=acme&site=east&target=edge-1", nil)
	if code != 200 || !strings.Contains(body, "Current reachability is unknown") ||
		strings.Contains(body, "<script") || strings.Contains(body, "HIDDEN") {
		t.Fatalf("stale detail = %d %s", code, body)
	}
	if strings.Contains(body, "3 reported") || !strings.Contains(body, "Last known state") ||
		!strings.Contains(body, `href="#physical-ports">2 physical`) || !strings.Contains(body, `href="#lag-ports">1 LAG`) {
		t.Error("port totals must distinguish physical interfaces from LAGs and preserve stale status")
	}
	_, ports, ok := strings.Cut(body, "Physical ports")
	physical, lags, split := strings.Cut(ports, "Link aggregation groups")
	if !ok || !split || strings.Count(physical, "<summary") != 2 || strings.Count(lags, "<summary") != 1 ||
		!strings.Contains(lags, ">lag2<") || !strings.Contains(lags, ">Down<") ||
		!strings.Contains(lags, "Auto-negotiation</dt><dd>Enabled") {
		t.Fatalf("expected physical and aggregate interfaces in separate groups: %s", body)
	}
	if !strings.Contains(lags, "Members</span> gi2") || strings.Contains(lags, "Local ID") || strings.Contains(body, "Routed VLAN") {
		t.Error("v2 should show reported members without inventing a local ID or routed VLANs")
	}
	first, second, _ := strings.Cut(physical, "</details>")
	for _, want := range []string{
		"1 up", "0 down", "1 unknown", ">gi2<", ">Up<", "100 Mbps", "full", "1000 Mbps", "auto",
		"Auto-negotiation</dt><dd>Disabled", "trunk", "PVID</dt><dd>20", "1–3, 8, 4094",
		"Untagged</dt><dd>20", "LAG</dt><dd>lag2", "enabled", "searching", "0 mW", "15400 mW",
		"Class</dt><dd>0", "high", "Bytes</th><td>18446744073709551615</td><td>1",
		"Packets</th><td>2</td><td>3", "Errors</th><td>0</td><td>4", "Discards</th><td>5</td><td>Unknown",
	} {
		if !strings.Contains(first, want) {
			t.Errorf("missing gi2 evidence %q", want)
		}
	}
	for _, want := range []string{">gi10<", `class="state subtle">Unknown</span>`, "Admin</dt><dd>up", "Auto-negotiation</dt><dd>Unknown",
		"PVID</dt><dd>Unknown", "Tagged</dt><dd>Unknown", "LAG</dt><dd>Unknown"} {
		if !strings.Contains(second, want) {
			t.Errorf("missing gi10 evidence %q", want)
		}
	}
}

func TestFleetRoutedInterfaces(t *testing.T) {
	s := sampleFleet()
	s.devices[0].Ports = []fleet.Port{
		{Name: "VLAN100", Status: "down", Details: &portstate.Details{Kind: "vlan", VLANID: 100, Admin: "up"}},
		{Name: "lag2", Status: "unknown", Details: &portstate.Details{Kind: "lag", LAGID: 2, IfIndex: 1002}},
		{Name: "gi10", Status: "down", Details: &portstate.Details{Kind: "physical", IfIndex: 10, LAG: "lag1",
			PoE: &portstate.PoE{AllocatedMW: new(uint32)},
		}},
		{Name: "lag1", Status: "up", Details: &portstate.Details{Kind: "lag", LAGID: 1, IfIndex: 1001}},
		{Name: "VLAN2", Status: "up", Details: &portstate.Details{Kind: "vlan", VLANID: 2, Admin: "up"}},
		{Name: "gi2", Status: "up", Details: &portstate.Details{Kind: "physical", IfIndex: 2, LAG: "lag1",
			PoE:      &portstate.PoE{PowerMW: new(uint32(2100)), AllocatedMW: new(uint32(7000)), LimitMW: new(uint32(15400)), NegotiationOwner: "cdp"},
			Counters: &portstate.Counters{TxErrors: new(uint64), RxDiscards: new(uint64)},
		}},
	}
	if !portstate.Valid(s.devices[0].Ports, 3) {
		t.Fatal("invalid v3 fixture")
	}
	code, body, _ := get(t, fleetMux(s), "/fleet/device?org=acme&site=east&target=edge-1", nil)
	if code != 200 || !strings.Contains(body, `href="#physical-ports">2 physical`) ||
		!strings.Contains(body, `href="#lag-ports">2 LAGs`) || !strings.Contains(body, `href="#routed-vlans">2 routed VLANs`) {
		t.Fatalf("expected three separate interface counts, status %d", code)
	}
	if strings.Count(body, "CBD shows unknown LAG links as down") != 1 ||
		!strings.Contains(body, "missing error and discard counts as zero") {
		t.Error("explain CBD defaults once per device")
	}
	_, ports, _ := strings.Cut(body, `id="physical-ports"`)
	physical, rest, _ := strings.Cut(ports, `id="lag-ports"`)
	lags, vlans, _ := strings.Cut(rest, `id="routed-vlans"`)
	first, second, _ := strings.Cut(physical, "</details>")
	for _, want := range []string{
		"Measured draw</dt><dd>2100 mW", "Allocated</dt><dd>7000 mW", "Configured limit</dt><dd>15400 mW", "Negotiation</dt><dd>CDP",
		"Errors</th><td>Unknown</td><td>0", "Discards</th><td>0</td><td>Unknown",
	} {
		if !strings.Contains(first, want) {
			t.Errorf("gi2 missing %q", want)
		}
	}
	if !strings.Contains(second, "Measured draw</dt><dd>Unknown") || !strings.Contains(second, "Allocated</dt><dd>0 mW") ||
		!strings.Contains(second, "Configured limit</dt><dd>Unknown") {
		t.Error("zero allocation must remain separate from unknown draw and limit")
	}
	active, unused, _ := strings.Cut(lags, "</details>")
	if !strings.Contains(active, "Local ID</span> 1") || !strings.Contains(active, "ifIndex</span> 1001") ||
		!strings.Contains(active, "Members</span> gi2, gi10") || !strings.Contains(active, ">Up<") ||
		!strings.Contains(unused, "No reported members") || !strings.Contains(unused, `class="state subtle">Unknown`) ||
		strings.Contains(unused, ">Down<") {
		t.Error("LAGs must distinguish local IDs, indexes, members and independent link state")
	}
	low, high, _ := strings.Cut(vlans, ">VLAN100<")
	if !strings.Contains(low, ">VLAN2<") || !strings.Contains(low, "<td>2</td>") || !strings.Contains(low, ">Up<") ||
		!strings.Contains(high, "<td>100</td>") || !strings.Contains(high, "<td>up</td>") || !strings.Contains(high, ">Down<") ||
		strings.Contains(vlans, "ifIndex") || strings.Contains(vlans, "PoE") || strings.Contains(vlans, "<details") {
		t.Error("routed VLANs should be ordered numerically and show only their own fields")
	}
}

func TestFleetReportedZeros(t *testing.T) {
	s := sampleFleet()
	counters := &portstate.Counters{RxErrors: new(uint64), TxErrors: new(uint64), RxDiscards: new(uint64), TxDiscards: new(uint64)}
	s.devices[0].Ports = []fleet.Port{
		{Name: "gi1", Status: "up", Details: &portstate.Details{Kind: "physical", IfIndex: 1, Counters: counters}},
		{Name: "VLAN1", Status: "up", Details: &portstate.Details{Kind: "vlan", VLANID: 1}},
	}
	h := fleetMux(s)
	const device = "/fleet/device?org=acme&site=east&target=edge-1"
	if code, body, _ := get(t, h, device, nil); code != 200 || strings.Contains(body, "CBD") ||
		!strings.Contains(body, "Errors</th><td>0</td><td>0") || !strings.Contains(body, "Discards</th><td>0</td><td>0") {
		t.Error("measured zeros and routed VLANs without counters must not trigger missing-data guidance")
	}
	counters.TxDiscards = nil
	if code, body, _ := get(t, h, device, nil); code != 200 || !strings.Contains(body, "CBD") ||
		!strings.Contains(body, "Discards</th><td>0</td><td>Unknown") {
		t.Error("a missing counter alone must trigger the guidance and stay unknown")
	}
}

func TestFleetPoENegotiation(t *testing.T) {
	s := sampleFleet()
	for value, want := range map[string]string{
		"": "Unknown", "none": "None", "lldp": "LLDP", "cdp": "CDP",
		"cdp_expired": "CDP (expired)", "lldp_expired": "LLDP (expired)",
	} {
		s.devices[0].Ports = []fleet.Port{{Name: "gi1", Status: "up", Details: &portstate.Details{
			Kind: "physical", IfIndex: 1, PoE: &portstate.PoE{NegotiationOwner: value, AllocatedMW: new(uint32(6000))},
		}}}
		code, body, _ := get(t, fleetMux(s), "/fleet/device?org=acme&site=east&target=edge-1", nil)
		if code != 200 || !strings.Contains(body, "Negotiation</dt><dd>"+want+"</dd>") ||
			!strings.Contains(body, "6000 mW allocated") || strings.Contains(body, "6000 mW drawn") {
			t.Errorf("negotiation %q must read %q and preserve allocated power", value, want)
		}
	}
}

func TestFleetReturnScope(t *testing.T) {
	h := fleetMux(sampleFleet())
	for _, origin := range []string{"/fleet", "/fleet?org=acme", "/fleet?site=east", "/fleet?org=acme&site=east", "/fleet?org=acme&page=1&size=1"} {
		code, body, _ := get(t, h, origin, nil)
		link := regexp.MustCompile(`href="(/fleet/device\?[^"]+)"`).FindStringSubmatch(body)
		if code != 200 || link == nil {
			t.Fatalf("missing switch from %s", origin)
		}
		code, body, _ = get(t, h, html.UnescapeString(link[1]), nil)
		if code != 200 || !strings.Contains(html.UnescapeString(body), `href="`+origin+`">← Back to fleet`) {
			t.Errorf("missing return to %s in %s", origin, body)
		}
	}
	code, body, _ := get(t, h, "/fleet?org=other&site=east&q=closet&page=30", map[string]string{"X-Ctx-Org-Id": "acme"})
	body = html.UnescapeString(body)
	if code != 200 || !strings.Contains(body, `href="/fleet?org=acme&q=closet&site=east">Return to the first page`) ||
		!strings.Contains(body, `href="/fleet?org=acme&site=east" title="Clear`) {
		t.Errorf("empty page navigation lost scope %d %s", code, body)
	}
}

func TestFleetNavPreservesOrg(t *testing.T) {
	h := adminUIHandler(t)
	for _, path := range []string{"/networks", "/probes", "/nodes"} {
		if code, body, _ := get(t, h, path+"?org=org-sim", nil); code != 200 || !strings.Contains(body, `href="/fleet?org=org-sim">Fleet`) {
			t.Errorf("missing scoped fleet link on %s", path)
		}
	}
}

func TestFleetPagingAndFilters(t *testing.T) {
	h := fleetMux(sampleFleet())
	for _, tc := range []struct{ path, want, absent string }{
		{"/fleet?org=acme&size=1", `rel="next"`, "TEST-002"},
		{"/fleet?org=acme&size=1&page=1", `rel="prev"`, "TEST-001"},
		{"/fleet?status=pending", "TEST-002", "TEST-001"},
		{"/fleet?org=acme&drift=drift", "TEST-001", "TEST-002"},
		{"/fleet?q=192.0.2.1", "TEST-001", "TEST-002"},
		{"/fleet?site=missing", "No matching switches", "TEST-001"},
		{"/fleet/device?org=acme&site=west&target=edge-1", "Pending", "TEST-001"},
	} {
		if code, body, _ := get(t, h, tc.path, nil); code != 200 || !strings.Contains(body, tc.want) || strings.Contains(body, tc.absent) {
			t.Errorf("%s = %d %s", tc.path, code, body)
		}
	}
}

func TestFleetRejectsInvalidScopeAndTokens(t *testing.T) {
	s := sampleFleet()
	h := fleetMux(s)
	for _, path := range []string{
		"/fleet?token=SECRET", "/fleet?password=SECRET", "/fleet?access_token=SECRET", "/fleet?org=acme&org=other",
		"/fleet?site=%zz", "/fleet?status=online", "/fleet?drift=true", "/fleet?size=101", "/fleet?page=-1",
		"/fleet?q=" + strings.Repeat("a", 300), "/fleet?org=%00", "/fleet?target=edge-1",
		"/fleet/device?org=acme&target=edge-1", "/fleet/device?org=acme&site=east&target=edge-1&jwt=SECRET",
	} {
		if code, body, _ := get(t, h, path, nil); code != 400 || strings.Contains(body, "SECRET") {
			t.Errorf("%s = %d %s", path, code, body)
		}
	}
	if code, body, _ := get(t, h, "/fleet/device?org=other&site=east&target=edge-1", map[string]string{"X-Ctx-Org-Id": "acme"}); code != 404 || strings.Contains(body, "HIDDEN") {
		t.Errorf("wrong organization = %d %s", code, body)
	}
	for _, path := range []string{"/fleet", "/fleet/device"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, nil))
		if rec.Code != 405 {
			t.Errorf("POST %s = %d", path, rec.Code)
		}
	}
}

func TestFleetEmptyAndFailureStates(t *testing.T) {
	for _, tc := range []struct {
		source FleetSource
		code   int
		want   string
	}{
		{nil, 200, "Fleet is not configured"},
		{&testFleet{}, 200, "No switches assigned"},
		{&testFleet{err: errors.New("SECRET")}, 500, "Fleet unavailable"},
	} {
		code, body, _ := get(t, fleetMux(tc.source), "/fleet", nil)
		if code != tc.code || !strings.Contains(body, tc.want) || strings.Contains(body, "SECRET") || strings.Contains(body, "<script") {
			t.Errorf("fleet = %d %s", code, body)
		}
	}
}

type testLive struct {
	offline bool
	err     error
	asked   []fleet.Key
}

func (l *testLive) Online(k fleet.Key) (bool, bool) { return k.Target == "edge-1", !l.offline }
func (l *testLive) Refresh(ctx context.Context, k fleet.Key) error {
	if _, ok := ctx.Deadline(); !ok {
		return errors.New("missing refresh deadline")
	}
	l.asked = append(l.asked, k)
	return l.err
}

const edgeQuery = "?org=acme&site=east&target=edge-1"

func liveRequest(l LiveSource, r *http.Request) *httptest.ResponseRecorder {
	mux := http.NewServeMux()
	MountFleet(mux, sampleFleet(), l)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w
}

func TestRefreshButton(t *testing.T) {
	page := func(l LiveSource, query string) string {
		w := liveRequest(l, httptest.NewRequest("GET", "/fleet/device"+query, nil))
		if w.Code != http.StatusOK {
			t.Fatal(w.Code, w.Body.String())
		}
		return html.UnescapeString(w.Body.String())
	}
	if body := page(&testLive{}, edgeQuery); !strings.Contains(body, `method="post" action="/fleet/device/refresh`+edgeQuery+`"`) ||
		!strings.Contains(body, `<button type="submit">Refresh now</button>`) {
		t.Fatal(body)
	}
	if body := page(&testLive{offline: true}, edgeQuery); !strings.Contains(body, `<button type="submit" disabled>`) || !strings.Contains(body, "isn't connected") {
		t.Fatal(body)
	}
	if body := page(nil, edgeQuery); strings.Contains(body, "Refresh now") {
		t.Fatal("offered a refresh without an agent")
	}
	// The outcome shows once. It must not follow the reader to other pages.
	body := page(&testLive{}, edgeQuery+"&refresh=timeout")
	if !strings.Contains(body, "took too long") || strings.Contains(body, "refresh=timeout") {
		t.Fatal(body)
	}
	if w := liveRequest(&testLive{}, httptest.NewRequest("GET", "/fleet/device"+edgeQuery+"&refresh=other", nil)); w.Code != http.StatusBadRequest {
		t.Fatal(w.Code)
	}
}

func TestRefreshRequest(t *testing.T) {
	post := func(l *testLive, query string, header ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "https://beacon.example.test/fleet/device/refresh"+query, nil)
		for i := 0; i < len(header); i += 2 {
			r.Header.Set(header[i], header[i+1])
		}
		return liveRequest(l, r)
	}
	for outcome, err := range map[string]error{
		"done": nil, "offline": live.ErrOffline, "login": live.ErrLogin, "timeout": live.ErrTimeout, "failed": live.ErrFailed, "older": live.ErrOlder,
	} {
		l := &testLive{err: err}
		w := post(l, edgeQuery, "Sec-Fetch-Site", "same-origin")
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/fleet/device"+strings.Replace(edgeQuery, "&site", "&refresh="+outcome+"&site", 1) ||
			len(l.asked) != 1 || l.asked[0] != (fleet.Key{Site: "east", Target: "edge-1"}) {
			t.Error(outcome, w.Code, w.Header().Get("Location"), l.asked)
		}
	}
	for name, tc := range map[string]struct {
		query  string
		header []string
		code   int
	}{
		"another site's form": {edgeQuery, []string{"Sec-Fetch-Site", "cross-site"}, 403},
		"another origin":      {edgeQuery, []string{"Origin", "https://evil.example.test"}, 403},
		"no agent":            {"?org=acme&site=east&target=edge-2", nil, 404},
		"wrong organization":  {"?org=third&site=east&target=edge-1", nil, 404},
		"locked organization": {edgeQuery, []string{"X-Ctx-Org-Id", "other"}, 404},
		"incomplete":          {"?org=acme&target=edge-1", nil, 400},
	} {
		l := &testLive{}
		if w := post(l, tc.query, tc.header...); w.Code != tc.code || len(l.asked) != 0 {
			t.Error(name, w.Code, l.asked)
		}
	}
	// Following a link must never contact a switch.
	l := &testLive{}
	if w := liveRequest(l, httptest.NewRequest("GET", "/fleet/device/refresh"+edgeQuery, nil)); w.Code != http.StatusMethodNotAllowed || len(l.asked) != 0 {
		t.Error(w.Code, l.asked)
	}
}
