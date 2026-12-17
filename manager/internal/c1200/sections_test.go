package c1200

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/topology"
)

var sectionNow = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

// envFromFixture parses a live-shape fixture the way the wire path does.
func envFromFixture(t *testing.T, name string) responseEnvelope {
	t.Helper()
	env, present, err := parseDocument([]byte(fixture(t, name)))
	if err != nil {
		t.Fatalf("parseDocument(%s) = %v, want success", name, err)
	}
	if !present {
		t.Fatalf("parseDocument(%s): DeviceConfiguration not detected", name)
	}
	return env
}

// envFromXML parses an inline document, failing the test on any error.
func envFromXML(t *testing.T, body string) responseEnvelope {
	t.Helper()
	env, present, err := parseDocument([]byte(body))
	if err != nil {
		t.Fatalf("parseDocument(%q) = %v, want success", body, err)
	}
	if !present {
		t.Fatalf("parseDocument(%q): DeviceConfiguration not detected", body)
	}
	return env
}

func wrapSection(inner string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>` +
		`<ResponseData><DeviceConfiguration>` + inner + `</DeviceConfiguration>` +
		`<ActionStatus><statusCode></statusCode></ActionStatus></ResponseData>`
}

func sectionTestClient(t *testing.T) *Client {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	t.Cleanup(srv.Close)
	return testClient(t, srv, func(cfg *Config) {
		cfg.Now = func() time.Time { return sectionNow }
	})
}

func TestParseLiveSystemShape(t *testing.T) {
	info, err := systemInfoFromEnvelope(envFromFixture(t, "live-system-shape.xml"))
	if err != nil {
		t.Fatal(err)
	}
	want := SystemInfo{
		SystemName:        "switch-lab",
		SystemDescription: "Catalyst 1200 Series Smart Switch, 48-port GE, PoE, 4x1G SFP (C1200-48P-4G)",
		SerialNumber:      "PVN000000000",
		FirmwareVersion:   "4.1.3.36",
		BootVersion:       "2.0.11",
		HardwareVersion:   "V04",
		MACAddress:        "02:aa:bb:cc:dd:79",
		SystemObjectID:    "1.3.6.1.4.1.9.1.3220",
		SystemUpTime:      "1020894700",
	}
	if info != want {
		t.Fatalf("system info = %+v, want %+v", info, want)
	}
}

func TestParseLiveInterfacesShape(t *testing.T) {
	ifaces, err := fullInterfacesFromEnvelope(envFromFixture(t, "live-interfaces-shape.xml"))
	if err != nil {
		t.Fatal(err)
	}
	want := []Interface{
		{IfIndex: 1, Name: "gi1"},
		{IfIndex: 2, Name: "gi2"},
		{IfIndex: 49, Name: "LAG1"},
	}
	if len(ifaces) != 3 {
		t.Fatalf("interface count = %d, want %d from fixture (%+v)", len(ifaces), len(want), ifaces)
	}
	for i := range want {
		if ifaces[i] != want[i] {
			t.Fatalf("interfaces[%d] = %+v, want %+v", i, ifaces[i], want[i])
		}
	}
}

func TestParseLiveNeighborShapes(t *testing.T) {
	lldp, err := lldpNeighborsFromEnvelope(envFromFixture(t, "live-lldp-shape.xml"))
	if err != nil {
		t.Fatal(err)
	}
	wantLLDP := Neighbor{
		Protocol: ProtocolLLDP, LocalIface: "gi2", RemoteID: "02000000006e",
		RemoteIface: "0", PortDescription: "eth0", Name: "lab-ap", Platform: "Lab Access Point",
	}
	if len(lldp) != 1 || lldp[0] != wantLLDP {
		t.Fatalf("lldp = %+v, want [%+v]", lldp, wantLLDP)
	}

	cdp, err := cdpNeighborsFromEnvelope(envFromFixture(t, "live-cdp-shape.xml"))
	if err != nil {
		t.Fatal(err)
	}
	wantCDP := Neighbor{
		Protocol: ProtocolCDP, LocalIface: "gi2", RemoteID: "02000000006e",
		RemoteIface: "Port 0", Name: "lab-ap", Platform: "Lab Access Point",
		IP: "192.0.2.28",
	}
	if len(cdp) != 1 || cdp[0] != wantCDP {
		t.Fatalf("cdp = %+v, want [%+v]", cdp, wantCDP)
	}

	arp, err := arpNeighborsFromEnvelope(envFromFixture(t, "live-arp-shape.xml"))
	if err != nil {
		t.Fatal(err)
	}
	wantARP := []Neighbor{
		{Protocol: ProtocolARP, LocalIface: "VLAN1", RemoteID: "020000000001", IP: "192.0.2.1", MAC: "020000000001", SVI: true},
		{Protocol: ProtocolARP, LocalIface: "VLAN1", RemoteID: "02000000000f", IP: "192.0.2.15", MAC: "02000000000f", SVI: true},
	}
	if len(arp) != 2 {
		t.Fatalf("arp = %+v, want 2 entries", arp)
	}
	for i := range wantARP {
		if arp[i] != wantARP[i] {
			t.Fatalf("arp[%d] = %+v, want %+v", i, arp[i], wantARP[i])
		}
	}

	arpEnv := envFromFixture(t, "live-arp-shape.xml")
	combined, err := neighborsFromSections(
		envFromFixture(t, "live-lldp-shape.xml"),
		envFromFixture(t, "live-cdp-shape.xml"),
		&arpEnv)
	if err != nil {
		t.Fatal(err)
	}
	wantProtos := []NeighborProtocol{ProtocolLLDP, ProtocolCDP, ProtocolARP, ProtocolARP}
	if len(combined) != len(wantProtos) {
		t.Fatalf("neighbors = %d, want %d", len(combined), len(wantProtos))
	}
	for i, p := range wantProtos {
		if combined[i].Protocol != p {
			t.Fatalf("neighbors[%d].Protocol = %q, want %q (lldp, cdp, arp order)", i, combined[i].Protocol, p)
		}
	}
}

func TestLLDPPortDescriptionIsNotRemoteIface(t *testing.T) {
	env := envFromXML(t, wrapSection(`
		<LLDPMEDNeighborList><NeighborEntry>
			<interfaceName>ge9</interfaceName>
			<deviceID>neighbor-sw-x</deviceID>
			<portDescription>downlink synthetic</portDescription>
			<systemName>neighbor-sw-x</systemName>
		</NeighborEntry></LLDPMEDNeighborList>`))
	got, err := lldpNeighborsFromEnvelope(env)
	if err != nil {
		t.Fatal(err)
	}
	// portDescription is a label only: RemoteIface stays empty (the
	// link folds in as dangling) so editing the description can never
	// change link identity.
	if len(got) != 1 || got[0].RemoteIface != "" || got[0].PortDescription != "downlink synthetic" {
		t.Fatalf("lldp portDescription handling = %+v, want empty RemoteIface + label kept", got)
	}
}

func TestEmptySectionsYieldEmptyLists(t *testing.T) {
	ifaces, err := fullInterfacesFromEnvelope(envFromXML(t, wrapSection(
		`<FullInterfaceList><data><interfaceNameList></interfaceNameList></data></FullInterfaceList>`)))
	if err != nil {
		t.Fatal(err)
	}
	if ifaces == nil || len(ifaces) != 0 {
		t.Fatalf("empty FullInterfaceList = %+v, want non-nil empty", ifaces)
	}

	lldp, err := lldpNeighborsFromEnvelope(envFromXML(t, wrapSection(`<LLDPMEDNeighborList></LLDPMEDNeighborList>`)))
	if err != nil {
		t.Fatal(err)
	}
	if lldp == nil || len(lldp) != 0 {
		t.Fatalf("empty LLDP list = %+v, want non-nil empty", lldp)
	}

	cdp, err := cdpNeighborsFromEnvelope(envFromXML(t, wrapSection(`<CDPNeighborList></CDPNeighborList>`)))
	if err != nil {
		t.Fatal(err)
	}
	if cdp == nil || len(cdp) != 0 {
		t.Fatalf("empty CDP list = %+v, want non-nil empty", cdp)
	}

	arp, err := arpNeighborsFromEnvelope(envFromXML(t, wrapSection(`<ARPList></ARPList>`)))
	if err != nil {
		t.Fatal(err)
	}
	if arp == nil || len(arp) != 0 {
		t.Fatalf("empty ARP list = %+v, want non-nil empty", arp)
	}

	emptyARP := envFromXML(t, wrapSection(`<ARPList></ARPList>`))
	combined, err := neighborsFromSections(
		envFromXML(t, wrapSection(`<LLDPMEDNeighborList></LLDPMEDNeighborList>`)),
		envFromXML(t, wrapSection(`<CDPNeighborList></CDPNeighborList>`)),
		&emptyARP)
	if err != nil {
		t.Fatal(err)
	}
	if combined == nil || len(combined) != 0 {
		t.Fatalf("empty neighbors = %+v, want non-nil empty", combined)
	}

	// A present-but-empty system section parses to a zero SystemInfo.
	info, err := systemInfoFromEnvelope(envFromXML(t, wrapSection(`<SystemGlobalSetting></SystemGlobalSetting>`)))
	if err != nil {
		t.Fatal(err)
	}
	if info != (SystemInfo{}) {
		t.Fatalf("empty system section = %+v, want zero", info)
	}
}

func TestAbsentSectionsFailClosed(t *testing.T) {
	// The live IPv4 shape carries none of the new sections.
	env := envFromFixture(t, "live-wcd-shape.xml")
	cases := []struct {
		name string
		fn   func(responseEnvelope) error
	}{
		{"system", func(e responseEnvelope) error { _, err := systemInfoFromEnvelope(e); return err }},
		{"interfaces", func(e responseEnvelope) error { _, err := fullInterfacesFromEnvelope(e); return err }},
		{"lldp", func(e responseEnvelope) error { _, err := lldpNeighborsFromEnvelope(e); return err }},
		{"cdp", func(e responseEnvelope) error { _, err := cdpNeighborsFromEnvelope(e); return err }},
		{"arp", func(e responseEnvelope) error { _, err := arpNeighborsFromEnvelope(e); return err }},
	}
	for _, tc := range cases {
		if err := tc.fn(env); err == nil {
			t.Fatalf("%s: absent section accepted, want fail-closed error", tc.name)
		}
		if err := tc.fn(responseEnvelope{}); err == nil {
			t.Fatalf("%s: nil DeviceConfiguration accepted, want fail-closed error", tc.name)
		}
	}

	// FullInterfaceList present without its data element is malformed.
	_, err := fullInterfacesFromEnvelope(envFromXML(t, wrapSection(`<FullInterfaceList></FullInterfaceList>`)))
	if err == nil || !strings.Contains(err.Error(), "data") {
		t.Fatalf("FullInterfaceList without data err = %v, want missing-data error", err)
	}
}

func TestMalformedSectionsFailClosed(t *testing.T) {
	// Not XML at all.
	if _, _, err := parseDocument([]byte("<<< not xml")); err == nil {
		t.Fatal("malformed document accepted, want error")
	}
	// A non-numeric ifIndex fails strict decoding.
	bad := wrapSection(`<FullInterfaceList><data><interfaceNameList>` +
		`<entry><ifIndex>not-a-number</ifIndex><ifName>ge1</ifName></entry>` +
		`</interfaceNameList></data></FullInterfaceList>`)
	if _, _, err := parseDocument([]byte(bad)); err == nil {
		t.Fatal("non-numeric ifIndex accepted, want error")
	}
	// DTD in a section document is rejected like any other document.
	dtd := `<!DOCTYPE foo [<!ENTITY x "y">]>` + wrapSection(`<ARPList></ARPList>`)
	if _, _, err := parseDocument([]byte(dtd)); err == nil {
		t.Fatal("DTD document accepted, want error")
	}
}

func TestSystemObservationMapping(t *testing.T) {
	c := sectionTestClient(t)
	info, err := systemInfoFromEnvelope(envFromFixture(t, "live-system-shape.xml"))
	if err != nil {
		t.Fatal(err)
	}
	obs, err := c.systemObservations(info, sectionNow)
	if err != nil {
		t.Fatal(err)
	}
	if len(obs) != 1 {
		t.Fatalf("observations = %d, want 1 device", len(obs))
	}
	o := obs[0]
	if err := o.Validate(); err != nil {
		t.Fatal(err)
	}
	if o.Key.NodeID != testTargetID || o.Name != "switch-lab" ||
		o.Model != "Catalyst 1200 Series Smart Switch, 48-port GE, PoE, 4x1G SFP (C1200-48P-4G)" ||
		o.Type != "device" || !o.LastSeen.Equal(sectionNow) {
		t.Fatalf("device observation = %+v", o)
	}
	wantLabels := map[string]string{
		"driver": "c1200", "firmware": "4.1.3.36",
		"serial": "PVN000000000", "mac": "02:aa:bb:cc:dd:79",
		"boot-version": "2.0.11", "hardware-version": "V04",
		"system-object-id": "1.3.6.1.4.1.9.1.3220", "uptime": "1020894700",
	}
	if len(o.Labels) != len(wantLabels) {
		t.Fatalf("labels = %v, want %v", o.Labels, wantLabels)
	}
	for k, v := range wantLabels {
		if o.Labels[k] != v {
			t.Fatalf("label %q = %q, want %q", k, o.Labels[k], v)
		}
	}

	// Unreported facts fall back to the legacy device defaults.
	fallback, err := c.systemObservations(SystemInfo{}, sectionNow)
	if err != nil {
		t.Fatal(err)
	}
	if fallback[0].Name != testTargetID || fallback[0].Model != "Cisco C1200" || len(fallback[0].Labels) != 1 {
		t.Fatalf("fallback observation = %+v", fallback[0])
	}
}

func TestInterfaceObservationMapping(t *testing.T) {
	c := sectionTestClient(t)
	ifaces, err := fullInterfacesFromEnvelope(envFromFixture(t, "live-interfaces-shape.xml"))
	if err != nil {
		t.Fatal(err)
	}
	obs, err := c.interfaceObservations(ifaces, sectionNow)
	if err != nil {
		t.Fatal(err)
	}
	wantIDs := []string{
		testTargetID + "/interface/gi1",
		testTargetID + "/interface/gi2",
		testTargetID + "/interface/LAG1",
	}
	if len(obs) != len(wantIDs) {
		t.Fatalf("observations = %d, want %d", len(obs), len(wantIDs))
	}
	keys := make(map[string]bool)
	for i, o := range obs {
		if err := o.Validate(); err != nil {
			t.Fatalf("observations[%d] invalid: %v", i, err)
		}
		if o.Key.NodeID != wantIDs[i] {
			t.Fatalf("observations[%d] id = %q, want stable %q", i, o.Key.NodeID, wantIDs[i])
		}
		if o.Type != "interface" || o.Labels["parent"] != testTargetID || o.Labels["interface"] != ifaces[i].Name {
			t.Fatalf("observations[%d] = %+v", i, o)
		}
		if o.Labels["if-index"] == "" {
			t.Fatalf("observations[%d] missing if-index label: %+v", i, o)
		}
		if keys[o.Key.Canonical()] {
			t.Fatalf("duplicate observation key %q", o.Key.Canonical())
		}
		keys[o.Key.Canonical()] = true
	}

	// A device reporting the same name twice must not duplicate keys.
	dup := append(append([]Interface{}, ifaces...), ifaces[0])
	obsDup, err := c.interfaceObservations(dup, sectionNow)
	if err != nil {
		t.Fatal(err)
	}
	if len(obsDup) != len(wantIDs) {
		t.Fatalf("duplicate-name observations = %d, want %d (deduped)", len(obsDup), len(wantIDs))
	}
}

// neighborFixtureSet is the combined LLDP+CDP+ARP parse of the fixtures.
func neighborFixtureSet(t *testing.T) []Neighbor {
	t.Helper()
	arpEnv := envFromFixture(t, "live-arp-shape.xml")
	neighbors, err := neighborsFromSections(
		envFromFixture(t, "live-lldp-shape.xml"),
		envFromFixture(t, "live-cdp-shape.xml"),
		&arpEnv)
	if err != nil {
		t.Fatal(err)
	}
	return neighbors
}

func TestTopologyObservationsMapping(t *testing.T) {
	c := sectionTestClient(t)
	obs := c.topologyObservations(neighborFixtureSet(t), sectionNow)
	// SVI-sourced ARP rows (VLAN1) are excluded from link evidence (M4
	// decision): retained as Neighbor facts, never topology links.
	if len(obs) != 2 {
		t.Fatalf("topology observations = %d, want 2 (SVI ARP excluded)", len(obs))
	}
	want := []topology.Observation{
		{LocalIface: "gi2", RemoteID: "02000000006e", RemoteIface: "0", Protocol: topology.ProtocolLLDP},
		{LocalIface: "gi2", RemoteID: "02000000006e", RemoteIface: "Port 0", Protocol: topology.ProtocolCDP},
	}
	for i, w := range want {
		o := obs[i]
		if o.LocalNode != testTargetID || o.LocalIface != w.LocalIface || o.RemoteID != w.RemoteID ||
			o.RemoteIface != w.RemoteIface || o.Protocol != w.Protocol ||
			o.Instance != "c1200" || o.Org != "c1200" || !o.LastSeen.Equal(sectionNow) {
			t.Fatalf("topology[%d] = %+v, want local=%s iface=%q remote=%q/%q proto=%q", i, o, testTargetID, w.LocalIface, w.RemoteID, w.RemoteIface, w.Protocol)
		}
	}

	// Duplicate neighbors collapse to one topology observation.
	dup := append(neighborFixtureSet(t), neighborFixtureSet(t)[0])
	if got := c.topologyObservations(dup, sectionNow); len(got) != 2 {
		t.Fatalf("duplicate neighbors gave %d observations, want 2 (deduped)", len(got))
	}

	// The observations fold into the topology builder as complete
	// LLDP/CDP links to the same canonical remote (remote-iface strings
	// still differ, so two links); no dangling noise from SVI ARP.
	b := topology.New("c1200", "c1200")
	if err := b.ApplyAll(obs); err != nil {
		t.Fatal(err)
	}
	snap := b.Snapshot()
	if len(snap.Links) != 2 {
		t.Fatalf("links = %d, want 2 (%+v)", len(snap.Links), snap.Links)
	}
	for _, l := range snap.Links {
		if l.Dangling {
			t.Fatalf("unexpected dangling link: %+v", l)
		}
	}
}

// sectionHits records a section-flow device session.
type sectionHits struct {
	mu     sync.Mutex
	login  int
	logout int
	wcd    int
	query  []string
}

func (h *sectionHits) snapshot() (login, logout, wcd int, queries []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.login, h.logout, h.wcd, append([]string(nil), h.query...)
}

// sectionServer is a synthetic C1200 serving per-query wcd bodies keyed by
// a substring of the raw query, behind the login session cookie.
func sectionServer(t *testing.T, hits *sectionHits, bodies map[string]string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/System.xml", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("action") {
		case "login":
			hits.mu.Lock()
			hits.login++
			hits.mu.Unlock()
			http.SetCookie(w, &http.Cookie{Name: "c1200sess", Value: "synthetic-session", Path: "/"})
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(fixture(t, "login.xml")))
		case "logout":
			hits.mu.Lock()
			hits.logout++
			hits.mu.Unlock()
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(fixture(t, "logout.xml")))
		default:
			http.Error(w, "unknown action", http.StatusBadRequest)
		}
	})
	mux.HandleFunc("/wcd", func(w http.ResponseWriter, r *http.Request) {
		hits.mu.Lock()
		hits.wcd++
		hits.query = append(hits.query, r.URL.RawQuery)
		hits.mu.Unlock()
		if _, err := r.Cookie("c1200sess"); err != nil {
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(fixture(t, "status-fail.xml")))
			return
		}
		for key, body := range bodies {
			if strings.Contains(r.URL.RawQuery, key) {
				w.Header().Set("Content-Type", "application/xml")
				_, _ = w.Write([]byte(body))
				return
			}
		}
		http.Error(w, "unknown wcd query", http.StatusBadRequest)
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestReadSystemFlow(t *testing.T) {
	hits := &sectionHits{}
	srv := sectionServer(t, hits, map[string]string{
		"SystemGlobalSetting": fixture(t, "live-system-shape.xml"),
	})
	c := testClient(t, srv, func(cfg *Config) { cfg.Now = func() time.Time { return sectionNow } })

	res, err := c.ReadSystem(context.Background(), testUser, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	if res.System.SystemName != "switch-lab" || res.System.SerialNumber != "PVN000000000" {
		t.Fatalf("system = %+v", res.System)
	}
	if len(res.Observations) != 1 || res.Observations[0].Name != "switch-lab" ||
		res.Observations[0].Labels["mac"] != "02:aa:bb:cc:dd:79" {
		t.Fatalf("observations = %+v", res.Observations)
	}
	if !res.LoggedOut || res.ObservedPinSHA256 != pinOf(t, srv) {
		t.Fatalf("result = %+v", res)
	}
	login, logout, wcd, queries := hits.snapshot()
	if login != 1 || wcd != 1 || logout != 1 {
		t.Fatalf("hits login=%d wcd=%d logout=%d, want 1/1/1", login, wcd, logout)
	}
	if len(queries) != 1 || !strings.Contains(queries[0], "SystemResources") || !strings.Contains(queries[0], "SystemGlobalSetting") {
		t.Fatalf("queries = %v, want the SystemGlobalSetting view", queries)
	}
	assertNoCredentials(t, "system result", fmt.Sprintf("%+v", res))
}

func TestReadInterfacesFlow(t *testing.T) {
	hits := &sectionHits{}
	srv := sectionServer(t, hits, map[string]string{
		"FullInterfaceList": fixture(t, "live-interfaces-shape.xml"),
	})
	c := testClient(t, srv, func(cfg *Config) { cfg.Now = func() time.Time { return sectionNow } })

	res, err := c.ReadInterfaces(context.Background(), testUser, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Interfaces) != 3 {
		t.Fatalf("interfaces = %d, want 3 from fixture", len(res.Interfaces))
	}
	if len(res.Observations) != 3 || res.Observations[2].Key.NodeID != testTargetID+"/interface/LAG1" {
		t.Fatalf("observations = %+v", res.Observations)
	}
	login, logout, wcd, queries := hits.snapshot()
	if login != 1 || wcd != 1 || logout != 1 {
		t.Fatalf("hits login=%d wcd=%d logout=%d, want 1/1/1", login, wcd, logout)
	}
	if len(queries) != 1 || !strings.Contains(queries[0], "FullInterfaceList") {
		t.Fatalf("queries = %v, want the FullInterfaceList view", queries)
	}
	assertNoCredentials(t, "interfaces result", fmt.Sprintf("%+v", res))
}

func TestReadNeighborsFlow(t *testing.T) {
	hits := &sectionHits{}
	srv := sectionServer(t, hits, map[string]string{
		"LLDPMEDNeighborList": fixture(t, "live-lldp-shape.xml"),
		"CDPNeighborList":     fixture(t, "live-cdp-shape.xml"),
		"ARPList":             fixture(t, "live-arp-shape.xml"),
	})
	c := testClient(t, srv, func(cfg *Config) { cfg.Now = func() time.Time { return sectionNow } })

	res, err := c.ReadNeighbors(context.Background(), testUser, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Neighbors) != 4 || len(res.TopologyObservations) != 2 {
		t.Fatalf("neighbors=%d topology=%d, want 4/2 (SVI ARP facts kept, links excluded)", len(res.Neighbors), len(res.TopologyObservations))
	}
	for i, o := range res.TopologyObservations {
		if o.LocalNode != testTargetID || !o.LastSeen.Equal(sectionNow) {
			t.Fatalf("topology[%d] = %+v", i, o)
		}
	}
	// One login session serves all three tables: 1 login, 3 wcd, 1 logout.
	login, logout, wcd, queries := hits.snapshot()
	if login != 1 || wcd != 3 || logout != 1 {
		t.Fatalf("hits login=%d wcd=%d logout=%d, want 1/3/1", login, wcd, logout)
	}
	for _, want := range []string{"LLDPMEDNeighborList", "CDPNeighborList", "ARPList"} {
		found := false
		for _, q := range queries {
			if strings.Contains(q, want) {
				found = true
			}
		}
		if !found {
			t.Fatalf("queries %v missing %s", queries, want)
		}
	}
	assertNoCredentials(t, "neighbors result", fmt.Sprintf("%+v", res))
}

func TestReadNeighborsAbsentSectionFailsClosed(t *testing.T) {
	hits := &sectionHits{}
	srv := sectionServer(t, hits, map[string]string{
		"LLDPMEDNeighborList": fixture(t, "live-lldp-shape.xml"),
		"CDPNeighborList":     fixture(t, "live-cdp-shape.xml"),
		// ARP query answered with a document lacking the ARPList section.
		"ARPList": fixture(t, "live-wcd-shape.xml"),
	})
	c := testClient(t, srv, nil)

	res, err := c.ReadNeighbors(context.Background(), testUser, testPassword)
	if err == nil || !strings.Contains(err.Error(), "ARPList") {
		t.Fatalf("err = %v, want ARPList absent-section error", err)
	}
	if len(res.Neighbors) != 0 || len(res.TopologyObservations) != 0 {
		t.Fatalf("partial neighbors returned on failure: %+v", res)
	}
	if res.ObservedPinSHA256 != pinOf(t, srv) {
		t.Fatalf("pin = %q, want the server leaf pin (login succeeded)", res.ObservedPinSHA256)
	}
	_, logout, _, _ := hits.snapshot()
	if logout != 1 {
		t.Fatalf("logout hits = %d, want 1 (session released on failure)", logout)
	}
	assertNoCredentials(t, "absent-section error", err.Error())
}

func TestSectionReadersRequireCredentials(t *testing.T) {
	hits := &sectionHits{}
	srv := sectionServer(t, hits, nil)
	c := testClient(t, srv, nil)
	if _, err := c.ReadSystem(context.Background(), "", testPassword); err == nil ||
		!strings.Contains(err.Error(), "user is required") {
		t.Fatalf("ReadSystem empty user err = %v, want user-required", err)
	}
	if _, err := c.ReadInterfaces(context.Background(), testUser, ""); err == nil ||
		!strings.Contains(err.Error(), "password is required") {
		t.Fatalf("ReadInterfaces empty password err = %v, want password-required", err)
	}
	if _, err := c.ReadNeighbors(context.Background(), "", ""); err == nil {
		t.Fatal("ReadNeighbors empty credentials accepted, want error")
	}
	login, logout, wcd, _ := hits.snapshot()
	if login != 0 || wcd != 0 || logout != 0 {
		t.Fatalf("hits = %d/%d/%d, want no device contact without credentials", login, wcd, logout)
	}
}

// TestReadOutputUnchanged pins Read's pre-existing success output
// byte-for-byte: the JSON form (IfIndex zero and omitted) and the
// observation batch are exactly what the IPv4-only driver produced.
func TestReadOutputUnchanged(t *testing.T) {
	hits := &goldenHits{}
	srv := goldenServer(t, hits, nil)
	c := testClient(t, srv, func(cfg *Config) { cfg.Now = func() time.Time { return sectionNow } })

	res, err := c.Read(context.Background(), testUser, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf(`{"target_id":%q,"base_url":%q,`+
		`"interfaces":[{"name":"VLAN 1","address":"192.0.2.79","mask":"255.255.255.0","status":"Up"},`+
		`{"name":"VLAN 20","address":"198.51.100.7","mask":"255.255.255.0","status":"Up"}],`+
		`"observed_pin_sha256":%q,"logged_out":true}`,
		testTargetID, srv.URL, pinOf(t, srv))
	if string(raw) != want {
		t.Fatalf("Read JSON =\n%s\nwant\n%s", raw, want)
	}
	if len(res.Observations) != 3 {
		t.Fatalf("observations = %d, want 3", len(res.Observations))
	}
	dev := res.Observations[0]
	if dev.Key.NodeID != testTargetID || dev.Name != testTargetID || dev.Model != "Cisco C1200" ||
		dev.IP != "192.0.2.79" || dev.Labels["ipv4-count"] != "2" || !dev.LastSeen.Equal(sectionNow) {
		t.Fatalf("device observation = %+v", dev)
	}
	if got := res.Observations[1].Key.NodeID; got != testTargetID+"/ipv4/VLAN 1" {
		t.Fatalf("ipv4 observation id = %q, want %q", got, testTargetID+"/ipv4/VLAN 1")
	}
	if got := res.Observations[2].Key.NodeID; got != testTargetID+"/ipv4/VLAN 20" {
		t.Fatalf("ipv4 observation id = %q, want %q", got, testTargetID+"/ipv4/VLAN 20")
	}
}
