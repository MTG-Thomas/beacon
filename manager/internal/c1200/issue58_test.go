package c1200

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
	"github.com/MTG-Thomas/beacon/manager/internal/topology"
)

// bigLLDPBody renders n LLDP entries (live shape) — sized to overflow
// the old 64 KiB cap well before the 2 MiB neighbor cap.
func bigLLDPBody(n int) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><ResponseData><DeviceConfiguration><LLDPMEDNeighborList type="section">`)
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, `<NeighborEntry><interfaceID>%d</interfaceID><interfaceType>1</interfaceType><interfaceName>gi%d</interfaceName><neighborID>%d</neighborID><deviceIDSubtype>4</deviceIDSubtype><deviceID>02:00:00:00:%02X:%02X</deviceID><advertisedPortIDSubtype>1</advertisedPortIDSubtype><advertisedPortID>eth%d</advertisedPortID><TTL>113</TTL><portDescription>synthetic port %d with a reasonably long description label</portDescription><systemName>ap-%d</systemName><systemDescription>Synthetic Access Point %d</systemDescription><systemCapabilitiesSupported>0001000000000000</systemCapabilitiesSupported><systemCapabilitiesEnabled>0001000000000000</systemCapabilitiesEnabled></NeighborEntry>`,
			i+1, (i%48)+1, 1000+i, (i>>8)&0xff, i&0xff, i, i, i, i)
	}
	b.WriteString(`</LLDPMEDNeighborList></DeviceConfiguration><ActionStatus><statusCode></statusCode></ActionStatus></ResponseData>`)
	return b.String()
}

// bigARPBody renders n resolved physical-interface ARP entries.
func bigARPBody(n int) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><ResponseData><DeviceConfiguration><ARPList type="section">`)
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, `<ARPEntry><interfaceID>2</interfaceID><interfaceType>1</interfaceType><interfaceName>gi2</interfaceName><IPAddress>192.0.2.%d</IPAddress><physicalAddress>02:00:00:00:%02X:%02X</physicalAddress><status>3</status></ARPEntry>`,
			(i%250)+1, (i>>8)&0xff, i&0xff)
	}
	b.WriteString(`</ARPList></DeviceConfiguration><ActionStatus><statusCode></statusCode></ActionStatus></ResponseData>`)
	return b.String()
}

// H5: a busy switch (200 LLDP / 300 ARP rows) overflows 64 KiB but must
// poll successfully under the 2 MiB neighbor cap.
func TestH5LargeNeighborViewsAccepted(t *testing.T) {
	lldpBody := bigLLDPBody(200)
	arpBody := bigARPBody(300)
	if len(lldpBody) <= MaxDocumentBytes || len(arpBody) <= MaxDocumentBytes {
		t.Fatalf("fixtures must overflow the old cap: lldp=%d arp=%d cap=%d", len(lldpBody), len(arpBody), MaxDocumentBytes)
	}
	if len(lldpBody) > MaxNeighborDocumentBytes || len(arpBody) > MaxNeighborDocumentBytes {
		t.Fatal("fixtures must fit the neighbor cap")
	}
	hits := &sectionHits{}
	srv := sectionServer(t, hits, map[string]string{
		"LLDPMEDNeighborList": lldpBody,
		"CDPNeighborList":     fixture(t, "live-cdp-shape.xml"),
		"ARPList":             arpBody,
	})
	c := testClient(t, srv, func(cfg *Config) { cfg.Now = func() time.Time { return sectionNow } })

	res, err := c.ReadNeighbors(context.Background(), testUser, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	if res.ARPTruncated {
		t.Fatal("ARPTruncated = true, want false under the neighbor cap")
	}
	if want := 200 + 1 + 300; len(res.Neighbors) != want {
		t.Fatalf("neighbors = %d, want %d", len(res.Neighbors), want)
	}
	// Physical-interface ARP folds to topology too: 200 LLDP + 1 CDP + 300 ARP.
	if len(res.TopologyObservations) != 501 {
		t.Fatalf("topology = %d, want 501", len(res.TopologyObservations))
	}
	login, logout, wcd, _ := hits.snapshot()
	if login != 1 || wcd != 3 || logout != 1 || !res.LoggedOut {
		t.Fatalf("hits login=%d wcd=%d logout=%d loggedOut=%v, want 1/3/1/true", login, wcd, logout, res.LoggedOut)
	}
}

// H5: an ARP view beyond the 2 MiB hard cap drops only ARP evidence;
// the aggregate poll still completes (ARP is enrichment-only).
func TestH5OversizeARPEnrichmentOnlyReadAll(t *testing.T) {
	arpBody := bigARPBody(10000)
	if len(arpBody) <= MaxNeighborDocumentBytes {
		t.Fatalf("fixture must overflow the neighbor cap: %d bytes", len(arpBody))
	}
	hits := &sectionHits{}
	srv := sectionServer(t, hits, map[string]string{
		"SystemGlobalSetting": fixture(t, "live-system-shape.xml"),
		"FullInterfaceList":   fixture(t, "live-interfaces-shape.xml"),
		"IPv4InterfaceList":   ipv4MergeBody(),
		"LLDPMEDNeighborList": fixture(t, "live-lldp-shape.xml"),
		"CDPNeighborList":     fixture(t, "live-cdp-shape.xml"),
		"ARPList":             arpBody,
	})
	c := testClient(t, srv, func(cfg *Config) { cfg.Now = func() time.Time { return sectionNow } })

	res, err := c.ReadAll(context.Background(), testUser, testPassword)
	if err != nil {
		t.Fatalf("oversize ARP failed the poll: %v", err)
	}
	if !res.ARPTruncated {
		t.Fatal("ARPTruncated = false, want true (ARP evidence dropped)")
	}
	if len(res.Neighbors) != 2 {
		t.Fatalf("neighbors = %d, want 2 (LLDP+CDP only)", len(res.Neighbors))
	}
	if len(res.Observations) != 5 {
		t.Fatalf("observations = %d, want 5 (inventory batch unaffected)", len(res.Observations))
	}
	if !res.LoggedOut {
		t.Fatal("LoggedOut = false, want true")
	}
	_, logout, _, _ := hits.snapshot()
	if logout != 1 {
		t.Fatalf("logout hits = %d, want 1", logout)
	}
}

// H5: LLDP beyond the hard cap still fails closed (LLDP is primary
// topology evidence, not enrichment), with the session released.
func TestH5OversizeLLDPFailsClosed(t *testing.T) {
	lldpBody := bigLLDPBody(5000)
	if len(lldpBody) <= MaxNeighborDocumentBytes {
		t.Fatalf("fixture must overflow the neighbor cap: %d bytes", len(lldpBody))
	}
	hits := &sectionHits{}
	srv := sectionServer(t, hits, map[string]string{
		"LLDPMEDNeighborList": lldpBody,
		"CDPNeighborList":     fixture(t, "live-cdp-shape.xml"),
		"ARPList":             fixture(t, "live-arp-shape.xml"),
	})
	c := testClient(t, srv, nil)

	res, err := c.ReadNeighbors(context.Background(), testUser, testPassword)
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("err = %v, want oversize rejection", err)
	}
	if len(res.Neighbors) != 0 {
		t.Fatalf("partial neighbors returned on failure: %+v", res.Neighbors)
	}
	_, logout, _, _ := hits.snapshot()
	if logout != 1 {
		t.Fatalf("logout hits = %d, want 1 (session released on failure)", logout)
	}
}

func TestH5ParseCaps(t *testing.T) {
	body := []byte(bigLLDPBody(200))
	if _, _, err := parseDocument(body); err == nil || !errors.Is(err, errDocumentTooLarge) {
		t.Fatalf("standard-cap parse err = %v, want too-large wrap", err)
	}
	if _, present, err := parseDocumentWithCap(body, MaxNeighborDocumentBytes); err != nil || !present {
		t.Fatalf("neighbor-cap parse present=%v err=%v, want success", present, err)
	}
}

// M2: logout runs under a fresh WithoutCancel budget, so a wcd read that
// consumes the whole read timeout cannot strand the device session.
func TestM2LogoutAfterBudgetConsumed(t *testing.T) {
	// Keep fixture I/O (especially bind-mounted testdata) outside the read
	// and logout budgets. Only the WCD response should consume the budget.
	loginXML := []byte(fixture(t, "login.xml"))
	logoutXML := []byte(fixture(t, "logout.xml"))
	wcdXML := []byte(fixture(t, "wcd.xml"))
	hits := &sectionHits{}
	mux := http.NewServeMux()
	mux.HandleFunc("/System.xml", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("action") {
		case "login":
			hits.mu.Lock()
			hits.login++
			hits.mu.Unlock()
			http.SetCookie(w, &http.Cookie{Name: "c1200sess", Value: "synthetic-session", Path: "/"})
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write(loginXML)
		case "logout":
			hits.mu.Lock()
			hits.logout++
			hits.mu.Unlock()
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write(logoutXML)
		default:
			http.Error(w, "unknown action", http.StatusBadRequest)
		}
	})
	mux.HandleFunc("/wcd", func(w http.ResponseWriter, r *http.Request) {
		hits.mu.Lock()
		hits.wcd++
		hits.mu.Unlock()
		time.Sleep(500 * time.Millisecond) // far beyond the 150 ms client timeout
		_, _ = w.Write(wcdXML)
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	c := testClient(t, srv, func(cfg *Config) { cfg.Timeout = 150 * time.Millisecond })

	_, err := c.Read(context.Background(), testUser, testPassword)
	if err == nil {
		t.Fatal("expected wcd timeout error")
	}
	login, logout, wcd, _ := hits.snapshot()
	if login != 1 || wcd != 1 {
		t.Fatalf("hits login=%d wcd=%d, want 1/1", login, wcd)
	}
	if logout != 1 {
		t.Fatalf("logout hits = %d, want 1 (logout must reach the device despite the spent budget)", logout)
	}
	assertNoCredentials(t, "logout-after-budget error", err.Error())
}

// M3: MAC-shaped remote ids canonicalize (lowercase, no separators) and
// LLDP+CDP sightings of the same AP fold into one topology link.
func TestM3CanonicalRemoteCollapsesLLDPAndCDP(t *testing.T) {
	cases := map[string]string{
		"02:00:00:00:00:6E":    "02000000006e",
		"02000000006E":         "02000000006e",
		"02-00-00-00-00-6e":    "02000000006e",
		" 02:00:00:00:00:6e ":  "02000000006e",
		"neighbor-sw-x":        "neighbor-sw-x",
		"02000000006":          "02000000006", // 11 hex chars: not MAC-shaped, unchanged
		"02:00:00:00:00:6e:99": "02:00:00:00:00:6e:99",
		"":                     "",
	}
	for in, want := range cases {
		if got := canonicalRemoteID(in); got != want {
			t.Fatalf("canonicalRemoteID(%q) = %q, want %q", in, got, want)
		}
	}

	lldpEnv := envFromXML(t, wrapSection(`
		<LLDPMEDNeighborList><NeighborEntry>
			<interfaceName>gi2</interfaceName>
			<deviceID>02:00:00:00:00:6E</deviceID>
			<advertisedPortID>eth0</advertisedPortID>
			<portDescription>uplink (edited label)</portDescription>
			<systemName>lab-ap</systemName>
		</NeighborEntry></LLDPMEDNeighborList>`))
	cdpEnv := envFromXML(t, wrapSection(`
		<CDPNeighborList><Entry>
			<interfaceName>gi2</interfaceName>
			<remDeviceID>02000000006e</remDeviceID>
			<remPortID>eth0</remPortID>
			<remSysName>lab-ap</remSysName>
		</Entry></CDPNeighborList>`))
	neighbors, err := neighborsFromSections(lldpEnv, cdpEnv, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(neighbors) != 2 {
		t.Fatalf("neighbors = %d, want 2", len(neighbors))
	}
	for _, n := range neighbors {
		if n.RemoteID != "02000000006e" {
			t.Fatalf("remote id = %q, want canonical 02000000006e (%+v)", n.RemoteID, n)
		}
	}
	if neighbors[0].PortDescription != "uplink (edited label)" || neighbors[0].RemoteIface != "eth0" {
		t.Fatalf("lldp neighbor = %+v, want portDescription as label only", neighbors[0])
	}

	c := sectionTestClient(t)
	obs := c.topologyObservations(neighbors, sectionNow)
	if len(obs) != 2 {
		t.Fatalf("topology observations = %d, want 2", len(obs))
	}
	b := topology.New("c1200", "c1200")
	if err := b.ApplyAll(obs); err != nil {
		t.Fatal(err)
	}
	snap := b.Snapshot()
	if len(snap.Links) != 1 {
		t.Fatalf("links = %d, want 1 collapsed link (%+v)", len(snap.Links), snap.Links)
	}
	link := snap.Links[0]
	if link.Dangling || link.Protocol != topology.ProtocolLLDP || link.Evidence != 2 ||
		len(link.Protocols) != 2 || link.Protocols[0] != topology.ProtocolCDP || link.Protocols[1] != topology.ProtocolLLDP {
		t.Fatalf("collapsed link = %+v, want complete lldp evidence {cdp,lldp}", link)
	}
}

// M4: unresolved / empty / all-zero ARP rows are skipped; resolved SVI
// rows are retained as facts but excluded from topology links.
func TestM4ARPFilteringAndSVIExclusion(t *testing.T) {
	env := envFromXML(t, wrapSection(`
		<ARPList>
			<ARPEntry><interfaceType>1</interfaceType><interfaceName>gi2</interfaceName><IPAddress>192.0.2.10</IPAddress><physicalAddress>02:00:00:00:00:0a</physicalAddress><status>3</status></ARPEntry>
			<ARPEntry><interfaceType>1</interfaceType><interfaceName>gi2</interfaceName><IPAddress>192.0.2.11</IPAddress><physicalAddress>02:00:00:00:00:0b</physicalAddress><status>0</status></ARPEntry>
			<ARPEntry><interfaceType>1</interfaceType><interfaceName>gi2</interfaceName><IPAddress>192.0.2.12</IPAddress><physicalAddress>02:00:00:00:00:0c</physicalAddress><status>incomplete</status></ARPEntry>
			<ARPEntry><interfaceType>1</interfaceType><interfaceName>gi2</interfaceName><IPAddress>192.0.2.13</IPAddress><physicalAddress>00:00:00:00:00:00</physicalAddress><status>3</status></ARPEntry>
			<ARPEntry><interfaceType>1</interfaceType><interfaceName>gi2</interfaceName><IPAddress>192.0.2.14</IPAddress><physicalAddress></physicalAddress><status>3</status></ARPEntry>
			<ARPEntry><interfaceType>3</interfaceType><interfaceName>VLAN1</interfaceName><IPAddress>192.0.2.15</IPAddress><physicalAddress>02:00:00:00:00:0f</physicalAddress><status>3</status></ARPEntry>
			<ARPEntry><interfaceName>VLAN10</interfaceName><IPAddress>192.0.2.16</IPAddress><physicalAddress>02:00:00:00:00:10</physicalAddress><status>3</status></ARPEntry>
		</ARPList>`))
	arp, err := arpNeighborsFromEnvelope(env)
	if err != nil {
		t.Fatal(err)
	}
	if len(arp) != 3 {
		t.Fatalf("arp neighbors = %d, want 3 resolved rows (%+v)", len(arp), arp)
	}
	if arp[0].SVI || !arp[1].SVI || !arp[2].SVI {
		t.Fatalf("SVI flags = %v/%v/%v, want false/true/true", arp[0].SVI, arp[1].SVI, arp[2].SVI)
	}
	if arp[0].RemoteID != "02000000000a" {
		t.Fatalf("physical ARP remote = %q, want canonical MAC", arp[0].RemoteID)
	}

	c := sectionTestClient(t)
	obs := c.topologyObservations(arp, sectionNow)
	if len(obs) != 1 || obs[0].Protocol != topology.ProtocolARP {
		t.Fatalf("topology = %+v, want only the physical ARP row", obs)
	}
	b := topology.New("c1200", "c1200")
	if err := b.ApplyAll(obs); err != nil {
		t.Fatal(err)
	}
	snap := b.Snapshot()
	if len(snap.Links) != 1 || !snap.Links[0].Dangling || snap.Links[0].Reason != topology.ReasonMissingPrefix+"remote-iface" {
		t.Fatalf("links = %+v, want 1 dangling physical ARP link", snap.Links)
	}
}

// L4: segments derive from device data (name / if-index / address) so
// reordering a view cannot renumber nodes; positional segments remain
// only for entries reporting no stable datum (documented).
func TestL4StableSegments(t *testing.T) {
	c := sectionTestClient(t)

	// IPv4 unnamed entries derive from address: reorder-stable.
	a := []Interface{{Address: "192.0.2.10"}, {Address: "192.0.2.20"}}
	b := []Interface{a[1], a[0]}
	ids := func(ifaces []Interface) []string {
		obs, err := c.observations(ifaces, sectionNow)
		if err != nil {
			t.Fatal(err)
		}
		out := make([]string, 0, len(obs)-1)
		for _, o := range obs[1:] {
			out = append(out, o.Key.NodeID)
		}
		sort.Strings(out)
		return out
	}
	wantIPv4 := []string{testTargetID + "/ipv4/addr-192.0.2.10", testTargetID + "/ipv4/addr-192.0.2.20"}
	if got := ids(a); fmt.Sprint(got) != fmt.Sprint(wantIPv4) {
		t.Fatalf("ipv4 ids = %v, want %v", got, wantIPv4)
	}
	if got := ids(b); fmt.Sprint(got) != fmt.Sprint(wantIPv4) {
		t.Fatalf("reordered ipv4 ids = %v, want stable %v", got, wantIPv4)
	}

	// IPv4 entries with neither name nor address: documented positional
	// last resort.
	obs, err := c.observations([]Interface{{}, {}}, sectionNow)
	if err != nil {
		t.Fatal(err)
	}
	if obs[1].Key.NodeID != testTargetID+"/ipv4/ipv4-0" || obs[2].Key.NodeID != testTargetID+"/ipv4/ipv4-1" {
		t.Fatalf("positional ids = %q, %q", obs[1].Key.NodeID, obs[2].Key.NodeID)
	}

	// Full-list unnamed entries derive from if-index: reorder-stable.
	fullIDs := func(ifaces []Interface) []string {
		obs, err := c.interfaceObservations(ifaces, sectionNow)
		if err != nil {
			t.Fatal(err)
		}
		out := make([]string, 0, len(obs))
		for _, o := range obs {
			out = append(out, o.Key.NodeID)
		}
		sort.Strings(out)
		return out
	}
	full := []Interface{{IfIndex: 7}, {IfIndex: 9}}
	wantFull := []string{testTargetID + "/interface/if-7", testTargetID + "/interface/if-9"}
	if got := fullIDs(full); fmt.Sprint(got) != fmt.Sprint(wantFull) {
		t.Fatalf("full ids = %v, want %v", got, wantFull)
	}
	if got := fullIDs([]Interface{full[1], full[0]}); fmt.Sprint(got) != fmt.Sprint(wantFull) {
		t.Fatalf("reordered full ids = %v, want stable %v", got, wantFull)
	}

	// Merged namespace precedence is stable regardless of IPv4 order:
	// a name in both views lands only under /interface/; IPv4-only
	// names land only under /ipv4/.
	mergedIDs := func(ipv4 []Interface) map[string]bool {
		obs, err := c.mergedObservations(SystemInfo{}, []Interface{{IfIndex: 1, Name: "gi1"}}, ipv4, sectionNow)
		if err != nil {
			t.Fatal(err)
		}
		out := make(map[string]bool, len(obs))
		for _, o := range obs {
			out[o.Key.NodeID] = true
		}
		return out
	}
	gi1 := Interface{Name: "gi1", Address: "192.0.2.11"}
	vlan := Interface{Name: "VLAN1", Address: "192.0.2.79"}
	for name, ipv4 := range map[string][]Interface{"fwd": {gi1, vlan}, "rev": {vlan, gi1}} {
		got := mergedIDs(ipv4)
		if !got[testTargetID+"/interface/gi1"] || got[testTargetID+"/ipv4/gi1"] ||
			!got[testTargetID+"/ipv4/VLAN1"] || got[testTargetID+"/interface/VLAN1"] {
			t.Fatalf("%s merged ids = %v, want stable /interface precedence + /ipv4 fallback", name, got)
		}
	}
}

// L5: target-id validation reserves room for derived suffixes so the
// total derived node id fits the 128-byte key part.
func TestL5TargetIDReserve(t *testing.T) {
	goodPin := strings.Repeat("a", 64)
	atLimit := strings.Repeat("a", MaxTargetIDLen)
	if _, err := New(Config{BaseURL: "https://192.0.2.1", TargetID: atLimit, PinSHA256: goodPin}); err != nil {
		t.Fatalf("at-limit target id rejected: %v", err)
	}
	// Derived id with the longest observed segment (28 bytes) still fits.
	seg := "MTPLAP point to point Port 1"
	key := inventory.Key{Instance: "lab", Org: "org1", NodeID: atLimit + "/interface/" + seg}
	if err := key.Validate(); err != nil {
		t.Fatalf("derived key at limit invalid: %v (len=%d)", err, len(key.NodeID))
	}
	if len(key.NodeID) > inventory.MaxKeyPartLen {
		t.Fatalf("derived id len = %d, want <= %d", len(key.NodeID), inventory.MaxKeyPartLen)
	}
	for _, n := range []int{MaxTargetIDLen + 1, inventory.MaxKeyPartLen} {
		_, err := New(Config{BaseURL: "https://192.0.2.1", TargetID: strings.Repeat("a", n), PinSHA256: goodPin})
		if err == nil || !strings.Contains(err.Error(), "target-id exceeds") {
			t.Fatalf("target id len %d accepted (err=%v), want fail-fast rejection", n, err)
		}
	}
}
