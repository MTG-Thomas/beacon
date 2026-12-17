package c1200

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

// ipv4MergeBody is a live-shape IPv4 document whose gi1 entry matches a
// FullInterfaceList name (address merge proof) plus an IPv4-only VLAN1.
func ipv4MergeBody() string {
	return wrapSection(`<IPv4InterfaceList type="section">` +
		`<ifEntry><interfaceName>gi1</interfaceName><IPAddr>192.0.2.11</IPAddr>` +
		`<subnetMask>255.255.255.0</subnetMask><operStatus>1</operStatus></ifEntry>` +
		`<ifEntry><interfaceName>VLAN1</interfaceName><IPAddr>192.0.2.79</IPAddr>` +
		`<subnetMask>255.255.255.0</subnetMask><operStatus>1</operStatus></ifEntry>` +
		`</IPv4InterfaceList>`)
}

func TestReadAllFlowOneSession(t *testing.T) {
	hits := &sectionHits{}
	srv := sectionServer(t, hits, map[string]string{
		"SystemGlobalSetting": fixture(t, "live-system-shape.xml"),
		"FullInterfaceList":   fixture(t, "live-interfaces-shape.xml"),
		"IPv4InterfaceList":   ipv4MergeBody(),
		"LLDPMEDNeighborList": fixture(t, "live-lldp-shape.xml"),
		"CDPNeighborList":     fixture(t, "live-cdp-shape.xml"),
		"ARPList":             fixture(t, "live-arp-shape.xml"),
	})
	c := testClient(t, srv, func(cfg *Config) { cfg.Now = func() time.Time { return sectionNow } })

	res, err := c.ReadAll(context.Background(), testUser, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	if !res.LoggedOut || res.ObservedPinSHA256 != pinOf(t, srv) {
		t.Fatalf("result = %+v", res)
	}
	// System identity + enrichment by IPv4 merge.
	if res.System.SystemName != "switch-lab" || res.System.SerialNumber != "PVN000000000" {
		t.Fatalf("system = %+v", res.System)
	}
	if len(res.Interfaces) != 3 || res.Interfaces[0].Name != "gi1" || res.Interfaces[0].Address != "192.0.2.11" {
		t.Fatalf("enriched interfaces = %+v, want gi1 merged with 192.0.2.11", res.Interfaces)
	}
	if len(res.IPv4Interfaces) != 2 {
		t.Fatalf("ipv4 interfaces = %d, want 2", len(res.IPv4Interfaces))
	}
	if len(res.Neighbors) != 4 || len(res.TopologyObservations) != 2 {
		t.Fatalf("neighbors=%d topology=%d, want 4/2 (SVI ARP facts kept, links excluded)", len(res.Neighbors), len(res.TopologyObservations))
	}
	for i, o := range res.TopologyObservations {
		if o.LocalNode != testTargetID || !o.LastSeen.Equal(sectionNow) {
			t.Fatalf("topology[%d] = %+v", i, o)
		}
	}
	// Merged batch: device + 3 full interfaces + IPv4-only VLAN1.
	if len(res.Observations) != 5 {
		t.Fatalf("observations = %d, want 5 (%+v)", len(res.Observations), res.Observations)
	}
	dev := res.Observations[0]
	if dev.Key.NodeID != testTargetID || dev.Name != "switch-lab" ||
		!strings.Contains(dev.Model, "C1200-48P-4G") || dev.IP != "192.0.2.11" ||
		dev.Labels["serial"] != "PVN000000000" || dev.Labels["ipv4-count"] != "2" {
		t.Fatalf("device observation = %+v", dev)
	}
	byID := make(map[string]int)
	for i, o := range res.Observations {
		byID[o.Key.NodeID] = i
		if err := o.Validate(); err != nil {
			t.Fatalf("observations[%d] invalid: %v", i, err)
		}
	}
	gi1 := res.Observations[byID[testTargetID+"/interface/gi1"]]
	if gi1.IP != "192.0.2.11" || gi1.Labels["address"] != "192.0.2.11" ||
		gi1.Labels["netmask"] != "255.255.255.0" || gi1.Labels["if-index"] != "1" {
		t.Fatalf("gi1 observation = %+v, want IPv4 facts merged by name", gi1)
	}
	vlan := res.Observations[byID[testTargetID+"/ipv4/VLAN1"]]
	if vlan.IP != "192.0.2.79" || vlan.Labels["interface"] != "VLAN1" {
		t.Fatalf("VLAN1 observation = %+v, want IPv4-only entry kept", vlan)
	}
	// One login session serves all six views: 1 login, 6 wcd, 1 logout.
	login, logout, wcd, queries := hits.snapshot()
	if login != 1 || wcd != 6 || logout != 1 {
		t.Fatalf("hits login=%d wcd=%d logout=%d, want 1/6/1", login, wcd, logout)
	}
	for _, want := range []string{"SystemGlobalSetting", "FullInterfaceList", "IPv4InterfaceList", "LLDPMEDNeighborList", "CDPNeighborList", "ARPList"} {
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
	assertNoCredentials(t, "readall result", fmt.Sprintf("%+v", res))
}

func TestReadAllAbsentSectionFailsClosed(t *testing.T) {
	hits := &sectionHits{}
	srv := sectionServer(t, hits, map[string]string{
		"SystemGlobalSetting": fixture(t, "live-system-shape.xml"),
		"FullInterfaceList":   fixture(t, "live-interfaces-shape.xml"),
		"IPv4InterfaceList":   ipv4MergeBody(),
		"LLDPMEDNeighborList": fixture(t, "live-lldp-shape.xml"),
		"CDPNeighborList":     fixture(t, "live-cdp-shape.xml"),
		// ARP answered with a document lacking the ARPList section.
		"ARPList": fixture(t, "live-wcd-shape.xml"),
	})
	c := testClient(t, srv, nil)

	res, err := c.ReadAll(context.Background(), testUser, testPassword)
	if err == nil || !strings.Contains(err.Error(), "ARPList") {
		t.Fatalf("err = %v, want ARPList absent-section error", err)
	}
	if len(res.Observations) != 0 || len(res.TopologyObservations) != 0 || len(res.Neighbors) != 0 {
		t.Fatalf("partial batch returned on failure: %+v", res)
	}
	_, logout, _, _ := hits.snapshot()
	if logout != 1 {
		t.Fatalf("logout hits = %d, want 1 (session released on failure)", logout)
	}
	assertNoCredentials(t, "readall absent-section error", err.Error())
}

func TestReadAllRequiresCredentials(t *testing.T) {
	hits := &sectionHits{}
	srv := sectionServer(t, hits, nil)
	c := testClient(t, srv, nil)
	if _, err := c.ReadAll(context.Background(), "", testPassword); err == nil ||
		!strings.Contains(err.Error(), "user is required") {
		t.Fatalf("ReadAll empty user err = %v, want user-required", err)
	}
	if _, err := c.ReadAll(context.Background(), testUser, ""); err == nil ||
		!strings.Contains(err.Error(), "password is required") {
		t.Fatalf("ReadAll empty password err = %v, want password-required", err)
	}
	login, logout, wcd, _ := hits.snapshot()
	if login != 0 || wcd != 0 || logout != 0 {
		t.Fatalf("hits = %d/%d/%d, want no device contact without credentials", login, wcd, logout)
	}
}
