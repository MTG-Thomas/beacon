package c1200

import (
	"math"
	"os"
	"testing"

	"github.com/MTG-Thomas/beacon/manager/internal/portstate"
)

func loadPortVector(t *testing.T, name string) responseEnvelope {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name + ".xml")
	if err != nil {
		t.Fatal(err)
	}
	env, present, err := parseDocument(data)
	if err != nil || !present {
		t.Fatalf("missing fixture: %v", err)
	}
	return env
}

func TestRoutedVLANs(t *testing.T) {
	e, v := loadPortVector(t, "ports"), loadPortVector(t, "port-vlans")
	e.Device.FullInterfaceList.Data.InterfaceNameList.Entries[2].IfIndex = 1000
	ports, err := portTable(e, v.Device.VLANs, 3)
	if err != nil {
		t.Fatal(err)
	}
	group := ports[2]
	if group.Details.LAGID != 1 || group.Details.IfIndex != 1000 || group.Status != "unknown" || ports[0].Details.LAG != group.Name {
		t.Fatal("confused aggregate number, membership, carrier or switch index")
	}
	counters := ports[0].Details.Counters
	if counters.RxErrors != nil || counters.TxErrors != nil || counters.RxDiscards != nil || counters.TxDiscards != nil {
		t.Fatal("absent error and discard measurements became zero")
	}
	legacy, err := appendRoutedVLANs(ports, loadPortVector(t, "wcd").Device.IPv4List)
	if err != nil || len(legacy) != 5 || legacy[4].Name != "VLAN20" || legacy[4].Status != "up" {
		t.Fatal("lost spaced VLAN name or status")
	}
	list := loadPortVector(t, "live-wcd-shape").Device.IPv4List
	list.EntryItems = []ipv4Interface{
		{InterfaceName: "VLAN1", InterfaceType: "3", AdminStatusLow: "1"},
		{InterfaceName: "VLAN2", StatusLow: "1", OperStatus: "2", AdminStatusLow: "1"},
		{InterfaceName: "VLAN3", StatusLow: "1"},
		{InterfaceName: "vlan 3", StatusLow: "1", IPAddr: "192.0.2.8"},
		{InterfaceName: "gi7", OperStatus: "1"},
	}
	got, err := appendRoutedVLANs(ports, list)
	if err != nil || len(got) != 6 || got[3].Status != "unknown" || got[3].Details.Admin != "up" ||
		got[4].Status != "down" || got[5].Status != "up" || got[5].Details.IfIndex != 0 {
		t.Fatal("did not separate admin, status, duplicate addresses and non-VLAN entries")
	}
	if got, err := appendRoutedVLANs(ports, ipv4InterfaceList{}); err == nil || got != nil {
		t.Fatal("missing IPv4 section accepted")
	}
	for _, bad := range []ipv4Interface{
		{InterfaceName: "gi1", InterfaceType: "3"},
		{InterfaceName: "VLAN3", InterfaceType: "1"},
		{InterfaceName: "VLAN3", OperStatus: "2"},
		{InterfaceName: "VLAN0"}, {InterfaceName: "VLAN03"}, {InterfaceName: "VLAN4095"},
		{InterfaceName: "VLAN3.7"},
	} {
		broken := list
		broken.EntryItems = append(broken.EntryItems, bad)
		if got, err := appendRoutedVLANs(ports, broken); err == nil || got != nil {
			t.Fatalf("accepted inconsistent row %q", bad.InterfaceName)
		}
	}
}

func TestNegotiatedPower(t *testing.T) {
	for code, expected := range map[string]string{"0": "none", "1": "cdp", "2": "lldp", "3": "cdp_expired", "4": "lldp_expired", "999": "", "": ""} {
		var d portstate.Details
		p := powerEntry{Owner: []string{code}, Allocation: []string{"0"}}
		if err := p.apply(&d, 3); err != nil || d.PoE == nil || d.PoE.NegotiationOwner != expected ||
			d.PoE.AllocatedMW == nil || *d.PoE.AllocatedMW != 0 || d.PoE.Class != nil || d.PoE.PowerMW != nil || d.PoE.State != "" {
			t.Fatalf("unexpected negotiation evidence for %q", code)
		}
	}
	for code, class := range map[string]uint8{"0": 0, "1": 0, "2": 1, "9": 8} {
		var d portstate.Details
		p := powerEntry{Classification: []string{code}}
		if err := p.apply(&d, 3); err != nil || d.PoE == nil || d.PoE.Class == nil || *d.PoE.Class != class {
			t.Fatalf("bad class mapping %q", code)
		}
	}
	for _, p := range []powerEntry{
		{Allocation: []string{"-1"}}, {Allocation: []string{"0", "0"}},
		{Classification: []string{"a"}}, {Owner: []string{"4294967296"}},
	} {
		var d portstate.Details
		if p.apply(&d, 2) != nil || d.PoE != nil || p.apply(&d, 3) == nil || d.PoE != nil {
			t.Fatal("ambiguous v3 reading accepted or v2 changed")
		}
	}
}

func TestRoutedVLANsRejectUnrecognizedRows(t *testing.T) {
	ports := []portstate.Port{{Name: "gi1", Status: "down", Details: &portstate.Details{IfIndex: 1, Kind: "physical"}}}
	for _, body := range []string{"<ifEntry/>", "<entry><interfaceName>VLAN7</interfaceName></entry>", "<ifEntry><interfaceName>VLAN7</interfaceName></ifEntry><newRow/>"} {
		env, ok, err := parseDocument([]byte("<ResponseData><DeviceConfiguration><IPv4InterfaceList>" + body + "</IPv4InterfaceList></DeviceConfiguration></ResponseData>"))
		if err != nil || !ok {
			t.Fatal("invalid fixture")
		}
		if got, err := appendRoutedVLANs(ports, env.Device.IPv4List); err == nil || got != nil {
			t.Error("accepted partial IPv4 view", body)
		}
	}
}

func TestPortTableRejectsAmbiguousEvidence(t *testing.T) {
	for name, change := range map[string]func(*deviceConfig, *deviceConfig){
		"missing full":              func(e, v *deviceConfig) { e.FullInterfaceList = nil },
		"empty VLAN":                func(e, v *deviceConfig) { v.VLANs = nil },
		"partial Ethernet":          func(e, v *deviceConfig) { e.Ethernet = e.Ethernet[1:] },
		"duplicate interface index": func(e, v *deviceConfig) { e.FullInterfaceList.Data.InterfaceNameList.Entries[1].IfIndex = 1 },
		"unmatched Ethernet":        func(e, v *deviceConfig) { e.Ethernet[1].Name = "gi7" },
		"repeat Ethernet":           func(e, v *deviceConfig) { e.Ethernet[1].Name = e.Ethernet[0].Name },
		"unresolved LAG":            func(e, v *deviceConfig) { e.Ethernet[1].LAG = 2 },
		"repeat counters":           func(e, v *deviceConfig) { e.Statistics = append(e.Statistics, e.Statistics[0]) },
		"repeat power":              func(e, v *deviceConfig) { e.Power[1].Name = e.Power[0].Name },
		"aggregate power":           func(e, v *deviceConfig) { e.Power[1].Name = "LAG1" },
		"repeat VLAN":               func(e, v *deviceConfig) { v.VLANs[1].Name = v.VLANs[0].Name },
		"wrong VLAN":                func(e, v *deviceConfig) { v.VLANs[1].Name = "gi9" },
		"packet overflow":           func(e, v *deviceConfig) { *e.Statistics[0].RxM.value = math.MaxUint64 },
		"invalid VLAN":              func(e, v *deviceConfig) { v.VLANs[2].Active = "1,7-4095" },
		"overlapping VLAN":          func(e, v *deviceConfig) { v.VLANs[2].Active = "2-8,5-10" },
		"reversed VLAN":             func(e, v *deviceConfig) { v.VLANs[2].Active = "4-2" },
	} {
		t.Run(name, func(t *testing.T) {
			e, v := loadPortVector(t, "ports"), loadPortVector(t, "port-vlans")
			change(e.Device, v.Device)
			if ports, err := portTable(e, v.Device.VLANs, 2); err == nil || ports != nil {
				t.Fatal("accepted partial table")
			}
		})
	}
}

func TestPortEvidenceIsIndependent(t *testing.T) {
	e, v := loadPortVector(t, "ports"), loadPortVector(t, "port-vlans")
	e.Device.Ethernet[1].Link = 0
	e.Device.Ethernet[1].LAG = 0
	e.Device.Power = nil
	v.Device.VLANs[0] = vlanEntry{Name: "gi1", Mode: 10, General: 101}
	v.Device.VLANs[1] = vlanEntry{Name: "gi2", Mode: 15, Customer: 25}
	ports, err := portTable(e, v.Device.VLANs, 2)
	if err != nil {
		t.Fatal(err)
	}
	p := ports[0]
	d := p.Details
	if p.Status != "unknown" || d.Admin != "up" || d.SpeedMbps != nil || d.Duplex != "" || d.PoE != nil || d.PVID != 101 || d.Untagged != nil || d.Tagged != nil || ports[1].Details.PVID != 25 {
		t.Fatal("fabricated link, PoE or membership")
	}
}

func TestOptionalReadings(t *testing.T) {
	var r reading[uint32]
	if r.UnmarshalText([]byte(" ")) != nil || r.value != nil {
		t.Fatal("missing power became zero")
	}
	for _, s := range []string{"-1", "4294967296", "fault"} {
		if r.UnmarshalText([]byte(s)) == nil {
			t.Fatal("accepted invalid reading")
		}
	}
	if r.UnmarshalText([]byte("0")) != nil || r.value == nil || *r.value != 0 {
		t.Fatal("lost explicit zero")
	}
}
