package portstate

import (
	"encoding/json"
	"strconv"
	"testing"
)

func TestPortVersions(t *testing.T) {
	ports := []Port{{Name: "gi1", Status: "unknown"}}
	if !Valid(ports, 1) || Valid(ports, 2) || Valid(ports, 3) || Valid(nil, 1) {
		t.Fatal("bad version or missing port table accepted")
	}
	if b, err := json.Marshal(ports); err != nil || string(b) != `[{"name":"gi1","status":"unknown"}]` {
		t.Fatal("legacy JSON changed", string(b), err)
	}
	ports[0].Details = &Details{IfIndex: 1, Kind: "physical"}
	if !Valid(ports, 2) || !Valid(ports, 3) || Valid(ports, 1) || Valid(ports, 4) {
		t.Fatal("wrong schema for detailed port")
	}
	if b, err := json.Marshal(ports); err != nil || string(b) != `[{"name":"gi1","status":"unknown","details":{"if_index":1,"kind":"physical"}}]` {
		t.Fatal("unobserved evidence must be omitted", string(b), err)
	}
	for i := 2; i <= 257; i++ {
		ports = append(ports, Port{Name: "gi" + strconv.Itoa(i), Status: "down", Details: &Details{IfIndex: uint32(i), Kind: "physical"}})
	}
	if !Valid(ports[:256], 2) || Valid(ports, 2) || !Valid(ports[:256], 3) || Valid(ports, 3) {
		t.Fatal("expected at most 256 ports")
	}
}

func TestV3Interfaces(t *testing.T) {
	physical := Port{Name: "gi1", Status: "up", Details: &Details{Kind: "physical", IfIndex: 1}}
	lag := Port{Name: "LAG1", Status: "down", Details: &Details{Kind: "lag", IfIndex: 49, LAGID: 1}}
	vlan := Port{Name: "VLAN1", Status: "unknown", Details: &Details{Kind: "vlan", VLANID: 1}}
	if !Valid([]Port{physical, lag, vlan}, 3) || Valid([]Port{lag, vlan}, 3) || Valid([]Port{physical, vlan}, 2) {
		t.Fatal("expected an independent identity for each interface kind and at least one physical port")
	}
	if raw, err := json.Marshal(vlan); err != nil || string(raw) != `{"name":"VLAN1","status":"unknown","details":{"kind":"vlan","vlan_id":1}}` {
		t.Fatal("routed VLAN must omit if_index and unobserved fields", string(raw), err)
	}
	for _, bad := range []Port{
		{Name: "GI1", Status: "up", Details: &Details{Kind: "physical", IfIndex: 2}},
		{Name: "gi2", Status: "up", Details: &Details{Kind: "physical", IfIndex: 2, LAGID: 2}},
		{Name: "gi2", Status: "up", Details: &Details{Kind: "physical", IfIndex: 2, LAG: "VLAN1"}},
		{Name: "LAG2", Status: "up", Details: &Details{Kind: "lag", IfIndex: 50, LAGID: 1}},
		{Name: "LAG2", Status: "up", Details: &Details{Kind: "lag", IfIndex: 49, LAGID: 2}},
		{Name: "LAG2", Status: "up", Details: &Details{Kind: "lag", LAGID: 2}},
		{Name: "LAG2", Status: "up", Details: &Details{Kind: "lag", IfIndex: 50, LAGID: 2, VLANID: 2}},
		{Name: "vlan2", Status: "up", Details: &Details{Kind: "vlan", VLANID: 2}},
		{Name: "VLAN2", Status: "up", Details: &Details{Kind: "vlan", VLANID: 3}},
		{Name: "VLAN2", Status: "up", Details: &Details{Kind: "vlan", VLANID: 2, LAGID: 2}},
		{Name: "VLAN2", Status: "up", Details: &Details{Kind: "vlan", VLANID: 2, Admin: "unknown"}},
		{Name: "VLAN2", Status: "up", Details: &Details{Kind: "vlan", VLANID: 2, PVID: 2}},
		{Name: "VLAN2", Status: "up", Details: &Details{Kind: "vlan", VLANID: 2, Mode: "access"}},
		{Name: "VLAN2", Status: "up", Details: &Details{Kind: "vlan", VLANID: 2, PoE: &PoE{Admin: "enabled"}}},
		{Name: "VLAN2", Status: "up", Details: &Details{Kind: "vlan", VLANID: 2, Counters: &Counters{RxBytes: new(uint64(0))}}},
		{Name: "VLAN0", Status: "up", Details: &Details{Kind: "vlan"}},
		{Name: "VLAN4095", Status: "up", Details: &Details{Kind: "vlan", VLANID: 4095}},
	} {
		if Valid([]Port{physical, lag, vlan, bad}, 3) {
			t.Errorf("accepted invalid %s details %+v", bad.Name, bad.Details)
		}
	}
	// v2 did not require physical ports or LAG IDs and allowed LAG PoE.
	legacy := []Port{{Name: "LAG1", Status: "up", Details: &Details{Kind: "lag", IfIndex: 49, PoE: &PoE{State: "off"}}}}
	if !Valid(legacy, 2) || Valid(legacy, 3) {
		t.Fatal("v2 LAG behavior changed")
	}
}

func TestV3PoE(t *testing.T) {
	poe := &PoE{}
	ports := []Port{{Name: "gi1", Status: "unknown", Details: &Details{Kind: "physical", IfIndex: 1, PoE: poe}}}
	for _, owner := range []string{"none", "cdp", "lldp", "cdp_expired", "lldp_expired"} {
		poe.NegotiationOwner = owner
		if !Valid(ports, 3) || Valid(ports, 2) {
			t.Fatal("unexpected negotiation owner support", owner)
		}
	}
	poe.NegotiationOwner = ""
	for _, mw := range []uint32{0, 1_000_000} {
		poe.AllocatedMW = &mw
		if !Valid(ports, 3) || Valid(ports, 2) {
			t.Fatal("unexpected allocation support", mw)
		}
	}
}

func TestDetailsBounds(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*Details)
	}{
		{"zero index", func(d *Details) { d.IfIndex = 0 }},
		{"duplicate index", func(d *Details) { d.IfIndex = 1 }},
		{"kind", func(d *Details) { d.Kind = "vlan" }},
		{"nested lag", func(d *Details) { d.Kind = "lag" }},
		{"missing lag", func(d *Details) { d.LAG = "LAG2" }},
		{"non-lag member target", func(d *Details) { d.LAG = "gi1" }},
		{"admin", func(d *Details) { d.Admin = "unknown" }},
		{"zero speed", func(d *Details) { d.SpeedMbps = new(uint32(0)) }},
		{"configured speed", func(d *Details) { d.ConfiguredSpeedMbps = new(uint32(1_000_001)) }},
		{"operational duplex", func(d *Details) { d.Duplex = "auto" }},
		{"configured duplex", func(d *Details) { d.ConfiguredDuplex = "unknown" }},
		{"mode", func(d *Details) { d.Mode = "uplink" }},
		{"pvid", func(d *Details) { d.PVID = 4095 }},
		{"empty tagged", func(d *Details) { d.Tagged = []uint16{} }},
		{"zero untagged", func(d *Details) { d.Untagged = []uint16{0} }},
		{"reserved vlan", func(d *Details) { d.Tagged = []uint16{4095} }},
		{"duplicate vlan", func(d *Details) { d.Tagged = []uint16{2, 2} }},
		{"unsorted vlan", func(d *Details) { d.Tagged = []uint16{7, 2} }},
		{"overlapping vlan", func(d *Details) { d.Tagged = []uint16{1} }},
		{"empty poe", func(d *Details) { d.PoE = &PoE{} }},
		{"poe admin", func(d *Details) { d.PoE.Admin = "up" }},
		{"poe state", func(d *Details) { d.PoE.State = "on" }},
		{"poe class", func(d *Details) { d.PoE.Class = new(uint8(9)) }},
		{"poe priority", func(d *Details) { d.PoE.Priority = "normal" }},
		{"poe draw", func(d *Details) { d.PoE.PowerMW = new(uint32(1_000_001)) }},
		{"poe limit", func(d *Details) { d.PoE.LimitMW = new(uint32(1_000_001)) }},
		{"empty counters", func(d *Details) { d.Counters = &Counters{} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &Details{
				IfIndex: ^uint32(0), Kind: "physical", LAG: "LAG1", Mode: "customer", Admin: "down",
				SpeedMbps: new(uint32(1)), ConfiguredSpeedMbps: new(uint32(1_000_000)), ConfiguredDuplex: "auto",
				PVID: 4094, Tagged: []uint16{2, 4094}, Untagged: []uint16{1},
				PoE:      &PoE{Class: new(uint8(8)), PowerMW: new(uint32(0)), LimitMW: new(uint32(1_000_000))},
				Counters: &Counters{RxErrors: new(uint64(0))},
			}
			ports := []Port{
				{Name: "gi1", Status: "down", Details: d},
				{Name: "LAG1", Status: "unknown", Details: &Details{Kind: "lag", IfIndex: 1}},
			}
			if !Valid(ports, 2) {
				t.Fatal("rejected valid boundary values")
			}
			tc.edit(d)
			if Valid(ports, 2) {
				t.Fatal("accepted invalid port details")
			}
		})
	}
}
