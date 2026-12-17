package web

import (
	"strconv"
	"strings"
	"testing"

	"github.com/MTG-Thomas/beacon/manager/internal/fleet"
	"github.com/MTG-Thomas/beacon/manager/internal/portstate"
)

func renderFaceplate(t *testing.T, d *fleet.Device) string {
	t.Helper()
	tpl, err := templates()
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	if err := tpl.ExecuteTemplate(&b, "faceplate", deviceDetail(d)); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(b.String())
}

func TestFaceplateEvidence(t *testing.T) {
	d := &sampleFleet().devices[0]
	if got := renderFaceplate(t, d); got != "" {
		t.Fatal("legacy status alone cannot identify physical links")
	}
	d.Status = "stale"
	d.Ports = []fleet.Port{
		{Name: "gi10", Status: "unknown", Details: &portstate.Details{Kind: "physical", IfIndex: 10,
			PoE: &portstate.PoE{AllocatedMW: new(uint32(7500))}}},
		{Name: "gi2", Status: "up", Details: &portstate.Details{Kind: "physical", IfIndex: 2,
			SpeedMbps: new(uint32(1000)), PoE: &portstate.PoE{PowerMW: new(uint32(8401)), NegotiationOwner: "lldp"}}},
		{Name: "gi9", Status: "down", Details: &portstate.Details{Kind: "physical", IfIndex: 9,
			PoE: &portstate.PoE{PowerMW: new(uint32)}}},
		{Name: "lag2", Status: "up", Details: &portstate.Details{Kind: "lag", LAGID: 2, IfIndex: 1002}},
		{Name: "VLAN7", Status: "up", Details: &portstate.Details{Kind: "vlan", VLANID: 7}},
	}
	body := renderFaceplate(t, d)
	for _, want := range []string{
		"Last known", "1 up", "1 down", "1 unknown", "Link", "PoE", "8.401 W", "0 W", "LLDP",
		"1 Gbps", "1 drawing power", "2 of 3 measured", `id="jack-0" checked`, `for="jack-0"`,
		`href="#physical-detail-2"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing faceplate fact %q", want)
		}
	}
	for _, bad := range []string{"lag2", "VLAN7", "7.5 W", "SFP", "style=", "<script", "onclick"} {
		if strings.Contains(body, bad) {
			t.Errorf("unexpected %q", bad)
		}
	}
	if strings.Count(body, `name="physical-port"`) != 3 || strings.Index(body, "gi2") > strings.Index(body, "gi10") {
		t.Error("expected three physical ports in interface order")
	}
	_, last, _ := strings.Cut(body, `id="jack-2"`)
	if !strings.Contains(last, "PoE draw</dt><dd>Unknown") {
		t.Error("a power allocation is not a measurement")
	}
	d.Ports[1].Details.PoE, d.Ports[2].Details.PoE = nil, nil
	if got := renderFaceplate(t, d); strings.Contains(got, "0 W") || !strings.Contains(got, "No measured draw") {
		t.Error("missing measurements must not imply zero total power")
	}
}

func TestFaceplateModelAndCompleteness(t *testing.T) {
	d := &fleet.Device{Protocol: "c1200-xml", Model: "C1200-48P-4G", Verified: true, Status: "fresh"}
	for i := 52; i > 0; i-- {
		d.Ports = append(d.Ports, fleet.Port{Name: "Gi" + strconv.Itoa(i), Status: "down",
			Details: &portstate.Details{Kind: "physical", IfIndex: uint32(i)}})
	}
	body := renderFaceplate(t, d)
	if strings.Count(body, `name="physical-port"`) != 52 || strings.Count(body, " fp-sfp") != 4 ||
		!strings.Contains(body, "Gi49 · SFP") || !strings.Contains(body, "Gi48 · Copper") {
		t.Error("expected numbered access ports followed by four SFP slots")
	}
	d.Verified = false
	if strings.Contains(renderFaceplate(t, d), "SFP") {
		t.Error("an assigned model alone cannot establish physical layout")
	}
	d.Verified = true
	d.Ports[1].Name = "te51"
	if strings.Contains(renderFaceplate(t, d), "SFP") {
		t.Error("interface labels must agree with the expected layout")
	}
	d.Ports[1].Name = "gi51"
	d.Ports = d.Ports[:51]
	if got := renderFaceplate(t, d); strings.Count(got, `name="physical-port"`) != 51 || strings.Contains(got, "SFP") {
		t.Error("partial evidence needs its reported names without synthetic sockets")
	}
}

func TestFaceplateNavigation(t *testing.T) {
	s := sampleFleet()
	s.devices[0].Ports = []fleet.Port{
		{Name: "Gi1/0/9", Status: "up", Details: &portstate.Details{Kind: "physical", IfIndex: 9}},
		{Name: "Gi1/0/4", Status: "down", Details: &portstate.Details{Kind: "physical", IfIndex: 4}},
		{Name: "lag1", Status: "up", Details: &portstate.Details{Kind: "lag", IfIndex: 1001}},
	}
	code, body, _ := get(t, fleetMux(s), "/fleet/device?org=acme&site=east&target=edge-1", nil)
	if code != 200 {
		t.Fatalf("detail status %d", code)
	}
	for i, name := range []string{"Gi1/0/4", "Gi1/0/9"} {
		id := strconv.Itoa(i)
		for _, ref := range []string{
			`id="jack-` + id + `"`, `for="jack-` + id + `"`, `aria-describedby="jack-facts-` + id + `"`,
			`id="jack-facts-` + id + `"`, `href="#physical-detail-` + id + `">Inspect ` + name,
			`id="physical-detail-` + id + `"`,
		} {
			if strings.Count(body, ref) != 1 {
				t.Errorf("missing or duplicate radio or disclosure reference %s", ref)
			}
		}
	}
}
