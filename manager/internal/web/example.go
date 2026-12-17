package web

import (
	"context"
	"strconv"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/direct"
	"github.com/MTG-Thomas/beacon/manager/internal/fleet"
	"github.com/MTG-Thomas/beacon/manager/internal/portstate"
)

// exampleFleet is a UI-only walkthrough for unconfigured managers. Records are
// synthetic, use documentation addresses and never enter the store or collector.
type exampleFleet struct{}

func (exampleFleet) Fleet(_ context.Context, org string, key fleet.Key) ([]fleet.Device, error) {
	const version = "4.1.4.78"
	snapshot := time.Date(2026, time.December, 16, 14, 32, 0, 0, time.UTC)
	var devices []fleet.Device
	for i, item := range []struct {
		customer, site, label, target, ip, firmware, status, drift string
		age                                                        time.Duration
	}{
		{"Northline Dental", "clinic", "Main clinic", "CLINIC-SW01", "192.0.2.14", "4.1.3.36", "fresh", "drift", 2 * time.Minute},
		{"Juniper Press", "press", "Production", "PRESS-SW02", "198.51.100.28", version, "stale", "unknown", 134 * time.Minute},
		{"Juniper Press", "office", "Front office", "OFFICE-SW01", "198.51.100.12", version, "fresh", "match", 4 * time.Minute},
		{"Northline Dental", "lab", "Dental lab", "LAB-SW01", "192.0.2.68", "", "pending", "unknown", 0},
	} {
		if org != "" && org != item.customer || key != (fleet.Key{}) && (key.Site != item.site || key.Target != item.target) {
			continue
		}
		d := fleet.Device{
			Org: item.customer, Site: item.site, SiteName: item.label, TargetID: item.target,
			Model: "C1200-48P-4G", Serial: "DEMO00" + strconv.Itoa(204+i), IP: item.ip,
			Protocol: "c1200-xml", Template: "Branch access", ExpectedFirmware: version,
			ExpectedName: item.target, Status: item.status, Drift: item.drift,
		}
		if item.age > 0 {
			d.ObservedAt = snapshot.Add(-item.age)
			d.Verified, d.Name, d.Firmware = true, item.target, item.firmware
			d.Capability = direct.Assess(d.Model, d.Firmware)
			if key != (fleet.Key{}) {
				d.Ports = examplePorts(i)
			}
		}
		devices = append(devices, d)
	}
	return devices, nil
}

func examplePorts(switchIndex int) []fleet.Port {
	ports := make([]fleet.Port, 0, 52)
	for n := 1; n <= 52; n++ {
		d := &portstate.Details{Kind: "physical", IfIndex: uint32(n), Admin: "up", Mode: "access", PVID: 10, Untagged: []uint16{10}}
		p := fleet.Port{Name: "gi" + strconv.Itoa(n), Status: "up", Details: d}
		switch {
		case n == 29 || n == 45:
			p.Status = "unknown"
		case (n+switchIndex)%4 == 0 || n == 51:
			p.Status = "down"
		default:
			d.SpeedMbps, d.Duplex = new(uint32(1000)), "full"
		}
		if n > 48 {
			d.Mode, d.Tagged = "trunk", []uint16{20, 30}
		} else if p.Status == "up" {
			d.PoE = &portstate.PoE{Admin: "enabled", PowerMW: new(uint32)}
			if n%3 == 1 || n == 17 {
				d.PoE.PowerMW = new(uint32(5000 + n*200))
				d.PoE.NegotiationOwner = "lldp"
			}
		}
		ports = append(ports, p)
	}
	return ports
}
