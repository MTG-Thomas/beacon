// Package portstate describes the evidence carried by one switch observation.
package portstate

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Port preserves the v1 name and status. In v2 and v3 Status is operational
// evidence only, independent of administrative intent or PoE delivery.
type Port struct {
	Name    string   `json:"name"`
	Status  string   `json:"status"`
	Details *Details `json:"details,omitempty"`
}

// Details is required on every v2 and v3 interface. Omitted properties mean unobserved.
// A pointer preserves a reported zero, e.g. a 0 W draw or a reset counter.
type Details struct {
	IfIndex             uint32    `json:"if_index,omitempty"`
	Kind                string    `json:"kind"`
	LAGID               uint32    `json:"lag_id,omitempty"`
	VLANID              uint16    `json:"vlan_id,omitempty"`
	Admin               string    `json:"admin,omitempty"`
	SpeedMbps           *uint32   `json:"speed_mbps,omitempty"`
	Duplex              string    `json:"duplex,omitempty"`
	AutoNegotiate       *bool     `json:"auto_negotiate,omitempty"`
	ConfiguredSpeedMbps *uint32   `json:"configured_speed_mbps,omitempty"`
	ConfiguredDuplex    string    `json:"configured_duplex,omitempty"`
	LAG                 string    `json:"lag,omitempty"`
	Mode                string    `json:"mode,omitempty"`
	PVID                uint16    `json:"pvid,omitempty"`
	Tagged              []uint16  `json:"tagged,omitempty"`
	Untagged            []uint16  `json:"untagged,omitempty"`
	PoE                 *PoE      `json:"poe,omitempty"`
	Counters            *Counters `json:"counters,omitempty"`
}

type PoE struct {
	Admin            string  `json:"admin,omitempty"`
	State            string  `json:"state,omitempty"`
	PowerMW          *uint32 `json:"power_mw,omitempty"`
	AllocatedMW      *uint32 `json:"allocated_mw,omitempty"`
	NegotiationOwner string  `json:"negotiation_owner,omitempty"`
	LimitMW          *uint32 `json:"limit_mw,omitempty"`
	Class            *uint8  `json:"class,omitempty"`
	Priority         string  `json:"priority,omitempty"`
}

type Counters struct {
	RxBytes    *uint64 `json:"rx_bytes,omitempty"`
	TxBytes    *uint64 `json:"tx_bytes,omitempty"`
	RxPackets  *uint64 `json:"rx_packets,omitempty"`
	TxPackets  *uint64 `json:"tx_packets,omitempty"`
	RxErrors   *uint64 `json:"rx_errors,omitempty"`
	TxErrors   *uint64 `json:"tx_errors,omitempty"`
	RxDiscards *uint64 `json:"rx_discards,omitempty"`
	TxDiscards *uint64 `json:"tx_discards,omitempty"`
}

var portName = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9./:_-]{0,63}$")

// Valid checks the whole table, including references to aggregates that may
// be reported after their member ports.
func Valid(ports []Port, version int) bool {
	if version < 1 || version > 3 || len(ports) == 0 || len(ports) > 256 {
		return false
	}
	names := make(map[string]bool, len(ports))
	indexes := make(map[uint32]bool, len(ports))
	groups := make(map[string]bool)
	lagIDs := make(map[uint32]bool)
	hasPhysical := false
	for _, p := range ports {
		key := strings.ToLower(p.Name)
		if !portName.MatchString(p.Name) || names[key] || !oneOf(p.Status, "up", "down", "unknown") {
			return false
		}
		names[key] = true
		d := p.Details
		if version == 1 {
			if d != nil {
				return false
			}
			continue
		}
		if d == nil || !oneOf(d.Admin, "", "up", "down") {
			return false
		}
		if d.Kind == "vlan" {
			if version != 3 || !d.validVLAN(p.Name) {
				return false
			}
			continue
		}
		if indexes[d.IfIndex] || !d.validLink(version) {
			return false
		}
		indexes[d.IfIndex] = true
		if version == 3 && d.Kind == "lag" {
			// The switch's LAG number and interface index are independent.
			if d.LAGID == 0 || lagIDs[d.LAGID] || d.PoE != nil {
				return false
			}
			lagIDs[d.LAGID] = true
		} else if d.LAGID != 0 {
			return false
		}
		if d.Kind == "lag" {
			groups[p.Name] = true
		} else {
			hasPhysical = true
		}
	}
	if version == 3 && !hasPhysical {
		return false
	}
	for _, p := range ports {
		if d := p.Details; d != nil && d.LAG != "" && !groups[d.LAG] {
			return false
		}
	}
	return true
}

func oneOf(value string, allowed ...string) bool {
	return slices.Contains(allowed, value)
}

func speedOK(mbps *uint32) bool {
	return mbps == nil || *mbps > 0 && *mbps <= 1_000_000
}

// A routed VLAN has its own identity and no Ethernet or membership data.
func (d *Details) validVLAN(name string) bool {
	return d.VLANID > 0 && d.VLANID <= 4094 && name == "VLAN"+strconv.Itoa(int(d.VLANID)) &&
		d.IfIndex == 0 && d.LAGID == 0 && d.LAG == "" &&
		d.SpeedMbps == nil && d.Duplex == "" && d.AutoNegotiate == nil &&
		d.ConfiguredSpeedMbps == nil && d.ConfiguredDuplex == "" &&
		d.Mode == "" && d.PVID == 0 && d.Tagged == nil && d.Untagged == nil &&
		d.PoE == nil && d.Counters == nil
}

func (d *Details) validLink(version int) bool {
	return d.IfIndex != 0 && d.VLANID == 0 && (d.Kind == "physical" || d.Kind == "lag" && d.LAG == "") &&
		speedOK(d.SpeedMbps) &&
		oneOf(d.Duplex, "", "full", "half") && speedOK(d.ConfiguredSpeedMbps) &&
		oneOf(d.ConfiguredDuplex, "", "full", "half", "auto") &&
		oneOf(d.Mode, "", "access", "trunk", "general", "customer") &&
		d.PVID <= 4094 && membershipOK(d.Tagged, d.Untagged) &&
		(d.PoE == nil || d.PoE.valid(version)) &&
		(d.Counters == nil || *d.Counters != (Counters{}))
}

func membershipOK(tagged, untagged []uint16) bool {
	var seen [4095]bool
	for _, ids := range [][]uint16{tagged, untagged} {
		if ids != nil && len(ids) == 0 {
			return false
		}
		var prev uint16
		for _, id := range ids {
			if id <= prev || id > 4094 || seen[id] {
				return false
			}
			seen[id] = true
			prev = id
		}
	}
	return true
}

func (p *PoE) valid(version int) bool {
	return *p != (PoE{}) && oneOf(p.Admin, "", "enabled", "disabled") &&
		oneOf(p.State, "", "delivering", "searching", "disabled", "fault", "denied", "off") &&
		oneOf(p.Priority, "", "low", "high", "critical") &&
		(p.PowerMW == nil || *p.PowerMW <= 1_000_000) &&
		(p.AllocatedMW == nil || version == 3 && *p.AllocatedMW <= 1_000_000) &&
		(p.NegotiationOwner == "" || version == 3 && oneOf(p.NegotiationOwner, "none", "cdp", "lldp", "cdp_expired", "lldp_expired")) &&
		(p.LimitMW == nil || *p.LimitMW <= 1_000_000) &&
		(p.Class == nil || *p.Class <= 8)
}
