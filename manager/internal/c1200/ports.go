package c1200

import (
	"context"
	"errors"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/portstate"
)

// These are the C1K Tesla probe's monitoring sections and the CBSx50
// configuration view. Do not substitute IPv4 interface or admin state.
const (
	wcdPortsQuery = "{Standard802_3List}{StatisticsList}{Ports}{Units}{PoEPSEInterfaceList}{FullInterfaceList}"
	wcdVLANQuery  = "{VLANInterfaceISList}"
)

type PortResult struct {
	Schema     int
	System     SystemInfo
	ObservedAt time.Time
	Ports      []portstate.Port
}

// ReadPorts collects a single, pinned snapshot in one login. Even when the
// device returns complete tables, logout failure invalidates the whole read.
func (c *Client) ReadPorts(ctx context.Context, user, password string) (PortResult, error) {
	if err := c.rejectSG("ReadPorts"); err != nil {
		return PortResult{}, err
	}
	return c.readPorts(ctx, user, password, 2)
}

// ReadInterfaceDetails adds the routed VLAN table in the same authenticated session.
// Keep the v2 query sequence and output unchanged for retained assignments.
func (c *Client) ReadInterfaceDetails(ctx context.Context, user, password string) (PortResult, error) {
	if err := c.rejectSG("ReadInterfaceDetails"); err != nil {
		return PortResult{}, err
	}
	return c.readPorts(ctx, user, password, 3)
}

func (c *Client) readPorts(ctx context.Context, user, password string, version int) (PortResult, error) {
	queries := []sectionQuery{
		{query: wcdSystemQuery, maxBytes: MaxDocumentBytes},
		{query: wcdPortsQuery, maxBytes: MaxAbsoluteDocumentBytes},
		{query: wcdVLANQuery, maxBytes: MaxAbsoluteDocumentBytes},
	}
	if version == 3 {
		queries = append(queries, sectionQuery{query: wcdQuery, maxBytes: MaxDocumentBytes})
	}
	sec, err := c.fetchSections(ctx, user, password, queries)
	if err != nil {
		return PortResult{}, err
	}
	if !sec.usable || !sec.loggedOut || sec.observedPin == "" || !strings.EqualFold(sec.observedPin, strings.TrimSpace(c.cfg.PinSHA256)) {
		return PortResult{}, errors.New("c1200: port read requires a verified pin and logout")
	}
	info, err := systemInfoFromEnvelope(sec.envs[0])
	if err != nil {
		return PortResult{}, err
	}
	ports, err := portTable(sec.envs[1], sec.envs[2].Device.VLANs, version)
	if err != nil {
		return PortResult{}, err
	}
	if version == 3 {
		ports, err = appendRoutedVLANs(ports, sec.envs[3].Device.IPv4List)
		if err != nil {
			return PortResult{}, err
		}
	}
	return PortResult{Schema: version, System: info, ObservedAt: c.now(), Ports: ports}, nil
}

type ethernetEntry struct {
	Name             string `xml:"interfaceName"`
	ID               uint32 `xml:"interfaceID"`
	LAG              uint32 `xml:"LAGID"`
	Link             uint32 `xml:"linkState"`
	Admin            uint32 `xml:"adminState"`
	Speed            uint32 `xml:"speedOper"`
	Duplex           uint32 `xml:"duplexOperMode"`
	Auto             uint32 `xml:"autoNegotiationAdminEnabled"`
	ConfiguredSpeed  uint32 `xml:"speedAdmin"`
	ConfiguredDuplex uint32 `xml:"duplexAdminMode"`
}

type statisticsEntry struct {
	Name    string          `xml:"interfaceName"`
	RxBytes reading[uint64] `xml:"receivePacketByteCount"`
	TxBytes reading[uint64] `xml:"transmitPacketByteCount"`
	RxU     reading[uint64] `xml:"receiveUnicastPacketCount"`
	RxM     reading[uint64] `xml:"receiveMulticastPacketCount"`
	RxB     reading[uint64] `xml:"receiveBroadcastPacketCount"`
	TxU     reading[uint64] `xml:"transmitUnicastPacketCount"`
	TxM     reading[uint64] `xml:"transmitMulticastPacketCount"`
	TxB     reading[uint64] `xml:"transmitBroadcastPacketCount"`
}

type powerEntry struct {
	Name     string          `xml:"interfaceName"`
	Admin    uint32          `xml:"adminEnable"`
	Power    reading[uint32] `xml:"outputPower"`
	Limit    reading[uint32] `xml:"powerLimit"`
	Priority uint32          `xml:"powerPriority"`
	// Defer decoding these fields until the provider requests schema 3.
	Allocation     []string `xml:"negotiationAllocatedPower"`
	Owner          []string `xml:"negotiationProtocolOwner"`
	Classification []string `xml:"powerClassification"`
}

type vlanEntry struct {
	Name     string `xml:"interfaceName"`
	Mode     uint32 `xml:"switchportModeAdmin"`
	General  uint16 `xml:"generalPVID"`
	Access   uint16 `xml:"accessPVID"`
	Native   uint16 `xml:"trunkNativeVID"`
	Customer uint16 `xml:"customerVID"`
	Active   string `xml:"trunkActiveMemberVLANs"`
}

// Empty XML elements must not manufacture measured zeros.
type reading[T uint32 | uint64] struct{ value *T }

func (r *reading[T]) UnmarshalText(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "" {
		return nil
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil || uint64(T(n)) != n || r.value != nil {
		return errPortTable
	}
	v := T(n)
	r.value = &v
	return nil
}

var errPortTable = errors.New("c1200: incomplete or inconsistent port evidence")

func portTable(env responseEnvelope, vlans []vlanEntry, version int) ([]portstate.Port, error) {
	full, err := fullInterfacesFromEnvelope(env)
	if err != nil || len(full) == 0 || len(full) > 256 || len(env.Device.Ethernet) != len(full) || len(vlans) == 0 {
		return nil, errPortTable
	}
	ports := make([]portstate.Port, len(full))
	byName := make(map[string]*portstate.Port, len(full))
	for i, f := range full {
		if f.IfIndex <= 0 || uint64(f.IfIndex) > math.MaxUint32 || byName[f.Name] != nil {
			return nil, errPortTable
		}
		kind := "physical"
		if strings.HasPrefix(strings.ToUpper(f.Name), "LAG") {
			kind = "lag"
		}
		ports[i] = portstate.Port{Name: f.Name, Status: "unknown", Details: &portstate.Details{IfIndex: uint32(f.IfIndex), Kind: kind}}
		byName[f.Name] = &ports[i]
	}
	// LAG IDs are local to the aggregation table, not ifIndex values.
	groups := map[uint32]string{}
	seen := map[string]bool{}
	for _, e := range env.Device.Ethernet {
		name := strings.TrimSpace(e.Name)
		p := byName[name]
		if p == nil || seen[name] {
			return nil, errPortTable
		}
		seen[name] = true
		if p.Details.Kind == "lag" && e.ID != 0 {
			if groups[e.ID] != "" {
				return nil, errPortTable
			}
			groups[e.ID] = name
			if version == 3 {
				p.Details.LAGID = e.ID
			}
		}
		e.apply(p)
	}
	configs := map[string]vlanEntry{}
	for _, v := range vlans {
		name := strings.TrimSpace(v.Name)
		if _, dup := configs[name]; dup || byName[name] == nil {
			return nil, errPortTable
		}
		configs[name] = v
	}
	for _, e := range env.Device.Ethernet {
		name := strings.TrimSpace(e.Name)
		d := byName[name].Details
		if d.Kind == "physical" && e.LAG != 0 {
			d.LAG = groups[e.LAG]
			if d.LAG == "" {
				return nil, errPortTable
			}
			name = d.LAG
		}
		if err := configs[name].apply(d); err != nil {
			return nil, err
		}
	}
	clear(seen)
	for _, s := range env.Device.Statistics {
		name := strings.TrimSpace(s.Name)
		p := byName[name]
		if p == nil || seen[name] {
			return nil, errPortTable
		}
		seen[name] = true
		if err := s.apply(p.Details); err != nil {
			return nil, err
		}
	}
	clear(seen)
	for _, e := range env.Device.Power {
		name := strings.TrimSpace(e.Name)
		p := byName[name]
		if p == nil || seen[name] || p.Details.Kind != "physical" {
			return nil, errPortTable
		}
		seen[name] = true
		if err := e.apply(p.Details, version); err != nil {
			return nil, err
		}
	}
	if !portstate.Valid(ports, version) {
		return nil, errPortTable
	}
	return ports, nil
}

func (e ethernetEntry) apply(p *portstate.Port) {
	d := p.Details
	d.Admin = map[uint32]string{1: "up", 2: "down"}[e.Admin]
	switch e.Link {
	case 1:
		p.Status = "up"
		if e.Speed != 0 {
			d.SpeedMbps = &e.Speed
		}
		d.Duplex = map[uint32]string{1: "half", 2: "full"}[e.Duplex]
	case 2:
		p.Status = "down"
	}
	auto := e.Auto == 1
	switch e.Auto {
	case 1:
		d.AutoNegotiate = &auto
		d.ConfiguredDuplex = "auto"
	case 2:
		d.AutoNegotiate = &auto
		if e.ConfiguredSpeed != 0 {
			d.ConfiguredSpeedMbps = &e.ConfiguredSpeed
		}
		d.ConfiguredDuplex = map[uint32]string{2: "half", 3: "full"}[e.ConfiguredDuplex]
	}
}

// appendRoutedVLANs identifies SVIs by VID. No switch ifIndex is available
// here. Never forward addresses, masks, DHCP information or non-VLAN rows.
func appendRoutedVLANs(ports []portstate.Port, list ipv4InterfaceList) ([]portstate.Port, error) {
	if list.XMLName.Local != "IPv4InterfaceList" || list.Unexpected != nil {
		return nil, errPortTable
	}
	seen := make(map[uint16]portstate.Port)
	for _, row := range list.entries() {
		name := strings.ToUpper(row.ifName())
		kind := strings.TrimSpace(row.InterfaceType)
		if name == "" {
			return nil, errPortTable
		}
		if !isSVIInterface(name, kind) {
			continue
		}
		suffix, ok := strings.CutPrefix(name, "VLAN")
		digits := strings.TrimSpace(suffix)
		vid, err := strconv.ParseUint(digits, 10, 16)
		if !ok || kind != "" && kind != "3" || err != nil || vid < 1 || vid > 4094 || strconv.FormatUint(vid, 10) != digits {
			return nil, errPortTable
		}
		// A management address can have a different administrative state.
		// Prefer explicit operational evidence over the Tesla status fallback.
		status := interfaceState(firstNonEmpty(row.OperStatus, row.StatusLow, row.Status, row.State))
		if status == "" {
			status = "unknown"
		}
		admin := interfaceState(firstNonEmpty(row.AdminStatusLow, row.AdminStatus))
		p := portstate.Port{Name: "VLAN" + digits, Status: status, Details: &portstate.Details{
			Kind: "vlan", VLANID: uint16(vid), Admin: admin,
		}}
		// Multiple addresses can refer to one SVI. Contradictory rows
		// invalidate the poll instead of choosing an arbitrary winner.
		if prior, found := seen[uint16(vid)]; found {
			if prior.Status != status || prior.Details.Admin != admin {
				return nil, errPortTable
			}
			continue
		}
		seen[uint16(vid)] = p
		ports = append(ports, p)
	}
	if !portstate.Valid(ports, 3) {
		return nil, errPortTable
	}
	return ports, nil
}

func interfaceState(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "1", "up":
		return "up"
	case "2", "down":
		return "down"
	default:
		return ""
	}
}

func optionalNumber(values []string) (*uint32, error) {
	var n reading[uint32]
	if len(values) > 1 || len(values) == 1 && n.UnmarshalText([]byte(values[0])) != nil {
		return nil, errPortTable
	}
	return n.value, nil
}

func (e powerEntry) apply(d *portstate.Details, version int) error {
	poe := portstate.PoE{
		Admin:   map[uint32]string{1: "enabled", 2: "disabled"}[e.Admin],
		PowerMW: e.Power.value, LimitMW: e.Limit.value,
		Priority: map[uint32]string{1: "critical", 2: "high", 3: "low"}[e.Priority],
	}
	if version == 3 {
		allocation, err := optionalNumber(e.Allocation)
		if err != nil {
			return err
		}
		poe.AllocatedMW = allocation
		owner, err := optionalNumber(e.Owner)
		if err != nil {
			return err
		}
		if owner != nil {
			poe.NegotiationOwner = map[uint32]string{0: "none", 1: "cdp", 2: "lldp", 3: "cdp_expired", 4: "lldp_expired"}[*owner]
		}
		class, err := optionalNumber(e.Classification)
		if err != nil {
			return err
		}
		// The Tesla driver reports classes using a one-based encoding.
		// An absent field conveys no class, even when draw is zero.
		if class != nil && *class <= 9 {
			poe.Class = new(uint8(max(*class, 1) - 1))
		}
	}
	if poe != (portstate.PoE{}) {
		d.PoE = &poe
	}
	return nil
}

func packetTotal(a, b, c reading[uint64]) (*uint64, error) {
	if a.value == nil || b.value == nil || c.value == nil {
		return nil, nil
	}
	sum := *a.value + *b.value
	if sum < *a.value || math.MaxUint64-sum < *c.value {
		return nil, errPortTable
	}
	sum += *c.value
	return &sum, nil
}

func (s statisticsEntry) apply(d *portstate.Details) error {
	rx, err := packetTotal(s.RxU, s.RxM, s.RxB)
	if err != nil {
		return err
	}
	tx, err := packetTotal(s.TxU, s.TxM, s.TxB)
	if err != nil {
		return err
	}
	counters := portstate.Counters{RxBytes: s.RxBytes.value, TxBytes: s.TxBytes.value, RxPackets: rx, TxPackets: tx}
	if counters != (portstate.Counters{}) {
		d.Counters = &counters
	}
	return nil
}

func (v vlanEntry) apply(d *portstate.Details) error {
	switch v.Mode {
	case 10:
		d.Mode, d.PVID = "general", v.General
	case 11:
		d.Mode, d.PVID = "access", v.Access
	case 12:
		d.Mode, d.PVID = "trunk", v.Native
	case 15:
		d.Mode, d.PVID = "customer", v.Customer
	default:
		return nil
	}
	if d.PVID == 0 {
		return nil
	}
	if v.Mode == 11 || v.Mode == 12 {
		d.Untagged = []uint16{d.PVID}
	}
	// Active members are a different set from the configured allow-list
	// (often 1-4094). General mode's PVID alone says nothing about tagging.
	if v.Mode != 12 || strings.TrimSpace(v.Active) == "" {
		return nil
	}
	var seen [4095]bool
	for _, part := range strings.Split(v.Active, ",") {
		first, last, ranged := strings.Cut(strings.TrimSpace(part), "-")
		if !ranged {
			last = first
		}
		lo, err1 := strconv.Atoi(first)
		hi, err2 := strconv.Atoi(last)
		if err1 != nil || err2 != nil || lo < 1 || hi > 4094 || hi < lo {
			return errPortTable
		}
		for id := lo; id <= hi; id++ {
			if seen[id] {
				return errPortTable
			}
			seen[id] = true
			if uint16(id) != d.PVID {
				d.Tagged = append(d.Tagged, uint16(id))
			}
		}
	}
	slices.Sort(d.Tagged)
	return nil
}
