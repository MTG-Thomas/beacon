package web

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/MTG-Thomas/beacon/manager/internal/fleet"
)

type fleetDetail struct {
	*fleet.Device
	Physical, Aggregates, Routed portGroup
	Legacy                       []fleet.Port
}

type portGroup struct {
	Title             string
	Rows              []portRow
	Up, Down, Unknown int
}

type portRow struct {
	fleet.Port
	AutoNegotiation, Tagged, Untagged string
	Members                           string
}

type faceplate struct {
	Paired            bool
	Measured, Powered int
	Draw              string
}

// A model assignment alone cannot establish jack positions. Use the paired
// layout only for a verified C1200-48P-4G with all 52 labels in order.
func (view *fleetDetail) Faceplate() faceplate {
	rows := view.Physical.Rows
	m := faceplate{Paired: view.Verified && view.Model == "C1200-48P-4G" && len(rows) == 52}
	var total uint64
	for i, row := range rows {
		if m.Paired && !strings.EqualFold(row.Name, "gi"+strconv.Itoa(i+1)) {
			m.Paired = false
		}
		if poe := row.Details.PoE; poe != nil && poe.PowerMW != nil {
			m.Measured++
			total += uint64(*poe.PowerMW)
			if *poe.PowerMW > 0 {
				m.Powered++
			}
		}
	}
	if m.Measured != 0 {
		m.Draw = watts(total)
	}
	return m
}

func watts(mw uint64) string {
	return strconv.FormatFloat(float64(mw)/1000, 'f', -1, 64) + " W"
}

func (p portRow) Draw() string {
	if poe := p.Details.PoE; poe != nil && poe.PowerMW != nil {
		return watts(uint64(*poe.PowerMW))
	}
	return "Unknown"
}

func (p portRow) DrawingPower() bool {
	poe := p.Details.PoE
	return poe != nil && poe.PowerMW != nil && *poe.PowerMW > 0
}

func (p portRow) Speed() string {
	speed := p.Details.SpeedMbps
	if speed == nil {
		return "Unknown"
	}
	if *speed >= 1000 {
		return strconv.FormatFloat(float64(*speed)/1000, 'f', -1, 64) + " Gbps"
	}
	return strconv.Itoa(int(*speed)) + " Mbps"
}

func deviceDetail(d *fleet.Device) *fleetDetail {
	view := &fleetDetail{Device: d}
	view.Physical.Title = "Physical ports"
	view.Aggregates.Title = "Link aggregation groups (LAGs)"
	view.Routed.Title = "Routed VLAN interfaces"
	for _, p := range d.Ports {
		// A v1 name alone never establishes a port kind or operational link.
		if p.Details == nil {
			view.Legacy = append(view.Legacy, p)
			continue
		}
		switch p.Details.Kind {
		case "physical":
			view.Physical.add(p)
		case "lag":
			view.Aggregates.add(p)
		case "vlan":
			view.Routed.add(p)
		}
	}
	for _, g := range []*portGroup{&view.Physical, &view.Aggregates} {
		slices.SortFunc(g.Rows, func(a, b portRow) int {
			return cmp.Compare(a.Details.IfIndex, b.Details.IfIndex)
		})
	}
	slices.SortFunc(view.Routed.Rows, func(a, b portRow) int {
		return cmp.Compare(a.Details.VLANID, b.Details.VLANID)
	})
	// Membership comes from the physical ports, independent of group link state.
	members := make(map[string][]string)
	for _, p := range view.Physical.Rows {
		if lag := p.Details.LAG; lag != "" {
			members[lag] = append(members[lag], p.Name)
		}
	}
	for i := range view.Aggregates.Rows {
		group := &view.Aggregates.Rows[i]
		group.Members = strings.Join(members[group.Name], ", ")
	}
	return view
}

func (view *fleetDetail) ExplainCBDDefaults() bool {
	if view.Protocol != "c1200-xml" && view.Protocol != "cbs-xml" {
		return false
	}
	return view.Aggregates.Unknown != 0 || slices.ContainsFunc(view.Ports, func(p fleet.Port) bool {
		if p.Details == nil || p.Details.Kind == "vlan" {
			return false
		}
		c := p.Details.Counters
		return c == nil || c.RxErrors == nil || c.TxErrors == nil || c.RxDiscards == nil || c.TxDiscards == nil
	})
}

func (g *portGroup) add(p fleet.Port) {
	switch p.Status {
	case "up":
		g.Up++
	case "down":
		g.Down++
	default:
		g.Unknown++
	}
	auto := "Unknown"
	if enabled := p.Details.AutoNegotiate; enabled != nil {
		auto = "Disabled"
		if *enabled {
			auto = "Enabled"
		}
	}
	g.Rows = append(g.Rows, portRow{
		Port: p, AutoNegotiation: auto,
		Tagged: vlanRanges(p.Details.Tagged), Untagged: vlanRanges(p.Details.Untagged),
	})
}

// VLAN membership arrives sorted and unique. A trunk can carry all 4094 VLANs.
func vlanRanges(ids []uint16) string {
	if len(ids) == 0 {
		return "Unknown"
	}
	var out strings.Builder
	for i := 0; i < len(ids); i++ {
		if i != 0 {
			out.WriteString(", ")
		}
		start := ids[i]
		out.WriteString(strconv.Itoa(int(start)))
		for i+1 < len(ids) && ids[i+1] == ids[i]+1 {
			i++
		}
		if ids[i] != start {
			out.WriteString("–")
			out.WriteString(strconv.Itoa(int(ids[i])))
		}
	}
	return out.String()
}
