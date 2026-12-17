package callhome

import (
	"net"
	"sort"
	"strings"
	"time"
)

// ProbeServiceSnapshot is one advertised collector/relay service of an
// active Probe, copied from the session registry at snapshot time.
type ProbeServiceSnapshot struct {
	Type       string
	APIVersion string
	Address    string
	Port       int
	Protocol   string
}

// ProbeSnapshot is the read-only view of one live callhome Connection
// span for the admin probes surface. It carries no tokens, keys, or
// payload bytes: the remote address is the peer IP only (port redacted).
type ProbeSnapshot struct {
	// MAC is the stable Probe identity from agent-hello.
	MAC string
	// NodeID is the inventory Probe Node id (today identical to MAC:
	// probeNodeKey). Kept separate so the surface never conflates them.
	NodeID string
	// NetworkID is the Beacon Network the Probe enrolled into
	// (UDI sn). Empty when unreported.
	NetworkID string
	// ConnectedAt is when the current continuously-connected span began
	// (first hello). Falls back to the registry last-seen when the span
	// timestamp is unavailable.
	ConnectedAt time.Time
	// RemoteIP is the TCP peer IP only; the port is redacted.
	RemoteIP string
	// Services are the probe-advertised services, if any were notified.
	Services []ProbeServiceSnapshot
}

// remoteIPOnly reduces a socket address to its IP host part. Hostnames
// and ports never survive: "198.51.100.9:51234" becomes "198.51.100.9"
// and "[2001:db8::1]:830" becomes "2001:db8::1". Unparseable inputs
// yield whatever net.ParseIP accepted, else the empty string — the
// admin surface must never leak a port or hostname through this field.
func remoteIPOnly(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	return remoteIPString(addr.String())
}

// remoteIPString is the string form of remoteIPOnly (also used for
// addresses already rendered as strings).
func remoteIPString(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		if ip := net.ParseIP(host); ip != nil {
			return ip.String()
		}
		return ""
	}
	// No port (or unbracketed IPv6): accept only a bare IP literal.
	if ip := net.ParseIP(strings.Trim(s, "[]")); ip != nil {
		return ip.String()
	}
	return ""
}

// ActiveProbes snapshots every Probe MAC with at least one live
// hello-counted Connection, sorted by MAC. One entry is reported per
// MAC (the latest registered Connection supplies the remote IP), with
// services and network identity enriched from the session registry.
// It performs no I/O beyond the registry's in-memory lock and is safe
// for concurrent use with connection churn.
func (s *Server) ActiveProbes() []ProbeSnapshot {
	type span struct {
		mac         string
		remoteIP    string
		connectedAt time.Time
	}
	s.mu.Lock()
	spans := make([]span, 0, len(s.conns))
	for mac, n := range s.conns {
		if n <= 0 {
			continue
		}
		sp := span{mac: mac, connectedAt: s.connectedAt[mac]}
		if c, ok := s.liveByMAC[mac]; ok && c != nil {
			sp.remoteIP = c.RemoteIP()
		}
		spans = append(spans, sp)
	}
	s.mu.Unlock()

	sort.Slice(spans, func(i, j int) bool { return spans[i].mac < spans[j].mac })
	out := make([]ProbeSnapshot, 0, len(spans))
	for _, sp := range spans {
		snap := ProbeSnapshot{
			MAC:         sp.mac,
			NodeID:      probeNodeKey(sp.mac).NodeID,
			ConnectedAt: sp.connectedAt,
			RemoteIP:    sp.remoteIP,
			Services:    []ProbeServiceSnapshot{},
		}
		if s.registry != nil {
			if p, ok := s.registry.GetProbe(sp.mac); ok {
				if snap.ConnectedAt.IsZero() {
					snap.ConnectedAt = p.LastSeen
				}
				snap.NetworkID = p.UDI.SN
				if snap.NetworkID == "" {
					snap.NetworkID = p.UDI.DeviceSN
				}
				for _, svc := range p.Services {
					snap.Services = append(snap.Services, ProbeServiceSnapshot{
						Type:       svc.Type,
						APIVersion: svc.Transport.APIVersion,
						Address:    svc.Transport.Address,
						Port:       svc.Transport.Port,
						Protocol:   svc.Transport.Protocol,
					})
				}
			}
		}
		out = append(out, snap)
	}
	return out
}
