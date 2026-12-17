// Package fixtures builds synthetic inventory and control-plane inputs
// for Slice 3. All values are synthetic (TEST-NET addresses, fake MACs and
// keys); no captures, pcaps, chagent.json, secrets, or vendor installers
// are referenced. When contracts/ golden vectors exist they take
// precedence; otherwise these fixtures drive replay-determinism proofs.
package fixtures

import (
	"fmt"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
	"github.com/MTG-Thomas/beacon/manager/internal/session"
)

var fixedTime = time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)

// FixedTime returns the deterministic observation timestamp used by all
// synthetic fixtures.
func FixedTime() time.Time { return fixedTime }

// Nodes returns n deterministic synthetic nodes for instance/org.
// IDs are node-001.. zero-padded, IPs use TEST-NET-2 (RFC 5737), MACs are
// locally administered. Types cycle switch/router/host.
func Nodes(instance, org string, n int) []inventory.Node {
	if instance == "" {
		instance = "lab-sim"
	}
	if org == "" {
		org = "org-sim"
	}
	types := []string{"switch", "router", "host"}
	models := map[string]string{
		"switch": "CBS350-8P-SIM",
		"router": "SIM-RTR-1000",
		"host":   "SIM-HOST",
	}
	out := make([]inventory.Node, 0, n)
	for i := 1; i <= n; i++ {
		typ := types[(i-1)%len(types)]
		out = append(out, inventory.Node{
			Key:           inventory.Key{Instance: instance, Org: org, NodeID: fmt.Sprintf("node-%03d", i)},
			Name:          fmt.Sprintf("beacon-sim-%03d", i),
			IP:            fmt.Sprintf("198.51.100.%d", (i%254)+1),
			Model:         models[typ],
			Type:          typ,
			Reachability:  "reachable",
			Health:        "ok",
			SchemaVersion: "v1",
			Source:        "synthetic-fixture",
			LastSeen:      fixedTime,
		})
	}
	return out
}

// Nodes25 returns the canonical 25-device stretch workload.
func Nodes25() []inventory.Node { return Nodes("lab-sim", "org-sim", 25) }

// ReplaySequence applies the Slice-1 method shapes (agent-hello,
// services-notification, session-request, token-request,
// termination-request) to r in a fixed order.
func ReplaySequence(r *session.Registry, mac string, count int) error {
	if mac == "" {
		mac = "02:00:5e:10:00:01"
	}
	if _, err := r.Hello(mac, session.UDI{PID: "L-CBD-PRB=", SN: "SIM-NET-1", VID: "1"}, "2.12.1-sim"); err != nil {
		return err
	}
	if _, err := r.NotifyServices(mac, []session.Service{{
		Type:      "netconf",
		Transport: session.Transport{APIVersion: "1.0", Address: "198.51.100.7", Port: 830, Protocol: "TCP"},
	}}); err != nil {
		return err
	}
	for i := 1; i <= count; i++ {
		id := fmt.Sprintf("sim-session-%03d", i)
		if _, err := r.Open(mac, id, "TCP", "198.51.100.7", 830); err != nil {
			return err
		}
	}
	if _, err := r.TokenRefresh(mac); err != nil {
		return err
	}
	for i := 1; i <= count; i++ {
		if _, err := r.Close(fmt.Sprintf("sim-session-%03d", i)); err != nil {
			return err
		}
	}
	return nil
}
