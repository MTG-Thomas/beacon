package fixtures

import (
	"fmt"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/topology"
)

// Neighbors returns n deterministic synthetic LLDP observations forming a
// ring over node-001..node-00n (TEST-NET-style synthetic ids, fake iface
// names, fixed timestamps). No captures, secrets, or hardware are involved.
// Observation i reports node-i/eth0 -> node-(i+1)/eth0 at FixedTime+i min,
// so every link also has its reverse-direction peer when the ring closes.
func Neighbors(instance, org string, n int) []topology.Observation {
	if instance == "" {
		instance = "lab-sim"
	}
	if org == "" {
		org = "org-sim"
	}
	if n < 2 {
		n = 2
	}
	out := make([]topology.Observation, 0, n)
	for i := 1; i <= n; i++ {
		next := i%n + 1
		out = append(out, topology.Observation{
			Instance:    instance,
			Org:         org,
			LocalNode:   fmt.Sprintf("node-%03d", i),
			LocalIface:  "eth0",
			RemoteID:    fmt.Sprintf("node-%03d", next),
			RemoteIface: "eth0",
			Protocol:    topology.ProtocolLLDP,
			LastSeen:    FixedTime().Add(time.Duration(i) * time.Minute),
		})
	}
	return out
}
