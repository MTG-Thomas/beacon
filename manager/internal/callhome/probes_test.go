package callhome

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/store"
)

// waitForProbes polls ActiveProbes until pred holds (connection
// transitions land in the server goroutine).
func waitForProbes(t *testing.T, srv *Server, pred func([]ProbeSnapshot) bool) []ProbeSnapshot {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	var last []ProbeSnapshot
	for time.Now().Before(deadline) {
		last = srv.ActiveProbes()
		if pred(last) {
			return last
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("ActiveProbes did not reach wanted state; last = %+v", last)
	return last
}

// TestActiveProbesSnapshot proves the admin snapshot over a real
// helloed Connection: stable MAC/node identity, connected-at from the
// hello span, network from UDI sn, advertised services, and a remote
// address reduced to the peer IP (loopback probe: no port survives).
// Disconnect removes the entry.
func TestActiveProbesSnapshot(t *testing.T) {
	keys, kid, secret := testKeys()
	clk := newManualClock(fixedTestTime())
	st := store.NewMemory()
	addr, caPEM, srv, _ := startOnlineServer(t, keys, st, clk)
	mac := "02:00:5e:10:00:61"

	if got := srv.ActiveProbes(); len(got) != 0 {
		t.Fatalf("empty ActiveProbes = %+v, want none", got)
	}

	p := dialProbe(t, addr, caPEM, signFor(t, kid, secret, mac, fixedTestTime()))
	sendHello(t, p, "1", mac)
	rep := sendControl(t, p, "2", "services-notification", map[string]any{
		"services": []map[string]any{{
			"type":      "netconf",
			"transport": map[string]any{"api-version": "1.0", "fqdn-or-ip": "198.51.100.5", "port": 830, "protocol": "TCP"},
		}},
	})
	if rep.Error != nil {
		t.Fatalf("services-notification: %s", rep.Error)
	}

	snaps := waitForProbes(t, srv, func(s []ProbeSnapshot) bool { return len(s) == 1 })
	snap := snaps[0]
	if snap.MAC != mac || snap.NodeID != mac {
		t.Fatalf("identity = mac %q node %q, want %q", snap.MAC, snap.NodeID, mac)
	}
	if snap.NetworkID != "test-network" {
		t.Fatalf("network = %q, want UDI sn test-network", snap.NetworkID)
	}
	if !snap.ConnectedAt.Equal(fixedTestTime()) {
		t.Fatalf("connected-at = %v, want hello time %v", snap.ConnectedAt, fixedTestTime())
	}
	if snap.RemoteIP != "127.0.0.1" || strings.Contains(snap.RemoteIP, ":") {
		t.Fatalf("remote = %q, want peer IP only (no port)", snap.RemoteIP)
	}
	if len(snap.Services) != 1 || snap.Services[0].Type != "netconf" || snap.Services[0].Port != 830 || snap.Services[0].Protocol != "TCP" {
		t.Fatalf("services = %+v", snap.Services)
	}

	closeProbe(t, p)
	waitForProbes(t, srv, func(s []ProbeSnapshot) bool { return len(s) == 0 })
}

// TestActiveProbesConcurrentChurn hammers the snapshot while probes
// connect/disconnect (race-detector fodder).
func TestActiveProbesConcurrentChurn(t *testing.T) {
	keys, kid, secret := testKeys()
	clk := newManualClock(fixedTestTime())
	st := store.NewMemory()
	addr, caPEM, srv, _ := startOnlineServer(t, keys, st, clk)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 300; i++ {
			_ = srv.ActiveProbes()
		}
	}()
	mac := "02:00:5e:10:00:62"
	p := dialProbe(t, addr, caPEM, signFor(t, kid, secret, mac, fixedTestTime()))
	sendHello(t, p, "1", mac)
	waitForProbes(t, srv, func(s []ProbeSnapshot) bool { return len(s) == 1 })
	closeProbe(t, p)
	wg.Wait()
}

// TestRemoteIPString pins the redaction: host:port and bracketed IPv6
// lose the port, bare IPs pass, hostnames never survive.
func TestRemoteIPString(t *testing.T) {
	cases := map[string]string{
		"198.51.100.9:51234":   "198.51.100.9",
		"[2001:db8::1]:830":    "2001:db8::1",
		"127.0.0.1:40000":      "127.0.0.1",
		"203.0.113.7":          "203.0.113.7",
		"2001:db8::2":          "2001:db8::2",
		"probe.example.com:22": "",
		"not-an-address":       "",
		"":                     "",
	}
	for in, want := range cases {
		if got := remoteIPString(in); got != want {
			t.Errorf("remoteIPString(%q) = %q, want %q", in, got, want)
		}
	}
}
