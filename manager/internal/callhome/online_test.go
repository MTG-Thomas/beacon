package callhome

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
	"github.com/MTG-Thomas/beacon/manager/internal/session"
	"github.com/MTG-Thomas/beacon/manager/internal/store"
	"github.com/MTG-Thomas/beacon/manager/internal/store/memstore"
)

// manualClock is a mutex-guarded test clock: server goroutines read it
// while the test advances it between phases.
type manualClock struct {
	mu sync.Mutex
	t  time.Time
}

func newManualClock(t time.Time) *manualClock { return &manualClock{t: t} }

func (c *manualClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *manualClock) advance(d time.Duration) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
	return c.t
}

// startOnlineServer wires a Server over st with the manual clock and
// registers listener cleanup. Listen runs the startup sweep, so the
// returned address is safe to dial immediately.
func startOnlineServer(t *testing.T, keys map[string][]byte, st Store, clk *manualClock) (addr, caPEM string, srv *Server, ln net.Listener) {
	t.Helper()
	caPEM, cert := testPKI(t)
	s, err := New(Config{Keys: keys, Registry: session.New(clk.now), Store: st, Now: clk.now, Cert: cert})
	if err != nil {
		t.Fatal(err)
	}
	ln, err = s.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() { _ = s.Serve(ln) }()
	return ln.Addr().String(), caPEM, s, ln
}

func sendHello(t *testing.T, p *fakeProbe, id, mac string) {
	t.Helper()
	rep := sendControl(t, p, id, "agent-hello", map[string]any{
		"mac": mac,
		"udi": map[string]any{
			"pid": "L-CBD-PRB=", "sn": "test-network", "vid": "synthetic-version",
		},
		"version": "synthetic-version",
	})
	if rep.Error != nil {
		t.Fatalf("agent-hello failed: %s", rep.Error)
	}
}

func closeProbe(t *testing.T, p *fakeProbe) {
	t.Helper()
	clientWriteFrame(t, p, 0x8, true, []byte{0x03, 0xE8})
	_ = p.conn.Close()
}

// waitForNode polls get until the node carries the wanted
// reachability/health pair (connection transitions land in the
// server's connection goroutine).
func waitForNode(t *testing.T, get func() (inventory.Node, bool), reachability, health string) inventory.Node {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	var last inventory.Node
	var ok bool
	for time.Now().Before(deadline) {
		last, ok = get()
		if ok && last.Reachability == reachability && last.Health == health {
			return last
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("node did not reach %s/%s within 2s (ok=%v): %+v", reachability, health, ok, last)
	return last
}

func memoryGetter(st *store.MemoryStore, mac string) func() (inventory.Node, bool) {
	key := probeNodeKey(mac)
	return func() (inventory.Node, bool) {
		n, err := st.Get(context.Background(), key)
		return n, err == nil
	}
}

func TestProbeHelloOnlineDisconnectOfflineLastSeen(t *testing.T) {
	keys, kid, secret := testKeys()
	clk := newManualClock(fixedTestTime())
	st := store.NewMemory()
	addr, caPEM, _, _ := startOnlineServer(t, keys, st, clk)
	mac := "02:00:5e:10:00:51"
	get := memoryGetter(st, mac)

	p := dialProbe(t, addr, caPEM, signFor(t, kid, secret, mac, fixedTestTime()))
	sendHello(t, p, "1", mac)
	n := waitForNode(t, get, inventory.ReachabilityReachable, inventory.HealthOK)
	if n.Key != probeNodeKey(mac) || n.Type != "probe" {
		t.Fatalf("online node identity = %+v", n)
	}
	if !n.LastSeen.Equal(fixedTestTime()) {
		t.Fatalf("online last-seen = %v, want hello time %v", n.LastSeen, fixedTestTime())
	}

	// termination-request retires one Relay Session, not the
	// Connection: the Probe Node stays online while connected.
	openRep := sendControl(t, p, "2", "session-request", map[string]any{
		"protocol": "TCP", "port": 8443, "ip": "127.0.0.1", "session-id": "1",
	})
	if openRep.Error != nil {
		t.Fatalf("session-request: %s", openRep.Error)
	}
	closeRep := sendControl(t, p, "3", "termination-request", map[string]any{"session-id": "1"})
	if closeRep.Error != nil {
		t.Fatalf("termination-request: %s", closeRep.Error)
	}
	n, ok := get()
	if !ok || n.Reachability != inventory.ReachabilityReachable || n.Health != inventory.HealthOK {
		t.Fatalf("termination-request marked probe offline while connected: ok=%v %+v", ok, n)
	}

	// Disconnect terminates the Connection: offline, last-seen is the
	// termination time, display fields preserved, still one Node.
	downAt := clk.advance(time.Minute)
	closeProbe(t, p)
	n = waitForNode(t, get, inventory.ReachabilityUnreachable, inventory.HealthOffline)
	if !n.LastSeen.Equal(downAt) {
		t.Fatalf("offline last-seen = %v, want disconnect time %v", n.LastSeen, downAt)
	}
	if n.Key.NodeID != mac || n.Model != "L-CBD-PRB=" || n.IP != "127.0.0.1" {
		t.Fatalf("offline node lost identity/display fields: %+v", n)
	}
	if got := len(st.Snapshot()); got != 1 {
		t.Fatalf("nodes = %d, want exactly 1 probe node", got)
	}
}

func TestProbeReconnectOnlineSameNode(t *testing.T) {
	keys, kid, secret := testKeys()
	clk := newManualClock(fixedTestTime())
	st := store.NewMemory()
	addr, caPEM, _, _ := startOnlineServer(t, keys, st, clk)
	mac := "02:00:5e:10:00:52"
	get := memoryGetter(st, mac)

	p := dialProbe(t, addr, caPEM, signFor(t, kid, secret, mac, fixedTestTime()))
	sendHello(t, p, "1", mac)
	n := waitForNode(t, get, inventory.ReachabilityReachable, inventory.HealthOK)
	key := n.Key
	if n.Version != 1 {
		t.Fatalf("first hello version = %d, want 1", n.Version)
	}

	clk.advance(time.Minute)
	closeProbe(t, p)
	n = waitForNode(t, get, inventory.ReachabilityUnreachable, inventory.HealthOffline)
	if n.Key != key {
		t.Fatalf("offline node key = %v, want %v", n.Key, key)
	}

	backAt := clk.advance(time.Minute)
	p2 := dialProbe(t, addr, caPEM, signFor(t, kid, secret, mac, fixedTestTime()))
	sendHello(t, p2, "1", mac)
	n = waitForNode(t, get, inventory.ReachabilityReachable, inventory.HealthOK)
	if n.Key != key {
		t.Fatalf("reconnect node key = %v, want %v (duplicate node?)", n.Key, key)
	}
	if !n.LastSeen.Equal(backAt) {
		t.Fatalf("reconnect last-seen = %v, want hello time %v", n.LastSeen, backAt)
	}
	if got := len(st.Snapshot()); got != 1 {
		t.Fatalf("nodes after reconnect = %d, want exactly 1", got)
	}
	// A repeat agent-hello on the same Connection must not double-count
	// the live Connection: disconnect still goes offline.
	sendHello(t, p2, "2", mac)
	closeProbe(t, p2)
	waitForNode(t, get, inventory.ReachabilityUnreachable, inventory.HealthOffline)
}

func TestSameProbeTwoConnectionsOfflineAtLastClose(t *testing.T) {
	keys, kid, secret := testKeys()
	clk := newManualClock(fixedTestTime())
	st := store.NewMemory()
	addr, caPEM, srv, _ := startOnlineServer(t, keys, st, clk)
	mac := "02:00:5e:10:00:56"
	get := memoryGetter(st, mac)
	waitLive := func(want int) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for srv.liveConns(mac) != want && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if got := srv.liveConns(mac); got != want {
			t.Fatalf("live connections = %d, want %d", got, want)
		}
	}

	p1 := dialProbe(t, addr, caPEM, signFor(t, kid, secret, mac, fixedTestTime()))
	sendHello(t, p1, "1", mac)
	waitForNode(t, get, inventory.ReachabilityReachable, inventory.HealthOK)

	p2 := dialProbe(t, addr, caPEM, signFor(t, kid, secret, mac, fixedTestTime()))
	sendHello(t, p2, "1", mac)
	waitLive(2)

	// First Connection ends: one live Connection remains, still online.
	closeProbe(t, p1)
	waitLive(1)
	n, ok := get()
	if !ok || n.Reachability != inventory.ReachabilityReachable || n.Health != inventory.HealthOK {
		t.Fatalf("probe offline while second connection live: ok=%v %+v", ok, n)
	}

	// Last Connection ends: offline.
	closeProbe(t, p2)
	waitForNode(t, get, inventory.ReachabilityUnreachable, inventory.HealthOffline)
	if got := len(st.Snapshot()); got != 1 {
		t.Fatalf("nodes = %d, want exactly 1", got)
	}
}

func TestTwoProbesIndependentOnlineOffline(t *testing.T) {
	keys, kid, secret := testKeys()
	clk := newManualClock(fixedTestTime())
	st := store.NewMemory()
	addr, caPEM, _, _ := startOnlineServer(t, keys, st, clk)
	macA := "02:00:5e:10:00:53"
	macB := "02:00:5e:10:00:54"
	getA := memoryGetter(st, macA)
	getB := memoryGetter(st, macB)

	pA := dialProbe(t, addr, caPEM, signFor(t, kid, secret, macA, fixedTestTime()))
	sendHello(t, pA, "1", macA)
	waitForNode(t, getA, inventory.ReachabilityReachable, inventory.HealthOK)

	helloBAt := clk.advance(10 * time.Second)
	pB := dialProbe(t, addr, caPEM, signFor(t, kid, secret, macB, fixedTestTime()))
	sendHello(t, pB, "1", macB)
	nB := waitForNode(t, getB, inventory.ReachabilityReachable, inventory.HealthOK)
	if !nB.LastSeen.Equal(helloBAt) {
		t.Fatalf("probe B last-seen = %v, want %v", nB.LastSeen, helloBAt)
	}

	// A disconnects: only A goes offline, B is untouched.
	downAAt := clk.advance(time.Minute)
	closeProbe(t, pA)
	nA := waitForNode(t, getA, inventory.ReachabilityUnreachable, inventory.HealthOffline)
	if !nA.LastSeen.Equal(downAAt) {
		t.Fatalf("probe A last-seen = %v, want disconnect %v", nA.LastSeen, downAAt)
	}
	nB, ok := getB()
	if !ok || nB.Reachability != inventory.ReachabilityReachable || nB.Health != inventory.HealthOK || !nB.LastSeen.Equal(helloBAt) {
		t.Fatalf("probe A disconnect disturbed probe B: ok=%v %+v", ok, nB)
	}
	if got := len(st.Snapshot()); got != 2 {
		t.Fatalf("nodes = %d, want 2 independent probes", got)
	}

	// B disconnects later: B goes offline at its own time, A's
	// last-seen does not move.
	downBAt := clk.advance(time.Minute)
	closeProbe(t, pB)
	nB = waitForNode(t, getB, inventory.ReachabilityUnreachable, inventory.HealthOffline)
	if !nB.LastSeen.Equal(downBAt) {
		t.Fatalf("probe B last-seen = %v, want disconnect %v", nB.LastSeen, downBAt)
	}
	nA, ok = getA()
	if !ok || !nA.LastSeen.Equal(downAAt) {
		t.Fatalf("probe B disconnect disturbed probe A: ok=%v %+v", ok, nA)
	}
}

func TestManagerRestartDurableStoreStartsOfflinePreservesLastSeen(t *testing.T) {
	keys, kid, secret := testKeys()
	clk := newManualClock(fixedTestTime())
	dir := t.TempDir()
	key := probeNodeKey("02:00:5e:10:00:55")
	mac := key.NodeID
	getH := func(h *memstore.Handle) func() (inventory.Node, bool) {
		return func() (inventory.Node, bool) {
			n, err := h.GetNode(context.Background(), key)
			return n, err == nil
		}
	}

	// First Manager process over the durable WAL store: hello -> online.
	h1, err := memstore.Open(memstore.Config{Dir: dir, Clock: clk.now})
	if err != nil {
		t.Fatal(err)
	}
	addr1, caPEM1, _, ln1 := startOnlineServer(t, keys, h1, clk)
	p1 := dialProbe(t, addr1, caPEM1, signFor(t, kid, secret, mac, fixedTestTime()))
	defer func() { _ = p1.conn.Close() }()
	sendHello(t, p1, "1", mac)
	n := waitForNode(t, getH(h1), inventory.ReachabilityReachable, inventory.HealthOK)
	helloAt := n.LastSeen
	if !helloAt.Equal(fixedTestTime()) {
		t.Fatalf("hello last-seen = %v, want %v", helloAt, fixedTestTime())
	}

	// Kill -9 simulation: listener and WAL handle die without a
	// Connection-level disconnect, so no offline row is written.
	_ = ln1.Close()
	h1.Kill()

	// Restart later over the same durable store. WAL replay alone
	// resurrects the stale online row...
	restartAt := clk.advance(5 * time.Minute)
	h2, err := memstore.Open(memstore.Config{Dir: dir, Clock: clk.now})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = h2.Close() }()
	n, err = h2.GetNode(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	if n.Reachability != inventory.ReachabilityReachable || !n.LastSeen.Equal(helloAt) {
		t.Fatalf("pre-sweep durable row = %+v, want stale online preserved at %v", n, helloAt)
	}

	// ...but startup (Listen) flips it offline until the next hello,
	// preserving the exact last-seen rather than the restart time.
	addr2, caPEM2, _, _ := startOnlineServer(t, keys, h2, clk)
	n, err = h2.GetNode(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	if n.Reachability != inventory.ReachabilityUnreachable || n.Health != inventory.HealthOffline {
		t.Fatalf("after restart node = %+v, want unreachable/offline until hello", n)
	}
	if !n.LastSeen.Equal(helloAt) {
		t.Fatalf("restart last-seen = %v, want preserved %v (restart was %v)", n.LastSeen, helloAt, restartAt)
	}
	if n.Key != key || n.Model != "L-CBD-PRB=" {
		t.Fatalf("restart lost identity/display fields: %+v", n)
	}
	if _, total, err := h2.List(context.Background(), "", 0, 10); err != nil || total != 1 {
		t.Fatalf("nodes after restart total = %d err=%v, want 1", total, err)
	}

	// The same Probe reconnecting flips the same Node back online.
	backAt := clk.advance(time.Minute)
	p2 := dialProbe(t, addr2, caPEM2, signFor(t, kid, secret, mac, fixedTestTime()))
	sendHello(t, p2, "1", mac)
	n = waitForNode(t, getH(h2), inventory.ReachabilityReachable, inventory.HealthOK)
	if n.Key != key || !n.LastSeen.Equal(backAt) {
		t.Fatalf("post-restart hello node = %+v, want key %v last-seen %v", n, key, backAt)
	}
	if _, total, err := h2.List(context.Background(), "", 0, 10); err != nil || total != 1 {
		t.Fatalf("nodes after post-restart hello total = %d err=%v, want 1", total, err)
	}
	closeProbe(t, p2)
}
