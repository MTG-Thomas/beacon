// Relay fix tests: H1 peer-EOF signal on device write
// failure, H2/L3 abort races against a completing dial, H4 stalled
// device isolation, and the shared golden fixtures. Synthetic loopback
// and pipe devices only.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func readProbeGolden(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("../contracts/relay/testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return []byte(strings.TrimSpace(string(b)))
}

// The Probe relay parsers validate against the shared golden fixtures
// (same files as contracts/relay and the manager parsers).
func TestProbeRelayParsersAgainstGoldenFixtures(t *testing.T) {
	for _, tc := range []struct {
		name   string
		wantCh uint32
		wantIP string
	}{
		{"session_request.json", 7, "192.0.2.77"},
		{"session_request_hostname.json", 8, "device-77.example.invalid"},
		{"session_request_numeric_id.json", 7, "192.0.2.77"},
	} {
		p, ch, err := parseRelaySessionRequest(readProbeGolden(t, tc.name))
		if err != nil || ch != tc.wantCh || p.IP != tc.wantIP {
			t.Errorf("%s: parseRelaySessionRequest = %+v ch=%d err=%v", tc.name, p, ch, err)
		}
	}
	for _, name := range []string{
		"session_request_unknown_field.json",
		"session_request_nondecimal.json",
		"session_request_trailing.json",
	} {
		if _, _, err := parseRelaySessionRequest(readProbeGolden(t, name)); err == nil {
			t.Errorf("%s: session-request accepted, want rejection", name)
		}
	}
	for _, tc := range []struct {
		name   string
		wantCh uint32
	}{
		{"termination_request.json", 7},
		{"termination_request_numeric_id.json", 7},
	} {
		ch, err := parseRelayTermination(readProbeGolden(t, tc.name))
		if err != nil || ch != tc.wantCh {
			t.Errorf("%s: parseRelayTermination ch=%d err=%v", tc.name, ch, err)
		}
	}
	for _, name := range []string{
		"termination_request_unknown_field.json",
		"termination_request_nondecimal.json",
		"termination_request_trailing.json",
	} {
		if _, err := parseRelayTermination(readProbeGolden(t, name)); err == nil {
			t.Errorf("%s: termination accepted, want rejection", name)
		}
	}
}

// Strict params on the wire: unknown-field session-request and
// non-decimal termination are -32602 with no inventory effect.
func TestProbeStrictRelayParamsRejected(t *testing.T) {
	caPEM, cert := testPKI(t)
	const bearer = "synthetic-bearer-strict"
	device := startRelayDevice(t, true)
	manager := startFakeCallhome(t, cert, bearer, "", func(conn net.Conn, br *bufio.Reader, bw *bufio.Writer) {
		relayServerHelloNotify(t, br, bw)
		ctrlServerSend(t, bw, "srv-x1", "session-request", map[string]any{
			"protocol": "TCP", "port": device.port, "ip": "127.0.0.1", "session-id": "1", "extra": true,
		})
		reply := relayServerReadControl(t, br)
		assertRPCCode(t, reply, "srv-x1", -32602)
		ctrlServerSend(t, bw, "srv-x2", "termination-request", map[string]any{"session-id": "ghost"})
		reply = relayServerReadControl(t, br)
		assertRPCCode(t, reply, "srv-x2", -32602)
		relayServerCloseWS(bw)
	})
	client := establishRelayClient(t, manager, caPEM, bearer)
	if err := client.Wait(); !errors.Is(err, ErrClosed) {
		t.Fatalf("wait = %v", err)
	}
	_ = client.Close()
	select {
	case <-device.accepted:
		t.Fatal("device dialed for a strict-rejected session-request")
	default:
	}
	if got := client.Inventory().Transitions(); len(got) != 0 {
		t.Fatalf("strict rejections logged transitions: %q", got)
	}
}

func assertRPCCode(t *testing.T, reply ControlMessage, wantID string, wantCode int) {
	t.Helper()
	if reply.ID != wantID || reply.Result != nil || reply.Error == nil {
		t.Fatalf("reply = %+v, want error reply to %q", reply, wantID)
	}
	var rpcErr struct {
		Code int `json:"code"`
	}
	if err := json.Unmarshal(reply.Error, &rpcErr); err != nil || rpcErr.Code != wantCode {
		t.Fatalf("reply error = %s (%v), want code %d", reply.Error, err, wantCode)
	}
}

// H2/L3 (Probe side): termination lands while the device dial is in
// flight; the dial then completes anyway. The fresh Device connection
// must be closed unbound, and the original session-request id must
// get exactly one reply (-32000) alongside the termination reply.
func TestRelayDialCompletingAfterAbortClosedAndReplied(t *testing.T) {
	caPEM, cert := testPKI(t)
	const bearer = "synthetic-bearer-abort-race"

	entered := make(chan struct{})
	enteredOnce := sync.Once{}
	release := make(chan struct{})
	releaseOnce := sync.Once{}
	releaseDial := func() { releaseOnce.Do(func() { close(release) }) }

	probeEnd, deviceEnd := net.Pipe()
	defer deviceEnd.Close()

	origDial := relayDialContext
	relayDialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		enteredOnce.Do(func() { close(entered) })
		<-release // deliberately ignores ctx: the dial "completes" after the abort
		return probeEnd, nil
	}
	defer func() {
		releaseDial()
		relayDialContext = origDial
	}()

	manager := startFakeCallhome(t, cert, bearer, "", func(conn net.Conn, br *bufio.Reader, bw *bufio.Writer) {
		relayServerHelloNotify(t, br, bw)
		relayServerSessionRequest(t, bw, "srv-1", 1, 29991)
		<-entered
		// Termination wins while the dial is blocked.
		relayServerTermination(t, br, bw, "srv-term", 1)
		releaseDial()
		// The completing dial is closed unbound and the original
		// session-request id still gets its one reply.
		reply := relayServerReadControl(t, br)
		assertRPCCode(t, reply, "srv-1", relayDialErrorCode)
		relayServerCloseWS(bw)
	})
	client := establishRelayClient(t, manager, caPEM, bearer)
	if err := client.Wait(); !errors.Is(err, ErrClosed) {
		t.Fatalf("wait = %v", err)
	}
	_ = client.Close()

	// The Device end of the completed dial sees the Probe hang up.
	_ = deviceEnd.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := deviceEnd.Read(make([]byte, 1)); err == nil {
		t.Fatal("device end read succeeded: completed-after-abort dial was not closed")
	}
	if n := client.relayCount(); n != 0 {
		t.Fatalf("bound relays after abort race = %d", n)
	}
	want := []string{"close-missing 1"}
	if got := client.Inventory().Transitions(); len(got) != len(want) || got[0] != want[0] {
		t.Fatalf("transitions = %q, want %q", got, want)
	}
}

// failingWriteDeviceConn fails every Write immediately and blocks
// Reads until Closed.
type failingWriteDeviceConn struct {
	closedCh  chan struct{}
	closeOnce sync.Once
	isClosed  atomic.Bool
}

func newFailingWriteDeviceConn() *failingWriteDeviceConn {
	return &failingWriteDeviceConn{closedCh: make(chan struct{})}
}

func (c *failingWriteDeviceConn) Read([]byte) (int, error) {
	<-c.closedCh
	return 0, io.ErrClosedPipe
}

func (c *failingWriteDeviceConn) Write([]byte) (int, error) {
	return 0, errors.New("synthetic device write failure")
}

func (c *failingWriteDeviceConn) Close() error {
	c.closeOnce.Do(func() {
		c.isClosed.Store(true)
		close(c.closedCh)
	})
	return nil
}

func (c *failingWriteDeviceConn) LocalAddr() net.Addr              { return nil }
func (c *failingWriteDeviceConn) RemoteAddr() net.Addr             { return nil }
func (c *failingWriteDeviceConn) SetDeadline(time.Time) error      { return nil }
func (c *failingWriteDeviceConn) SetReadDeadline(time.Time) error  { return nil }
func (c *failingWriteDeviceConn) SetWriteDeadline(time.Time) error { return nil }

// H1 (write failure): a failing device write ends the session and the
// Probe signals termination-request to the Manager exactly on that
// session.
func TestRelayDeviceWriteFailureSignalsManager(t *testing.T) {
	caPEM, cert := testPKI(t)
	const bearer = "synthetic-bearer-writefail"

	devConn := newFailingWriteDeviceConn()
	origDial := relayDialContext
	relayDialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if strings.HasSuffix(address, ":29992") {
			return devConn, nil
		}
		d := net.Dialer{Timeout: relayDialTimeout}
		return d.DialContext(ctx, network, address)
	}
	defer func() { relayDialContext = origDial }()

	manager := startFakeCallhome(t, cert, bearer, "", func(conn net.Conn, br *bufio.Reader, bw *bufio.Writer) {
		relayServerHelloNotify(t, br, bw)
		relayServerSessionRequest(t, bw, "srv-1", 1, 29992)
		reply := relayServerReadControl(t, br)
		if reply.ID != "srv-1" || reply.Error != nil {
			t.Fatalf("session reply = %+v", reply)
		}
		relayServerSendData(t, bw, 1, []byte("trigger-write"))
		sig := relayServerReadControl(t, br)
		if sig.Method != "termination-request" {
			t.Fatalf("write failure signal method = %q, want termination-request", sig.Method)
		}
		var sp TerminationRequestParams
		if err := json.Unmarshal(sig.Params, &sp); err != nil || string(sp.SessionID) != "1" {
			t.Fatalf("write failure signal params = %s (%v), want session-id 1", sig.Params, err)
		}
		ctrlServerReply(t, bw, sig.ID, map[string]string{})
		relayServerCloseWS(bw)
	})
	client := establishRelayClient(t, manager, caPEM, bearer)
	if err := client.Wait(); !errors.Is(err, ErrClosed) {
		t.Fatalf("wait = %v", err)
	}
	_ = client.Close()
	if !devConn.isClosed.Load() {
		t.Fatal("failing device connection was not closed")
	}
	want := []string{"open 1", "close 1"}
	got := client.Inventory().Transitions()
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("transitions = %q, want %q", got, want)
	}
	if n := client.relayCount(); n != 0 {
		t.Fatalf("bound relays = %d", n)
	}
}

// H4 (isolation): a device that never reads stalls only its own
// writer. Termination for that session is answered promptly on the
// serve loop (its writer timeout is 10s in this phase), and a second
// session works normally throughout.
func TestRelayStalledDeviceDoesNotBlockControlOrOtherSessions(t *testing.T) {
	caPEM, cert := testPKI(t)
	const bearer = "synthetic-bearer-stalled"

	origTimeout := relayWriteTimeout
	relayWriteTimeout = 10 * time.Second
	defer func() { relayWriteTimeout = origTimeout }()

	probeEnd, deviceEnd := net.Pipe()
	defer deviceEnd.Close() // device side: never read from
	origDial := relayDialContext
	relayDialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if strings.HasSuffix(address, ":29993") {
			return probeEnd, nil
		}
		d := net.Dialer{Timeout: relayDialTimeout}
		return d.DialContext(ctx, network, address)
	}
	defer func() { relayDialContext = origDial }()

	echoDevice := startRelayDevice(t, true)
	termElapsed := make(chan time.Duration, 1)
	manager := startFakeCallhome(t, cert, bearer, "", func(conn net.Conn, br *bufio.Reader, bw *bufio.Writer) {
		relayServerHelloNotify(t, br, bw)
		relayServerSessionRequest(t, bw, "srv-1", 1, 29993)
		reply := relayServerReadControl(t, br)
		if reply.ID != "srv-1" || reply.Error != nil {
			t.Fatalf("stalled session reply = %+v", reply)
		}
		// Fill the stalled session's writer: the pipe has no reader.
		relayServerSendData(t, bw, 1, []byte("never-read-bytes"))
		start := time.Now()
		relayServerTermination(t, br, bw, "srv-term", 1)
		termElapsed <- time.Since(start)

		// Other sessions are unaffected.
		relayServerSessionRequest(t, bw, "srv-2", 2, echoDevice.port)
		reply = relayServerReadControl(t, br)
		if reply.ID != "srv-2" || reply.Error != nil {
			t.Fatalf("echo session reply = %+v", reply)
		}
		relayServerSendData(t, bw, 2, []byte("other-session"))
		if got := relayServerReadStream(t, br, 2, len("other-session")); string(got) != "other-session" {
			t.Fatalf("echo stream = %q", got)
		}
		relayServerTermination(t, br, bw, "srv-term2", 2)
		relayServerCloseWS(bw)
	})
	client := establishRelayClient(t, manager, caPEM, bearer)
	if err := client.Wait(); !errors.Is(err, ErrClosed) {
		t.Fatalf("wait = %v", err)
	}
	_ = client.Close()

	select {
	case d := <-termElapsed:
		if d > 5*time.Second {
			t.Fatalf("termination took %v behind a stalled device writer (write timeout 10s), want prompt control", d)
		}
	default:
		t.Fatal("termination reply never observed")
	}
	// The stalled device connection was closed by the termination.
	_ = deviceEnd.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := deviceEnd.Read(make([]byte, 1)); err == nil {
		t.Fatal("stalled device connection still open after termination")
	}
	if got := string(echoDevice.received()); got != "other-session" {
		t.Fatalf("echo device received %q", got)
	}
	if n := client.relayCount(); n != 0 {
		t.Fatalf("bound relays = %d", n)
	}
}

// H4 (deadline): with a short per-chunk write deadline, a
// never-reading device's session ends on timeout, signals the Manager
// (H1), and later control/session traffic is unaffected.
func TestRelayWriteDeadlineEndsStalledSessionAndSignals(t *testing.T) {
	caPEM, cert := testPKI(t)
	const bearer = "synthetic-bearer-writedeadline"

	origTimeout := relayWriteTimeout
	relayWriteTimeout = 250 * time.Millisecond
	defer func() { relayWriteTimeout = origTimeout }()

	probeEnd, deviceEnd := net.Pipe()
	defer deviceEnd.Close()
	origDial := relayDialContext
	relayDialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if strings.HasSuffix(address, ":29994") {
			return probeEnd, nil
		}
		d := net.Dialer{Timeout: relayDialTimeout}
		return d.DialContext(ctx, network, address)
	}
	defer func() { relayDialContext = origDial }()

	echoDevice := startRelayDevice(t, true)
	manager := startFakeCallhome(t, cert, bearer, "", func(conn net.Conn, br *bufio.Reader, bw *bufio.Writer) {
		relayServerHelloNotify(t, br, bw)
		relayServerSessionRequest(t, bw, "srv-1", 1, 29994)
		reply := relayServerReadControl(t, br)
		if reply.ID != "srv-1" || reply.Error != nil {
			t.Fatalf("stalled session reply = %+v", reply)
		}
		relayServerSendData(t, bw, 1, []byte("never-read-bytes"))
		// Writer deadline fires: session ends and the Manager gets
		// the peer-EOF termination signal without sending anything.
		sig := relayServerReadControl(t, br)
		if sig.Method != "termination-request" {
			t.Fatalf("deadline signal method = %q, want termination-request", sig.Method)
		}
		var sp TerminationRequestParams
		if err := json.Unmarshal(sig.Params, &sp); err != nil || string(sp.SessionID) != "1" {
			t.Fatalf("deadline signal params = %s (%v), want session-id 1", sig.Params, err)
		}
		ctrlServerReply(t, bw, sig.ID, map[string]string{})

		// Control and new sessions still work.
		relayServerSessionRequest(t, bw, "srv-2", 2, echoDevice.port)
		reply = relayServerReadControl(t, br)
		if reply.ID != "srv-2" || reply.Error != nil {
			t.Fatalf("post-deadline session reply = %+v", reply)
		}
		relayServerSendData(t, bw, 2, []byte("after-timeout"))
		if got := relayServerReadStream(t, br, 2, len("after-timeout")); string(got) != "after-timeout" {
			t.Fatalf("post-deadline echo = %q", got)
		}
		relayServerTermination(t, br, bw, "srv-term2", 2)
		relayServerCloseWS(bw)
	})
	client := establishRelayClient(t, manager, caPEM, bearer)
	if err := client.Wait(); !errors.Is(err, ErrClosed) {
		t.Fatalf("wait = %v", err)
	}
	_ = client.Close()

	// The timed-out stalled session's device connection is closed.
	_ = deviceEnd.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := deviceEnd.Read(make([]byte, 1)); err == nil {
		t.Fatal("stalled device connection still open after write deadline")
	}
	if got := string(echoDevice.received()); got != "after-timeout" {
		t.Fatalf("echo device received %q", got)
	}
	// Two sessions are in flight around the deadline, so their transition
	// ordering across sessions is a scheduler detail, not a property. Assert
	// the property instead: each session opens before it closes, and both
	// eventually close exactly once.
	got := client.Inventory().Transitions()
	if len(got) != 4 {
		t.Fatalf("transitions = %q, want two open/close pairs", got)
	}
	seen := map[string]int{}
	openAt := map[string]int{}
	for i, tr := range got {
		seen[tr]++
		if strings.HasPrefix(tr, "open ") {
			openAt[tr] = i
			continue
		}
		id := strings.TrimPrefix(tr, "close ")
		openIdx, ok := openAt["open "+id]
		if !ok || openIdx > i {
			t.Fatalf("session %s closed before it opened: %q", id, got)
		}
	}
	for _, id := range []string{"1", "2"} {
		if seen["open "+id] != 1 || seen["close "+id] != 1 {
			t.Fatalf("session %s transitions = %q, want one open and one close", id, got)
		}
	}
	if n := client.relayCount(); n != 0 {
		t.Fatalf("bound relays = %d", n)
	}
}
