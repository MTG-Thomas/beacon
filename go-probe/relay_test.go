// Relay Session tests: real device dial + byte splicing against a synthetic
// loopback TCP device peer and the fake TLS callhome manager (ws_test.go).
// No hardware, no real credentials, loopback only.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

// relayDevice is one synthetic loopback TCP device: it accepts exactly one
// Probe dial, records every byte the Manager splices to it, optionally
// echoes those bytes back, and signals EOF when the Probe hangs up.
type relayDevice struct {
	ln      net.Listener
	port    int
	mu      sync.Mutex
	conn    net.Conn
	recv    []byte
	writeMu sync.Mutex

	accepted chan struct{}
	eof      chan struct{}
	eofOnce  sync.Once
}

func startRelayDevice(t *testing.T, echo bool) *relayDevice {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	d := &relayDevice{
		ln:       ln,
		port:     ln.Addr().(*net.TCPAddr).Port,
		accepted: make(chan struct{}),
		eof:      make(chan struct{}),
	}
	t.Cleanup(d.close)
	go d.serve(echo)
	return d
}

func (d *relayDevice) serve(echo bool) {
	conn, err := d.ln.Accept()
	if err != nil {
		return
	}
	d.mu.Lock()
	d.conn = conn
	d.mu.Unlock()
	close(d.accepted)
	buf := make([]byte, 8192)
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			d.mu.Lock()
			d.recv = append(d.recv, buf[:n]...)
			d.mu.Unlock()
			if echo {
				d.writeMu.Lock()
				_, _ = conn.Write(buf[:n])
				d.writeMu.Unlock()
			}
		}
		if err != nil {
			d.eofOnce.Do(func() { close(d.eof) })
			return
		}
	}
}

// send writes unsolicited device bytes toward the Manager, waiting for the
// Probe's dial to have been accepted first.
func (d *relayDevice) send(p []byte) bool {
	select {
	case <-d.accepted:
	case <-time.After(10 * time.Second):
		return false
	}
	d.mu.Lock()
	conn := d.conn
	d.mu.Unlock()
	if conn == nil {
		return false
	}
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	for len(p) > 0 {
		n, err := conn.Write(p)
		if n > 0 {
			p = p[n:]
		}
		if err != nil {
			return false
		}
	}
	return true
}

func (d *relayDevice) received() []byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]byte(nil), d.recv...)
}

func (d *relayDevice) waitEOF(t *testing.T) {
	t.Helper()
	select {
	case <-d.eof:
	case <-time.After(10 * time.Second):
		t.Fatal("device never saw Probe hang up")
	}
}

// closeConn simulates the device hanging up its side of the splice.
func (d *relayDevice) closeConn() {
	d.mu.Lock()
	conn := d.conn
	d.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}

func (d *relayDevice) close() {
	_ = d.ln.Close()
	d.closeConn()
}

// relayServerReadEnvelope reads one client binary frame (each Probe write is
// exactly one envelope) and returns the decoded envelope.
func relayServerReadEnvelope(t *testing.T, br *bufio.Reader) Envelope {
	t.Helper()
	opcode, fin, payload := srvReadFrame(t, br)
	if opcode != 0x2 || !fin {
		t.Fatalf("relay fake manager: expected single binary frame, got opcode %d fin=%v", opcode, fin)
	}
	stream := &EnvelopeStream{}
	envs, err := stream.Feed(payload)
	if err != nil || len(envs) != 1 {
		t.Fatalf("relay fake manager: envelope split: %v (%d envelopes)", err, len(envs))
	}
	return envs[0]
}

func relayServerReadControl(t *testing.T, br *bufio.Reader) ControlMessage {
	t.Helper()
	e := relayServerReadEnvelope(t, br)
	if e.Kind != KindControl || e.Channel != 0 {
		t.Fatalf("relay fake manager: expected control envelope, got kind %#x channel %d", e.Kind, e.Channel)
	}
	msg, err := e.DecodeControl()
	if err != nil {
		t.Fatalf("relay fake manager: control decode: %v", err)
	}
	return msg
}

// relayServerReadStream accumulates one channel's byte stream until want
// bytes arrive, asserting the <=65535-byte envelope bound on the way.
func relayServerReadStream(t *testing.T, br *bufio.Reader, channel uint32, want int) []byte {
	t.Helper()
	var out []byte
	for len(out) < want {
		e := relayServerReadEnvelope(t, br)
		if e.Kind != KindNETCONF || e.Channel != channel {
			t.Fatalf("relay fake manager: stream read got kind %#x channel %d, want 0x21/%d", e.Kind, e.Channel, channel)
		}
		if len(e.Payload) > MaxPayload {
			t.Fatalf("relay fake manager: oversize relay payload %d", len(e.Payload))
		}
		out = append(out, e.Payload...)
	}
	return out
}

func relayServerSendData(t *testing.T, bw *bufio.Writer, channel uint32, payload []byte) {
	t.Helper()
	srvWriteBinary(t, bw, mustEnvelopeBytes(t, KindNETCONF, channel, payload))
}

func relayServerCloseWS(bw *bufio.Writer) {
	_, _ = bw.Write([]byte{0x88, 0x00})
	_ = bw.Flush()
}

// relayServerHelloNotify runs the fake-Manager side of agent-hello +
// services-notification that every script starts with.
func relayServerHelloNotify(t *testing.T, br *bufio.Reader, bw *bufio.Writer) {
	t.Helper()
	var discard rawLog
	hello := ctrlServerRead(t, br, &discard)
	if hello.Method != "agent-hello" {
		t.Fatalf("relay fake manager: first method = %q, want agent-hello", hello.Method)
	}
	ctrlServerReply(t, bw, hello.ID, map[string]string{"version": "synthetic-manager-9"})
	notify := ctrlServerRead(t, br, &discard)
	if notify.Method != "services-notification" {
		t.Fatalf("relay fake manager: second method = %q, want services-notification", notify.Method)
	}
	ctrlServerReply(t, bw, notify.ID, map[string]string{})
}

func relayServerSessionRequest(t *testing.T, bw *bufio.Writer, id string, channel uint32, port int) {
	t.Helper()
	ctrlServerSend(t, bw, id, "session-request", map[string]any{
		"protocol": "TCP", "port": port, "ip": "127.0.0.1", "session-id": relayChannelID(channel),
	})
}

// relayServerTermination sends termination-request and asserts the {}
// result reply, per the shared contract.
func relayServerTermination(t *testing.T, br *bufio.Reader, bw *bufio.Writer, id string, channel uint32) {
	t.Helper()
	reply := relayServerTerminationRaw(t, br, bw, id, relayChannelID(channel))
	if reply.ID != id || reply.Error != nil || string(reply.Result) != "{}" {
		t.Fatalf("relay fake manager: termination %s reply = %+v result %s", id, reply, reply.Result)
	}
}

func relayServerTerminationRaw(t *testing.T, br *bufio.Reader, bw *bufio.Writer, id, sessionID string) ControlMessage {
	t.Helper()
	ctrlServerSend(t, bw, id, "termination-request", map[string]any{"session-id": sessionID})
	return relayServerReadControl(t, br)
}

func establishRelayClient(t *testing.T, manager, caPEM, token string) *Client {
	t.Helper()
	ctx, cancel := dialCtx(t, 15*time.Second)
	t.Cleanup(cancel)
	client, _, err := Establish(ctx, EstablishConfig{
		Manager: manager, CAPEM: caPEM, Token: token, MAC: "02:00:00:00:00:77",
		UDI:     UDI{PID: "L-CBD-PRB=", SN: "test-network", VID: "synthetic-version"},
		Version: "synthetic-version",
		Services: []Service{{
			Transport: Transport{FQDNOrIP: "127.0.0.1", Port: 8443, Protocol: "TCP"},
			Type:      "netconf",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func patternBytes(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i % 251)
	}
	return b
}

func waitForRelay(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// closedLoopbackPort returns a loopback port with no listener, so a dial to
// it is refused immediately.
func closedLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return port
}

func TestParseRelayChannel(t *testing.T) {
	for _, tc := range []struct {
		id   string
		want uint32
		ok   bool
	}{
		{"1", 1, true},
		{"42", 42, true},
		{"16777215", 0xffffff, true},
		{"0", 0, false},
		{"16777216", 0, false},
		{"", 0, false},
		{"sess-1", 0, false},
		{"-1", 0, false},
		{"+1", 0, false},
		{" 1", 0, false},
		{"1 ", 0, false},
		{"99999999999999999999999", 0, false},
	} {
		got, ok := parseRelayChannel(tc.id)
		if got != tc.want || ok != tc.ok {
			t.Errorf("parseRelayChannel(%q) = %d,%v want %d,%v", tc.id, got, ok, tc.want, tc.ok)
		}
	}
}

func TestRelaySessionSplicesBytesBothDirections(t *testing.T) {
	caPEM, cert := testPKI(t)
	const bearer = "synthetic-bearer-relay-basic"
	device := startRelayDevice(t, true)
	const large = 70000
	manager := startFakeCallhome(t, cert, bearer, "", func(conn net.Conn, br *bufio.Reader, bw *bufio.Writer) {
		relayServerHelloNotify(t, br, bw)

		relayServerSessionRequest(t, bw, "srv-1", 1, device.port)
		reply := relayServerReadControl(t, br)
		if reply.ID != "srv-1" || reply.Error != nil || string(reply.Result) != "{}" {
			t.Fatalf("session reply = %+v result %s", reply, reply.Result)
		}

		// Manager -> device, split at arbitrary envelope boundaries.
		relayServerSendData(t, bw, 1, []byte("hel"))
		relayServerSendData(t, bw, 1, []byte("lo relay"))
		if got := relayServerReadStream(t, br, 1, len("hello relay")); string(got) != "hello relay" {
			t.Fatalf("echo stream = %q", got)
		}

		// Device -> Manager, larger than one maximum-size payload: the
		// Probe must split it into <=65535-byte envelope payloads that
		// reassemble to the exact byte stream.
		want := patternBytes(large)
		if !device.send(want) {
			t.Fatal("device send failed")
		}
		if got := relayServerReadStream(t, br, 1, large); !bytes.Equal(got, want) {
			t.Fatalf("large device stream mismatch (%d bytes)", len(got))
		}

		relayServerTermination(t, br, bw, "srv-2", 1)
		relayServerCloseWS(bw)
	})
	client := establishRelayClient(t, manager, caPEM, bearer)
	if err := client.Wait(); !errors.Is(err, ErrClosed) {
		t.Fatalf("wait = %v", err)
	}
	_ = client.Close()
	if got := string(device.received()); got != "hello relay" {
		t.Fatalf("device received %q", got)
	}
	wantTransitions := []string{"open 1", "close 1"}
	if got := client.Inventory().Transitions(); len(got) != len(wantTransitions) || got[0] != wantTransitions[0] || got[1] != wantTransitions[1] {
		t.Fatalf("transitions = %q", got)
	}
	if n := client.relayCount(); n != 0 {
		t.Fatalf("bound relays after close = %d", n)
	}
}

func TestRelayDialFailureRepliesErrorAndBindsNothing(t *testing.T) {
	caPEM, cert := testPKI(t)
	const bearer = "synthetic-bearer-relay-dialfail"
	deadPort := closedLoopbackPort(t)
	manager := startFakeCallhome(t, cert, bearer, "", func(conn net.Conn, br *bufio.Reader, bw *bufio.Writer) {
		relayServerHelloNotify(t, br, bw)

		relayServerSessionRequest(t, bw, "srv-1", 5, deadPort)
		reply := relayServerReadControl(t, br)
		if reply.ID != "srv-1" || reply.Result != nil || reply.Error == nil {
			t.Fatalf("dial-failure reply = %+v", reply)
		}
		var rpcErr struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		}
		if err := json.Unmarshal(reply.Error, &rpcErr); err != nil {
			t.Fatalf("dial-failure error body: %v", err)
		}
		if rpcErr.Code != -32000 || rpcErr.Message == "" {
			t.Fatalf("dial-failure error = %+v, want code -32000 with a short message", rpcErr)
		}

		// Nothing was bound: bytes on channel 5 are dropped, not spliced.
		relayServerSendData(t, bw, 5, []byte("ghost-bytes"))
		relayServerCloseWS(bw)
	})
	client := establishRelayClient(t, manager, caPEM, bearer)
	if err := client.Wait(); !errors.Is(err, ErrClosed) {
		t.Fatalf("wait = %v", err)
	}
	_ = client.Close()
	if got := client.Inventory().List(); len(got) != 0 {
		t.Fatalf("dial failure inventoried a session: %+v", got)
	}
	if got := client.Inventory().Transitions(); len(got) != 0 {
		t.Fatalf("dial failure logged transitions: %q", got)
	}
	if got := client.NetconfSkipped(); got != 1 {
		t.Fatalf("unbound channel bytes skipped = %d, want 1 (dropped)", got)
	}
	if n := client.relayCount(); n != 0 {
		t.Fatalf("bound relays = %d", n)
	}
}

func TestRelayInvalidChannelIDRejectedWithoutDial(t *testing.T) {
	caPEM, cert := testPKI(t)
	const bearer = "synthetic-bearer-relay-badid"
	device := startRelayDevice(t, true)
	manager := startFakeCallhome(t, cert, bearer, "", func(conn net.Conn, br *bufio.Reader, bw *bufio.Writer) {
		relayServerHelloNotify(t, br, bw)
		for i, sid := range []string{"not-a-channel", "0"} {
			id := string(rune('a' + i))
			ctrlServerSend(t, bw, "srv-"+id, "session-request", map[string]any{
				"protocol": "TCP", "port": device.port, "ip": "127.0.0.1", "session-id": sid,
			})
			reply := relayServerReadControl(t, br)
			if reply.Result != nil || reply.Error == nil {
				t.Fatalf("session-id %q reply = %+v, want error", sid, reply)
			}
			var rpcErr struct {
				Code int `json:"code"`
			}
			if err := json.Unmarshal(reply.Error, &rpcErr); err != nil || rpcErr.Code != -32602 {
				t.Fatalf("session-id %q error = %s (%v), want code -32602", sid, reply.Error, err)
			}
		}
		relayServerCloseWS(bw)
	})
	client := establishRelayClient(t, manager, caPEM, bearer)
	if err := client.Wait(); !errors.Is(err, ErrClosed) {
		t.Fatalf("wait = %v", err)
	}
	_ = client.Close()
	select {
	case <-device.accepted:
		t.Fatal("device was dialed for an invalid channel id")
	default:
	}
	if got := client.Inventory().Transitions(); len(got) != 0 {
		t.Fatalf("invalid channel logged transitions: %q", got)
	}
}

func TestRelayTerminationClosesDeviceAndIsIdempotent(t *testing.T) {
	caPEM, cert := testPKI(t)
	const bearer = "synthetic-bearer-relay-term"
	device := startRelayDevice(t, true)
	manager := startFakeCallhome(t, cert, bearer, "", func(conn net.Conn, br *bufio.Reader, bw *bufio.Writer) {
		relayServerHelloNotify(t, br, bw)

		relayServerSessionRequest(t, bw, "srv-1", 3, device.port)
		reply := relayServerReadControl(t, br)
		if reply.ID != "srv-1" || reply.Error != nil {
			t.Fatalf("session reply = %+v", reply)
		}
		relayServerSendData(t, bw, 3, []byte("ping"))
		if got := relayServerReadStream(t, br, 3, 4); string(got) != "ping" {
			t.Fatalf("echo = %q", got)
		}

		relayServerTermination(t, br, bw, "srv-2", 3)
		// Idempotent: terminating the same (now unknown) id again is {}.
		relayServerTermination(t, br, bw, "srv-3", 3)
		relayServerCloseWS(bw)
	})
	client := establishRelayClient(t, manager, caPEM, bearer)
	if err := client.Wait(); !errors.Is(err, ErrClosed) {
		t.Fatalf("wait = %v", err)
	}
	_ = client.Close()
	device.waitEOF(t)
	if got := string(device.received()); got != "ping" {
		t.Fatalf("device received %q", got)
	}
	want := []string{"open 3", "close 3", "close-missing 3"}
	got := client.Inventory().Transitions()
	if len(got) != len(want) {
		t.Fatalf("transitions = %q", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("transitions = %q, want %q", got, want)
		}
	}
	if n := client.relayCount(); n != 0 {
		t.Fatalf("bound relays = %d", n)
	}
}

func TestRelayUnknownChannelDataDropped(t *testing.T) {
	caPEM, cert := testPKI(t)
	const bearer = "synthetic-bearer-relay-unknown"
	device := startRelayDevice(t, true)
	manager := startFakeCallhome(t, cert, bearer, "", func(conn net.Conn, br *bufio.Reader, bw *bufio.Writer) {
		relayServerHelloNotify(t, br, bw)

		// No session was ever requested for channel 77: dropped, and the
		// Connection stays healthy enough to open a real session after.
		relayServerSendData(t, bw, 77, []byte("nobody-listens"))
		relayServerSessionRequest(t, bw, "srv-1", 1, device.port)
		reply := relayServerReadControl(t, br)
		if reply.ID != "srv-1" || reply.Error != nil {
			t.Fatalf("session reply = %+v", reply)
		}
		relayServerSendData(t, bw, 1, []byte("real"))
		if got := relayServerReadStream(t, br, 1, 4); string(got) != "real" {
			t.Fatalf("echo = %q", got)
		}
		relayServerTermination(t, br, bw, "srv-2", 1)
		relayServerCloseWS(bw)
	})
	client := establishRelayClient(t, manager, caPEM, bearer)
	if err := client.Wait(); !errors.Is(err, ErrClosed) {
		t.Fatalf("wait = %v", err)
	}
	_ = client.Close()
	if got := client.NetconfSkipped(); got != 1 {
		t.Fatalf("unknown-channel bytes skipped = %d, want 1", got)
	}
	if got := string(device.received()); got != "real" {
		t.Fatalf("device received %q (unknown-channel bytes leaked?)", got)
	}
}

func TestRelayConcurrentSessions(t *testing.T) {
	caPEM, cert := testPKI(t)
	const bearer = "synthetic-bearer-relay-concurrent"
	devA := startRelayDevice(t, true)
	devB := startRelayDevice(t, true)
	manager := startFakeCallhome(t, cert, bearer, "", func(conn net.Conn, br *bufio.Reader, bw *bufio.Writer) {
		relayServerHelloNotify(t, br, bw)

		// Both session-requests go out back-to-back; replies are demuxed by
		// ID because the two dials race each other legitimately.
		relayServerSessionRequest(t, bw, "srv-a", 1, devA.port)
		relayServerSessionRequest(t, bw, "srv-b", 2, devB.port)
		replies := map[string]ControlMessage{}
		for len(replies) < 2 {
			m := relayServerReadControl(t, br)
			replies[m.ID] = m
		}
		for _, id := range []string{"srv-a", "srv-b"} {
			r := replies[id]
			if r.Error != nil || string(r.Result) != "{}" {
				t.Fatalf("session reply %s = %+v result %s", id, r, r.Result)
			}
		}

		wantA, wantB := "alpha-one-end", "bravo-two-end"
		relayServerSendData(t, bw, 1, []byte("alpha-"))
		relayServerSendData(t, bw, 2, []byte("bravo-"))
		relayServerSendData(t, bw, 1, []byte("one"))
		relayServerSendData(t, bw, 2, []byte("two"))
		relayServerSendData(t, bw, 1, []byte("-end"))
		relayServerSendData(t, bw, 2, []byte("-end"))
		gotA, gotB := "", ""
		for len(gotA) < len(wantA) || len(gotB) < len(wantB) {
			e := relayServerReadEnvelope(t, br)
			if e.Kind != KindNETCONF {
				t.Fatalf("concurrent stream got kind %#x", e.Kind)
			}
			switch e.Channel {
			case 1:
				gotA += string(e.Payload)
			case 2:
				gotB += string(e.Payload)
			default:
				t.Fatalf("concurrent stream got channel %d", e.Channel)
			}
		}
		if gotA != wantA || gotB != wantB {
			t.Fatalf("concurrent echoes = %q / %q", gotA, gotB)
		}

		relayServerTermination(t, br, bw, "srv-ta", 1)
		relayServerTermination(t, br, bw, "srv-tb", 2)
		relayServerCloseWS(bw)
	})
	client := establishRelayClient(t, manager, caPEM, bearer)
	if err := client.Wait(); !errors.Is(err, ErrClosed) {
		t.Fatalf("wait = %v", err)
	}
	_ = client.Close()
	if got := string(devA.received()); got != "alpha-one-end" {
		t.Fatalf("device A received %q", got)
	}
	if got := string(devB.received()); got != "bravo-two-end" {
		t.Fatalf("device B received %q", got)
	}
	// Bind/close order between the two racing dials is not significant;
	// the transition set is.
	seen := map[string]bool{}
	for _, tr := range client.Inventory().Transitions() {
		seen[tr] = true
	}
	for _, want := range []string{"open 1", "open 2", "close 1", "close 2"} {
		if !seen[want] {
			t.Fatalf("missing transition %q in %q", want, client.Inventory().Transitions())
		}
	}
	if got := client.NetconfSkipped(); got != 0 {
		t.Fatalf("bound relay bytes counted as skipped: %d", got)
	}
	if n := client.relayCount(); n != 0 {
		t.Fatalf("bound relays = %d", n)
	}
}

func TestRelayConnectionLossCleansUpSessions(t *testing.T) {
	caPEM, cert := testPKI(t)
	const bearer = "synthetic-bearer-relay-connlost"
	device := startRelayDevice(t, true)
	manager := startFakeCallhome(t, cert, bearer, "", func(conn net.Conn, br *bufio.Reader, bw *bufio.Writer) {
		relayServerHelloNotify(t, br, bw)
		relayServerSessionRequest(t, bw, "srv-1", 1, device.port)
		reply := relayServerReadControl(t, br)
		if reply.ID != "srv-1" || reply.Error != nil {
			t.Fatalf("session reply = %+v", reply)
		}
		relayServerSendData(t, bw, 1, []byte("before-loss"))
		if got := relayServerReadStream(t, br, 1, len("before-loss")); string(got) != "before-loss" {
			t.Fatalf("echo = %q", got)
		}
		// Abrupt loss: the fake Manager simply drops the TLS connection
		// (no WebSocket close frame) by returning here.
	})
	client := establishRelayClient(t, manager, caPEM, bearer)
	if err := client.Wait(); err == nil {
		t.Fatal("wait = nil after connection loss, want terminal error")
	}
	_ = client.Close()
	// The Probe must have hung up on the device and unbound the channel.
	device.waitEOF(t)
	if got := string(device.received()); got != "before-loss" {
		t.Fatalf("device received %q", got)
	}
	if got := client.Inventory().List(); len(got) != 0 {
		t.Fatalf("sessions leaked after connection loss: %+v", got)
	}
	want := []string{"open 1", "close 1"}
	got := client.Inventory().Transitions()
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("transitions = %q", got)
	}
	if n := client.relayCount(); n != 0 {
		t.Fatalf("bound relays leaked after connection loss: %d", n)
	}
}

func TestRelayDeviceEOFUnbindsChannel(t *testing.T) {
	caPEM, cert := testPKI(t)
	const bearer = "synthetic-bearer-relay-devicEOF"
	device := startRelayDevice(t, true)
	echoed := make(chan struct{})
	release := make(chan struct{})
	manager := startFakeCallhome(t, cert, bearer, "", func(conn net.Conn, br *bufio.Reader, bw *bufio.Writer) {
		relayServerHelloNotify(t, br, bw)
		relayServerSessionRequest(t, bw, "srv-1", 1, device.port)
		reply := relayServerReadControl(t, br)
		if reply.ID != "srv-1" || reply.Error != nil {
			t.Fatalf("session reply = %+v", reply)
		}
		relayServerSendData(t, bw, 1, []byte("roundtrip"))
		if got := relayServerReadStream(t, br, 1, len("roundtrip")); string(got) != "roundtrip" {
			t.Fatalf("echo = %q", got)
		}
		close(echoed)
		<-release
		// Device EOF is signalled to the Manager (H1): exactly one
		// Probe -> Manager termination-request naming session 1,
		// answered {} like any termination.
		sig := relayServerReadControl(t, br)
		if sig.Method != "termination-request" {
			t.Fatalf("device EOF signal method = %q, want termination-request", sig.Method)
		}
		var sp TerminationRequestParams
		if err := json.Unmarshal(sig.Params, &sp); err != nil || string(sp.SessionID) != "1" {
			t.Fatalf("device EOF signal params = %s (%v), want session-id 1", sig.Params, err)
		}
		ctrlServerReply(t, bw, sig.ID, map[string]string{})
		// By now the device hung up and the Probe unbound channel 1:
		// further Manager bytes on it are dropped, not written anywhere.
		relayServerSendData(t, bw, 1, []byte("after-eof"))
		relayServerCloseWS(bw)
	})
	client := establishRelayClient(t, manager, caPEM, bearer)
	<-echoed
	device.closeConn()
	waitForRelay(t, "device EOF to unbind channel 1", func() bool {
		return len(client.Inventory().List()) == 0 && client.relayCount() == 0
	})
	close(release)
	if err := client.Wait(); !errors.Is(err, ErrClosed) {
		t.Fatalf("wait = %v", err)
	}
	_ = client.Close()
	device.waitEOF(t)
	if got := string(device.received()); got != "roundtrip" {
		t.Fatalf("device received %q", got)
	}
	if got := client.NetconfSkipped(); got != 1 {
		t.Fatalf("post-EOF bytes skipped = %d, want 1", got)
	}
	want := []string{"open 1", "close 1"}
	got := client.Inventory().Transitions()
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("transitions = %q", got)
	}
}
