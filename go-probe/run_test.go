// Runtime (`beacon-probe run`) tests: the autonomous probe loop against a
// multiplexing fake manager over loopback TLS. Every peer, token, and
// credential here is synthetic; no Beacon socket is contacted. The
// real-manager end-to-end lives in run_e2e_test.go.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const runTestEnrollmentSecret = "synthetic-enrollment-secret-run"

// runLogBuffer is a mutex-guarded output sink: the probe loop and its token
// refresher goroutine log concurrently.
type runLogBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (w *runLogBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func (w *runLogBuffer) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.String()
}

func (w *runLogBuffer) contains(s string) bool { return strings.Contains(w.String(), s) }

// runReadClientFrame reads one masked client frame without test-goroutine
// assumptions (safe from the fake's connection goroutines).
func runReadClientFrame(br *bufio.Reader) (byte, bool, []byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(br, h[:]); err != nil {
		return 0, false, nil, err
	}
	fin := h[0]&0x80 != 0
	opcode := h[0] & 0x0F
	if h[1]&0x80 == 0 {
		return 0, false, nil, errors.New("unmasked client frame")
	}
	n := int64(h[1] & 0x7F)
	switch n {
	case 126:
		var e [2]byte
		if _, err := io.ReadFull(br, e[:]); err != nil {
			return 0, false, nil, err
		}
		n = int64(binary.BigEndian.Uint16(e[:]))
	case 127:
		var e [8]byte
		if _, err := io.ReadFull(br, e[:]); err != nil {
			return 0, false, nil, err
		}
		n = int64(binary.BigEndian.Uint64(e[:]))
	}
	if n > maxWSMessage {
		return 0, false, nil, ErrMessageTooLarge
	}
	var key [4]byte
	if _, err := io.ReadFull(br, key[:]); err != nil {
		return 0, false, nil, err
	}
	payload := make([]byte, int(n))
	if _, err := io.ReadFull(br, payload); err != nil {
		return 0, false, nil, err
	}
	for i := range payload {
		payload[i] ^= key[i&3]
	}
	return opcode, fin, payload, nil
}

// runWriteServerFrame writes one unmasked server frame and flushes.
func runWriteServerFrame(bw *bufio.Writer, opcode byte, payload []byte) error {
	b0 := opcode & 0x0F
	b0 |= 0x80
	if err := bw.WriteByte(b0); err != nil {
		return err
	}
	switch {
	case len(payload) <= 125:
		if err := bw.WriteByte(byte(len(payload))); err != nil {
			return err
		}
	case len(payload) <= 65535:
		if err := bw.WriteByte(126); err != nil {
			return err
		}
		var e [2]byte
		binary.BigEndian.PutUint16(e[:], uint16(len(payload)))
		if _, err := bw.Write(e[:]); err != nil {
			return err
		}
	default:
		if err := bw.WriteByte(127); err != nil {
			return err
		}
		var e [8]byte
		binary.BigEndian.PutUint64(e[:], uint64(len(payload)))
		if _, err := bw.Write(e[:]); err != nil {
			return err
		}
	}
	if _, err := bw.Write(payload); err != nil {
		return err
	}
	return bw.Flush()
}

func runEnvelopeBytes(kind byte, channel uint32, payload []byte) []byte {
	b, err := (Envelope{Kind: kind, Channel: channel, Payload: payload}).MarshalBinary()
	if err != nil {
		panic(err)
	}
	return b
}

// fakeRunConn is one accepted fake-manager connection and everything the
// probe sent on it, recorded under mu.
type fakeRunConn struct {
	conn       net.Conn
	br         *bufio.Reader
	bw         *bufio.Writer
	writeMu    sync.Mutex
	acceptedAt time.Time

	mu           sync.Mutex
	auth         string
	hello        *AgentHelloParams
	services     *ServicesNotificationParams
	tokenReqs    int
	ch1          []byte
	replies      []ControlMessage
	closedAt     time.Time
	probeHelloCh chan struct{}
	probeHello1  sync.Once
	readyCh      chan struct{}
	readyOnce    sync.Once
	closedCh     chan struct{}
	closeOnce    sync.Once
}

func (c *fakeRunConn) markClosed() {
	c.mu.Lock()
	if c.closedAt.IsZero() {
		c.closedAt = time.Now()
	}
	c.mu.Unlock()
	c.closeOnce.Do(func() { close(c.closedCh) })
}

func (c *fakeRunConn) writeFrame(opcode byte, payload []byte) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = runWriteServerFrame(c.bw, opcode, payload)
}

func (c *fakeRunConn) writeBinary(payload []byte) { c.writeFrame(0x2, payload) }

func (c *fakeRunConn) replyControl(id string, result any) {
	rb, err := json.Marshal(result)
	if err != nil {
		return
	}
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": id, "result": json.RawMessage(rb),
	})
	if err != nil {
		return
	}
	c.writeBinary(runEnvelopeBytes(KindControl, 0, body))
}

func (c *fakeRunConn) replyControlError(id string, code int) {
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": id,
		"error": map[string]any{"code": code, "message": "synthetic-error"},
	})
	if err != nil {
		return
	}
	c.writeBinary(runEnvelopeBytes(KindControl, 0, body))
}

func (c *fakeRunConn) sendControl(id, method string, params any) {
	pb, err := json.Marshal(params)
	if err != nil {
		return
	}
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": id, "method": method, "params": json.RawMessage(pb),
	})
	if err != nil {
		return
	}
	c.writeBinary(runEnvelopeBytes(KindControl, 0, body))
}

func (c *fakeRunConn) sendNetconf(channel uint32, payload []byte) {
	c.writeBinary(runEnvelopeBytes(KindNETCONF, channel, payload))
}

// closeFromServer ends the Connection the way a manager shutdown would:
// a WS close frame, then TCP teardown.
func (c *fakeRunConn) closeFromServer() {
	c.mu.Lock()
	c.closedAt = time.Now()
	c.mu.Unlock()
	c.writeFrame(0x8, []byte{0x03, 0xE8})
	_ = c.conn.Close()
}

func (c *fakeRunConn) authHeader() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.auth
}

func (c *fakeRunConn) helloParams() *AgentHelloParams {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hello
}

func (c *fakeRunConn) servicesParams() *ServicesNotificationParams {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.services
}

func (c *fakeRunConn) tokenCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.tokenReqs
}

func (c *fakeRunConn) ch1Bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.ch1...)
}

func (c *fakeRunConn) replyFor(id string) (ControlMessage, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, r := range c.replies {
		if r.ID == id {
			return r, true
		}
	}
	return ControlMessage{}, false
}

func (c *fakeRunConn) closedTime() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closedAt
}

// fakeManager is a multiplexing fake callhome manager: it accepts repeated
// Connections (reconnect tests), demultiplexes control frames by method/ID,
// answers agent-hello/services-notification/token-request, records replies
// to its own session/termination requests, and records NETCONF bytes.
type fakeManager struct {
	t    *testing.T
	ln   net.Listener
	addr string

	mu           sync.Mutex
	conns        []*fakeRunConn
	attempts     int
	acceptTokens map[string]bool
	refreshed    string
	helloVersion string
}

func listenFakeManager(t *testing.T, addr string, cert tls.Certificate, caPEM string, acceptTokens []string, refreshed string) *fakeManager {
	t.Helper()
	ln, err := tls.Listen("tcp", addr, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	fm := &fakeManager{
		t: t, ln: ln, addr: ln.Addr().String(),
		acceptTokens: map[string]bool{},
		refreshed:    refreshed,
		helloVersion: "synthetic-manager-9",
	}
	for _, tok := range acceptTokens {
		fm.acceptTokens[tok] = true
	}
	go fm.acceptLoop()
	return fm
}

func startFakeManager(t *testing.T, cert tls.Certificate, caPEM string, acceptTokens []string, refreshed string) *fakeManager {
	t.Helper()
	return listenFakeManager(t, "127.0.0.1:0", cert, caPEM, acceptTokens, refreshed)
}

func (fm *fakeManager) acceptLoop() {
	for {
		conn, err := fm.ln.Accept()
		if err != nil {
			return
		}
		go fm.handle(conn)
	}
}

func (fm *fakeManager) handle(conn net.Conn) {
	acceptedAt := time.Now()
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(conn)
	bw := bufio.NewWriter(conn)
	reqLine, headers := readHTTPRequest(fm.t, br)
	parts := strings.SplitN(reqLine, " ", 3)
	auth := headers["authorization"]
	fm.mu.Lock()
	fm.attempts++
	fm.mu.Unlock()
	authorized := len(parts) == 3 && parts[0] == "GET" && parts[1] == CallhomePath &&
		strings.EqualFold(headers["upgrade"], "websocket") &&
		hasToken(headers["connection"], "upgrade") &&
		headers["sec-websocket-version"] == "13" &&
		headers["sec-websocket-key"] != ""
	token := strings.TrimPrefix(auth, "Bearer ")
	if !authorized || auth == token || !fm.acceptTokens[token] {
		status := "HTTP/1.1 401 Unauthorized\r\n"
		if !authorized {
			status = "HTTP/1.1 400 Bad Request\r\n"
		}
		_, _ = bw.WriteString(status + "Content-Length: 0\r\nConnection: close\r\n\r\n")
		_ = bw.Flush()
		return
	}
	_, _ = bw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + correctAccept(headers["sec-websocket-key"]) + "\r\n\r\n")
	if err := bw.Flush(); err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	c := &fakeRunConn{
		conn: conn, br: br, bw: bw, acceptedAt: acceptedAt,
		auth: auth, probeHelloCh: make(chan struct{}),
		readyCh: make(chan struct{}), closedCh: make(chan struct{}),
	}
	fm.mu.Lock()
	fm.conns = append(fm.conns, c)
	fm.mu.Unlock()
	defer c.markClosed()
	stream := &EnvelopeStream{}
	for {
		opcode, _, payload, err := runReadClientFrame(br)
		if err != nil {
			return
		}
		switch opcode {
		case 0x8:
			return
		case 0x9:
			c.writeFrame(0xA, payload)
			continue
		case 0xA:
			continue
		case 0x2:
		default:
			return
		}
		envs, err := stream.Feed(payload)
		if err != nil {
			return
		}
		for _, e := range envs {
			if !fm.handleEnvelope(c, e) {
				return
			}
		}
	}
}

// handleEnvelope processes one client envelope; false ends the connection.
func (fm *fakeManager) handleEnvelope(c *fakeRunConn, e Envelope) bool {
	if e.Kind == KindNETCONF {
		c.mu.Lock()
		if e.Channel == 1 {
			c.ch1 = append(c.ch1, e.Payload...)
		}
		c.mu.Unlock()
		if e.Channel == 1 && bytes.Contains(e.Payload, []byte("controller-oa-system")) {
			c.probeHello1.Do(func() { close(c.probeHelloCh) })
		}
		return true
	}
	msg, err := e.DecodeControl()
	if err != nil {
		return true
	}
	switch msg.Method {
	case "agent-hello":
		var p AgentHelloParams
		_ = json.Unmarshal(msg.Params, &p)
		c.mu.Lock()
		c.hello = &p
		c.mu.Unlock()
		c.replyControl(msg.ID, map[string]string{"version": fm.helloVersion})
	case "services-notification":
		var p ServicesNotificationParams
		_ = json.Unmarshal(msg.Params, &p)
		c.mu.Lock()
		c.services = &p
		c.mu.Unlock()
		c.replyControl(msg.ID, map[string]string{})
		c.readyOnce.Do(func() { close(c.readyCh) })
	case "token-request":
		c.mu.Lock()
		c.tokenReqs++
		c.mu.Unlock()
		c.replyControl(msg.ID, map[string]string{"jwt-token": fm.refreshed})
	case "":
		c.mu.Lock()
		c.replies = append(c.replies, msg)
		c.mu.Unlock()
	default:
		c.replyControlError(msg.ID, -32601)
	}
	return true
}

func (fm *fakeManager) connCount() int {
	fm.mu.Lock()
	defer fm.mu.Unlock()
	return len(fm.conns)
}

func (fm *fakeManager) attemptCount() int {
	fm.mu.Lock()
	defer fm.mu.Unlock()
	return fm.attempts
}

// waitConn polls until the idx-th (0-based) accepted connection exists.
func (fm *fakeManager) waitConn(t *testing.T, idx int) *fakeRunConn {
	t.Helper()
	var c *fakeRunConn
	waitForRunCondition(t, "fake connection", func() bool {
		fm.mu.Lock()
		defer fm.mu.Unlock()
		if len(fm.conns) > idx {
			c = fm.conns[idx]
			return true
		}
		return false
	})
	return c
}

func waitForRunCondition(t *testing.T, what string, cond func() bool) {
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

func waitClosedRun(t *testing.T, c *fakeRunConn) {
	t.Helper()
	select {
	case <-c.closedCh:
	case <-time.After(10 * time.Second):
		t.Fatal("fake connection never closed")
	}
}

// runEnrollment builds synthetic enrollment state for manager/caPEM.
func runEnrollment(manager, caPEM string) Enrollment {
	sum := sha256.Sum256([]byte(caPEM))
	return Enrollment{
		Manager:     manager,
		NetworkID:   "test-network",
		NetworkName: "lab",
		KeyID:       "test-key",
		Secret:      runTestEnrollmentSecret,
		CASHA256:    hex.EncodeToString(sum[:]),
		CAPEM:       caPEM,
		ProductID:   "L-CBD-PRB=",
		Version:     "synthetic-version",
	}
}

func runProbeConfig(e Enrollment, token, mac string) probeRunConfig {
	return probeRunConfig{
		Enrollment:           e,
		Token:                token,
		MAC:                  mac,
		BackoffBase:          5 * time.Millisecond,
		BackoffCap:           25 * time.Millisecond,
		TokenRefreshInterval: time.Hour, // steady unless a test opts in
		ServicePort:          8443,
	}
}

// startProbeRun launches runProbe in the background with a cancellable ctx.
func startProbeRun(cfg probeRunConfig) (context.CancelFunc, chan error, *runLogBuffer) {
	ctx, cancel := context.WithCancel(context.Background())
	out := &runLogBuffer{}
	done := make(chan error, 1)
	go func() { done <- runProbe(ctx, cfg, out) }()
	return cancel, done, out
}

func waitRunDone(t *testing.T, done chan error) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runProbe = %v, want clean nil", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("runProbe did not exit after cancel")
	}
}

func assertRunOutputClean(t *testing.T, out *runLogBuffer, secrets ...string) {
	t.Helper()
	s := out.String()
	for _, secret := range secrets {
		if secret != "" && strings.Contains(s, secret) {
			t.Fatal("secret leaked into run output")
		}
	}
}

func TestRunProbeHelloServicesNetconfCleanShutdown(t *testing.T) {
	caPEM, cert := testPKI(t)
	const initial = "synthetic-bearer-run-1"
	const refreshed = "synthetic-bearer-run-2"
	fm := startFakeManager(t, cert, caPEM, []string{initial, refreshed}, refreshed)
	cfg := runProbeConfig(runEnrollment(fm.addr, caPEM), initial, "02:00:00:00:00:41")
	obs := testObservation(t)
	cfg.Observation = &obs
	cancel, done, out := startProbeRun(cfg)

	conn := fm.waitConn(t, 0)
	select {
	case <-conn.readyCh:
	case <-time.After(10 * time.Second):
		t.Fatal("services-notification never arrived")
	}
	hello := conn.helloParams()
	if hello == nil {
		t.Fatal("agent-hello params missing")
	}
	if hello.MAC != "02:00:00:00:00:41" || hello.Version != "synthetic-version" ||
		hello.UDI.PID != "L-CBD-PRB=" || hello.UDI.SN != "test-network" || hello.UDI.VID != "synthetic-version" {
		t.Fatalf("agent-hello = %+v", hello)
	}
	svcs := conn.servicesParams()
	if svcs == nil || len(svcs.Services) != 1 || svcs.Services[0].Type != "netconf" ||
		svcs.Services[0].Transport.Protocol != "TCP" {
		t.Fatalf("services = %+v", svcs)
	}
	select {
	case <-conn.probeHelloCh:
	case <-time.After(10 * time.Second):
		t.Fatal("probe NETCONF hello never arrived on channel 1")
	}

	// Manager hello + discovery get on the controller channel: the probe
	// serves the configured observation read-only.
	mgrHello := `<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities><session-id>7</session-id></hello>`
	getRPC := `<rpc message-id="7" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><get><filter type="subtree"><system xmlns="urn:example:beacon:controller-oa-system"/></filter></get></rpc>`
	helloWire, _ := EncodeNETCONF10([]byte(mgrHello), 0)
	getWire, _ := EncodeNETCONF10([]byte(getRPC), 0)
	conn.sendNetconf(1, helloWire)
	conn.sendNetconf(1, getWire)
	waitForRunCondition(t, "netconf data reply", func() bool {
		return bytes.Contains(conn.ch1Bytes(), []byte("lab-switch-01")) &&
			bytes.Contains(conn.ch1Bytes(), []byte(`message-id="7"`))
	})
	if got := conn.tokenCount(); got != 0 {
		t.Fatalf("token requests = %d with 1h interval, want 0", got)
	}

	cancel()
	waitRunDone(t, done)
	waitClosedRun(t, conn)
	assertRunOutputClean(t, out, initial, refreshed, runTestEnrollmentSecret)
}

func TestRunProbeRelaySessionTerminationAndNoObservationSurvives(t *testing.T) {
	caPEM, cert := testPKI(t)
	const initial = "synthetic-bearer-run-relay"
	fm := startFakeManager(t, cert, caPEM, []string{initial}, "synthetic-unused")
	device := startRelayDevice(t, true)
	cfg := runProbeConfig(runEnrollment(fm.addr, caPEM), initial, "02:00:00:00:00:42")
	// No observation configured: the CLI default. A discovery get must not
	// tear the Connection down (the run handler drops unservable NETCONF
	// messages; it never fabricates data).
	cancel, done, out := startProbeRun(cfg)
	conn := fm.waitConn(t, 0)
	select {
	case <-conn.readyCh:
	case <-time.After(10 * time.Second):
		t.Fatal("services-notification never arrived")
	}

	mgrHello := `<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capabilities></capabilities><session-id>9</session-id></hello>`
	getRPC := `<rpc message-id="9" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><get/></rpc>`
	helloWire, _ := EncodeNETCONF10([]byte(mgrHello), 0)
	getWire, _ := EncodeNETCONF10([]byte(getRPC), 0)
	conn.sendNetconf(1, helloWire)
	conn.sendNetconf(1, getWire)
	time.Sleep(100 * time.Millisecond)

	// Relay Session: manager asks the probe to dial the synthetic device.
	conn.sendControl("srv-1", "session-request", map[string]any{
		"protocol": "TCP", "port": device.port, "ip": "127.0.0.1", "session-id": "1",
	})
	waitForRunCondition(t, "session-request reply", func() bool {
		_, ok := conn.replyFor("srv-1")
		return ok
	})
	rep, _ := conn.replyFor("srv-1")
	if rep.Error != nil {
		t.Fatalf("session-request reply error: %s", rep.Error)
	}

	// Manager bytes splice to the device; the echo device answers back
	// through the same channel.
	conn.sendNetconf(1, []byte("relay-probe-bytes"))
	waitForRunCondition(t, "device receives relay bytes", func() bool {
		return bytes.Contains(device.received(), []byte("relay-probe-bytes"))
	})
	waitForRunCondition(t, "manager receives echo", func() bool {
		return bytes.Contains(conn.ch1Bytes(), []byte("relay-probe-bytes"))
	})

	conn.sendControl("srv-2", "termination-request", map[string]any{"session-id": "1"})
	waitForRunCondition(t, "termination reply", func() bool {
		_, ok := conn.replyFor("srv-2")
		return ok
	})
	rep, _ = conn.replyFor("srv-2")
	if rep.Error != nil {
		t.Fatalf("termination reply error: %s", rep.Error)
	}
	device.waitEOF(t)

	// The Connection survived the observation-less get and the relay cycle.
	if got := fm.connCount(); got != 1 {
		t.Fatalf("connections = %d, want the single original Connection", got)
	}
	cancel()
	waitRunDone(t, done)
	waitClosedRun(t, conn)
	assertRunOutputClean(t, out, initial, runTestEnrollmentSecret)
}

func TestRunProbeTokenRefreshRotatesReconnectToken(t *testing.T) {
	caPEM, cert := testPKI(t)
	const initial = "synthetic-bearer-run-old"
	const refreshed = "synthetic-bearer-run-new"
	fm := startFakeManager(t, cert, caPEM, []string{initial, refreshed}, refreshed)
	cfg := runProbeConfig(runEnrollment(fm.addr, caPEM), initial, "02:00:00:00:00:43")
	cfg.TokenRefreshInterval = 10 * time.Millisecond
	cancel, done, out := startProbeRun(cfg)

	conn1 := fm.waitConn(t, 0)
	select {
	case <-conn1.readyCh:
	case <-time.After(10 * time.Second):
		t.Fatal("services-notification never arrived")
	}
	waitForRunCondition(t, "token-request refresh", func() bool { return conn1.tokenCount() >= 1 })
	// Let the reply land in the probe's cache before dropping it; the fake
	// counts the request before replying, and the round trip is loopback.
	time.Sleep(100 * time.Millisecond)
	conn1.closeFromServer()

	conn2 := fm.waitConn(t, 1)
	if got := conn2.authHeader(); got != "Bearer "+refreshed {
		t.Fatalf("reconnect authorization = %q, want the refreshed token", got)
	}
	select {
	case <-conn2.readyCh:
	case <-time.After(10 * time.Second):
		t.Fatal("reconnect services never arrived")
	}
	if h := conn2.helloParams(); h == nil || h.MAC != "02:00:00:00:00:43" {
		t.Fatalf("reconnect hello = %+v", h)
	}
	cancel()
	waitRunDone(t, done)
	assertRunOutputClean(t, out, initial, refreshed, runTestEnrollmentSecret)
}

func TestRunProbeReconnectsWithBoundedBackoff(t *testing.T) {
	caPEM, cert := testPKI(t)
	const initial = "synthetic-bearer-run-reconnect"
	fm := startFakeManager(t, cert, caPEM, []string{initial}, "synthetic-unused")
	cfg := runProbeConfig(runEnrollment(fm.addr, caPEM), initial, "02:00:00:00:00:44")
	cfg.BackoffBase = 60 * time.Millisecond
	cfg.BackoffCap = 60 * time.Millisecond
	cancel, done, out := startProbeRun(cfg)

	conn1 := fm.waitConn(t, 0)
	select {
	case <-conn1.readyCh:
	case <-time.After(10 * time.Second):
		t.Fatal("services-notification never arrived")
	}
	conn1.closeFromServer()
	closedAt := conn1.closedTime()

	conn2 := fm.waitConn(t, 1)
	// The reconnect waited roughly the configured backoff rather than
	// spinning (timers never fire early; 40ms allows scheduling slack on
	// the 60ms base).
	if delta := conn2.acceptedAt.Sub(closedAt); delta < 40*time.Millisecond {
		t.Fatalf("reconnect after %v, want >= ~60ms backoff", delta)
	}
	select {
	case <-conn2.readyCh:
	case <-time.After(10 * time.Second):
		t.Fatal("reconnect services never arrived")
	}
	cancel()
	waitRunDone(t, done)
	assertRunOutputClean(t, out, initial, runTestEnrollmentSecret)
}

func TestRunProbeDialsThroughManagerDownThenUp(t *testing.T) {
	caPEM, cert := testPKI(t)
	// Reserve a port, then close it: the probe's first dials are refused.
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probeLn.Addr().String()
	_ = probeLn.Close()

	const initial = "synthetic-bearer-run-late"
	cfg := runProbeConfig(runEnrollment(addr, caPEM), initial, "02:00:00:00:00:45")
	cfg.BackoffBase = 20 * time.Millisecond
	cfg.BackoffCap = 50 * time.Millisecond
	cancel, done, out := startProbeRun(cfg)
	time.Sleep(200 * time.Millisecond) // several refused dials + backoffs

	fm := listenFakeManager(t, addr, cert, caPEM, []string{initial}, "synthetic-unused")
	conn := fm.waitConn(t, 0)
	select {
	case <-conn.readyCh:
	case <-time.After(10 * time.Second):
		t.Fatal("probe never connected after manager came up")
	}
	cancel()
	waitRunDone(t, done)
	assertRunOutputClean(t, out, initial, runTestEnrollmentSecret)
}

func TestRunProbeShutdownDuringLongBackoff(t *testing.T) {
	caPEM, _ := testPKI(t)
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probeLn.Addr().String()
	_ = probeLn.Close()

	cfg := runProbeConfig(runEnrollment(addr, caPEM), "synthetic-bearer-run-down", "02:00:00:00:00:46")
	cfg.BackoffBase = time.Hour
	cfg.BackoffCap = time.Hour
	cancel, done, out := startProbeRun(cfg)
	time.Sleep(100 * time.Millisecond) // first dial refused; now in backoff
	cancel()
	waitRunDone(t, done)
	assertRunOutputClean(t, out, "synthetic-bearer-run-down", runTestEnrollmentSecret)
}

func TestRunProbeAuthFailureRetriesWithoutLeakingSecrets(t *testing.T) {
	caPEM, cert := testPKI(t)
	fm := startFakeManager(t, cert, caPEM, []string{"synthetic-expected-token"}, "synthetic-unused")
	const secretToken = "synthetic-SECRET-token-run-999"
	cfg := runProbeConfig(runEnrollment(fm.addr, caPEM), secretToken, "02:00:00:00:00:47")
	cancel, done, out := startProbeRun(cfg)
	waitForRunCondition(t, "repeated unauthorized attempts", func() bool { return fm.attemptCount() >= 2 })
	cancel()
	waitRunDone(t, done)
	assertRunOutputClean(t, out, secretToken, runTestEnrollmentSecret)
}

func TestRunProbeValidationIsSecretFree(t *testing.T) {
	caPEM, _ := testPKI(t)
	const token = "synthetic-SECRET-token-validation"
	base := runEnrollment("127.0.0.1:8443", caPEM)
	cases := []struct {
		name   string
		mutate func(c *probeRunConfig)
	}{
		{"ca-pin-mismatch", func(c *probeRunConfig) { c.Enrollment.CASHA256 = strings.Repeat("0", 64) }},
		{"bad-mac", func(c *probeRunConfig) { c.MAC = "not-a-mac" }},
		{"cap-below-base", func(c *probeRunConfig) { c.BackoffBase = time.Second; c.BackoffCap = time.Millisecond }},
		{"missing-version", func(c *probeRunConfig) { c.Enrollment.Version = "" }},
		// Empty token selects fetch mode; without enrolled key material
		// there is nothing to fetch with, so validation still fails.
		{"empty-token-no-key", func(c *probeRunConfig) { c.Token = ""; c.Enrollment.KeyID = ""; c.Enrollment.Secret = "" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := runProbeConfig(base, token, "02:00:00:00:00:48")
			tc.mutate(&cfg)
			out := &runLogBuffer{}
			err := runProbe(context.Background(), cfg, out)
			if err == nil {
				t.Fatal("invalid config accepted")
			}
			if strings.Contains(err.Error(), token) || strings.Contains(err.Error(), runTestEnrollmentSecret) ||
				out.contains(token) || out.contains(runTestEnrollmentSecret) {
				t.Fatal("validation leaked a secret")
			}
		})
	}
}

func TestRunCommandTokenResolutionAndErrors(t *testing.T) {
	caPEM, _ := testPKI(t)
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	if err := saveState(state, runEnrollment("127.0.0.1:1", caPEM)); err != nil {
		t.Fatal(err)
	}
	out := &runLogBuffer{}

	// No token file, no env: fetch mode selects the initial-access
	// exchange from the enrolled key, so token resolution passes and
	// validation reaches the MAC check (bad MAC proves the path).
	t.Setenv("BEACON_PROBE_TOKEN", "")
	err := runRun([]string{"--state", state, "--mac", "not-a-mac"}, out)
	if err == nil || !strings.Contains(err.Error(), "valid --mac") {
		t.Fatalf("fetch-mode err = %v, want MAC validation (proves fetch mode accepted)", err)
	}
	if strings.Contains(err.Error(), runTestEnrollmentSecret) {
		t.Fatal("error leaked enrollment secret")
	}

	// Env token with illegal characters is rejected without echoing it.
	bad := "bad token with spaces"
	t.Setenv("BEACON_PROBE_TOKEN", bad)
	err = runRun([]string{"--state", state, "--mac", "02:00:00:00:00:49"}, out)
	if err == nil || strings.Contains(err.Error(), bad) {
		t.Fatalf("bad env token err = %v", err)
	}

	// A token file wins over the (bad) env value and reaches MAC validation.
	tokenFile := filepath.Join(dir, "token")
	fileToken := "synthetic-file-token-run"
	if err := os.WriteFile(tokenFile, []byte(fileToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err = runRun([]string{"--state", state, "--token-file", tokenFile, "--mac", "not-a-mac"}, out)
	if err == nil || !strings.Contains(err.Error(), "valid --mac") {
		t.Fatalf("file token + bad mac err = %v, want MAC validation (proves file token accepted)", err)
	}
	if strings.Contains(err.Error(), fileToken) || out.contains(fileToken) {
		t.Fatal("file token leaked")
	}

	// Positional arguments are rejected.
	if err := runRun([]string{"--state", state, "extra"}, out); err == nil {
		t.Fatal("positional argument accepted")
	}
}
