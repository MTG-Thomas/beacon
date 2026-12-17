package callhome

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/relay"
	"github.com/MTG-Thomas/beacon/manager/internal/session"
	"github.com/MTG-Thomas/beacon/manager/internal/store"
)

// relayProbe is a fake Probe implementing the Probe half of the shared
// relay contract over the real WebSocket test connection: on
// session-request it dials the Device (10s timeout), replies {} (or a
// -32000 error), splices raw 0x21 payloads both ways, and on
// termination-request closes the Device connection and replies {}.
// Its goroutines return errors instead of calling t.Fatal.
type relayProbe struct {
	p *fakeProbe

	wmu     sync.Mutex // frame writes
	mmu     sync.Mutex // devices + terms
	devices map[string]net.Conn
	terms   []string
	seq     int
}

func (r *relayProbe) writeFrame(opcode byte, payload []byte) error {
	r.wmu.Lock()
	defer r.wmu.Unlock()
	var key [4]byte
	key[0], key[1], key[2], key[3] = 0x11, 0x22, 0x33, 0x44
	b0 := opcode | 0x80
	var hdr []byte
	switch {
	case len(payload) <= 125:
		hdr = []byte{b0, 0x80 | byte(len(payload))}
	case len(payload) <= 65535:
		hdr = []byte{b0, 0x80 | 126, 0, 0}
		binary.BigEndian.PutUint16(hdr[2:4], uint16(len(payload)))
	default:
		hdr = []byte{b0, 0x80 | 127, 0, 0, 0, 0, 0, 0, 0, 0}
		binary.BigEndian.PutUint64(hdr[2:10], uint64(len(payload)))
	}
	hdr = append(hdr, key[:]...)
	masked := make([]byte, len(payload))
	for i, b := range payload {
		masked[i] = b ^ key[i&3]
	}
	_ = r.p.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := r.p.bw.Write(hdr); err != nil {
		return err
	}
	if _, err := r.p.bw.Write(masked); err != nil {
		return err
	}
	return r.p.bw.Flush()
}

func (r *relayProbe) writeBinary(payload []byte) error {
	return r.writeFrame(0x2, payload)
}

func (r *relayProbe) readFrame() (byte, bool, []byte, error) {
	_ = r.p.conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	var h [2]byte
	if _, err := io.ReadFull(r.p.br, h[:]); err != nil {
		return 0, false, nil, err
	}
	fin := h[0]&0x80 != 0
	opcode := h[0] & 0x0F
	n := int64(h[1] & 0x7F)
	switch n {
	case 126:
		var e [2]byte
		if _, err := io.ReadFull(r.p.br, e[:]); err != nil {
			return 0, false, nil, err
		}
		n = int64(binary.BigEndian.Uint16(e[:]))
	case 127:
		var e [8]byte
		if _, err := io.ReadFull(r.p.br, e[:]); err != nil {
			return 0, false, nil, err
		}
		n = int64(binary.BigEndian.Uint64(e[:]))
	}
	payload := make([]byte, int(n))
	if _, err := io.ReadFull(r.p.br, payload); err != nil {
		return 0, false, nil, err
	}
	return opcode, fin, payload, nil
}

func (r *relayProbe) readMessage() ([]byte, error) {
	var msg []byte
	fragmented := false
	for {
		opcode, fin, payload, err := r.readFrame()
		if err != nil {
			return nil, err
		}
		switch opcode {
		case 0x8:
			return nil, errors.New("relayProbe: server closed")
		case 0x9:
			if err := r.writeFrame(0xA, payload); err != nil {
				return nil, err
			}
		case 0xA:
		case 0x2:
			if fragmented {
				return nil, errors.New("relayProbe: new message before final fragment")
			}
			msg = payload
			if !fin {
				fragmented = true
				continue
			}
			return msg, nil
		case 0x0:
			msg = append(msg, payload...)
			if fin {
				return msg, nil
			}
		default:
			return nil, fmt.Errorf("relayProbe: opcode %d", opcode)
		}
	}
}

func (r *relayProbe) replyResult(id string) error {
	body, err := encodeResult(id, map[string]string{})
	if err != nil {
		return err
	}
	wire, err := (Envelope{Kind: KindControl, Channel: 0, Payload: body}).MarshalBinary()
	if err != nil {
		return err
	}
	return r.writeBinary(wire)
}

func (r *relayProbe) replyError(id string, code int, message string) error {
	body, err := encodeError(id, code, message)
	if err != nil {
		return err
	}
	wire, err := (Envelope{Kind: KindControl, Channel: 0, Payload: body}).MarshalBinary()
	if err != nil {
		return err
	}
	return r.writeBinary(wire)
}

func (r *relayProbe) spliceToManager(dev net.Conn, channel uint32) {
	sid := strconv.FormatUint(uint64(channel), 10)
	buf := make([]byte, 4096)
	for {
		n, err := dev.Read(buf)
		if n > 0 {
			wire, merr := (Envelope{Kind: KindNETCONF, Channel: channel, Payload: append([]byte(nil), buf[:n]...)}).MarshalBinary()
			if merr != nil {
				return
			}
			if werr := r.writeBinary(wire); werr != nil {
				return
			}
		}
		if err != nil {
			// Device EOF: signal peer EOF to the Manager with a
			// termination-request for this session-id (the frozen
			// H1 signal), unless the Manager already terminated
			// the session (device unregistered by the handler).
			r.mmu.Lock()
			cur, ok := r.devices[sid]
			if ok && cur == dev {
				delete(r.devices, sid)
				r.mmu.Unlock()
				r.sendPeerTermination(sid)
			} else {
				r.mmu.Unlock()
			}
			return
		}
	}
}

// sendPeerTermination emits one Probe -> Manager termination-request.
func (r *relayProbe) sendPeerTermination(sid string) {
	r.mmu.Lock()
	r.seq++
	id := "probe-term-" + strconv.Itoa(r.seq)
	r.mmu.Unlock()
	params, err := json.Marshal(TerminationRequestParams{SessionID: SessionID(sid)})
	if err != nil {
		return
	}
	body, err := json.Marshal(wireRequest{Version: "2.0", ID: id, Method: "termination-request", Params: params})
	if err != nil {
		return
	}
	wire, err := (Envelope{Kind: KindControl, Channel: 0, Payload: body}).MarshalBinary()
	if err != nil {
		return
	}
	_ = r.writeBinary(wire)
}

func (r *relayProbe) serve() error {
	stream := &EnvelopeStream{}
	for {
		msg, err := r.readMessage()
		if err != nil {
			return err
		}
		envs, err := stream.Feed(msg)
		if err != nil {
			return err
		}
		for _, e := range envs {
			switch e.Kind {
			case KindControl:
				if e.Channel != 0 {
					return errors.New("relayProbe: control off channel 0")
				}
				m, derr := e.DecodeControl()
				if derr != nil {
					return derr
				}
				if m.Method == "" {
					// Reply to our peer-EOF termination: discard.
					continue
				}
				switch m.Method {
				case "session-request":
					var p SessionRequestParams
					if err := json.Unmarshal(m.Params, &p); err != nil {
						if werr := r.replyError(m.ID, -32602, "invalid params"); werr != nil {
							return werr
						}
						continue
					}
					addr := net.JoinHostPort(p.IP, strconv.Itoa(p.Port))
					dev, derr := net.DialTimeout("tcp", addr, 10*time.Second)
					if derr != nil {
						if werr := r.replyError(m.ID, -32000, "device unreachable"); werr != nil {
							return werr
						}
						continue
					}
					sid := string(p.SessionID)
					r.mmu.Lock()
					r.devices[sid] = dev
					r.mmu.Unlock()
					ch, _ := strconv.ParseUint(sid, 10, 32)
					go r.spliceToManager(dev, uint32(ch))
					if werr := r.replyResult(m.ID); werr != nil {
						return werr
					}
				case "termination-request":
					var p TerminationRequestParams
					if err := json.Unmarshal(m.Params, &p); err != nil {
						if werr := r.replyError(m.ID, -32602, "invalid params"); werr != nil {
							return werr
						}
						continue
					}
					sid := string(p.SessionID)
					r.mmu.Lock()
					r.terms = append(r.terms, sid)
					dev := r.devices[sid]
					delete(r.devices, sid)
					r.mmu.Unlock()
					if dev != nil {
						_ = dev.Close()
					}
					if werr := r.replyResult(m.ID); werr != nil {
						return werr
					}
				default:
					if werr := r.replyError(m.ID, -32601, "method not supported"); werr != nil {
						return werr
					}
				}
			case KindNETCONF:
				sid := strconv.FormatUint(uint64(e.Channel), 10)
				r.mmu.Lock()
				dev := r.devices[sid]
				r.mmu.Unlock()
				if dev == nil {
					return fmt.Errorf("relayProbe: data on unbound channel %d", e.Channel)
				}
				if _, err := dev.Write(e.Payload); err != nil {
					return err
				}
			}
		}
	}
}

func (r *relayProbe) terminationIDs() []string {
	r.mmu.Lock()
	defer r.mmu.Unlock()
	return append([]string(nil), r.terms...)
}

func startEchoServer(t *testing.T) (addr string, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestConnectionHandsOutRelayConns(t *testing.T) {
	keys, kid, secret := testKeys()
	now := fixedTestTime()
	reg := session.New(fixedClock())
	st := store.NewMemory()
	caPEM, cert := testPKI(t)
	s, err := New(Config{Keys: keys, Registry: reg, Store: st, Now: fixedClock(), Cert: cert})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := s.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { _ = s.Serve(ln) }()

	echoAddr, closeEcho := startEchoServer(t)
	defer closeEcho()

	mac := "02:00:5e:10:00:51"
	p := dialProbe(t, ln.Addr().String(), caPEM, signFor(t, kid, secret, mac, now))
	_ = sendControl(t, p, "1", "agent-hello", map[string]any{
		"mac": mac, "udi": map[string]any{"pid": "L-CBD-PRB=", "sn": "s"}, "version": "v",
	})

	rp := &relayProbe{p: p, devices: map[string]net.Conn{}}
	serveErr := make(chan error, 1)
	go func() { serveErr <- rp.serve() }()
	defer func() {
		_ = p.conn.Close()
		select {
		case <-serveErr:
		case <-time.After(3 * time.Second):
			t.Error("relayProbe serve did not exit after probe close")
		}
	}()

	// The Connection registers at hello and hands out relay conns.
	var connObj *Connection
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if c, ok := s.Connection(mac); ok {
			connObj = c
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if connObj == nil {
		t.Fatal("Server.Connection never registered the hello connection")
	}
	if _, ok := s.RelayDialer(mac); !ok {
		t.Fatal("Server.RelayDialer missing for live connection")
	}

	rconn, err := connObj.DialRelay("tcp", echoAddr)
	if err != nil {
		t.Fatalf("DialRelay: %v", err)
	}
	if err := rconn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := rconn.Write([]byte("hello relay")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("hello relay"))
	if _, err := io.ReadFull(rconn, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello relay" {
		t.Fatalf("echo = %q", got)
	}

	// Large stream: writes split at 65535 and reads reassemble.
	big := make([]byte, 100000)
	for i := range big {
		big[i] = byte(i % 251)
	}
	if _, err := rconn.Write(big); err != nil {
		t.Fatal(err)
	}
	bigGot := make([]byte, len(big))
	if _, err := io.ReadFull(rconn, bigGot); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bigGot, big) {
		t.Fatal("large relay stream differs")
	}

	// Close sends termination-request exactly once (session-id "1").
	if err := rconn.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && len(rp.terminationIDs()) == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	if terms := rp.terminationIDs(); len(terms) != 1 || terms[0] != "1" {
		t.Fatalf("terminations = %v, want [1]", terms)
	}
	if err := rconn.Close(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("second Close err = %v, want net.ErrClosed", err)
	}
	time.Sleep(100 * time.Millisecond)
	if terms := rp.terminationIDs(); len(terms) != 1 {
		t.Fatalf("terminations after double Close = %v, want exactly [1]", terms)
	}

	// Device dial failure on the Probe propagates as -32000.
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := closedLn.Addr().String()
	_ = closedLn.Close()
	_, err = connObj.DialRelay("tcp", closedAddr)
	if err == nil {
		t.Fatal("DialRelay to closed port succeeded")
	}
	var rpcErr *relay.RPCError
	if !errors.As(err, &rpcErr) || rpcErr.Code != -32000 {
		t.Fatalf("closed-port dial err = %v, want wrapped rpc -32000", err)
	}
}

// TestActiveConnections proves the cheap /healthz callhome count: it
// sums hello-counted Connections across Probes and tracks departures,
// including under concurrent hello/gone churn (race-detector fodder).
func TestActiveConnections(t *testing.T) {
	s, err := New(Config{Registry: session.New(nil)})
	if err != nil {
		t.Fatal(err)
	}
	if got := s.ActiveConnections(); got != 0 {
		t.Fatalf("empty ActiveConnections = %d, want 0", got)
	}
	s.connHello("aa")
	s.connHello("aa")
	s.connHello("bb")
	if got := s.ActiveConnections(); got != 3 {
		t.Fatalf("ActiveConnections = %d, want 3 (2x aa + 1x bb)", got)
	}
	if gone := s.connGone("aa"); gone {
		t.Fatal("connGone(aa) reported last=true while one aa Connection remains")
	}
	if got := s.ActiveConnections(); got != 2 {
		t.Fatalf("ActiveConnections after one gone = %d, want 2", got)
	}
	if gone := s.connGone("aa"); !gone {
		t.Fatal("connGone(aa) last = false, want true")
	}
	if got := s.ActiveConnections(); got != 1 {
		t.Fatalf("ActiveConnections final = %d, want 1", got)
	}

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.connHello("cc")
			_ = s.ActiveConnections()
			_ = s.connGone("cc")
		}()
	}
	wg.Wait()
	if got := s.ActiveConnections(); got != 1 {
		t.Fatalf("ActiveConnections after churn = %d, want 1 (bb remains)", got)
	}
}

// startRelayConnection brings up a real manager Server, a helloed fake
// Probe running relayProbe, and its registered Connection. Cleanup
// closes the Probe connection (ending relayProbe.serve) and listener.
func startRelayConnection(t *testing.T) (*Server, *Connection, *relayProbe) {
	t.Helper()
	keys, kid, secret := testKeys()
	now := fixedTestTime()
	reg := session.New(fixedClock())
	st := store.NewMemory()
	caPEM, cert := testPKI(t)
	s, err := New(Config{Keys: keys, Registry: reg, Store: st, Now: fixedClock(), Cert: cert})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := s.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() { _ = s.Serve(ln) }()

	mac := "02:00:5e:10:00:51"
	p := dialProbe(t, ln.Addr().String(), caPEM, signFor(t, kid, secret, mac, now))
	t.Cleanup(func() { _ = p.conn.Close() })
	_ = sendControl(t, p, "1", "agent-hello", map[string]any{
		"mac": mac, "udi": map[string]any{"pid": "L-CBD-PRB=", "sn": "s"}, "version": "v",
	})
	rp := &relayProbe{p: p, devices: map[string]net.Conn{}}
	go func() { _ = rp.serve() }()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if c, ok := s.Connection(mac); ok {
			return s, c, rp
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("Server.Connection never registered the hello connection")
	return nil, nil, nil
}

// startOneShotDevice accepts one connection, writes payload, and hangs
// up: a Device that EOFs immediately after speaking.
func startOneShotDevice(t *testing.T, payload []byte) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = c.Write(payload)
	}()
	return ln.Addr().String()
}

// H1: Device EOF reaches the Manager as a Probe termination-request,
// routed to CloseSession: buffered bytes drain, then io.EOF, and the
// Connection stays usable for the next session.
func TestProbePeerEOFEndsManagerReader(t *testing.T) {
	s, connObj, _ := startRelayConnection(t)
	echoAddr, closeEcho := startEchoServer(t)
	defer closeEcho()
	deviceAddr := startOneShotDevice(t, []byte("hello-eof"))

	rconn, err := connObj.DialRelay("tcp", deviceAddr)
	if err != nil {
		t.Fatalf("DialRelay: %v", err)
	}
	defer rconn.Close()
	if err := rconn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("hello-eof"))
	if _, err := io.ReadFull(rconn, got); err != nil {
		t.Fatalf("read device bytes: %v", err)
	}
	if string(got) != "hello-eof" {
		t.Fatalf("read %q, want hello-eof", got)
	}
	if _, err := rconn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("read after device EOF err = %v, want io.EOF", err)
	}

	// The Connection survived the peer EOF: a fresh session works.
	r2, err := connObj.DialRelay("tcp", echoAddr)
	if err != nil {
		t.Fatalf("second DialRelay after peer EOF: %v", err)
	}
	defer r2.Close()
	if err := r2.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := r2.Write([]byte("alive")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len("alive"))
	if _, err := io.ReadFull(r2, buf); err != nil || string(buf) != "alive" {
		t.Fatalf("second session echo = %q, %v", buf, err)
	}
	_ = s
}

// H3: late bytes for a closed relay channel are dropped — they leave
// no NETCONF framer/message count and the Connection stays up.
func TestLateBytesAfterCloseDroppedConnectionStaysUp(t *testing.T) {
	s, connObj, rp := startRelayConnection(t)
	echoAddr, closeEcho := startEchoServer(t)
	defer closeEcho()

	rconn, err := connObj.DialRelay("tcp", echoAddr)
	if err != nil {
		t.Fatalf("DialRelay: %v", err)
	}
	if err := rconn.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && len(rp.terminationIDs()) == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	if terms := rp.terminationIDs(); len(terms) != 1 || terms[0] != "1" {
		t.Fatalf("terminations = %v, want [1]", terms)
	}
	if !connObj.binder.EverAllocated(1) {
		t.Fatal("channel 1 not tombstoned after Close")
	}

	// Late bytes that would complete NETCONF messages if a framer
	// ever saw them.
	for i := 0; i < 3; i++ {
		if err := rp.writeBinary(mustEnvelope(t, KindNETCONF, 1, []byte("<late/>]]>]]>"))); err != nil {
			t.Fatal(err)
		}
	}
	// A fresh session on the same Connection proves it stayed up and
	// orders all prior envelopes before its reply.
	r2, err := connObj.DialRelay("tcp", echoAddr)
	if err != nil {
		t.Fatalf("DialRelay after late bytes: %v", err)
	}
	defer r2.Close()
	if err := r2.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := r2.Write([]byte("still-up")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len("still-up"))
	if _, err := io.ReadFull(r2, buf); err != nil || string(buf) != "still-up" {
		t.Fatalf("echo after late bytes = %q, %v", buf, err)
	}
	if n := s.NetconfMessages()[1]; n != 0 {
		t.Fatalf("late closed-channel bytes fed NETCONF framer %d times, want 0", n)
	}
}

// H3 overflow: a stream-overflowed channel's late bytes are dropped
// the same way (no framer, no Connection close).
func TestOverflowLateBytesDroppedConnectionStaysUp(t *testing.T) {
	s, connObj, rp := startRelayConnection(t)
	echoAddr, closeEcho := startEchoServer(t)
	defer closeEcho()

	rconn, err := connObj.DialRelay("tcp", echoAddr)
	if err != nil {
		t.Fatalf("DialRelay: %v", err)
	}
	defer rconn.Close()
	// Overflow the inbound stream buffer without reading (16 MiB bound).
	chunk := make([]byte, 65535)
	for i := range chunk {
		chunk[i] = 'x'
	}
	for i := 0; i < 260; i++ {
		connObj.binder.DeliverData(1, chunk)
	}
	if _, err := rconn.Read(make([]byte, 1)); !errors.Is(err, relay.ErrStreamOverflow) {
		t.Fatalf("read after overflow err = %v, want ErrStreamOverflow", err)
	}
	if !connObj.binder.EverAllocated(1) {
		t.Fatal("overflowed channel 1 not tombstoned")
	}
	for i := 0; i < 3; i++ {
		if err := rp.writeBinary(mustEnvelope(t, KindNETCONF, 1, []byte("<late/>]]>]]>"))); err != nil {
			t.Fatal(err)
		}
	}
	r2, err := connObj.DialRelay("tcp", echoAddr)
	if err != nil {
		t.Fatalf("DialRelay after overflow late bytes: %v", err)
	}
	defer r2.Close()
	if err := r2.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := r2.Write([]byte("still-up")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len("still-up"))
	if _, err := io.ReadFull(r2, buf); err != nil || string(buf) != "still-up" {
		t.Fatalf("echo after overflow = %q, %v", buf, err)
	}
	if n := s.NetconfMessages()[1]; n != 0 {
		t.Fatalf("overflowed-channel late bytes fed NETCONF framer %d times, want 0", n)
	}
}
