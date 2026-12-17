package callhome

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/session"
)

// failWriteConn fails every Write (simulating a write-deadline timeout
// expiry on the wire) and records whether Close was called.
type failWriteConn struct {
	closed atomic.Bool
}

func (c *failWriteConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *failWriteConn) Write([]byte) (int, error)        { return 0, errors.New("simulated write timeout") }
func (c *failWriteConn) Close() error                     { c.closed.Store(true); return nil }
func (c *failWriteConn) LocalAddr() net.Addr              { return nil }
func (c *failWriteConn) RemoteAddr() net.Addr             { return nil }
func (c *failWriteConn) SetDeadline(time.Time) error      { return nil }
func (c *failWriteConn) SetReadDeadline(time.Time) error  { return nil }
func (c *failWriteConn) SetWriteDeadline(time.Time) error { return nil }

// M1 (manager unit): any WebSocket frame write error closes the
// underlying connection instead of leaving a sticky-error zombie.
func TestWSWriteErrorClosesUnderlyingConn(t *testing.T) {
	fc := &failWriteConn{}
	ws := &WSConn{
		conn:       fc,
		br:         bufio.NewReader(bytes.NewReader(nil)),
		bw:         bufio.NewWriter(fc),
		maxMessage: maxWSMessage,
	}
	if err := ws.WriteBinary([]byte("hello")); err == nil {
		t.Fatal("WriteBinary against failing conn succeeded")
	}
	if !fc.closed.Load() {
		t.Fatal("write error did not close the underlying connection")
	}
}

// signalWriteConn wraps a net.Conn, signalling the first Write attempt
// and recording Close.
type signalWriteConn struct {
	net.Conn
	entered     chan struct{}
	enteredOnce sync.Once
	closed      atomic.Bool
}

func (c *signalWriteConn) Write(p []byte) (int, error) {
	c.enteredOnce.Do(func() { close(c.entered) })
	return c.Conn.Write(p)
}

func (c *signalWriteConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

// M1 (manager integration): a failed reply write (peer gone mid-write,
// the observable form of a write timeout) closes the underlying
// connection and leaves no zombie registration: serveWS exits and the
// Connection is unregistered from the Server.
func TestWSWriteFailureLeavesNoZombieRegistration(t *testing.T) {
	keys, _, _ := testKeys()
	_, cert := testPKI(t)
	s, err := New(Config{Keys: keys, Registry: session.New(fixedClock()), Now: fixedClock(), Cert: cert})
	if err != nil {
		t.Fatal(err)
	}
	pipeMgr, pipeProbe := net.Pipe()
	defer pipeProbe.Close()
	mgrSide := &signalWriteConn{Conn: pipeMgr, entered: make(chan struct{})}
	ws := &WSConn{
		conn:       mgrSide,
		br:         bufio.NewReader(mgrSide),
		bw:         bufio.NewWriter(mgrSide),
		maxMessage: maxWSMessage,
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- s.serveWS(ws) }()

	p := &fakeProbe{conn: pipeProbe, br: bufio.NewReader(pipeProbe), bw: bufio.NewWriter(pipeProbe)}
	mac := "02:00:5e:10:00:71"
	body, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": "1", "method": "agent-hello",
		"params": map[string]any{
			"mac":     mac,
			"udi":     map[string]any{"pid": "L-CBD-PRB=", "sn": "s"},
			"version": "v",
		},
	})
	clientWriteBinary(t, p, mustEnvelope(t, KindControl, 0, body))

	// The hello registers the Connection, then the reply write blocks
	// on the pipe (nobody reads pipeProbe).
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := s.Connection(mac); ok {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, ok := s.Connection(mac); !ok {
		t.Fatal("hello connection never registered")
	}
	select {
	case <-mgrSide.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("manager never attempted the hello reply write")
	}

	// Peer vanishes mid-write: the write fails.
	_ = pipeProbe.Close()

	select {
	case err := <-serveErr:
		if err == nil {
			t.Fatal("serveWS returned nil after write failure")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serveWS did not exit after write failure")
	}
	if !mgrSide.closed.Load() {
		t.Fatal("write failure did not close the underlying connection")
	}
	if _, ok := s.Connection(mac); ok {
		t.Fatal("zombie registration: Connection still registered after write failure")
	}
}
