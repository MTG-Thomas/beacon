package main

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// failWriteConn fails every Write (simulating a write-deadline timeout
// on the wire) and records whether Close was called.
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

// M1 (probe): any WebSocket frame write error closes the underlying
// connection (header and payload are separate writes, so a mid-frame
// failure must never leave a reusable, desynchronized stream).
func TestWSWriteErrorClosesUnderlyingConn(t *testing.T) {
	fc := &failWriteConn{}
	ws := &WSConn{
		conn:       fc,
		br:         bufio.NewReader(bytes.NewReader(nil)),
		maxMessage: maxWSMessage,
	}
	if err := ws.WriteBinary([]byte("hello")); err == nil {
		t.Fatal("WriteBinary against failing conn succeeded")
	}
	if !fc.closed.Load() {
		t.Fatal("write error did not close the underlying connection")
	}
}
