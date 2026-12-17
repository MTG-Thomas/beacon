// Callhome WebSocket transport (RFC 6455, standard library only).
//
// This file implements the client side of the observed upgrade at
// GET /callhome/ws/v2: pinned-CA TLS with hostname verification,
// Authorization Bearer on the upgrade, then binary WebSocket messages whose
// reassembled payloads feed the envelope codec in envelope.go.
//
// Only synthetic fake servers are used in tests. Nothing here contacts a
// Beacon socket, and no token, secret, or payload is ever included in an
// error or log line.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// CallhomePath is the observed upgrade target. It is frozen by the wire
// contract; the internal :2069 port is an edge detail, not a client default.
const CallhomePath = "/callhome/ws/v2"

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// maxWSMessage bounds one reassembled WebSocket message. It matches the
// 1MiB private-input discipline in main.go: anything larger is rejected
// before allocation completes.
const maxWSMessage = 1 << 20

var (
	// ErrMessageTooLarge reports a message or pending buffer over maxWSMessage.
	ErrMessageTooLarge = errors.New("websocket message exceeds limit")
	// ErrProtocol reports a peer framing violation (not a local I/O failure).
	ErrProtocol = errors.New("websocket protocol violation")
	// ErrClosed reports an orderly WebSocket close frame from the peer.
	ErrClosed = errors.New("websocket connection closed")
)

// WSConn is one upgraded callhome connection. One goroutine may read while
// another writes; concurrent readers are serialized. Server frames must be
// unmasked per RFC 6455; client frames are always masked.
type WSConn struct {
	conn net.Conn
	br   *bufio.Reader

	writeMu sync.Mutex
	readMu  sync.Mutex

	maxMessage int

	closeOnce sync.Once
}

// bearerTokenChars allows base64url/base64 plus '.' for JWT shape. Anything
// else is rejected before it can reach the upgrade request line, which also
// rules out CR/LF header injection. The value is never logged.
func bearerTokenChars(s string) bool {
	if s == "" || len(s) > maxWSMessage {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
			continue
		}
		switch c {
		case '-', '_', '.', '~', '+', '/', '=':
			continue
		default:
			return false
		}
	}
	return true
}

// DialCallhome upgrades GET /callhome/ws/v2 with pinned-CA TLS, hostname
// verification, and Authorization Bearer. caPEM holds the pinned CA bytes
// (exact PEM enrolled at bootstrap); token is the cached JWT and is never
// included in errors. The caller owns the returned connection.
func DialCallhome(ctx context.Context, manager, caPEM, token string) (*WSConn, error) {
	if !bearerTokenChars(token) {
		return nil, errors.New("callhome token is invalid")
	}
	u, err := managerURL(manager)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(caPEM)) {
		return nil, errors.New("invalid stored CA")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	dialer := tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 10 * time.Second},
		Config: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    roots,
			ServerName: u.Hostname(),
		},
	}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return nil, errors.New("callhome dial failed")
	}
	ok := false
	defer func() {
		if !ok {
			conn.Close()
		}
	}()
	if dl, has := ctx.Deadline(); has {
		conn.SetDeadline(dl)
	} else {
		conn.SetDeadline(time.Now().Add(15 * time.Second))
	}
	var key [16]byte
	if _, err = io.ReadFull(rand.Reader, key[:]); err != nil {
		return nil, errors.New("callhome upgrade failed")
	}
	wsKey := base64.StdEncoding.EncodeToString(key[:])
	// The token travels only in this header write; it is never formatted
	// into an error or retained beyond the connection.
	req := "GET " + CallhomePath + " HTTP/1.1\r\n" +
		"Host: " + u.Host + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Version: 13\r\n" +
		"Sec-WebSocket-Key: " + wsKey + "\r\n" +
		"Authorization: Bearer " + token + "\r\n\r\n"
	if _, err = io.WriteString(conn, req); err != nil {
		return nil, errors.New("callhome upgrade failed")
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		return nil, errors.New("callhome upgrade failed")
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 256))
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return nil, fmt.Errorf("callhome upgrade returned HTTP %d", resp.StatusCode)
	}
	if !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") {
		return nil, errors.New("callhome upgrade rejected")
	}
	if !hasToken(resp.Header.Get("Connection"), "upgrade") {
		return nil, errors.New("callhome upgrade rejected")
	}
	sum := sha1.Sum([]byte(wsKey + wsGUID))
	if resp.Header.Get("Sec-WebSocket-Accept") != base64.StdEncoding.EncodeToString(sum[:]) {
		return nil, errors.New("callhome upgrade rejected")
	}
	conn.SetDeadline(time.Time{})
	ok = true
	max := maxWSMessage
	return &WSConn{conn: conn, br: br, maxMessage: max}, nil
}

func hasToken(header, want string) bool {
	for _, part := range strings.Split(header, ",") {
		if strings.EqualFold(strings.TrimSpace(part), want) {
			return true
		}
	}
	return false
}

// WriteBinary sends one binary message as a single masked client frame.
func (c *WSConn) WriteBinary(payload []byte) error {
	return c.writeFrame(0x2, true, payload)
}

// writePing sends a control ping. Payloads are bounded to 125 bytes by the
// protocol; larger payloads are rejected without sending.
func (c *WSConn) writePing(payload []byte) error {
	return c.writeFrame(0x9, true, payload)
}

func (c *WSConn) writePong(payload []byte) error {
	return c.writeFrame(0xA, true, payload)
}

func (c *WSConn) writeClose(code int) error {
	b := []byte{byte(code >> 8), byte(code)}
	return c.writeFrame(0x8, true, b)
}

func (c *WSConn) writeFrame(opcode byte, fin bool, payload []byte) error {
	if len(payload) > c.maxMessage {
		return ErrMessageTooLarge
	}
	if opcode >= 0x8 && len(payload) > 125 {
		return ErrProtocol
	}
	var key [4]byte
	if _, err := io.ReadFull(rand.Reader, key[:]); err != nil {
		return errors.New("websocket write failed")
	}
	var h [14]byte
	h[0] = opcode & 0x0F
	if fin {
		h[0] |= 0x80
	}
	n := 2
	length := len(payload)
	switch {
	case length <= 125:
		h[1] = 0x80 | byte(length)
	case length <= 65535:
		h[1] = 0x80 | 126
		binary.BigEndian.PutUint16(h[2:4], uint16(length))
		n = 4
	default:
		h[1] = 0x80 | 127
		binary.BigEndian.PutUint64(h[2:10], uint64(length))
		n = 10
	}
	copy(h[n:n+4], key[:])
	n += 4
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	defer c.conn.SetWriteDeadline(time.Time{})
	// Any write failure (including a write-deadline timeout) closes
	// the underlying connection: header and payload are separate
	// writes, so a failure mid-frame leaves a desynchronized stream
	// that must never be reused. Closing also unblocks the read
	// loop. Direct conn.Close (never WSConn.Close) avoids
	// re-entering writeFrame under writeMu.
	fail := func() error {
		_ = c.conn.Close()
		return errors.New("websocket write failed")
	}
	if _, err := c.conn.Write(h[:n]); err != nil {
		return fail()
	}
	// Mask in place on a copy so the caller buffer is never mutated.
	masked := make([]byte, len(payload))
	for i, b := range payload {
		masked[i] = b ^ key[i&3]
	}
	if _, err := c.conn.Write(masked); err != nil {
		return fail()
	}
	return nil
}

// ReadMessage returns the next reassembled binary message. Fragmented frames
// are joined before return; ping frames are answered automatically, pongs
// are ignored, and a close frame ends with ErrClosed. Text frames are
// rejected: the wire contract is binary only. ctx cancels a blocked read;
// use a timeout context to bound idle waits.
func (c *WSConn) ReadMessage(ctx context.Context) ([]byte, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	stop := context.AfterFunc(ctx, func() { c.conn.Close() })
	defer stop()
	if dl, has := ctx.Deadline(); has {
		c.conn.SetReadDeadline(dl)
		defer c.conn.SetReadDeadline(time.Time{})
	}
	var msg []byte
	fragmented := false
	for {
		fin, opcode, payload, err := c.readFrame()
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, err
		}
		switch opcode {
		case 0x8:
			c.writeClose(1000)
			return nil, ErrClosed
		case 0x9:
			if err := c.writePong(payload); err != nil {
				return nil, err
			}
			continue
		case 0xA:
			continue
		case 0x2:
			if fragmented {
				return nil, fmt.Errorf("%w: new message before final fragment", ErrProtocol)
			}
			if len(payload) > c.maxMessage {
				return nil, ErrMessageTooLarge
			}
			msg = payload
			if !fin {
				fragmented = true
				continue
			}
			return msg, nil
		case 0x0:
			if !fragmented {
				return nil, fmt.Errorf("%w: unexpected continuation", ErrProtocol)
			}
			if len(msg)+len(payload) > c.maxMessage {
				return nil, ErrMessageTooLarge
			}
			msg = append(msg, payload...)
			if fin {
				return msg, nil
			}
		case 0x1:
			return nil, fmt.Errorf("%w: unexpected text frame", ErrProtocol)
		default:
			return nil, fmt.Errorf("%w: unknown opcode %d", ErrProtocol, opcode)
		}
	}
}

// readFrame parses one server frame. Server frames must be unmasked and
// extension-free; control frames must be final and short.
func (c *WSConn) readFrame() (fin bool, opcode byte, payload []byte, err error) {
	var h [2]byte
	if _, err = io.ReadFull(c.br, h[:]); err != nil {
		return false, 0, nil, errors.New("websocket read failed")
	}
	fin = h[0]&0x80 != 0
	if h[0]&0x70 != 0 {
		return false, 0, nil, fmt.Errorf("%w: extensions not negotiated", ErrProtocol)
	}
	opcode = h[0] & 0x0F
	if h[1]&0x80 != 0 {
		return false, 0, nil, fmt.Errorf("%w: masked server frame", ErrProtocol)
	}
	n := int64(h[1] & 0x7F)
	switch n {
	case 126:
		var e [2]byte
		if _, err = io.ReadFull(c.br, e[:]); err != nil {
			return false, 0, nil, errors.New("websocket read failed")
		}
		n = int64(binary.BigEndian.Uint16(e[:]))
		if n < 126 {
			return false, 0, nil, fmt.Errorf("%w: non-minimal length", ErrProtocol)
		}
	case 127:
		var e [8]byte
		if _, err = io.ReadFull(c.br, e[:]); err != nil {
			return false, 0, nil, errors.New("websocket read failed")
		}
		u := binary.BigEndian.Uint64(e[:])
		if u < 65536 || u>>63 != 0 {
			return false, 0, nil, fmt.Errorf("%w: invalid length", ErrProtocol)
		}
		n = int64(u)
	}
	if opcode >= 0x8 {
		if !fin {
			return false, 0, nil, fmt.Errorf("%w: fragmented control frame", ErrProtocol)
		}
		if n > 125 {
			return false, 0, nil, fmt.Errorf("%w: oversize control frame", ErrProtocol)
		}
	}
	if n > int64(c.maxMessage) {
		return false, 0, nil, ErrMessageTooLarge
	}
	payload = make([]byte, int(n))
	if _, err = io.ReadFull(c.br, payload); err != nil {
		return false, 0, nil, errors.New("websocket read failed")
	}
	return fin, opcode, payload, nil
}

// Close sends a close frame once (best effort) and releases the connection.
func (c *WSConn) Close() error {
	c.closeOnce.Do(func() { _ = c.writeClose(1000) })
	return c.conn.Close()
}

// EnvelopeStream splits reassembled WebSocket message payloads into
// callhome envelopes. A message may carry several envelopes; a trailing
// partial envelope is retained until the next message completes it. The
// retained tail is bounded by maxWSMessage.
type EnvelopeStream struct {
	pending []byte
}

// Feed appends one reassembled message and returns every complete envelope
// it finishes, in order. Unknown kinds and oversize tails report errors
// without echoing bytes.
func (s *EnvelopeStream) Feed(msg []byte) ([]Envelope, error) {
	if len(s.pending)+len(msg) > maxWSMessage {
		s.pending = nil
		return nil, ErrMessageTooLarge
	}
	s.pending = append(s.pending, msg...)
	var out []Envelope
	for len(s.pending) >= 6 {
		n := int(binary.BigEndian.Uint16(s.pending[4:6]))
		if len(s.pending) < 6+n {
			break
		}
		e, err := ReadEnvelope(bytes.NewReader(s.pending[:6+n]))
		if err != nil {
			return out, err
		}
		out = append(out, e)
		s.pending = append([]byte(nil), s.pending[6+n:]...)
	}
	if len(s.pending) == 0 {
		s.pending = nil
	}
	return out, nil
}

// Buffered reports bytes held for an incomplete envelope.
func (s *EnvelopeStream) Buffered() int { return len(s.pending) }
