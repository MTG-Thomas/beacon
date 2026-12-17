package relay

import (
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"
)

// relayConn is the net.Conn face of one Relay Session. Reads
// reassemble the inbound 0x21 stream; writes split into <= 65535-byte
// 0x21 payloads on the session Channel through the Connection's one
// serialized writer. Close sends termination-request exactly once.
type relayConn struct {
	dialer     *RelayDialer
	channel    uint32
	sessionID  string
	remoteIP   string
	remotePort int
	stream     *Stream

	writeMu   sync.Mutex
	closeOnce sync.Once
	closeErr  error
}

var _ net.Conn = (*relayConn)(nil)

type relayAddr struct {
	address string
}

func (a relayAddr) Network() string { return "tcp" }
func (a relayAddr) String() string  { return a.address }

// LocalAddr returns a synthetic address naming the bound Channel; the
// session lives inside a Connection, not on a local socket.
func (c *relayConn) LocalAddr() net.Addr {
	return relayAddr{address: "relay-channel-" + c.sessionID}
}

// RemoteAddr returns the Device ip:port this session relays to.
func (c *relayConn) RemoteAddr() net.Addr {
	return relayAddr{address: net.JoinHostPort(c.remoteIP, strconv.Itoa(c.remotePort))}
}

func (c *relayConn) Read(p []byte) (int, error) {
	return c.stream.read(p)
}

func (c *relayConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		if c.stream.isLocalClosed() {
			return 0, net.ErrClosed
		}
		return 0, nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	written := 0
	for len(p) > 0 {
		closed, timedOut := c.stream.writeState()
		if closed {
			return written, net.ErrClosed
		}
		if timedOut {
			return written, timeoutError{}
		}
		chunk := len(p)
		if chunk > MaxPayload {
			chunk = MaxPayload
		}
		env := Envelope{
			Kind:    KindData,
			Channel: c.channel,
			Payload: append([]byte(nil), p[:chunk]...),
		}
		if err := c.dialer.sender.SendEnvelope(env); err != nil {
			return written, fmt.Errorf("relay: send data on channel %d: %w", c.channel, err)
		}
		written += chunk
		p = p[chunk:]
	}
	return written, nil
}

// Close unbinds the Channel locally and sends termination-request
// exactly once; later calls return net.ErrClosed and send nothing.
// Close does not wait for the termination reply: the local unbind is
// immediate, the Probe-side reply is idempotent bookkeeping, and a
// dead Connection must never block the caller. The first Close
// returns the termination send error, if any.
//
// Close discards the stream directly (in addition to Unbind) so reads
// fail with net.ErrClosed even when the Binder was already closed by
// CloseAll, which clears its session map and would otherwise leave
// this stream merely peer-EOF. After Close, no data is delivered to
// or writable from this session (L1/L2 serialization).
func (c *relayConn) Close() error {
	first := false
	c.closeOnce.Do(func() {
		first = true
		c.stream.discard()
		c.dialer.binder.Unbind(c.channel)
		c.closeErr = c.dialer.sendTermination(c.sessionID)
	})
	if !first {
		return net.ErrClosed
	}
	return c.closeErr
}

// SetDeadline sets both the read and write deadlines. A zero time
// clears the deadline. Deadlines already in the past make a blocked
// Read time out (buffered data still reads first) and Writes fail
// before sending; a write already inside the sender is bounded by
// the sender's own write timeout, not interrupted.
func (c *relayConn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

// SetReadDeadline sets the deadline for future and blocked Reads.
func (c *relayConn) SetReadDeadline(t time.Time) error {
	return c.stream.setReadDeadline(t)
}

// SetWriteDeadline sets the deadline checked before each write chunk.
func (c *relayConn) SetWriteDeadline(t time.Time) error {
	return c.stream.setWriteDeadline(t)
}
