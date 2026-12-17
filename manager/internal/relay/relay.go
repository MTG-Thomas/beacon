// Package relay implements the Manager half of a Relay Session: the
// Manager requests a session with session-request on control channel 0,
// the Probe dials the Device, and the resulting Channel carries a raw
// bidirectional byte stream inside kind 0x21 envelopes. This package is
// the dialer side only: it allocates Channels, correlates control
// replies, and presents each session as a net.Conn. It never dials a
// Device itself and never writes Device state; it is byte relay only.
//
// Wire contract (shared with the Probe half, frozen):
//
//   - The Manager allocates Channel N >= 1 per Connection, monotonically
//     increasing, and sets session-id to the decimal string of N.
//   - session-request params are
//     {"protocol":"TCP","port":<int>,"ip":"<string>","session-id":"<decimal>"}
//     as JSON-RPC 2.0 with a string id and the method on channel 0. The
//     Probe dials the Device (10s timeout); on success it replies
//     {"result":{}} and binds Channel N to the Device connection, on
//     failure it replies a JSON-RPC error (code -32000) and binds
//     nothing.
//   - After binding, payload bytes of kind 0x21 envelopes on Channel N
//     are a raw byte stream. Envelope boundaries are arbitrary: writes
//     are split into <= 65535-byte payloads and reads reassemble the
//     stream, never one message per envelope.
//   - termination-request params {"session-id":"<decimal>"} close the
//     Device connection, unbind the Channel, and reply {"result":{}}.
//     The Manager uses it for local Close and for a dial cancelled
//     after its session-request was sent (exactly once, including the
//     reply-vs-cancel race); the Probe uses it towards the Manager as
//     the peer-EOF signal when the Device connection ends or a relay
//     write to the Device fails, which the Manager routes to
//     CloseSession so readers drain then see io.EOF. See
//     contracts/relay for the frozen rationale (termination-request
//     chosen over a zero-length 0x21 sentinel: empty payloads are
//     legal stream chunks).
//   - Channel numbers are never reused on a Connection. The Binder
//     keeps a tombstone of every ever-allocated Channel; late bytes
//     for a closed, cancelled, or overflowed channel are dropped and
//     never fed to NETCONF framing, and no data is delivered to an
//     application after termination for its channel.
//
// The dialer talks to its Connection through two injected ports so unit
// tests need no WebSocket: a ChannelSender for outbound envelopes and a
// SessionBinder for inbound routing and reply correlation. The callhome
// package supplies both ports over its WebSocket Connection; tests
// supply fakes. Standard library only.
package relay

import (
	"errors"
	"os"
	"strconv"
	"time"
)

// Wire envelope kinds on a callhome Connection. The data kind 0x21 is
// the same kind the callhome package calls NETCONF: after a Relay
// Session binds a Channel, its payloads are a raw byte stream.
const (
	KindData    byte = 0x21
	KindControl byte = 0x22
	// MaxPayload bounds one envelope body (16-bit length field).
	MaxPayload = 65535
	// MaxChannel is the largest 24-bit Channel number.
	MaxChannel = 0xffffff
	// DefaultDialTimeout bounds one session-request round trip when the
	// caller's context carries no deadline. It exceeds the Probe-side
	// 10s Device dial so a slow Device reports through the reply
	// instead of the manager-side timeout.
	DefaultDialTimeout = 30 * time.Second
)

// Envelope is one callhome application frame handed across the
// ChannelSender port: kind, 24-bit Channel, and body. Payloads longer
// than MaxPayload are rejected by the sender side of the wire; the
// dialer splits writes so this never happens for data.
type Envelope struct {
	Kind    byte
	Channel uint32
	Payload []byte
}

var (
	// ErrConnectionClosed reports that the underlying Connection ended
	// (or its binder was closed) while sessions or dials were pending.
	ErrConnectionClosed = errors.New("relay: connection closed")
	// ErrStreamOverflow reports inbound bytes beyond the per-session
	// buffer bound. The stream is unrecoverable; callers close it.
	ErrStreamOverflow = errors.New("relay: inbound stream exceeds buffer bound")
	// ErrChannelInUse reports a Binder.Bind for an already-bound Channel.
	ErrChannelInUse = errors.New("relay: channel already bound")
	// ErrDuplicateReply reports a second RegisterReply for one request id.
	ErrDuplicateReply = errors.New("relay: reply slot already registered")
	// ErrChannelExhausted reports that the 24-bit Channel space is used up.
	ErrChannelExhausted = errors.New("relay: channel space exhausted")
)

// ChannelSender is the outbound port of one Connection: it sends one
// envelope. Implementations must serialize concurrent calls (one
// serialized writer per Connection) so envelopes never interleave on
// the wire, and must return an error once the Connection is gone.
// Sending must not block indefinitely on a dead peer; the callhome
// implementation bounds each WebSocket write.
type ChannelSender interface {
	SendEnvelope(env Envelope) error
}

// SessionBinder is the inbound port of one Connection: it owns the
// Channel -> stream bindings, feeds inbound data payloads to the bound
// stream, and correlates control replies with pending requests by
// string id. Implementations must be safe for concurrent use: the
// Connection read loop delivers while application goroutines dial,
// read, and close. Binder (in this package) is the reference
// implementation; the port exists so the dialer never assumes a
// WebSocket.
type SessionBinder interface {
	// Bind claims a Channel for inbound data and returns its stream.
	// It must be called before the session-request is sent so Device
	// bytes that arrive right after the Probe binds are not lost.
	Bind(channel uint32) (*Stream, error)
	// Unbind releases a Channel and discards its stream. Data for an
	// unbound Channel is dropped by DeliverData, never rerouted.
	Unbind(channel uint32)
	// DeliverData appends one inbound payload to the bound stream.
	// It reports false when no session is bound to the Channel.
	DeliverData(channel uint32, payload []byte) bool
	// CloseSession marks one bound stream at end-of-file: buffered
	// bytes stay readable, then reads return io.EOF.
	CloseSession(channel uint32)
	// CloseAll ends every bound stream and fails every pending reply.
	// It is called when the Connection itself ends.
	CloseAll()
	// RegisterReply reserves a reply slot for one outbound request id.
	RegisterReply(id string) (<-chan Reply, error)
	// DeliverReply completes the pending request with this id. It
	// reports false for unknown or already-completed ids so the
	// caller can fall through to other control handling.
	DeliverReply(id string, reply Reply) bool
	// CancelReply drops a pending slot without completing it (dial
	// timeout or send failure). Late replies then report false.
	CancelReply(id string)
}

// RPCError is a JSON-RPC error reply from the Probe. Code -32000 is the
// Probe's Device-dial failure; other codes follow JSON-RPC 2.0. The
// cause field is set only for locally synthesized failures (currently
// ErrConnectionClosed from Binder.CloseAll) so errors.Is still works.
type RPCError struct {
	Code    int
	Message string

	cause error
}

func (e *RPCError) Error() string {
	return "relay: rpc error " + strconv.Itoa(e.Code) + ": " + e.Message
}

func (e *RPCError) Unwrap() error { return e.cause }

// Reply is one correlated control reply: exactly one of Result and Err
// is set. Result is the raw JSON result ("{}" for session and
// termination success).
type Reply struct {
	Result []byte
	Err    *RPCError
}

// timeoutError satisfies net.Error with Timeout() true and matches
// os.ErrDeadlineExceeded so errors.Is works like on a real net.Conn.
type timeoutError struct{}

func (timeoutError) Error() string   { return os.ErrDeadlineExceeded.Error() }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }
func (timeoutError) Is(target error) bool {
	return target == os.ErrDeadlineExceeded
}
