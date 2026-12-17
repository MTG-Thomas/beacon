package relay

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync/atomic"
	"time"
)

// RelayDialer allocates Relay Sessions on one Connection. One dialer
// serves one Connection: Channel numbers are allocated per Connection,
// so two dialers on the same Connection would collide. A RelayDialer
// is safe for concurrent use; each Dial allocates the next Channel
// (1, 2, 3, ...), never reusing a number even after failure, so late
// bytes for a dead session can never alias a live one.
type RelayDialer struct {
	sender      ChannelSender
	binder      SessionBinder
	dialTimeout time.Duration

	nextChannel atomic.Uint64
	rpcSeq      atomic.Uint64
}

// Option configures a RelayDialer.
type Option func(*RelayDialer)

// WithDialTimeout bounds the session-request round trip for Dial
// (DialContext also honors its context). Zero selects
// DefaultDialTimeout; negative disables the dialer-side timeout and
// relies on the caller's context alone.
func WithDialTimeout(d time.Duration) Option {
	return func(rd *RelayDialer) { rd.dialTimeout = d }
}

// NewRelayDialer wires a dialer to one Connection's outbound sender
// and inbound binder. Neither port may be nil.
func NewRelayDialer(sender ChannelSender, binder SessionBinder, opts ...Option) (*RelayDialer, error) {
	if sender == nil {
		return nil, errors.New("relay: channel sender is required")
	}
	if binder == nil {
		return nil, errors.New("relay: session binder is required")
	}
	rd := &RelayDialer{sender: sender, binder: binder, dialTimeout: DefaultDialTimeout}
	for _, opt := range opts {
		if opt != nil {
			opt(rd)
		}
	}
	if rd.dialTimeout == 0 {
		rd.dialTimeout = DefaultDialTimeout
	}
	return rd, nil
}

func (d *RelayDialer) nextID(prefix string) string {
	return prefix + "-" + strconv.FormatUint(d.rpcSeq.Add(1), 10)
}

func parseAddress(network, address string) (ip string, port int, err error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return "", 0, fmt.Errorf("relay: unsupported network %q", network)
	}
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return "", 0, errors.New("relay: address must be host:port")
	}
	if host == "" {
		return "", 0, errors.New("relay: address host is empty")
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return "", 0, errors.New("relay: address port must be 1-65535")
	}
	return host, p, nil
}

// Dial opens one Relay Session to address ("host:port") over TCP and
// returns its stream as a net.Conn. It is shorthand for DialContext
// with DefaultDialTimeout.
func (d *RelayDialer) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}

// DialContext opens one Relay Session, bounded by ctx and by the
// dialer timeout. On a Probe error reply (for example -32000 when the
// Probe cannot dial the Device) it returns that RPCError wrapped and
// binds nothing: the allocated Channel is released and never reused.
func (d *RelayDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	ip, port, err := parseAddress(network, address)
	if err != nil {
		return nil, err
	}
	return d.dial(ctx, ip, port)
}

// DialTCP opens one Relay Session to ip:port without address parsing.
func (d *RelayDialer) DialTCP(ctx context.Context, ip string, port int) (net.Conn, error) {
	if ip == "" {
		return nil, errors.New("relay: device ip is empty")
	}
	if port < 1 || port > 65535 {
		return nil, errors.New("relay: device port must be 1-65535")
	}
	return d.dial(ctx, ip, port)
}

func (d *RelayDialer) dial(ctx context.Context, ip string, port int) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if d.dialTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, d.dialTimeout)
		defer cancel()
	}
	n := d.nextChannel.Add(1)
	if n < 1 || n > MaxChannel {
		return nil, ErrChannelExhausted
	}
	channel := uint32(n)
	sessionID := strconv.FormatUint(n, 10)

	// Bind before sending: the Probe binds and may forward Device
	// bytes immediately after its reply, so the inbound stream must
	// exist before the request leaves.
	stream, err := d.binder.Bind(channel)
	if err != nil {
		return nil, fmt.Errorf("relay: bind channel %d: %w", channel, err)
	}
	cleanup := func() {
		d.binder.Unbind(channel)
	}

	id := d.nextID("relay-session")
	replies, err := d.binder.RegisterReply(id)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("relay: register reply: %w", err)
	}
	cleanupPending := func() {
		d.binder.CancelReply(id)
		cleanup()
	}

	body, err := encodeRequest(id, MethodSessionRequest, sessionRequestParams{
		Protocol:  "TCP",
		Port:      port,
		IP:        ip,
		SessionID: sessionID,
	})
	if err != nil {
		cleanupPending()
		return nil, errors.New("relay: encode session-request failed")
	}
	// A dial cancelled before the request is sent binds nothing and
	// owes the Probe no termination: the Probe never dials.
	if err := ctx.Err(); err != nil {
		cleanupPending()
		return nil, fmt.Errorf("relay: session-request: %w", err)
	}
	if err := d.sender.SendEnvelope(Envelope{Kind: KindControl, Channel: 0, Payload: body}); err != nil {
		cleanupPending()
		return nil, fmt.Errorf("relay: send session-request: %w", err)
	}

	// From here the session-request has been sent exactly once. Every
	// abandonment path below therefore sends termination-request
	// exactly once (also on this path only, so the branches stay
	// mutually exclusive) or the Probe would keep a dialed Device
	// connection bound to a Channel nobody owns. The send is
	// best-effort: on a dead Connection it fails and cleanup has
	// already unbound the channel locally.
	select {
	case rep := <-replies:
		if rep.Err != nil {
			cleanup()
			return nil, fmt.Errorf("relay: session-request rejected: %w", rep.Err)
		}
		if err := ctx.Err(); err != nil {
			// Reply-vs-cancel race: the Probe bound the session,
			// but the caller cancelled first. Terminate the
			// just-bound session instead of handing out a conn
			// the caller has already abandoned.
			cleanup()
			_ = d.sendTermination(sessionID)
			return nil, fmt.Errorf("relay: session-request: %w", err)
		}
		// {"result":{}} (or any result) binds the session. The
		// reply slot is already consumed by DeliverReply.
		return &relayConn{
			dialer:     d,
			channel:    channel,
			sessionID:  sessionID,
			remoteIP:   ip,
			remotePort: port,
			stream:     stream,
		}, nil
	case <-ctx.Done():
		cleanupPending()
		_ = d.sendTermination(sessionID)
		return nil, fmt.Errorf("relay: session-request: %w", ctx.Err())
	}
}

// sendTermination emits one termination-request. Close calls it at
// most once per session (guarded by the conn's closeOnce), so the
// Probe sees exactly one termination per Relay Session even if Close
// races or repeats; the Probe side is idempotent for unknown ids.
func (d *RelayDialer) sendTermination(sessionID string) error {
	id := d.nextID("relay-termination")
	body, err := encodeRequest(id, MethodTerminationRequest, terminationRequestParams{SessionID: sessionID})
	if err != nil {
		return errors.New("relay: encode termination-request failed")
	}
	return d.sender.SendEnvelope(Envelope{Kind: KindControl, Channel: 0, Payload: body})
}
