// Relay Sessions: the Probe as Relay.
//
// The Manager allocates one Channel per Relay Session: Channel N >= 1 with
// session-id set to the decimal string of N. On session-request the probe
// dials the device TCP address with a 10s timeout; on success it binds
// Channel N to the device connection and replies {"result":{}}; on dial
// failure it replies a JSON-RPC error (code -32000, short message) and binds
// nothing. After binding, 0x21 envelope payloads on Channel N and bytes read
// from the device form one raw bidirectional byte stream (envelope
// boundaries are arbitrary; writes are split to <=65535-byte payloads).
// termination-request closes the device connection, unbinds the channel and
// replies {"result":{}}; it is idempotent for unknown decimal session ids.
//
// Peer EOF (H1): when the device connection reaches EOF or a relay write
// to the device fails, the Probe sends termination-request for the
// session-id to the Manager exactly once (fire-and-forget, mirroring the
// Manager's own termination send; the Manager replies {} and routes the
// session to io.EOF). A zero-length 0x21 sentinel was rejected because
// empty payloads are legal stream chunks; see contracts/relay.
//
// Writes to a device run on a per-session writer goroutine fed by a
// bounded queue, each chunk under a write deadline (H4): a device that
// stops reading stalls only its own writer, never the serve loop, so
// control traffic (including that session's termination) and other
// sessions keep flowing. A full queue or a write timeout ends only
// that session.
//
// Dialing runs off the serve loop so one unreachable device cannot stall
// control traffic or other Relay Sessions. The Manager only writes on a
// channel after its successful session-request reply, by which time the
// binding is already in place; bytes for an unbound or still-dialing channel
// fall through to the existing NETCONF-handler/skipped path. A bound channel
// is never offered to the NETCONF handler: relay bytes stay relay bytes.
//
// This is a byte relay only; nothing here writes to a device beyond splicing
// the bytes the Manager sends on the bound channel.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// relayDialTimeout bounds one device dial started by session-request.
const relayDialTimeout = 10 * time.Second

// relayDialErrorCode is the JSON-RPC error code for a failed device dial.
const relayDialErrorCode = -32000

// MethodTerminationRequest is the control method both peers use to end
// one Relay Session (Manager -> Probe to close, Probe -> Manager as the
// peer-EOF signal).
const MethodTerminationRequest = "termination-request"

// relayWriteTimeout bounds one chunked write to a device on that
// session's writer goroutine. It is a variable (default 15s) so tests
// can shorten it; production changes must keep it finite.
var relayWriteTimeout = 15 * time.Second

// relayWriteQueueChunks bounds queued Manager->device chunks per
// session (each at most one maximum-size envelope payload). A full
// queue ends the session instead of blocking the serve loop.
const relayWriteQueueChunks = 16

// relayDialContext performs one device dial. It is a variable so tests
// can substitute deterministic dials (blocked, completing after an
// abort, pipe devices); production always uses the real dialer bounded
// by relayDialTimeout (also carried on the pending context).
var relayDialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
	dialer := net.Dialer{Timeout: relayDialTimeout}
	return dialer.DialContext(ctx, network, address)
}

var (
	errRelayExists       = errors.New("relay session already exists")
	errRelayShuttingDown = errors.New("relay shutting down")
)

// relaySession is one bound Channel <-> device connection splice.
type relaySession struct {
	channel   uint32
	sessionID string // canonical decimal form of channel
	conn      net.Conn

	// writeCh feeds the per-session writer goroutine (device-bound
	// chunks copied from inbound envelopes). Never closed: the
	// goroutine exits on done, so late enqueues are harmless drops.
	writeCh chan []byte

	endOnce sync.Once
	done    chan struct{}

	// suppressSignal is set when the Manager terminated the session:
	// the Probe then owes no peer-EOF termination back.
	suppressSignal atomic.Bool
	signalOnce     sync.Once
}

func (s *relaySession) isEnded() bool {
	select {
	case <-s.done:
		return true
	default:
		return false
	}
}

// relayPending is a device dial in flight for one channel. cancelled is
// guarded by Client.relayMu and set when a termination-request (or client
// shutdown) wins the race against the dial.
type relayPending struct {
	channel   uint32
	sessionID string // canonical decimal form of channel
	requestID string
	ip        string
	port      int

	ctx    context.Context
	cancel context.CancelFunc

	cancelled bool // guarded by Client.relayMu
}

// parseRelayChannel parses a session-id as a relay channel: decimal digits
// only, 1..0xffffff (the 24-bit envelope channel space, excluding control
// channel 0).
func parseRelayChannel(id string) (uint32, bool) {
	if id == "" {
		return 0, false
	}
	for i := 0; i < len(id); i++ {
		if id[i] < '0' || id[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(id, 10, 32)
	if err != nil || n == 0 || n > 0xffffff {
		return 0, false
	}
	return uint32(n), true
}

func relayChannelID(channel uint32) string {
	return strconv.FormatUint(uint64(channel), 10)
}

func decodeStrictParams(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("relay: trailing data after params")
		}
		return err
	}
	return nil
}

// parseRelaySessionRequest strictly validates one session-request params
// object against the frozen contract in contracts/relay (golden fixtures
// in contracts/relay/testdata): exact field set, TCP, port range,
// non-empty dial host in ip (IP literal or hostname), decimal channel.
func parseRelaySessionRequest(raw []byte) (SessionRequestParams, uint32, error) {
	var p SessionRequestParams
	if err := decodeStrictParams(raw, &p); err != nil || !validSessionRequest(&p) {
		return SessionRequestParams{}, 0, errors.New("relay: invalid session-request params")
	}
	channel, ok := parseRelayChannel(string(p.SessionID))
	if !ok {
		return SessionRequestParams{}, 0, errors.New("relay: invalid session-request params")
	}
	return p, channel, nil
}

// parseRelayTermination strictly validates one termination-request params
// object and returns the channel it names. A non-decimal session-id is
// invalid params, not a silent no-op; unknown decimal ids stay
// idempotent at the handler.
func parseRelayTermination(raw []byte) (uint32, error) {
	var p TerminationRequestParams
	if err := decodeStrictParams(raw, &p); err != nil || p.SessionID == "" {
		return 0, errors.New("relay: invalid termination-request params")
	}
	channel, ok := parseRelayChannel(string(p.SessionID))
	if !ok {
		return 0, errors.New("relay: invalid termination-request params")
	}
	return channel, nil
}

// ensureRelayLocked lazily initializes relay state. Callers hold relayMu.
func (c *Client) ensureRelayLocked() {
	if c.relays == nil {
		c.relays = map[uint32]*relaySession{}
	}
	if c.relayPending == nil {
		c.relayPending = map[uint32]*relayPending{}
	}
	if c.relayCtx == nil {
		c.relayCtx, c.relayCancel = context.WithCancel(context.Background())
	}
}

// relaySessionFor returns the bound session for channel, or nil.
func (c *Client) relaySessionFor(channel uint32) *relaySession {
	c.relayMu.Lock()
	defer c.relayMu.Unlock()
	c.ensureRelayLocked()
	return c.relays[channel]
}

// relayCount reports the number of bound Relay Sessions. It is a test and
// teardown aid; Inventory is the public inspection surface.
func (c *Client) relayCount() int {
	c.relayMu.Lock()
	defer c.relayMu.Unlock()
	c.ensureRelayLocked()
	return len(c.relays)
}

// startRelayDial registers a pending dial for channel and launches it. The
// serve loop keeps running; the session-request reply is sent by the dial
// goroutine once the dial resolves.
func (c *Client) startRelayDial(requestID string, p SessionRequestParams, channel uint32) error {
	c.relayMu.Lock()
	defer c.relayMu.Unlock()
	c.ensureRelayLocked()
	if c.relayShuttingDown {
		return errRelayShuttingDown
	}
	if _, ok := c.relays[channel]; ok {
		return errRelayExists
	}
	if _, ok := c.relayPending[channel]; ok {
		return errRelayExists
	}
	ctx, cancel := context.WithTimeout(c.relayCtx, relayDialTimeout)
	pend := &relayPending{
		channel:   channel,
		sessionID: relayChannelID(channel),
		requestID: requestID,
		ip:        p.IP,
		port:      p.Port,
		ctx:       ctx,
		cancel:    cancel,
	}
	c.relayPending[channel] = pend
	c.relayWG.Add(1)
	go c.runRelayDial(pend)
	return nil
}

func (c *Client) removeRelayPending(p *relayPending) {
	c.relayMu.Lock()
	defer c.relayMu.Unlock()
	c.ensureRelayLocked()
	if c.relayPending[p.channel] == p {
		delete(c.relayPending, p.channel)
	}
}

// runRelayDial performs the bounded device dial for one pending session,
// binds the channel on success, and sends the session-request reply.
func (c *Client) runRelayDial(p *relayPending) {
	defer c.relayWG.Done()
	defer func() {
		p.cancel()
		c.removeRelayPending(p)
	}()

	conn, err := relayDialContext(p.ctx, "tcp", net.JoinHostPort(p.ip, strconv.Itoa(p.port)))
	if err != nil {
		// Exactly one reply per request (L3): a dial aborted by
		// termination or shutdown still owes the original
		// session-request id its single reply. Aborted and genuine
		// failures both use -32000; only the message differs. (The
		// termination-request, if any, has its own id and reply.)
		if c.relayDialAborted(p) {
			_ = c.sendError(p.requestID, relayDialErrorCode, "session terminated")
		} else {
			_ = c.sendError(p.requestID, relayDialErrorCode, "device dial failed")
		}
		return
	}

	sess := &relaySession{
		channel:   p.channel,
		sessionID: p.sessionID,
		conn:      conn,
		done:      make(chan struct{}),
		writeCh:   make(chan []byte, relayWriteQueueChunks),
	}
	c.relayMu.Lock()
	c.ensureRelayLocked()
	_, hasBound := c.relays[p.channel]
	if p.cancelled || c.relayShuttingDown || c.relayPending[p.channel] != p || hasBound {
		aborted := p.cancelled || c.relayShuttingDown
		c.relayMu.Unlock()
		// The dial completed after an abort won the race: close the
		// fresh Device connection immediately (never bind it), and
		// still answer the original request id exactly once (L3).
		_ = conn.Close()
		switch {
		case hasBound && !aborted:
			_ = c.sendError(p.requestID, relayDialErrorCode, "session already exists")
		default:
			_ = c.sendError(p.requestID, relayDialErrorCode, "session terminated")
		}
		return
	}
	delete(c.relayPending, p.channel)
	c.relays[p.channel] = sess
	// Inventory opens inside the same critical section as the bind: a
	// termination or shutdown that lands right after binding must observe
	// (and close) the inventoried session, never race ahead of Open and
	// leave a resurrected entry behind. Inventory locking is a leaf lock,
	// so nesting it under relayMu cannot deadlock.
	c.inv.Open(Session{Protocol: "TCP", Port: p.port, IP: p.ip, SessionID: sess.sessionID})
	c.relayMu.Unlock()
	if err := c.sendResult(p.requestID); err != nil {
		c.endRelaySession(sess)
		return
	}
	// Start the device -> Manager pump and the Manager -> device
	// writer only after the successful reply, so the Manager never
	// sees relay data before its session-request result. (Bound
	// first, so Manager bytes written right after the reply already
	// find the splice and queue on the session writer meanwhile.)
	c.relayMu.Lock()
	if c.relayShuttingDown || sess.isEnded() {
		c.relayMu.Unlock()
		c.endRelaySession(sess)
		return
	}
	c.relayWG.Add(2)
	c.relayMu.Unlock()
	go c.pumpRelayDevice(sess)
	go c.pumpRelayManager(sess)
}

// relayDialAborted reports whether a failed dial was cut short by a
// termination-request or client shutdown rather than by the dial itself.
func (c *Client) relayDialAborted(p *relayPending) bool {
	c.relayMu.Lock()
	defer c.relayMu.Unlock()
	c.ensureRelayLocked()
	return p.cancelled || c.relayShuttingDown
}

// pumpRelayDevice splices device bytes onto the bound channel as 0x21
// envelope payloads. Reads are capped at one maximum-size payload, so every
// write is already within the <=65535-byte envelope bound; a short read is
// still a stream chunk, never a message boundary the peer may rely on.
// Device EOF (or a device read failure) is signalled to the Manager as
// peer EOF (termination-request) before the session is torn down
// locally, so the Manager's reader drains then sees io.EOF. No payload
// is written after the session has ended: the ended check runs before
// every envelope write, and the Manager drops any racing late bytes
// for the dead channel regardless.
func (c *Client) pumpRelayDevice(sess *relaySession) {
	defer c.relayWG.Done()
	defer func() {
		c.notifyManagerSessionEnded(sess)
		c.endRelaySession(sess)
	}()
	if c.conn == nil {
		return
	}
	buf := make([]byte, MaxPayload)
	for {
		n, err := sess.conn.Read(buf)
		if n > 0 {
			if sess.isEnded() {
				return
			}
			env, merr := (Envelope{Kind: KindNETCONF, Channel: sess.channel, Payload: buf[:n]}).MarshalBinary()
			if merr != nil {
				return
			}
			if werr := c.conn.WriteBinary(env); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// pumpRelayManager is the per-session Manager -> device writer. It is
// the only goroutine writing to the device, so chunk order is the
// enqueue order from the serve loop. Each chunk write carries a
// per-chunk deadline: a device that stops reading fails its write
// after relayWriteTimeout, and only this session ends (with the
// peer-EOF signal) — the serve loop and other sessions never stall.
func (c *Client) pumpRelayManager(sess *relaySession) {
	defer c.relayWG.Done()
	for {
		select {
		case <-sess.done:
			return
		case chunk := <-sess.writeCh:
			if sess.isEnded() {
				return
			}
			if !c.writeChunkToDevice(sess, chunk) {
				return
			}
		}
	}
}

func (c *Client) writeChunkToDevice(sess *relaySession, chunk []byte) bool {
	for len(chunk) > 0 {
		_ = sess.conn.SetWriteDeadline(time.Now().Add(relayWriteTimeout))
		n, err := sess.conn.Write(chunk)
		_ = sess.conn.SetWriteDeadline(time.Time{})
		if n > 0 {
			chunk = chunk[n:]
		}
		if err != nil || n == 0 {
			c.notifyManagerSessionEnded(sess)
			c.endRelaySession(sess)
			return false
		}
	}
	return true
}

// writeRelayPayload queues Manager bytes for a bound channel onto that
// session's writer goroutine. It runs on the serve loop and never
// blocks on the device: a full queue means the device is not draining
// (its writer is stuck or its deadline is about to fire), so the
// session ends instead of stalling control traffic. Bytes arriving
// after the session ended are dropped (L2: nothing is written to the
// device after termination).
func (c *Client) writeRelayPayload(sess *relaySession, payload []byte) {
	if len(payload) == 0 || sess.isEnded() {
		return
	}
	// Copy: the writer consumes asynchronously after the serve loop
	// has moved on, so it must own its buffer.
	chunk := append([]byte(nil), payload...)
	select {
	case sess.writeCh <- chunk:
	case <-sess.done:
		return
	default:
		// End without signalling here: this runs on the serve loop,
		// and the peer-EOF signal must not block it on a Manager
		// write. Ending closes the device connection, which exits
		// the writer and pump goroutines; their notify path sends
		// the single signal off-loop.
		c.endRelaySession(sess)
	}
}

// notifyManagerSessionEnded sends the Probe -> Manager peer-EOF signal
// for one session exactly once: a termination-request naming the
// session-id, fire-and-forget (the Manager's {} reply is discarded, no
// pending slot is registered — mirroring the Manager's own termination
// send). It is suppressed when the Manager terminated the session (it
// already knows) and during client shutdown (the transport is going
// away). Concurrent device-EOF and device-write-failure paths race
// into signalOnce; whichever wins sends the single signal.
func (c *Client) notifyManagerSessionEnded(sess *relaySession) {
	if sess.suppressSignal.Load() {
		return
	}
	c.relayMu.Lock()
	shuttingDown := c.relayShuttingDown
	c.relayMu.Unlock()
	if shuttingDown || c.conn == nil {
		return
	}
	sess.signalOnce.Do(func() {
		if sess.suppressSignal.Load() {
			return
		}
		id := c.nextID()
		params, err := json.Marshal(TerminationRequestParams{SessionID: SessionID(sess.sessionID)})
		if err != nil {
			return
		}
		body, err := json.Marshal(wireRequest{Version: "2.0", ID: id, Method: MethodTerminationRequest, Params: params})
		if err != nil {
			return
		}
		env, err := (Envelope{Kind: KindControl, Channel: 0, Payload: body}).MarshalBinary()
		if err != nil {
			return
		}
		_ = c.conn.WriteBinary(env)
	})
}

// endRelaySession unbinds, closes and de-inventories a session exactly once,
// whichever path (termination, device EOF, write failure, shutdown) wins.
func (c *Client) endRelaySession(sess *relaySession) {
	sess.endOnce.Do(func() {
		close(sess.done)
		if sess.conn != nil {
			_ = sess.conn.Close()
		}
		c.relayMu.Lock()
		c.ensureRelayLocked()
		if c.relays[sess.channel] == sess {
			delete(c.relays, sess.channel)
		}
		c.relayMu.Unlock()
		c.inv.Close(sess.sessionID)
	})
}

// handleTerminationRequest closes one Relay Session. Params are strict
// (contracts/relay): a non-decimal session-id, unknown field, or other
// malformed shape is -32602 with no inventory effect. Well-formed but
// unknown decimal ids (including a still-dialing session) are
// idempotent: the binding, if any, is gone afterwards and the reply is
// {"result":{}}. A Manager-terminated bound session suppresses the
// Probe -> Manager peer-EOF signal (the Manager already knows).
func (c *Client) handleTerminationRequest(msg ControlMessage) error {
	channel, err := parseRelayTermination(msg.Params)
	if err != nil {
		return c.sendError(msg.ID, -32602, "invalid params")
	}

	var bound *relaySession
	var pend *relayPending
	c.relayMu.Lock()
	c.ensureRelayLocked()
	bound = c.relays[channel]
	if pend = c.relayPending[channel]; pend != nil {
		pend.cancelled = true
		delete(c.relayPending, channel)
	}
	c.relayMu.Unlock()

	if pend != nil && pend.cancel != nil {
		pend.cancel()
	}
	if bound != nil {
		bound.suppressSignal.Store(true)
		c.endRelaySession(bound)
	} else {
		c.inv.Close(relayChannelID(channel))
	}
	return c.sendResult(msg.ID)
}

// shutdownRelays cancels pending dials, ends every bound session, releases
// the transport to unblock relay writers, and waits for all relay goroutines
// (dialers and pumps) to exit. It is idempotent and safe to call again.
func (c *Client) shutdownRelays() {
	c.relayMu.Lock()
	c.ensureRelayLocked()
	c.relayShuttingDown = true
	bound := make([]*relaySession, 0, len(c.relays))
	for _, sess := range c.relays {
		bound = append(bound, sess)
	}
	pendings := make([]*relayPending, 0, len(c.relayPending))
	for _, pend := range c.relayPending {
		pend.cancelled = true
		pendings = append(pendings, pend)
	}
	ctxCancel := c.relayCancel
	c.relayMu.Unlock()

	if ctxCancel != nil {
		ctxCancel()
	}
	for _, pend := range pendings {
		if pend.cancel != nil {
			pend.cancel()
		}
	}
	for _, sess := range bound {
		c.endRelaySession(sess)
	}
	// Release the underlying transport so a relay goroutine blocked writing
	// to the Manager fails fast instead of holding shutdown open.
	if c.conn != nil && c.conn.conn != nil {
		_ = c.conn.conn.Close()
	}
	c.relayWG.Wait()
}
