// Callhome control client: the §2 method sequence over the ws.go transport.
//
// Observed direction of each method is frozen by the wire contract:
//
//	Probe -> Beacon: agent-hello, services-notification, token-request,
//	  termination-request (peer-EOF signal for a relay session whose
//	  Device connection ended; see relay.go)
//	Beacon -> Probe: session-request, termination-request
//
// IDs are strings on the wire. The native jsronrpc typo is tolerated on
// receipt (see control.go) and never emitted.
//
// Token refresh replaces the cached Bearer token in memory; reconnect uses
// a deterministic exponential backoff so repeat lab runs produce identical
// transition logs. Tests use synthetic fakes only.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"
)

// UDI identifies the probe. pid is L-CBD-PRB=, sn carries the network-id,
// vid carries the probe version; device-pid/device-sn travel alongside.
type UDI struct {
	DevicePID string `json:"device-pid"`
	DeviceSN  string `json:"device-sn"`
	PID       string `json:"pid"`
	SN        string `json:"sn"`
	VID       string `json:"vid"`
}

// AgentHelloParams is the Probe -> Beacon opener.
type AgentHelloParams struct {
	MAC     string `json:"mac"`
	UDI     UDI    `json:"udi"`
	Version string `json:"version"`
}

// HelloResult carries the manager version from the agent-hello reply.
type HelloResult struct {
	Version string `json:"version"`
}

// Transport describes one reachable service endpoint.
type Transport struct {
	APIVersion string `json:"api-version"`
	FQDNOrIP   string `json:"fqdn-or-ip"`
	Port       int    `json:"port"`
	Protocol   string `json:"protocol"`
}

// Service advertises one probe capability (observed: type netconf).
type Service struct {
	Transport Transport `json:"transport"`
	Type      string    `json:"type"`
}

// ServicesNotificationParams carries the probe capability list.
type ServicesNotificationParams struct {
	Services []Service `json:"services"`
}

// SessionID is a string on the wire. Beacon observations include a numeric
// session-id in at least one fixture, so numbers are accepted on receipt
// and normalized to their decimal form. Replies never echo a session-id;
// the empty result stands alone.
type SessionID string

// UnmarshalJSON accepts a JSON string or number.
func (s *SessionID) UnmarshalJSON(b []byte) error {
	var str string
	if err := json.Unmarshal(b, &str); err == nil {
		*s = SessionID(str)
		return nil
	}
	var num json.Number
	if err := json.Unmarshal(b, &num); err == nil && num.String() != "" {
		*s = SessionID(num.String())
		return nil
	}
	return errors.New("session-id must be a string or number")
}

// MarshalJSON always emits the string form.
func (s SessionID) MarshalJSON() ([]byte, error) {
	return json.Marshal(string(s))
}

// SessionRequestParams is the Beacon -> Probe channel opener.
type SessionRequestParams struct {
	Protocol  string    `json:"protocol"`
	Port      int       `json:"port"`
	IP        string    `json:"ip"`
	SessionID SessionID `json:"session-id"`
}

// TerminationRequestParams closes one Beacon-opened channel.
type TerminationRequestParams struct {
	SessionID SessionID `json:"session-id"`
}

// TokenResult carries the refreshed JWT. The value is opaque to this
// client: it is stored, never logged, and never appears in errors.
type TokenResult struct {
	JWTToken string `json:"jwt-token"`
}

// Session is one Beacon-requested channel held in local inventory.
type Session struct {
	Protocol  string
	Port      int
	IP        string
	SessionID string
}

// Inventory tracks Beacon-opened sessions with a deterministic transition
// log (open/close entries in arrival order) so repeat runs can be compared
// exactly. It is safe for concurrent use.
type Inventory struct {
	mu          sync.Mutex
	sessions    map[string]Session
	transitions []string
}

// Open records a session. Re-opening an ID replaces it idempotently; the
// transition is still logged so a duplicate is visible in the digest.
func (in *Inventory) Open(s Session) {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.sessions == nil {
		in.sessions = map[string]Session{}
	}
	in.sessions[s.SessionID] = s
	in.transitions = append(in.transitions, "open "+s.SessionID)
}

// Close removes a session, reporting whether it existed. Closing a missing
// ID is idempotent: inventory is unchanged and the miss is logged instead.
func (in *Inventory) Close(id string) bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	if _, ok := in.sessions[id]; !ok {
		in.transitions = append(in.transitions, "close-missing "+id)
		return false
	}
	delete(in.sessions, id)
	in.transitions = append(in.transitions, "close "+id)
	return true
}

// List returns open sessions ordered by session ID.
func (in *Inventory) List() []Session {
	in.mu.Lock()
	defer in.mu.Unlock()
	out := make([]Session, 0, len(in.sessions))
	for _, s := range in.sessions {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SessionID < out[j].SessionID })
	return out
}

// Transitions returns a copy of the arrival-ordered transition log.
func (in *Inventory) Transitions() []string {
	in.mu.Lock()
	defer in.mu.Unlock()
	return append([]string(nil), in.transitions...)
}

func validSessionRequest(p *SessionRequestParams) bool {
	return p.Protocol == "TCP" && p.Port >= 1 && p.Port <= 65535 && p.IP != "" && p.SessionID != ""
}

// wireRequest omits absent result/error members so the peer codec (which
// rejects explicit nulls the same way ours does) accepts the frame. The
// jsronrpc typo is never emitted.
type wireRequest struct {
	Version string          `json:"jsonrpc"`
	ID      string          `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type wireResult struct {
	Version string          `json:"jsonrpc"`
	ID      string          `json:"id"`
	Result  json.RawMessage `json:"result"`
}

type wireError struct {
	Version string          `json:"jsonrpc"`
	ID      string          `json:"id"`
	Error   json.RawMessage `json:"error"`
}

// Client multiplexes one callhome connection: outbound requests with
// string IDs and pending-reply dispatch, plus inbound session-request /
// termination-request handling against an Inventory.
type Client struct {
	conn *WSConn

	mu      sync.Mutex
	next    uint64
	pending map[string]chan ControlMessage

	inv *Inventory

	tokenMu sync.RWMutex
	token   string
	onToken func(string)

	netconfSkipped uint64

	// netconfHandler, when set, serves NETCONF channel payloads. It maps
	// one inbound payload chunk to zero or more outbound payload chunks
	// (already framed for the wire, without any additional envelope).
	// When nil, NETCONF envelopes are counted and skipped.
	netconfHandler func(channel uint32, payload []byte) ([][]byte, error)

	// Relay Sessions (relay.go): bound and dialing channel splices. Guarded
	// by relayMu, separate from mu so relay goroutines never contend with
	// control dispatch. relayWG counts dial and pump goroutines so
	// shutdownRelays can prove none leak past connection teardown.
	relayMu           sync.Mutex
	relays            map[uint32]*relaySession
	relayPending      map[uint32]*relayPending
	relayCtx          context.Context
	relayCancel       context.CancelFunc
	relayShuttingDown bool
	relayWG           sync.WaitGroup

	callTimeout time.Duration

	serveCancel context.CancelFunc
	serveDone   chan error
	doneOnce    sync.Once
	doneErr     error
}

// NewClient wraps an upgraded connection. The token is the cached Bearer
// used to dial; it is stored for refresh comparison and never logged.
func NewClient(conn *WSConn, token string) *Client {
	relayCtx, relayCancel := context.WithCancel(context.Background())
	return &Client{
		conn:         conn,
		pending:      map[string]chan ControlMessage{},
		inv:          &Inventory{},
		token:        token,
		relays:       map[uint32]*relaySession{},
		relayPending: map[uint32]*relayPending{},
		relayCtx:     relayCtx,
		relayCancel:  relayCancel,
		callTimeout:  15 * time.Second,
		serveDone:    make(chan error, 1),
	}
}

// Token returns the currently cached Bearer token.
func (c *Client) Token() string {
	c.tokenMu.RLock()
	defer c.tokenMu.RUnlock()
	return c.token
}

func (c *Client) setToken(t string) {
	c.tokenMu.Lock()
	c.token = t
	cb := c.onToken
	c.tokenMu.Unlock()
	if cb != nil {
		cb(t)
	}
}

// OnToken registers a callback fired (synchronously, once per refresh)
// when RefreshToken stores a new token. It must not block.
func (c *Client) OnToken(fn func(string)) {
	c.tokenMu.Lock()
	defer c.tokenMu.Unlock()
	c.onToken = fn
}

// Inventory exposes the session registry for inspection.
func (c *Client) Inventory() *Inventory { return c.inv }

// NetconfSkipped counts non-control envelopes set aside when no NETCONF
// handler is attached. They are counted, never parsed here.
func (c *Client) NetconfSkipped() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.netconfSkipped
}

// SetNETCONFHandler attaches the controller-YANG serving surface for
// NETCONF channels. A nil handler restores counting. The handler runs on
// the serve loop goroutine and must not block.
func (c *Client) SetNETCONFHandler(fn func(channel uint32, payload []byte) ([][]byte, error)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.netconfHandler = fn
}

// SendNETCONF writes one NETCONF payload chunk on channel as a single
// envelope. Framing (base 1.0 delimiters) is the caller's job.
func (c *Client) SendNETCONF(channel uint32, payload []byte) error {
	env, err := (Envelope{Kind: KindNETCONF, Channel: channel, Payload: payload}).MarshalBinary()
	if err != nil {
		return errors.New("callhome netconf send failed")
	}
	if err := c.conn.WriteBinary(env); err != nil {
		return errors.New("callhome netconf send failed")
	}
	return nil
}

func (c *Client) nextID() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.next++
	return fmt.Sprintf("%d", c.next)
}

// Call sends one control request on channel 0 and waits for the reply with
// the matching string ID. Method names and errors never carry tokens.
func (c *Client) Call(ctx context.Context, method string, params any) (ControlMessage, error) {
	var empty ControlMessage
	if method == "" {
		return empty, errors.New("callhome method is required")
	}
	raw := json.RawMessage(`{}`)
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return empty, fmt.Errorf("callhome %s request failed", method)
		}
		raw = b
	}
	id := c.nextID()
	body, err := json.Marshal(wireRequest{Version: "2.0", ID: id, Method: method, Params: raw})
	if err != nil {
		return empty, fmt.Errorf("callhome %s request failed", method)
	}
	env, err := (Envelope{Kind: KindControl, Channel: 0, Payload: body}).MarshalBinary()
	if err != nil {
		return empty, fmt.Errorf("callhome %s request failed", method)
	}
	ch := make(chan ControlMessage, 1)
	c.mu.Lock()
	c.pending[id] = ch
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
	}()
	if err := c.conn.WriteBinary(env); err != nil {
		return empty, fmt.Errorf("callhome %s request failed", method)
	}
	timer := time.NewTimer(c.callTimeout)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return empty, ctx.Err()
	case reply := <-ch:
		if reply.Error != nil {
			return empty, fmt.Errorf("callhome %s returned error", method)
		}
		return reply, nil
	case <-timer.C:
		return empty, fmt.Errorf("callhome %s timed out", method)
	}
}

// Hello completes agent-hello and returns the manager version.
func (c *Client) Hello(ctx context.Context, mac string, udi UDI, version string) (string, error) {
	if mac == "" || udi.PID == "" || udi.SN == "" || version == "" {
		return "", errors.New("agent-hello identity is incomplete")
	}
	reply, err := c.Call(ctx, "agent-hello", AgentHelloParams{MAC: mac, UDI: udi, Version: version})
	if err != nil {
		return "", err
	}
	var res HelloResult
	if err := json.Unmarshal(reply.Result, &res); err != nil || res.Version == "" {
		return "", errors.New("agent-hello reply is invalid")
	}
	return res.Version, nil
}

// NotifyServices completes services-notification for the given capability list.
func (c *Client) NotifyServices(ctx context.Context, services []Service) error {
	if services == nil {
		services = []Service{}
	}
	_, err := c.Call(ctx, "services-notification", ServicesNotificationParams{Services: services})
	return err
}

// RefreshToken completes token-request and stores the new Bearer token.
// The token value never appears in errors.
func (c *Client) RefreshToken(ctx context.Context) (string, error) {
	reply, err := c.Call(ctx, "token-request", struct{}{})
	if err != nil {
		return "", err
	}
	var res TokenResult
	if err := json.Unmarshal(reply.Result, &res); err != nil || res.JWTToken == "" {
		return "", errors.New("token refresh returned no token")
	}
	c.setToken(res.JWTToken)
	return res.JWTToken, nil
}

// serve reads reassembled messages until ctx ends or the peer closes.
// NETCONF envelopes are counted and skipped; control channel 0 frames are
// dispatched as replies or inbound requests.
func (c *Client) serve(ctx context.Context) error {
	stop := context.AfterFunc(ctx, func() { c.conn.conn.Close() })
	defer stop()
	// Registered after stop so it runs first (LIFO): Relay Sessions end and
	// their goroutines drain before serve returns, so Wait/Close callers
	// can rely on no relay goroutine outliving the serve loop.
	defer c.shutdownRelays()
	stream := &EnvelopeStream{}
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		msg, err := c.conn.ReadMessage(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		envs, err := stream.Feed(msg)
		if err != nil {
			return err
		}
		for _, e := range envs {
			if err := c.handleEnvelope(e); err != nil {
				return err
			}
		}
	}
}

func (c *Client) handleEnvelope(e Envelope) error {
	if e.Kind == KindNETCONF {
		// A channel bound to a Relay Session carries raw spliced bytes and
		// is never offered to the NETCONF handler; unbound channels keep
		// the existing NETCONF serve / counted-skip behavior.
		if sess := c.relaySessionFor(e.Channel); sess != nil {
			c.writeRelayPayload(sess, e.Payload)
			return nil
		}
		c.mu.Lock()
		fn := c.netconfHandler
		c.mu.Unlock()
		if fn == nil {
			c.mu.Lock()
			c.netconfSkipped++
			c.mu.Unlock()
			return nil
		}
		replies, err := fn(e.Channel, e.Payload)
		if err != nil {
			return err
		}
		for _, payload := range replies {
			env, err := (Envelope{Kind: KindNETCONF, Channel: e.Channel, Payload: payload}).MarshalBinary()
			if err != nil {
				return errors.New("callhome netconf reply failed")
			}
			if err := c.conn.WriteBinary(env); err != nil {
				return errors.New("callhome netconf reply failed")
			}
		}
		return nil
	}
	msg, err := e.DecodeControl()
	if err != nil {
		return err
	}
	if msg.Method != "" {
		return c.handleRequest(msg)
	}
	c.mu.Lock()
	ch, ok := c.pending[msg.ID]
	c.mu.Unlock()
	if ok {
		select {
		case ch <- msg:
		default:
		}
	}
	return nil
}

func (c *Client) sendResult(id string) error {
	body, err := json.Marshal(wireResult{Version: "2.0", ID: id, Result: json.RawMessage(`{}`)})
	if err != nil {
		return errors.New("callhome reply failed")
	}
	env, err := (Envelope{Kind: KindControl, Channel: 0, Payload: body}).MarshalBinary()
	if err != nil {
		return errors.New("callhome reply failed")
	}
	if err := c.conn.WriteBinary(env); err != nil {
		return errors.New("callhome reply failed")
	}
	return nil
}

func (c *Client) sendError(id string, code int, message string) error {
	errBody, err := json.Marshal(map[string]any{"code": code, "message": message})
	if err != nil {
		return errors.New("callhome reply failed")
	}
	body, err := json.Marshal(wireError{Version: "2.0", ID: id, Error: errBody})
	if err != nil {
		return errors.New("callhome reply failed")
	}
	env, err := (Envelope{Kind: KindControl, Channel: 0, Payload: body}).MarshalBinary()
	if err != nil {
		return errors.New("callhome reply failed")
	}
	if err := c.conn.WriteBinary(env); err != nil {
		return errors.New("callhome reply failed")
	}
	return nil
}

func (c *Client) handleRequest(msg ControlMessage) error {
	switch msg.Method {
	case "session-request":
		// The shared relay contract (contracts/relay, strict): exact
		// params shape, session-id naming the decimal Manager-allocated
		// channel N >= 1 (legacy numeric form normalized). Anything
		// else is invalid params and no device is dialed.
		p, channel, err := parseRelaySessionRequest(msg.Params)
		if err != nil {
			return c.sendError(msg.ID, -32602, "invalid params")
		}
		// The dial runs off the serve loop (relay.go): it binds the
		// channel and sends the {"result":{}} / -32000 reply itself.
		switch err := c.startRelayDial(msg.ID, p, channel); {
		case err == nil:
			return nil
		case errors.Is(err, errRelayExists):
			return c.sendError(msg.ID, relayDialErrorCode, "session already exists")
		default:
			return c.sendError(msg.ID, relayDialErrorCode, "relay unavailable")
		}
	case "termination-request":
		return c.handleTerminationRequest(msg)
	default:
		return c.sendError(msg.ID, -32601, "method not supported")
	}
}

// EstablishConfig carries one callhome session's inputs. Token is the
// cached Bearer JWT; MAC/UDI/Version form the agent-hello identity.
type EstablishConfig struct {
	Manager  string
	CAPEM    string
	Token    string
	MAC      string
	UDI      UDI
	Version  string
	Services []Service
}

// Establish dials, starts the inbound serve loop, and completes
// agent-hello followed by services-notification. The caller ends the
// session with Close and observes completion with Wait. On failure the
// connection is released before return.
func Establish(ctx context.Context, cfg EstablishConfig) (*Client, string, error) {
	conn, err := DialCallhome(ctx, cfg.Manager, cfg.CAPEM, cfg.Token)
	if err != nil {
		return nil, "", err
	}
	c := NewClient(conn, cfg.Token)
	serveCtx, cancel := context.WithCancel(context.Background())
	c.serveCancel = cancel
	go func() { c.serveDone <- c.serve(serveCtx) }()
	version, err := c.Hello(ctx, cfg.MAC, cfg.UDI, cfg.Version)
	if err != nil {
		cancel()
		conn.Close()
		<-c.serveDone
		return nil, "", err
	}
	if err := c.NotifyServices(ctx, cfg.Services); err != nil {
		cancel()
		conn.Close()
		<-c.serveDone
		return nil, "", err
	}
	return c, version, nil
}

// Wait blocks until the inbound serve loop ends (peer close or failure).
// It may be called before or after Close; the terminal error is shared.
func (c *Client) Wait() error {
	c.doneOnce.Do(func() { c.doneErr = <-c.serveDone })
	return c.doneErr
}

// Close ends the session: the serve loop is cancelled and the connection
// released. It reports the serve loop's terminal error, mapping a clean
// cancellation to nil.
func (c *Client) Close() error {
	if c.serveCancel != nil {
		c.serveCancel()
	}
	_ = c.conn.Close()
	err := c.Wait()
	// Belt and braces: serve's deferred cleanup already ended every Relay
	// Session before Wait returned; this second call is a no-op then and
	// covers any client whose serve loop was not the path that ended them.
	c.shutdownRelays()
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return nil
	}
	return err
}

// BackoffConfig tunes reconnect pacing. Zero values select the defaults
// (200ms base, 5s cap); MaxAttempts <= 0 retries until ctx ends.
type BackoffConfig struct {
	Base        time.Duration
	Cap         time.Duration
	MaxAttempts int
}

func (b BackoffConfig) withDefaults() BackoffConfig {
	if b.Base <= 0 {
		b.Base = 200 * time.Millisecond
	}
	if b.Cap <= 0 {
		b.Cap = 5 * time.Second
	}
	return b
}

// BackoffDelay returns the deterministic exponential delay for a 0-based
// attempt: base, 2*base, 4*base, ... capped at cap. No jitter is added so
// repeat lab runs stay bit-identical; any production decorrelation would be
// an explicit, separately qualified change.
func BackoffDelay(attempt int, base, cap time.Duration) time.Duration {
	if base <= 0 {
		base = 200 * time.Millisecond
	}
	if cap <= 0 {
		cap = 5 * time.Second
	}
	if attempt < 0 {
		attempt = 0
	}
	d := base
	for i := 0; i < attempt; i++ {
		d *= 2
		if d >= cap || d <= 0 {
			return cap
		}
	}
	if d >= cap {
		return cap
	}
	return d
}

// RunWithReconnect runs connect, retrying failures with BackoffDelay until
// it succeeds (nil), the attempt budget is spent, or ctx ends. A nil
// connect result ends the loop without further dials; a context expiry
// while backing off reports ctx.Err().
func RunWithReconnect(ctx context.Context, cfg BackoffConfig, connect func(context.Context) error) error {
	cfg = cfg.withDefaults()
	attempt := 0
	for {
		err := connect(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil {
			return nil
		}
		if cfg.MaxAttempts > 0 && attempt+1 >= cfg.MaxAttempts {
			return err
		}
		delay := BackoffDelay(attempt, cfg.Base, cfg.Cap)
		attempt++
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}
