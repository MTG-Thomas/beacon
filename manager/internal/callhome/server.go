package callhome

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
	"github.com/MTG-Thomas/beacon/manager/internal/northbound"
	"github.com/MTG-Thomas/beacon/manager/internal/relay"
	"github.com/MTG-Thomas/beacon/manager/internal/session"
	"github.com/MTG-Thomas/beacon/manager/internal/store"
)

// ManagerVersion is the version string returned in agent-hello replies.
// It tracks the legacy baseline the rewrite is climbing toward.
const ManagerVersion = "2.12.1"

// Store is the narrow durable port the accept side writes through. Both
// memstore.Handle and pgstore.Store satisfy it; the in-memory Lister fake
// grows an ApplyObservation method so local demos feed inventory too.
type Store interface {
	ApplyObservation(ctx context.Context, obs inventory.Observation) (store.Event, error)
}

// NodeLister is the optional read port behind the startup sweep: when the
// configured Store also lists nodes (memstore.Handle, pgstore.Store and
// the in-memory fake all do), Listen flips any Probe Node left online by
// a previous Manager process to offline before accepting Connections.
type NodeLister interface {
	List(ctx context.Context, org string, offset, limit int) ([]inventory.Node, int, error)
}

// Config wires one callhome accept server. Keys maps kid to raw HMAC
// secret for Bearer verification and token issuance (same Verify as
// northbound). Registry records control-plane transitions; Store feeds
// inventory Observations. Cert selects the presented TLS identity: when
// empty, CertFile/KeyFile are loaded, else an ephemeral loopback
// self-signed cert is generated (dev/test default; production presents
// the manager cert from files).
type Config struct {
	Keys           map[string][]byte
	Registry       *session.Registry
	Store          Store
	Now            func() time.Time
	ManagerVersion string

	Cert     tls.Certificate
	CertFile string
	KeyFile  string

	// AllowNonLoopback permits a non-loopback bind for explicitly
	// configured deployments. Loopback binds never need it.
	AllowNonLoopback bool
}

// Server is one callhome accept endpoint. It is safe for concurrent
// connections; per-connection state (probe MAC, NETCONF framers) stays in
// the connection goroutine or under mu.
type Server struct {
	keys         map[string][]byte
	registry     *session.Registry
	store        Store
	lister       NodeLister
	now          func() time.Time
	version      string
	cert         tls.Certificate
	allowNonLoop bool
	mu           sync.Mutex
	lastIP       map[string]string
	lastModel    map[string]string
	conns        map[string]int
	// connectedAt records when each MAC's current live Connection span
	// began (first hello while continuously connected). Entries are
	// dropped when the last Connection for a MAC ends (see connGone).
	connectedAt    map[string]time.Time
	netconfMsgs    map[uint32]uint64
	netconfSkipped uint64
	// liveByMAC is the relay hand-out registry: MAC -> live Connection
	// (latest hello wins). Distinct from conns, which counts live
	// Connections per MAC for Probe online/offline visibility.
	liveByMAC map[string]*Connection
}

func (s *Server) nowFn() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func (s *Server) managerVersion() string {
	if s.version != "" {
		return s.version
	}
	return ManagerVersion
}

// New validates cfg and returns a server. Registry is required; Keys may
// be empty to mirror the northbound (401 until keys arrive). Store may be
// nil (registry-only mode for tests that assert transitions without
// inventory).
func New(cfg Config) (*Server, error) {
	if cfg.Registry == nil {
		return nil, errors.New("callhome: registry is required")
	}
	cert := cfg.Cert
	var err error
	if len(cert.Certificate) == 0 {
		cert, err = loadCert(cfg.CertFile, cfg.KeyFile)
		if err != nil {
			return nil, err
		}
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	keys := make(map[string][]byte, len(cfg.Keys))
	for k, v := range cfg.Keys {
		keys[k] = v
	}
	var lister NodeLister
	if l, ok := cfg.Store.(NodeLister); ok {
		lister = l
	}
	return &Server{
		keys:         keys,
		registry:     cfg.Registry,
		store:        cfg.Store,
		lister:       lister,
		now:          now,
		version:      cfg.ManagerVersion,
		cert:         cert,
		allowNonLoop: cfg.AllowNonLoopback,
		lastIP:       map[string]string{},
		lastModel:    map[string]string{},
		conns:        map[string]int{},
		connectedAt:  map[string]time.Time{},
		netconfMsgs:  map[uint32]uint64{},
		liveByMAC:    map[string]*Connection{},
	}, nil
}

// ValidateAddr rejects non-loopback binds unless allowRemote is set. Empty
// hosts (":port", all interfaces) count as non-loopback.
func ValidateAddr(addr string, allowRemote bool) error {
	if allowRemote {
		return nil
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return errors.New("callhome: invalid listen address")
	}
	if isLoopbackHost(host) {
		return nil
	}
	return errors.New("callhome: bind must be loopback without explicit override")
}

func isLoopbackHost(host string) bool {
	h := strings.Trim(host, "[]")
	if h == "" {
		return false
	}
	if strings.EqualFold(h, "localhost") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func loadCert(certFile, keyFile string) (tls.Certificate, error) {
	if certFile == "" && keyFile == "" {
		return ephemeralLoopbackCert()
	}
	if certFile == "" || keyFile == "" {
		return tls.Certificate{}, errors.New("callhome: cert and key paths must be set together")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return tls.Certificate{}, errors.New("callhome: load manager cert failed")
	}
	return cert, nil
}

// ephemeralLoopbackCert mints a 24h self-signed loopback identity for dev
// and tests. Production presents the manager cert from files.
func ephemeralLoopbackCert() (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, errors.New("callhome: generate loopback cert failed")
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return tls.Certificate{}, errors.New("callhome: generate loopback cert failed")
	}
	now := time.Now()
	tmpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "beacon-callhome-loopback"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, errors.New("callhome: generate loopback cert failed")
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, nil
}

// Listen creates a TLS listener on addr after enforcing the loopback
// guard. addr "127.0.0.1:0" selects an ephemeral loopback port for tests.
// Startup recovery runs first: Probe Nodes a previous Manager process
// left online in the durable store are flipped offline (last-seen
// preserved) because this process holds no Connection for them yet; a
// fresh agent-hello flips the same Node back online. The sweep never
// dials a device.
func (s *Server) Listen(addr string) (net.Listener, error) {
	if err := ValidateAddr(addr, s.allowNonLoop); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	err := s.sweepStaleProbesOffline(ctx)
	cancel()
	if err != nil {
		return nil, err
	}
	ln, err := tls.Listen("tcp", addr, &tls.Config{
		Certificates: []tls.Certificate{s.cert},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		return nil, err
	}
	return ln, nil
}

// Serve accepts connections until ln closes. Each connection runs in its
// own goroutine; Serve blocks until the listener errors.
func (s *Server) Serve(ln net.Listener) error {
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = s.handleConn(conn)
		}()
	}
}

// readHTTPHead reads one HTTP/1.x request head. Header names are
// lowercased; values trimmed.
func readHTTPHead(br *bufio.Reader) (requestLine string, headers map[string]string, err error) {
	headers = map[string]string{}
	requestLine, err = readHeadLine(br)
	if err != nil {
		return "", nil, err
	}
	for {
		line, err := readHeadLine(br)
		if err != nil {
			return "", nil, err
		}
		if line == "" {
			return requestLine, headers, nil
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			return "", nil, errors.New("callhome: bad header line")
		}
		headers[strings.ToLower(strings.TrimSpace(name))] = strings.TrimSpace(value)
	}
}

func readHeadLine(br *bufio.Reader) (string, error) {
	line, err := br.ReadString('\n')
	if err != nil {
		return "", err
	}
	if len(line) > 8192 {
		return "", errors.New("callhome: header line too long")
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func write401(w *bufio.Writer) {
	_, _ = w.WriteString("HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	_ = w.Flush()
}

func write400(w *bufio.Writer) {
	_, _ = w.WriteString("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	_ = w.Flush()
}

func write404(w *bufio.Writer) {
	_, _ = w.WriteString("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	_ = w.Flush()
}

// handleConn runs the upgrade then the envelope loop. It never logs or
// echoes tokens, keys, or payload bytes.
func (s *Server) handleConn(conn net.Conn) error {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReader(conn)
	bw := bufio.NewWriter(conn)
	reqLine, headers, err := readHTTPHead(br)
	if err != nil {
		return err
	}
	parts := strings.SplitN(reqLine, " ", 3)
	if len(parts) != 3 || parts[0] != "GET" {
		write400(bw)
		return errors.New("callhome: bad request line")
	}
	target := parts[1]
	if i := strings.IndexByte(target, '?'); i >= 0 {
		target = target[:i]
	}
	if target != CallhomePath {
		write404(bw)
		return errors.New("callhome: unknown path")
	}
	if !strings.EqualFold(headers["upgrade"], "websocket") ||
		!hasToken(headers["connection"], "upgrade") ||
		headers["sec-websocket-version"] != "13" ||
		strings.TrimSpace(headers["sec-websocket-key"]) == "" {
		write400(bw)
		return errors.New("callhome: bad upgrade")
	}
	keyBin, err := base64.StdEncoding.DecodeString(strings.TrimSpace(headers["sec-websocket-key"]))
	if err != nil || len(keyBin) != 16 {
		if _, rawErr := base64.RawStdEncoding.DecodeString(strings.TrimSpace(headers["sec-websocket-key"])); rawErr != nil {
			write400(bw)
			return errors.New("callhome: bad websocket key")
		}
		// Accept non-padded encodings that still decode to 16 bytes.
		keyBin, _ = base64.RawStdEncoding.DecodeString(strings.TrimSpace(headers["sec-websocket-key"]))
		if len(keyBin) != 16 {
			write400(bw)
			return errors.New("callhome: bad websocket key")
		}
	}
	auth := headers["authorization"]
	token, ok := strings.CutPrefix(auth, "Bearer ")
	if !ok || strings.TrimSpace(token) == "" || strings.Contains(token, " ") {
		write401(bw)
		return errors.New("callhome: unauthorized")
	}
	token = strings.TrimSpace(token)
	if !bearerTokenChars(token) {
		write401(bw)
		return errors.New("callhome: unauthorized")
	}
	if _, err := northbound.Verify(token, s.keys, s.nowFn()); err != nil {
		write401(bw)
		return errors.New("callhome: unauthorized")
	}
	accept := acceptKey(strings.TrimSpace(headers["sec-websocket-key"]))
	_, _ = bw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n")
	if err := bw.Flush(); err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Time{})
	c := newServerConn(conn, br, bw)
	return s.serveWS(c)
}

func (s *Server) serveWS(c *WSConn) error {
	conn, err := newConnection(s, c)
	if err != nil {
		return err
	}
	defer conn.onServeExit()
	stream := &EnvelopeStream{}
	framers := map[uint32]*Framer10{}
	// Connection termination in any form (peer close, read/write error,
	// protocol violation below) ends this Connection's live count; the
	// Probe Node goes offline when its last live Connection ends.
	defer func() {
		if conn.counted && s.connGone(conn.MAC()) {
			_ = s.markOffline(conn.MAC())
		}
	}()
	for {
		msg, err := c.ReadMessage()
		if err != nil {
			if errors.Is(err, ErrClosed) {
				return err
			}
			if errors.Is(err, ErrMessageTooLarge) {
				_ = c.writeClose(1009)
			} else {
				_ = c.writeClose(1002)
			}
			return err
		}
		envs, err := stream.Feed(msg)
		if err != nil {
			_ = c.writeClose(1002)
			return err
		}
		for _, e := range envs {
			switch e.Kind {
			case KindControl:
				if e.Channel != 0 {
					_ = c.writeClose(1002)
					return errors.New("callhome: control on non-zero channel")
				}
				// Replies to manager-initiated relay requests
				// (session-request) complete their pending Dial
				// here; anything else falls through to the
				// request dispatch below, which ignores replies.
				if rid, rep, perr := relay.ParseReply(e.Payload); perr == nil && conn.binder.DeliverReply(rid, rep) {
					continue
				}
				id, reply, closeConn, err := s.dispatchControl(conn, e)
				if err != nil {
					// Malformed control JSON with no usable ID: protocol error.
					_ = c.writeClose(1002)
					return err
				}
				if closeConn {
					_ = c.writeClose(1002)
					return errors.New("callhome: control protocol violation")
				}
				if reply != nil {
					if err := c.WriteBinary(reply); err != nil {
						return err
					}
				}
				_ = id
			case KindNETCONF:
				// Bound relay Channels carry a raw byte stream
				// straight to their session; unbound Channels keep
				// the counted NETCONF framing below.
				if conn.binder.DeliverData(e.Channel, e.Payload) {
					continue
				}
				// Dead relay Channels (closed, cancelled, peer-ended,
				// or stream-overflowed — always tombstoned at Bind):
				// drop the bytes. They must never grow a NETCONF
				// framer, whose sticky overflow would close the
				// whole Connection, nor count as NETCONF messages.
				if conn.binder.EverAllocated(e.Channel) {
					continue
				}
				fr, ok := framers[e.Channel]
				if !ok {
					fr = NewFramer10(0)
					framers[e.Channel] = fr
				}
				msgs, err := fr.Push(e.Payload)
				if err != nil {
					_ = c.writeClose(1009)
					return err
				}
				s.mu.Lock()
				s.netconfMsgs[e.Channel] += uint64(len(msgs))
				s.netconfSkipped += uint64(len(msgs))
				s.mu.Unlock()
			default:
				_ = c.writeClose(1002)
				return errors.New("callhome: unknown envelope kind")
			}
		}
	}
}

// dispatchControl handles one control request on conn. It returns the
// reply wire bytes (nil for replies to unknown inbound replies, which
// are ignored), whether the connection must close, and an error when
// no reply ID exists.
func (s *Server) dispatchControl(conn *Connection, e Envelope) (string, []byte, bool, error) {
	msg, err := e.DecodeControl()
	if err != nil {
		// Try to salvage an ID for a JSON-RPC error reply.
		var shape struct {
			ID      string          `json:"id"`
			Version string          `json:"jsonrpc"`
			Legacy  string          `json:"jsronrpc"`
			Method  string          `json:"method"`
			Result  json.RawMessage `json:"result"`
			Error   json.RawMessage `json:"error"`
		}
		if jerr := json.Unmarshal(e.Payload, &shape); jerr != nil || shape.ID == "" {
			return "", nil, false, errors.New("callhome: invalid control JSON")
		}
		body, merr := encodeError(shape.ID, -32600, "invalid request")
		if merr != nil {
			return "", nil, false, errors.New("callhome: invalid control JSON")
		}
		wire, merr := (Envelope{Kind: KindControl, Channel: 0, Payload: body}).MarshalBinary()
		if merr != nil {
			return "", nil, false, merr
		}
		return shape.ID, wire, false, nil
	}
	if msg.Method == "" {
		// Inbound reply not correlated to a pending relay dial
		// (serveWS routes those first): ignored without effect.
		return msg.ID, nil, false, nil
	}
	switch msg.Method {
	case "agent-hello":
		var p AgentHelloParams
		if err := json.Unmarshal(msg.Params, &p); err != nil || p.MAC == "" || p.Version == "" || p.UDI.PID == "" || p.UDI.SN == "" {
			return msg.ID, s.errorReply(msg.ID, -32602, "invalid params"), false, nil
		}
		if _, err := s.registry.Hello(p.MAC, session.UDI{
			DevicePID: p.UDI.DevicePID, DeviceSN: p.UDI.DeviceSN,
			PID: p.UDI.PID, SN: p.UDI.SN, VID: p.UDI.VID,
		}, p.Version); err != nil {
			return msg.ID, s.errorReply(msg.ID, -32602, "invalid params"), false, nil
		}
		// agent-hello establishes the Connection: the Probe Node goes
		// online under its stable MAC key (reconnects upsert the same
		// Node, never a duplicate), and the Connection joins the
		// relay hand-out registry under the same MAC.
		s.helloConn(conn, p.MAC)
		s.rememberModel(p.MAC, p.UDI.PID)
		if err := s.observe(p.MAC, s.lastIPOf(p.MAC), modelOf(p.UDI)); err != nil {
			return msg.ID, s.errorReply(msg.ID, -32603, "internal error"), false, nil
		}
		body, err := encodeResult(msg.ID, HelloResult{Version: s.managerVersion()})
		if err != nil {
			return msg.ID, nil, false, err
		}
		wire, err := (Envelope{Kind: KindControl, Channel: 0, Payload: body}).MarshalBinary()
		if err != nil {
			return msg.ID, nil, false, err
		}
		return msg.ID, wire, false, nil
	case "services-notification":
		var p ServicesNotificationParams
		if err := json.Unmarshal(msg.Params, &p); err != nil {
			return msg.ID, s.errorReply(msg.ID, -32602, "invalid params"), false, nil
		}
		// An explicit null services array is invalid; missing defaults
		// to empty so empty notifications stay idempotent.
		if msg.Params != nil {
			var raw map[string]json.RawMessage
			if err := json.Unmarshal(msg.Params, &raw); err == nil {
				if v, ok := raw["services"]; ok && string(v) == "null" {
					return msg.ID, s.errorReply(msg.ID, -32602, "invalid params"), false, nil
				}
			}
		}
		mac := conn.MAC()
		if mac == "" {
			return msg.ID, s.errorReply(msg.ID, -32602, "invalid params"), false, nil
		}
		svcs := make([]session.Service, 0, len(p.Services))
		for _, sv := range p.Services {
			svcs = append(svcs, session.Service{
				Type: sv.Type,
				Transport: session.Transport{
					APIVersion: sv.Transport.APIVersion,
					Address:    sv.Transport.FQDNOrIP,
					Port:       sv.Transport.Port,
					Protocol:   sv.Transport.Protocol,
				},
			})
		}
		if _, err := s.registry.NotifyServices(mac, svcs); err != nil {
			return msg.ID, s.errorReply(msg.ID, -32602, "invalid params"), false, nil
		}
		if err := s.observe(mac, s.lastIPOf(mac), s.lastModelOf(mac)); err != nil {
			return msg.ID, s.errorReply(msg.ID, -32603, "internal error"), false, nil
		}
		body, err := encodeResult(msg.ID, map[string]string{})
		if err != nil {
			return msg.ID, nil, false, err
		}
		wire, err := (Envelope{Kind: KindControl, Channel: 0, Payload: body}).MarshalBinary()
		if err != nil {
			return msg.ID, nil, false, err
		}
		return msg.ID, wire, false, nil
	case "session-request":
		p, _, err := parseSessionRequestParams(msg.Params)
		if err != nil {
			return msg.ID, s.errorReply(msg.ID, -32602, "invalid params"), false, nil
		}
		mac := conn.MAC()
		if mac == "" {
			return msg.ID, s.errorReply(msg.ID, -32602, "invalid params"), false, nil
		}
		sid := string(p.SessionID)
		if _, err := s.registry.Open(mac, sid, p.Protocol, p.IP, p.Port); err != nil {
			return msg.ID, s.errorReply(msg.ID, -32602, "invalid params"), false, nil
		}
		s.rememberIP(mac, p.IP)
		if err := s.observe(mac, p.IP, s.lastModelOf(mac)); err != nil {
			return msg.ID, s.errorReply(msg.ID, -32603, "internal error"), false, nil
		}
		body, err := encodeResult(msg.ID, map[string]string{})
		if err != nil {
			return msg.ID, nil, false, err
		}
		wire, err := (Envelope{Kind: KindControl, Channel: 0, Payload: body}).MarshalBinary()
		if err != nil {
			return msg.ID, nil, false, err
		}
		return msg.ID, wire, false, nil
	case "termination-request":
		p, channel, err := parseTerminationRequestParams(msg.Params)
		if err != nil {
			return msg.ID, s.errorReply(msg.ID, -32602, "invalid params"), false, nil
		}
		sid := string(p.SessionID)
		// Inbound termination retires the relay session locally:
		// buffered bytes drain, then readers see io.EOF (the Probe
		// peer-EOF signal), and any later bytes for the channel are
		// dropped as dead-channel bytes. Unknown decimal ids are a
		// no-op here and in the registry — termination is idempotent.
		conn.binder.CloseSession(channel)
		if _, err := s.registry.Close(sid); err != nil {
			return msg.ID, s.errorReply(msg.ID, -32602, "invalid params"), false, nil
		}
		// termination-request retires one Relay Session (channel), not
		// the Connection: the Probe Node stays online until the
		// Connection itself ends (serveWS exit marks it offline).
		body, err := encodeResult(msg.ID, map[string]string{})
		if err != nil {
			return msg.ID, nil, false, err
		}
		wire, err := (Envelope{Kind: KindControl, Channel: 0, Payload: body}).MarshalBinary()
		if err != nil {
			return msg.ID, nil, false, err
		}
		return msg.ID, wire, false, nil
	case "token-request":
		mac := conn.MAC()
		if mac == "" {
			return msg.ID, s.errorReply(msg.ID, -32602, "invalid params"), false, nil
		}
		if _, err := s.registry.TokenRefresh(mac); err != nil {
			return msg.ID, s.errorReply(msg.ID, -32602, "invalid params"), false, nil
		}
		tok, err := s.issueToken(mac)
		if err != nil {
			return msg.ID, s.errorReply(msg.ID, -32603, "internal error"), false, nil
		}
		body, err := encodeResult(msg.ID, TokenResult{JWTToken: tok})
		if err != nil {
			return msg.ID, nil, false, err
		}
		wire, err := (Envelope{Kind: KindControl, Channel: 0, Payload: body}).MarshalBinary()
		if err != nil {
			return msg.ID, nil, false, err
		}
		return msg.ID, wire, false, nil
	default:
		return msg.ID, s.errorReply(msg.ID, -32601, "method not supported"), false, nil
	}
}

func modelOf(u UDI) string {
	if u.PID != "" {
		return u.PID
	}
	return u.DevicePID
}

func (s *Server) errorReply(id string, code int, message string) []byte {
	body, err := encodeError(id, code, message)
	if err != nil {
		return nil
	}
	wire, err := (Envelope{Kind: KindControl, Channel: 0, Payload: body}).MarshalBinary()
	if err != nil {
		return nil
	}
	return wire
}

func (s *Server) rememberIP(mac, ip string) {
	if mac == "" || ip == "" {
		return
	}
	s.mu.Lock()
	s.lastIP[mac] = ip
	s.mu.Unlock()
}

func (s *Server) rememberModel(mac, model string) {
	if mac == "" || model == "" {
		return
	}
	s.mu.Lock()
	s.lastModel[mac] = model
	s.mu.Unlock()
}

func (s *Server) lastIPOf(mac string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastIP[mac]
}

func (s *Server) lastModelOf(mac string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastModel[mac]
}

// probeNodeKey is the stable Node identity for one Probe: instance/org
// scope callhome, node-id the Probe MAC from agent-hello. Reconnects
// upsert this same key, so visibility flips never duplicate Nodes.
func probeNodeKey(mac string) inventory.Key {
	return inventory.Key{Instance: "callhome", Org: "callhome", NodeID: mac}
}

// connHello records one more live Connection for mac. The first hello of
// a continuously-connected span starts the connected-at timestamp the
// admin probes surface reports; later hellos keep the running span.
func (s *Server) connHello(mac string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.conns[mac]++
	if _, ok := s.connectedAt[mac]; !ok {
		s.connectedAt[mac] = s.nowFn().UTC()
	}
}

// connGone drops one live Connection for mac and reports whether it was
// the last one (count reached zero). The connected-at span ends with the
// last Connection so a later reconnect starts a fresh span.
func (s *Server) connGone(mac string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conns[mac] <= 1 {
		delete(s.conns, mac)
		delete(s.connectedAt, mac)
		return true
	}
	s.conns[mac]--
	return false
}

func (s *Server) liveConns(mac string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns[mac]
}

// ActiveConnections returns the number of live callhome Connections
// across all Probes: the hello-counted Connections (see connHello), so
// a Connection counts only after its agent-hello and stops counting
// when it ends. It is a cheap in-memory sum under mu (no I/O, no
// device contact), safe to call from the /healthz handler.
func (s *Server) ActiveConnections() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, c := range s.conns {
		n += c
	}
	return n
}

// ActiveRelaySessions returns the number of Relay Sessions currently
// bound on the live hand-out Connections (the latest Connection per
// Probe MAC, exactly the surface RelayDialer dials through): the sum
// of each Connection's binder bindings. A superseded or ended
// Connection contributes nothing. Cheap in-memory count for the
// metrics scrape; safe for concurrent use.
func (s *Server) ActiveRelaySessions() int {
	s.mu.Lock()
	conns := make([]*Connection, 0, len(s.liveByMAC))
	for _, c := range s.liveByMAC {
		if c != nil {
			conns = append(conns, c)
		}
	}
	s.mu.Unlock()
	n := 0
	for _, c := range conns {
		n += c.ActiveRelaySessions()
	}
	return n
}

// helloConn registers a successful agent-hello on one Connection. A
// repeat hello for the same MAC is a no-op (already counted); a hello
// for a different MAC hands the count over, marking the previous Probe
// offline if this was its last Connection. The Connection also joins
// the relay hand-out registry under mac (and leaves any previous MAC).
// Runs on the Connection's serve goroutine, which owns c.counted.
func (s *Server) helloConn(c *Connection, mac string) {
	if c.counted && c.MAC() == mac {
		return
	}
	if c.counted {
		if old := c.MAC(); old != "" {
			s.unregisterConn(old, c)
			if s.connGone(old) {
				_ = s.markOffline(old)
			}
		}
	}
	s.connHello(mac)
	c.setMAC(mac)
	c.counted = true
	s.registerConn(mac, c)
}

// observe folds one live-Connection transition into an online inventory
// Observation. It never dials a device; failures are reported to the
// caller so the control reply can carry them.
func (s *Server) observe(mac, ip, model string) error {
	return s.observeProbe(mac, ip, model, inventory.ReachabilityReachable, inventory.HealthOK, s.nowFn())
}

// markOffline folds Connection termination into an offline inventory
// Observation whose last-seen is the termination time: the last moment
// this Manager saw the Probe. Display fields (IP, model) are preserved
// from the Connection's remembered state.
func (s *Server) markOffline(mac string) error {
	return s.observeProbe(mac, s.lastIPOf(mac), s.lastModelOf(mac),
		inventory.ReachabilityUnreachable, inventory.HealthOffline, s.nowFn())
}

func (s *Server) observeProbe(mac, ip, model, reachability, health string, lastSeen time.Time) error {
	if s.store == nil || mac == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := s.store.ApplyObservation(ctx, inventory.Observation{
		Key:          probeNodeKey(mac),
		Name:         mac,
		IP:           ip,
		Model:        model,
		Type:         "probe",
		Reachability: reachability,
		Health:       health,
		Source:       "callhome",
		LastSeen:     lastSeen,
	})
	return err
}

// sweepStaleProbesOffline is startup recovery (see Listen): durable
// Probe Nodes with no live Connection in this process start offline.
// Last-seen and display fields are preserved exactly; only
// reachability/health flip, so a restart never fabricates a sighting.
// Nodes already offline are skipped (no event, no version bump), as are
// non-Probe nodes, which this accept side does not own. Read-only with
// respect to devices: it only re-applies read-model observations.
func (s *Server) sweepStaleProbesOffline(ctx context.Context) error {
	if s.store == nil || s.lister == nil {
		return nil
	}
	const pageSize = 256
	for offset := 0; ; {
		page, total, err := s.lister.List(ctx, "", offset, pageSize)
		if err != nil {
			return fmt.Errorf("callhome: startup sweep list: %w", err)
		}
		for _, n := range page {
			if n.Type != "probe" || n.LastSeen.IsZero() {
				continue
			}
			if n.Reachability == inventory.ReachabilityUnreachable && n.Health == inventory.HealthOffline {
				continue
			}
			if s.liveConns(n.Key.NodeID) > 0 {
				continue
			}
			if _, err := s.store.ApplyObservation(ctx, inventory.Observation{
				Key:           n.Key,
				Name:          n.Name,
				IP:            n.IP,
				Model:         n.Model,
				Type:          n.Type,
				Reachability:  inventory.ReachabilityUnreachable,
				Health:        inventory.HealthOffline,
				Labels:        n.Labels,
				SchemaVersion: n.SchemaVersion,
				Source:        n.Source,
				LastSeen:      n.LastSeen,
			}); err != nil {
				return fmt.Errorf("callhome: startup sweep mark offline %s: %w", n.Key, err)
			}
		}
		offset += len(page)
		if len(page) == 0 || offset >= total {
			return nil
		}
	}
}

// issueToken mints a callhome JWT verifiable by the same Verify as
// northbound. The kid is the lexicographically smallest configured key
// so issuance is deterministic for a fixed key set and clock.
func (s *Server) issueToken(mac string) (string, error) {
	if mac == "" {
		mac = "callhome"
	}
	kids := make([]string, 0, len(s.keys))
	for k, v := range s.keys {
		if k != "" && len(v) != 0 {
			kids = append(kids, k)
		}
	}
	if len(kids) == 0 {
		return "", errors.New("callhome: no signing key")
	}
	sort.Strings(kids)
	kid := kids[0]
	now := s.nowFn()
	return northbound.Sign(kid, s.keys[kid], northbound.Claims{
		Iss: "beacon-manager", CID: mac, AppVer: s.managerVersion(),
		Aud: northbound.Audience, IAT: now.Unix(), Exp: now.Add(time.Hour).Unix(),
	})
}

// NetconfMessages returns per-channel completed NETCONF message counts.
func (s *Server) NetconfMessages() map[uint32]uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[uint32]uint64, len(s.netconfMsgs))
	for k, v := range s.netconfMsgs {
		out[k] = v
	}
	return out
}
