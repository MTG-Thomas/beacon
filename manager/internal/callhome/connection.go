package callhome

import (
	"errors"
	"net"
	"sync"

	"github.com/MTG-Thomas/beacon/manager/internal/relay"
)

// Connection is one established callhome WebSocket to one Probe: the
// unit the Manager allocates Relay Session Channels on. Its dialer
// (one per Connection, so Channel allocation is monotonic per
// Connection) hands out relay net.Conns via RelayDialer or DialRelay.
//
// Inbound routing on the Connection: control replies correlated to a
// pending session-request complete that dial; kind 0x21 payloads for a
// bound relay Channel go to that session's raw byte stream; everything
// else keeps the existing control/NETCONF handling. When the
// Connection ends, bound sessions drain then EOF and pending dials
// fail with relay.ErrConnectionClosed.
type Connection struct {
	server *Server
	ws     *WSConn
	binder *relay.Binder
	dialer *relay.RelayDialer

	// remoteIP is the peer IP (host part only, never the port) captured
	// once at construction from the upgraded socket. Immutable, so admin
	// snapshots may read it without synchronization.
	remoteIP string

	mu       sync.Mutex
	probeMAC string

	// counted says this Connection currently contributes exactly one
	// live count for probeMAC in Server.conns (Probe online/offline
	// visibility), so a repeated hello cannot leak a count that would
	// pin the Probe online after disconnect. Owned by the serve
	// goroutine (helloConn and the serveWS exit path only).
	counted bool
}

func newConnection(s *Server, ws *WSConn) (*Connection, error) {
	binder := relay.NewBinder()
	// wsChannelSender is the relay.ChannelSender port over the
	// WebSocket. WSConn serializes writes, so the Connection has one
	// serialized writer for control replies and relay data alike.
	dialer, err := relay.NewRelayDialer(wsChannelSender{ws: ws}, binder)
	if err != nil {
		return nil, err
	}
	remoteIP := ""
	if ws != nil && ws.conn != nil {
		remoteIP = remoteIPOnly(ws.conn.RemoteAddr())
	}
	return &Connection{server: s, ws: ws, binder: binder, dialer: dialer, remoteIP: remoteIP}, nil
}

// RemoteIP returns the peer IP of this Connection (host part only; the
// port is redacted). It is set once at construction and never changes.
func (c *Connection) RemoteIP() string { return c.remoteIP }

// wsChannelSender adapts the WebSocket to relay's outbound port. One
// envelope is one binary WebSocket message; envelope boundaries carry
// no stream meaning beyond the payload bytes themselves.
type wsChannelSender struct{ ws *WSConn }

var _ relay.ChannelSender = wsChannelSender{}

func (s wsChannelSender) SendEnvelope(env relay.Envelope) error {
	if env.Kind != relay.KindData && env.Kind != relay.KindControl {
		return errors.New("callhome: unknown envelope kind")
	}
	wire, err := (Envelope{Kind: env.Kind, Channel: env.Channel, Payload: env.Payload}).MarshalBinary()
	if err != nil {
		return err
	}
	return s.ws.WriteBinary(wire)
}

// MAC returns the Probe MAC from agent-hello, or "" before hello.
func (c *Connection) MAC() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.probeMAC
}

func (c *Connection) setMAC(mac string) {
	c.mu.Lock()
	c.probeMAC = mac
	c.mu.Unlock()
}

// RelayDialer returns this Connection's Manager-side relay dialer.
// Every Dial allocates the next Channel on this Connection.
func (c *Connection) RelayDialer() *relay.RelayDialer { return c.dialer }

// DialRelay opens one Relay Session to address ("host:port") on this
// Connection; see relay.RelayDialer.Dial.
func (c *Connection) DialRelay(network, address string) (net.Conn, error) {
	return c.dialer.Dial(network, address)
}

// ActiveRelaySessions returns the number of Relay Sessions currently
// bound on this Connection (see relay.Binder.ActiveSessions).
func (c *Connection) ActiveRelaySessions() int {
	return c.binder.ActiveSessions()
}

// Close ends every session on the Connection (reads drain, then EOF;
// pending dials fail) and closes the WebSocket. It is safe to call
// more than once; later calls report the WebSocket close result.
func (c *Connection) Close() error {
	c.binder.CloseAll()
	return c.ws.Close()
}

// onServeExit unregisters the Connection from its Server and ends all
// relay sessions. Called when the serve loop returns for any reason.
func (c *Connection) onServeExit() {
	if mac := c.MAC(); mac != "" {
		c.server.unregisterConn(mac, c)
	}
	c.binder.CloseAll()
}

// Connection returns the live callhome Connection for one Probe MAC
// (recorded at agent-hello), if any. A reconnect replaces the previous
// Connection for the same MAC.
func (s *Server) Connection(mac string) (*Connection, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.liveByMAC[mac]
	return c, ok
}

// RelayDialer returns the relay dialer of the live Connection for one
// Probe MAC, if any.
func (s *Server) RelayDialer(mac string) (*relay.RelayDialer, bool) {
	c, ok := s.Connection(mac)
	if !ok {
		return nil, false
	}
	return c.RelayDialer(), true
}

func (s *Server) registerConn(mac string, c *Connection) {
	if mac == "" {
		return
	}
	s.mu.Lock()
	s.liveByMAC[mac] = c
	s.mu.Unlock()
}

func (s *Server) unregisterConn(mac string, c *Connection) {
	s.mu.Lock()
	if s.liveByMAC[mac] == c {
		delete(s.liveByMAC, mac)
	}
	s.mu.Unlock()
}
