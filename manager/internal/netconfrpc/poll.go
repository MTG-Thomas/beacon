package netconfrpc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
	"github.com/MTG-Thomas/beacon/manager/internal/session"
	"github.com/MTG-Thomas/beacon/manager/internal/store"
)

// Store is the narrow durable port discovery writes through. Both
// memstore.Handle and pgstore.Store satisfy it; the in-memory Lister fake
// grows it for tests. It never dials a device.
type Store interface {
	ApplyObservation(ctx context.Context, obs inventory.Observation) (store.Event, error)
}

// Poller gates read-only NETCONF discovery behind the existing callhome
// session registry. It never dials a device: the caller supplies the
// established callhome channel byte stream (net.Conn or envelope payload
// chunks fed to a Session). Only sessions recorded open in the registry
// may be polled; unknown or closed sessions are rejected before any byte
// is sent. No SNMP is performed here.
type Poller struct {
	Registry *session.Registry
	Store    Store
	Now      func() time.Time

	// Instance and Org scope inventory keys. Empty selects the callhome
	// defaults matching the accept side observation keys.
	Instance string
	Org      string
}

func (p *Poller) nowFn() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

func (p *Poller) instance() string {
	if p.Instance != "" {
		return p.Instance
	}
	return "callhome"
}

func (p *Poller) org() string {
	if p.Org != "" {
		return p.Org
	}
	return "callhome"
}

// Session is one established channel's NETCONF consume state. It owns a
// Framer10, the peer hello, the next message-id counter, and the seen set
// for duplicate suppression. It is not safe for concurrent use; feed and
// handle messages from a single goroutine in channel order.
type Session struct {
	store    Store
	instance string
	org      string
	nowFn    func() time.Time

	sessionID string
	probeMAC  string
	ip        string

	framer *Framer10
	peer   *Hello
	next   uint64
	seen   map[string]struct{}
}

// OpenSession binds a Poller to one open callhome session. It rejects
// unknown sessions and sessions not currently open; it performs no I/O.
func (p *Poller) OpenSession(sessionID string) (*Session, error) {
	if p.Registry == nil {
		return nil, errors.New("netconfrpc: registry is required")
	}
	if p.Store == nil {
		return nil, errors.New("netconfrpc: store is required")
	}
	if sessionID == "" {
		return nil, errors.New("netconfrpc: session-id is required")
	}
	sess, ok := p.Registry.GetSession(sessionID)
	if !ok {
		return nil, fmt.Errorf("netconfrpc: unknown session %q", sessionID)
	}
	if !sess.Open {
		return nil, fmt.Errorf("netconfrpc: session %q is not open", sessionID)
	}
	return &Session{
		store:     p.Store,
		instance:  p.instance(),
		org:       p.org(),
		nowFn:     p.nowFn,
		sessionID: sessionID,
		probeMAC:  sess.ProbeMAC,
		ip:        sess.IP,
		framer:    NewFramer10(0),
		seen:      map[string]struct{}{},
	}, nil
}

// ProbeMAC reports the session's probe MAC from the registry snapshot.
func (s *Session) ProbeMAC() string { return s.probeMAC }

// SessionID reports the callhome session id this NETCONF session consumes.
func (s *Session) SessionID() string { return s.sessionID }

// Peer returns the validated peer hello, or nil before handshake.
func (s *Session) Peer() *Hello { return s.peer }

// ManagerHello builds the manager hello document (without delimiter) to
// send first. The manager advertises base 1.0 only.
func (s *Session) ManagerHello() ([]byte, error) {
	return BuildHello(ManagerCapabilities(), s.sessionID)
}

// Feed appends channel byte-stream bytes (for example one envelope payload)
// and returns every complete message completed by them, in order, without
// delimiters. Use HandlePeerHello for the first message and HandleReply for
// the rest.
func (s *Session) Feed(p []byte) ([][]byte, error) {
	return s.framer.Push(p)
}

// Buffered reports framer bytes held for an incomplete message.
func (s *Session) Buffered() int { return s.framer.Buffered() }

// HandlePeerHello validates the peer's first message as a hello. It
// requires base 1.0 framing and records the capability set (including the
// controller YANG advertisement) for discovery gating. Hello mismatch
// (malformed, no capabilities, or base 1.1-only) is an error and the
// session must not proceed.
func (s *Session) HandlePeerHello(doc []byte) error {
	h, err := ParseHello(doc)
	if err != nil {
		return err
	}
	if err := RequireBase10(h); err != nil {
		return err
	}
	s.peer = &h
	return nil
}

// HasController reports whether the peer advertised any known controller
// capability. It reports false before handshake.
func (s *Session) HasController() bool {
	return s.peer != nil && s.peer.HasController()
}

// nextID allocates the next discovery message-id. Ids are dense decimal
// strings from 1 so repeat runs produce identical wire.
func (s *Session) nextID() string {
	s.next++
	return fmt.Sprintf("%d", s.next)
}

// NextSystemGet builds the next system discovery request.
func (s *Session) NextSystemGet() (string, []byte, error) {
	id := s.nextID()
	msg, err := BuildSystemGet(id)
	if err != nil {
		return "", nil, err
	}
	return id, msg, nil
}

// NextInterfacesGet builds the next interfaces discovery request.
func (s *Session) NextInterfacesGet() (string, []byte, error) {
	id := s.nextID()
	msg, err := BuildInterfacesGet(id)
	if err != nil {
		return "", nil, err
	}
	return id, msg, nil
}

// NextNeighborsGet builds the next neighbors discovery request.
func (s *Session) NextNeighborsGet() (string, []byte, error) {
	id := s.nextID()
	msg, err := BuildNeighborsGet(id)
	if err != nil {
		return "", nil, err
	}
	return id, msg, nil
}

// HandleReply parses one <rpc-reply> document and feeds its data into
// store.ApplyObservation as inventory Observations (local-state only). It
// reports the parsed reply, whether observations were applied, and any
// error. Duplicate message-ids are idempotent: the first delivery applies,
// repeats report applied=false without touching the store. Reordered
// replies apply independently in arrival order. Rpc-error replies parse
// successfully but apply nothing and return the first rpc-error as the
// error. Ok-only replies refresh device liveness.
func (s *Session) HandleReply(ctx context.Context, doc []byte) (Reply, bool, error) {
	rep, err := ParseReply(doc)
	if err != nil {
		return Reply{}, false, err
	}
	if _, dup := s.seen[rep.MessageID]; dup {
		return rep, false, nil
	}
	s.seen[rep.MessageID] = struct{}{}
	if len(rep.Errors) > 0 {
		return rep, false, rep.Errors[0]
	}
	obs := s.observationsFor(rep)
	if len(obs) == 0 {
		return rep, false, nil
	}
	for _, o := range obs {
		if _, err := s.store.ApplyObservation(ctx, o); err != nil {
			return rep, false, err
		}
	}
	return rep, true, nil
}

func (s *Session) now() time.Time {
	if s.nowFn != nil {
		return s.nowFn()
	}
	return time.Now()
}

// deviceID selects the inventory node id for system data: serial, then
// hostname, then the probe MAC fallback so observations always have stable
// identity.
func (s *Session) deviceID(sys *SystemInfo) string {
	if sys != nil {
		if strings.TrimSpace(sys.Serial) != "" {
			return strings.TrimSpace(sys.Serial)
		}
		if strings.TrimSpace(sys.Hostname) != "" {
			return strings.TrimSpace(sys.Hostname)
		}
	}
	if s.probeMAC != "" {
		return s.probeMAC
	}
	return "netconf-device"
}

func (s *Session) observationsFor(rep Reply) []inventory.Observation {
	now := s.now().UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	// Ok-only (or empty-data) reply: liveness heartbeat for the device.
	if rep.Data.System == nil && len(rep.Data.Interfaces) == 0 && len(rep.Data.Neighbors) == 0 {
		if s.probeMAC == "" {
			return nil
		}
		return []inventory.Observation{{
			Key:          inventory.Key{Instance: s.instance, Org: s.org, NodeID: s.deviceID(nil)},
			Name:         s.probeMAC,
			IP:           s.ip,
			Type:         "probe",
			Reachability: "reachable",
			Health:       "ok",
			Source:       "netconf",
			LastSeen:     now,
		}}
	}
	var out []inventory.Observation
	if rep.Data.System != nil {
		sys := rep.Data.System
		id := s.deviceID(sys)
		name := sys.Hostname
		if name == "" {
			name = id
		}
		out = append(out, inventory.Observation{
			Key:          inventory.Key{Instance: s.instance, Org: s.org, NodeID: id},
			Name:         name,
			IP:           s.ip,
			Model:        sys.Model,
			Type:         "device",
			Reachability: "reachable",
			Health:       "ok",
			Labels:       map[string]string{"probe": s.probeMAC, "firmware": sys.Firmware, "serial": sys.Serial},
			Source:       "netconf",
			LastSeen:     now,
		})
	}
	for _, f := range rep.Data.Interfaces {
		if strings.TrimSpace(f.Name) == "" {
			continue
		}
		nid := s.probeMAC + "/if/" + f.Name
		if s.probeMAC == "" {
			nid = "netconf-if/" + f.Name
		}
		labels := map[string]string{"parent": s.probeMAC, "status": f.Status}
		if f.MAC != "" {
			labels["mac"] = f.MAC
		}
		out = append(out, inventory.Observation{
			Key:          inventory.Key{Instance: s.instance, Org: s.org, NodeID: nid},
			Name:         f.Name,
			IP:           "",
			Model:        "",
			Type:         "interface",
			Reachability: "reachable",
			Health:       "ok",
			Labels:       labels,
			Source:       "netconf",
			LastSeen:     now,
		})
	}
	for _, n := range rep.Data.Neighbors {
		if strings.TrimSpace(n.LocalPort) == "" || strings.TrimSpace(n.RemoteDevice) == "" {
			continue
		}
		nid := s.probeMAC + "/nbr/" + n.LocalPort + "/" + n.RemoteDevice
		if s.probeMAC == "" {
			nid = "netconf-nbr/" + n.LocalPort + "/" + n.RemoteDevice
		}
		labels := map[string]string{"parent": s.probeMAC, "local-port": n.LocalPort, "remote-device": n.RemoteDevice}
		if n.RemotePort != "" {
			labels["remote-port"] = n.RemotePort
		}
		out = append(out, inventory.Observation{
			Key:          inventory.Key{Instance: s.instance, Org: s.org, NodeID: nid},
			Name:         n.RemoteDevice,
			IP:           "",
			Model:        "",
			Type:         "neighbor",
			Reachability: "reachable",
			Health:       "ok",
			Labels:       labels,
			Source:       "netconf",
			LastSeen:     now,
		})
	}
	return out
}

// Summary reports one read-only discovery poll.
type Summary struct {
	SessionID      string
	ProbeMAC       string
	Applied        int
	SystemApplied  bool
	InterfaceCount int
	NeighborCount  int
}

// Poll runs a minimal read-only discovery poll over the established
// callhome channel byte stream conn (for example a loopback TCP connection
// to the synthetic fake peer). It performs the hello exchange, verifies
// base 1.0 and controller advertisement, pipelines system/interfaces/
// neighbors gets, feeds replies into the store, and tolerates
// split delimiters, multi-message chunks, duplicates, and reorders. It
// sends only <get> requests and performs no SNMP and no device writes.
func (p *Poller) Poll(ctx context.Context, sessionID string, conn net.Conn) (Summary, error) {
	var empty Summary
	sess, err := p.OpenSession(sessionID)
	if err != nil {
		return empty, err
	}
	sum := Summary{SessionID: sessionID, ProbeMAC: sess.probeMAC}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	// Hello exchange.
	mgrHello, err := sess.ManagerHello()
	if err != nil {
		return empty, err
	}
	if err := writeFramed(ctx, conn, mgrHello); err != nil {
		return empty, err
	}
	peerDoc, extra, err := readOneMessage(ctx, conn, sess.framer)
	if err != nil {
		return empty, fmt.Errorf("netconfrpc: peer hello read failed: %w", err)
	}
	if err := sess.HandlePeerHello(peerDoc); err != nil {
		return empty, err
	}
	if !sess.HasController() {
		return empty, ErrNoController
	}
	// Pipeline the three discovery gets.
	type pending struct {
		id   string
		kind string
	}
	var reqs []pending
	builders := []struct {
		kind string
		fn   func() (string, []byte, error)
	}{
		{"system", sess.NextSystemGet},
		{"interfaces", sess.NextInterfacesGet},
		{"neighbors", sess.NextNeighborsGet},
	}
	for _, b := range builders {
		if err := ctx.Err(); err != nil {
			return empty, err
		}
		id, msg, err := b.fn()
		if err != nil {
			return empty, err
		}
		if err := writeFramed(ctx, conn, msg); err != nil {
			return empty, err
		}
		reqs = append(reqs, pending{id: id, kind: b.kind})
	}
	want := map[string]string{}
	for _, r := range reqs {
		want[r.id] = r.kind
	}
	// Any extra messages that arrived with the hello are processed first.
	queued := extra
	done := map[string]bool{}
	readErr := error(nil)
	for len(done) < len(want) && readErr == nil {
		var msgs [][]byte
		if len(queued) > 0 {
			msgs = queued
			queued = nil
		} else {
			msgs, readErr = readMessages(ctx, conn, sess.framer)
			if readErr != nil {
				break
			}
		}
		for _, m := range msgs {
			if len(done) >= len(want) {
				// Stash beyond scope: feed back through HandleReply for
				// idempotency accounting but ignore kinds.
				_, _, _ = sess.HandleReply(ctx, m)
				continue
			}
			// A late hello (re-hello) is ignored after handshake.
			if _, herr := ParseHello(m); herr == nil {
				continue
			}
			rep, applied, herr := sess.HandleReply(ctx, m)
			if herr != nil {
				// Rpc-error or invalid: surface without partial want
				// confusion. Duplicate rpc-errors already return nil
				// above; only first delivery errors.
				var rpcErr RpcError
				if errors.As(herr, &rpcErr) {
					return empty, herr
				}
				return empty, herr
			}
			kind, ok := want[rep.MessageID]
			if !ok {
				// Unsolicited (or duplicate already counted): idempotent
				// no-op already handled inside HandleReply.
				continue
			}
			if !done[rep.MessageID] {
				done[rep.MessageID] = true
				if applied {
					sum.Applied += len(sess.observationsFor(rep))
					switch kind {
					case "system":
						sum.SystemApplied = true
					case "interfaces":
						sum.InterfaceCount += len(rep.Data.Interfaces)
					case "neighbors":
						sum.NeighborCount += len(rep.Data.Neighbors)
					}
				}
			}
		}
	}
	if len(done) < len(want) {
		if readErr != nil {
			return empty, fmt.Errorf("netconfrpc: discovery read failed: %w", readErr)
		}
		return empty, errors.New("netconfrpc: discovery incomplete")
	}
	return sum, nil
}

func writeFramed(ctx context.Context, conn net.Conn, msg []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	wire, err := EncodeNETCONF10(msg, 0)
	if err != nil {
		return err
	}
	_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	for len(wire) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := conn.Write(wire)
		if err != nil {
			return err
		}
		wire = wire[n:]
	}
	return nil
}

func readOneMessage(ctx context.Context, conn net.Conn, fr *Framer10) ([]byte, [][]byte, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		if err != nil {
			return nil, nil, err
		}
		msgs, err := fr.Push(buf[:n])
		if err != nil {
			return nil, nil, err
		}
		if len(msgs) == 0 {
			continue
		}
		first := msgs[0]
		var rest [][]byte
		if len(msgs) > 1 {
			rest = append(rest, msgs[1:]...)
		}
		return first, rest, nil
	}
}

func readMessages(ctx context.Context, conn net.Conn, fr *Framer10) ([][]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return fr.Push(buf[:n])
}
