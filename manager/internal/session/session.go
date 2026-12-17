// Package session tracks probe callhome sessions observed by the shadow
// manager. It is a passive, in-memory registry: it records agent-hello,
// services-notification, session-request, termination-request, and
// token-request events without dialling devices, issuing enrollment, or
// writing device state.
package session

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"
)

// UDI mirrors the probe enrollment identity.
type UDI struct {
	DevicePID string `json:"device-pid,omitempty"`
	DeviceSN  string `json:"device-sn,omitempty"`
	PID       string `json:"pid,omitempty"`
	SN        string `json:"sn,omitempty"`
	VID       string `json:"vid,omitempty"`
}

// Transport describes one service endpoint from services-notification.
type Transport struct {
	APIVersion string `json:"api-version,omitempty"`
	Address    string `json:"fqdn-or-ip,omitempty"`
	Port       int    `json:"port,omitempty"`
	Protocol   string `json:"protocol,omitempty"`
}

// Service is one entry of services-notification params.services.
type Service struct {
	Transport Transport `json:"transport,omitempty"`
	Type      string    `json:"type,omitempty"`
}

// Probe is the last-known state for one probe MAC.
type Probe struct {
	MAC       string    `json:"mac"`
	UDI       UDI       `json:"udi"`
	Version   string    `json:"version"`
	Services  []Service `json:"services,omitempty"`
	LastSeen  time.Time `json:"lastSeen"`
	Hellos    int       `json:"hellos"`
	TokenHits int       `json:"tokenHits"`
}

// Session is one NETCONF channel session opened by session-request and
// closed by termination-request.
type Session struct {
	ID       string    `json:"sessionId"`
	ProbeMAC string    `json:"probeMac"`
	Protocol string    `json:"protocol,omitempty"`
	IP       string    `json:"ip,omitempty"`
	Port     int       `json:"port,omitempty"`
	Open     bool      `json:"open"`
	OpenedAt time.Time `json:"openedAt"`
	ClosedAt time.Time `json:"closedAt,omitempty"`
}

// EventType names the control-plane transition recorded in the log.
type EventType string

const (
	EventHello    EventType = "agent-hello"
	EventServices EventType = "services-notification"
	EventOpen     EventType = "session-request"
	EventClose    EventType = "termination-request"
	EventToken    EventType = "token-request"
)

// Event is one appended registry transition. Seq is dense from 1 in call
// order, so repeat replays of the same fixture sequence yield identical
// event logs.
type Event struct {
	Seq       uint64    `json:"seq"`
	Type      EventType `json:"type"`
	ProbeMAC  string    `json:"probeMac,omitempty"`
	SessionID string    `json:"sessionId,omitempty"`
	At        time.Time `json:"at"`
}

// Registry is concurrency-safe and deterministic. The zero value is not
// usable; construct with New.
type Registry struct {
	mu       sync.Mutex
	probes   map[string]*Probe
	sessions map[string]*Session
	events   []Event
	seq      uint64
	now      func() time.Time
}

// New returns an empty registry. now may be nil to use time.Now; tests
// inject a fixed clock for deterministic replay.
func New(now func() time.Time) *Registry {
	if now == nil {
		now = time.Now
	}
	return &Registry{
		probes:   make(map[string]*Probe),
		sessions: make(map[string]*Session),
		now:      now,
	}
}

func (r *Registry) append(t EventType, mac, sessionID string) Event {
	r.seq++
	ev := Event{Seq: r.seq, Type: t, ProbeMAC: mac, SessionID: sessionID, At: r.now().UTC()}
	r.events = append(r.events, ev)
	return ev
}

// Hello records agent-hello. Empty MAC or version is rejected.
func (r *Registry) Hello(mac string, udi UDI, version string) (Event, error) {
	if mac == "" || version == "" {
		return Event{}, errors.New("session hello requires mac and version")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.probes[mac]
	if !ok {
		p = &Probe{MAC: mac}
		r.probes[mac] = p
	}
	p.UDI = udi
	p.Version = version
	p.LastSeen = r.now().UTC()
	p.Hellos++
	return r.append(EventHello, mac, ""), nil
}

// NotifyServices records services-notification for a known or new probe.
func (r *Registry) NotifyServices(mac string, services []Service) (Event, error) {
	if mac == "" {
		return Event{}, errors.New("services notification requires mac")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.probes[mac]
	if !ok {
		p = &Probe{MAC: mac}
		r.probes[mac] = p
	}
	p.Services = append([]Service(nil), services...)
	p.LastSeen = r.now().UTC()
	return r.append(EventServices, mac, ""), nil
}

// Open records session-request. The same session ID re-opened by the same
// probe is idempotent; a session ID owned by another probe is rejected.
func (r *Registry) Open(mac, sessionID, protocol, ip string, port int) (Event, error) {
	if mac == "" || sessionID == "" {
		return Event{}, errors.New("session open requires mac and session-id")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if s, ok := r.sessions[sessionID]; ok {
		if s.ProbeMAC != mac {
			return Event{}, fmt.Errorf("session %s owned by another probe", sessionID)
		}
		if s.Open {
			return r.append(EventOpen, mac, sessionID), nil
		}
		s.Open = true
		s.Protocol, s.IP, s.Port = protocol, ip, port
		s.OpenedAt = r.now().UTC()
		s.ClosedAt = time.Time{}
		return r.append(EventOpen, mac, sessionID), nil
	}
	r.sessions[sessionID] = &Session{
		ID: sessionID, ProbeMAC: mac, Protocol: protocol, IP: ip, Port: port,
		Open: true, OpenedAt: r.now().UTC(),
	}
	if _, ok := r.probes[mac]; !ok {
		r.probes[mac] = &Probe{MAC: mac, LastSeen: r.now().UTC()}
	}
	return r.append(EventOpen, mac, sessionID), nil
}

// Close records termination-request. Closing an unknown session is a
// no-op that still appends an event so reconnect traces stay complete;
// closing twice is idempotent.
func (r *Registry) Close(sessionID string) (Event, error) {
	if sessionID == "" {
		return Event{}, errors.New("session close requires session-id")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	mac := ""
	if s, ok := r.sessions[sessionID]; ok {
		mac = s.ProbeMAC
		if s.Open {
			s.Open = false
			s.ClosedAt = r.now().UTC()
		}
	}
	return r.append(EventClose, mac, sessionID), nil
}

// TokenRefresh records a token-request refresh for a probe.
func (r *Registry) TokenRefresh(mac string) (Event, error) {
	if mac == "" {
		return Event{}, errors.New("token refresh requires mac")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.probes[mac]
	if !ok {
		p = &Probe{MAC: mac}
		r.probes[mac] = p
	}
	p.TokenHits++
	p.LastSeen = r.now().UTC()
	return r.append(EventToken, mac, ""), nil
}

// GetProbe returns a copy of the probe state.
func (r *Registry) GetProbe(mac string) (Probe, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.probes[mac]
	if !ok {
		return Probe{}, false
	}
	return *p, true
}

// GetSession returns a copy of the session.
func (r *Registry) GetSession(id string) (Session, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.sessions[id]
	if !ok {
		return Session{}, false
	}
	return *s, true
}

// ListProbes returns copies of every known probe sorted by MAC. Services
// slices are copied so callers may retain them safely. It is the read
// source behind probe counts on the admin surface; presence here means
// "seen", not "currently connected" (liveness lives in the callhome
// Server's Connection registry).
func (r *Registry) ListProbes() []Probe {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Probe, 0, len(r.probes))
	for _, p := range r.probes {
		cp := *p
		cp.Services = append([]Service(nil), p.Services...)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].MAC < out[j].MAC })
	return out
}

// ListSessions returns open and closed sessions sorted by ID.
func (r *Registry) ListSessions() []Session {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Session, 0, len(r.sessions))
	for _, s := range r.sessions {
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Events returns a copy of the appended event log in seq order.
func (r *Registry) Events() []Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Event(nil), r.events...)
}

// NormalizeSessionID accepts the observed string-or-number session-id
// shapes and returns the canonical string form.
func NormalizeSessionID(raw json.RawMessage) (string, error) {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		if s == "" {
			return "", errors.New("empty session-id")
		}
		return s, nil
	}
	var n json.Number
	if err := json.Unmarshal(raw, &n); err != nil {
		return "", errors.New("invalid session-id")
	}
	return n.String(), nil
}
