// Package controller is the minimal controller-YANG NETCONF server surface
// served by the probe over the callhome channel.
//
// The native probe advertises NETCONF base 1.0 and 1.1 plus standard
// capabilities and vendor controller models (oa-system, oa-device-action,
// oa-topology); the session uses base 1.0 end-of-message framing. This
// package mirrors the synthetic hello vectors in contracts/netconf and
// serves one read-only discovery view: the four polled system values from
// the snmp worker, addressed by the caller-assigned stable target-id.
//
// It handles <hello> (requires base 1.0 from the manager, tracks session
// state) and the discovery <get>/<get-config> RPCs the manager sends,
// returning the polled data. Any other RPC gets a standards-shaped
// <rpc-error> (operation-not-supported); there are no writes, no SET, no
// config paths. Standard library only.
package controller

import (
	"bytes"
	"encoding/xml"
	"errors"
	"strings"
	"sync"

	"github.com/MTG-Thomas/beacon/go-probe/snmp"
)

// NETCONF base capability URIs (frozen by the wire contract).
const (
	Base10 = "urn:ietf:params:netconf:base:1.0"
	Base11 = "urn:ietf:params:netconf:base:1.1"
)

// Vendor controller model capabilities served by the probe. The exact bytes
// of the shipped oa-*.yang modules were never qualified beyond "standard
// capabilities and vendor controller models"; these synthetic URIs stand in
// for them exactly as contracts/netconf does, so golden vectors stay byte
// for byte comparable.
const (
	ControllerSystem       = "urn:example:beacon:controller-oa-system"
	ControllerDeviceAction = "urn:example:beacon:controller-oa-device-action"
	ControllerTopology     = "urn:example:beacon:controller-oa-topology"
)

// ProbeHelloDoc is the probe <hello>: base 1.1 + base 1.0 plus the three
// controller models, no session-id (client side).
const ProbeHelloDoc = `<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">` +
	`<capabilities>` +
	`<capability>urn:ietf:params:netconf:base:1.1</capability>` +
	`<capability>urn:ietf:params:netconf:base:1.0</capability>` +
	`<capability>urn:example:beacon:controller-oa-system</capability>` +
	`<capability>urn:example:beacon:controller-oa-device-action</capability>` +
	`<capability>urn:example:beacon:controller-oa-topology</capability>` +
	`</capabilities></hello>`

// ProbeCapabilities lists every URI in ProbeHelloDoc, in order.
func ProbeCapabilities() []string {
	return []string{Base11, Base10, ControllerSystem, ControllerDeviceAction, ControllerTopology}
}

// Hello is a parsed NETCONF <hello>.
type Hello struct {
	Capabilities []string
	SessionID    string
}

// Advertises reports whether uri is among the hello capabilities.
func (h Hello) Advertises(uri string) bool {
	for _, c := range h.Capabilities {
		if c == uri {
			return true
		}
	}
	return false
}

// ParseHello parses one <hello> document and requires at least one
// capability. Base 1.0 presence is checked separately by RequireBase10.
func ParseHello(doc []byte) (Hello, error) {
	var wire struct {
		XMLName      xml.Name `xml:"hello"`
		Capabilities struct {
			Capability []string `xml:"capability"`
		} `xml:"capabilities"`
		SessionID string `xml:"session-id"`
	}
	if err := xml.Unmarshal(doc, &wire); err != nil {
		return Hello{}, errors.New("controller: invalid netconf hello")
	}
	if len(wire.Capabilities.Capability) == 0 {
		return Hello{}, errors.New("controller: hello lists no capabilities")
	}
	return Hello{Capabilities: wire.Capabilities.Capability, SessionID: wire.SessionID}, nil
}

// RequireBase10 rejects a hello without base 1.0, the only framing this
// session implements.
func RequireBase10(h Hello) error {
	if !h.Advertises(Base10) {
		return errors.New("controller: hello advertises no base 1.0 capability")
	}
	return nil
}

// parseRPC extracts the message-id and the first child operation local name
// from one <rpc> document, ignoring namespaces so vendor prefixes cannot
// evade dispatch.
func parseRPC(doc []byte) (messageID, op string, err error) {
	dec := xml.NewDecoder(bytes.NewReader(doc))
	for {
		tok, derr := dec.Token()
		if derr != nil {
			return "", "", errors.New("controller: invalid rpc")
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if start.Name.Local != "rpc" {
			return "", "", errors.New("controller: invalid rpc")
		}
		for _, a := range start.Attr {
			if a.Name.Local == "message-id" {
				messageID = strings.TrimSpace(a.Value)
			}
		}
		if messageID == "" {
			return "", "", errors.New("controller: rpc is missing message-id")
		}
		// First child element is the operation.
		for {
			inner, derr := dec.Token()
			if derr != nil {
				return "", "", errors.New("controller: invalid rpc")
			}
			switch t := inner.(type) {
			case xml.StartElement:
				return messageID, t.Name.Local, nil
			case xml.EndElement:
				if t.Name.Local == "rpc" {
					return "", "", errors.New("controller: rpc carries no operation")
				}
			}
		}
	}
}

// escape appends XML-escaped s to b.
func escape(b []byte, s string) []byte {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(s))
	return append(b, buf.Bytes()...)
}

// BuildDataReply returns one <rpc-reply> carrying the polled discovery view
// for messageID. The output is deterministic (golden-testable): fixed
// element order, fixed namespaces, escaped text, no timestamps beyond the
// observation's own observed_at.
func BuildDataReply(messageID string, obs snmp.Observation) ([]byte, error) {
	if strings.TrimSpace(messageID) == "" {
		return nil, errors.New("controller: rpc is missing message-id")
	}
	if strings.Contains(messageID, `"`) || strings.Contains(messageID, "<") || strings.Contains(messageID, ">") {
		return nil, errors.New("controller: invalid message-id")
	}
	if strings.TrimSpace(obs.TargetID) == "" || strings.TrimSpace(obs.Target) == "" {
		return nil, errors.New("controller: incomplete observation")
	}
	if obs.Fields.Description == "" || obs.Fields.ObjectID == "" || obs.Fields.Name == "" {
		return nil, errors.New("controller: incomplete observation")
	}
	var b []byte
	b = append(b, `<rpc-reply message-id="`...)
	b = append(b, messageID...)
	b = append(b, `" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><data><system xmlns="`...)
	b = append(b, ControllerSystem...)
	b = append(b, `"><target-id>`...)
	b = escape(b, obs.TargetID)
	b = append(b, `</target-id><target>`...)
	b = escape(b, obs.Target)
	b = append(b, `</target><description>`...)
	b = escape(b, obs.Fields.Description)
	b = append(b, `</description><object-id>`...)
	b = escape(b, obs.Fields.ObjectID)
	b = append(b, `</object-id><uptime-ticks>`...)
	b = append(b, []byte(uintToString(uint64(obs.Fields.UptimeTicks)))...)
	b = append(b, `</uptime-ticks><name>`...)
	b = escape(b, obs.Fields.Name)
	b = append(b, `</name><observed-at>`...)
	b = escape(b, obs.ObservedAt.UTC().Format("2006-01-02T15:04:05.999999999Z07:00"))
	b = append(b, `</observed-at></system></data></rpc-reply>`...)
	if bytes.Contains(b, []byte("]]>]]>")) {
		return nil, errors.New("controller: reply contains end-of-message delimiter")
	}
	return b, nil
}

// BuildErrorReply returns one standards-shaped <rpc-error> for an
// unsupported operation. The probe never performs writes; unknown RPCs fail
// closed here.
func BuildErrorReply(messageID string) ([]byte, error) {
	if strings.TrimSpace(messageID) == "" {
		return nil, errors.New("controller: rpc is missing message-id")
	}
	if strings.Contains(messageID, `"`) || strings.Contains(messageID, "<") || strings.Contains(messageID, ">") {
		return nil, errors.New("controller: invalid message-id")
	}
	return []byte(`<rpc-reply message-id="` + messageID + `" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">` +
		`<rpc-error><error-type>application</error-type><error-tag>operation-not-supported</error-tag>` +
		`<error-severity>error</error-severity>` +
		`<error-message xml:lang="en">operation not supported</error-message>` +
		`</rpc-error></rpc-reply>`), nil
}

func uintToString(v uint64) string {
	if v == 0 {
		return "0"
	}
	var tmp [20]byte
	i := len(tmp)
	for v > 0 {
		i--
		tmp[i] = byte('0' + v%10)
		v /= 10
	}
	return string(tmp[i:])
}

// Server is one NETCONF session's discovery view. The framer driving it
// must be single-goroutine per channel; the observation is safe for
// concurrent SetObservation while serving.
type Server struct {
	mu        sync.Mutex
	helloSeen bool
	manager   Hello
	obs       snmp.Observation
	hasObs    bool
}

// SetObservation installs the latest polled view served to discovery gets.
func (s *Server) SetObservation(obs snmp.Observation) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.obs = obs
	s.hasObs = true
}

// HelloSeen reports whether the manager hello was accepted.
func (s *Server) HelloSeen() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.helloSeen
}

// HandleMessage processes one complete NETCONF message (without the
// 1.0 delimiter) and returns its reply, or nil when the message needs no
// reply (the manager <hello>). The probe hello is sent proactively via
// ProbeHelloDoc, never as a hello reply, matching the observed session
// where each side emits its own hello.
func (s *Server) HandleMessage(doc []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(doc)
	if len(trimmed) == 0 {
		return nil, errors.New("controller: empty message")
	}
	// Peek the root element local name.
	dec := xml.NewDecoder(bytes.NewReader(trimmed))
	root := ""
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, errors.New("controller: invalid message")
		}
		if start, ok := tok.(xml.StartElement); ok {
			root = start.Name.Local
			break
		}
	}
	switch root {
	case "hello":
		h, err := ParseHello(trimmed)
		if err != nil {
			return nil, err
		}
		if err := RequireBase10(h); err != nil {
			return nil, err
		}
		s.mu.Lock()
		s.helloSeen = true
		s.manager = h
		s.mu.Unlock()
		return nil, nil
	case "rpc":
		s.mu.Lock()
		helloSeen := s.helloSeen
		hasObs := s.hasObs
		obs := s.obs
		s.mu.Unlock()
		if !helloSeen {
			return nil, errors.New("controller: rpc before hello")
		}
		if !hasObs {
			return nil, errors.New("controller: no observation to serve")
		}
		id, op, err := parseRPC(trimmed)
		if err != nil {
			return nil, err
		}
		switch op {
		case "get", "get-config":
			return BuildDataReply(id, obs)
		default:
			return BuildErrorReply(id)
		}
	default:
		return nil, errors.New("controller: unsupported message")
	}
}
