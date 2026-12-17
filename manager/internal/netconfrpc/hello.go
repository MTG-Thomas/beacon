package netconfrpc

import (
	"encoding/xml"
	"errors"
	"strings"
)

// NETCONF base capability URIs. The manager advertises base 1.0 only, like
// the observed Beacon hello; the probe may offer 1.0 and 1.1.
const (
	Base10 = "urn:ietf:params:netconf:base:1.0"
	Base11 = "urn:ietf:params:netconf:base:1.1"
)

// Controller YANG advertisement. The exact vendor model URIs were never
// qualified beyond "standard capabilities and vendor controller models", so
// these urn:example:beacon:controller-oa-* values are synthetic stand-ins
// used by loopback fakes and recorded-shape tests. Presence of any known
// controller capability gates discovery; absence is reported, not fabricated.
const (
	CapStartup      = "urn:ietf:params:netconf:capability:startup:1.0"
	CapSystem       = "urn:example:beacon:controller-oa-system"
	CapInterfaces   = "urn:example:beacon:controller-oa-interfaces"
	CapTopology     = "urn:example:beacon:controller-oa-topology"
	CapDeviceAction = "urn:example:beacon:controller-oa-device-action"
)

// ControllerCaps lists the synthetic controller capabilities recognized for
// discovery gating.
var ControllerCaps = []string{CapSystem, CapInterfaces, CapTopology, CapDeviceAction}

var (
	ErrNoBase10       = errors.New("netconfrpc: peer hello advertises no base 1.0 capability")
	ErrNoCapabilities = errors.New("netconfrpc: netconf hello lists no capabilities")
	ErrNoController   = errors.New("netconfrpc: peer hello advertises no known controller capability")
)

// Hello is a parsed NETCONF <hello>: the capability set plus the
// server-supplied session id (absent from a client hello).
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

// HasController reports whether the hello advertises any known controller
// capability.
func (h Hello) HasController() bool {
	for _, c := range ControllerCaps {
		if h.Advertises(c) {
			return true
		}
	}
	return false
}

// ParseHello parses a <hello> document and requires at least one
// capability. Base 1.0 presence is checked by RequireBase10 so callers can
// distinguish "malformed" from "incompatible".
func ParseHello(doc []byte) (Hello, error) {
	var wire struct {
		XMLName      xml.Name `xml:"hello"`
		Capabilities struct {
			Capability []string `xml:"capability"`
		} `xml:"capabilities"`
		SessionID string `xml:"session-id"`
	}
	if err := xml.Unmarshal(doc, &wire); err != nil {
		return Hello{}, errors.New("netconfrpc: invalid netconf hello")
	}
	if wire.XMLName.Local != "hello" {
		return Hello{}, errors.New("netconfrpc: invalid netconf hello")
	}
	if len(wire.Capabilities.Capability) == 0 {
		return Hello{}, ErrNoCapabilities
	}
	return Hello{Capabilities: wire.Capabilities.Capability, SessionID: wire.SessionID}, nil
}

// RequireBase10 rejects a hello that does not offer base 1.0, the only
// framing this package implements.
func RequireBase10(h Hello) error {
	if !h.Advertises(Base10) {
		return ErrNoBase10
	}
	return nil
}

// RequireController rejects a hello that advertises none of the known
// synthetic controller capabilities.
func RequireController(h Hello) error {
	if !h.HasController() {
		return ErrNoController
	}
	return nil
}

// ManagerCapabilities returns the manager hello capabilities: base 1.0 only
// (plus startup, as observed).
func ManagerCapabilities() []string {
	return []string{Base10, CapStartup}
}

// BuildHello renders a <hello> document (without the 1.0 delimiter).
// sessionID, when non-empty, is emitted as <session-id> (server hello);
// an empty sessionID renders a client hello. Capabilities must be
// non-empty and must not contain the delimiter.
func BuildHello(capabilities []string, sessionID string) ([]byte, error) {
	if len(capabilities) == 0 {
		return nil, ErrNoCapabilities
	}
	for _, c := range capabilities {
		if c == "" || strings.Contains(c, "]]>]]>") {
			return nil, errors.New("netconfrpc: invalid hello capability")
		}
	}
	if strings.Contains(sessionID, "]]>]]>") {
		return nil, errors.New("netconfrpc: invalid hello session-id")
	}
	var b strings.Builder
	b.WriteString(`<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities>`)
	for _, c := range capabilities {
		b.WriteString(`<capability>`)
		xml.EscapeText(&b, []byte(c))
		b.WriteString(`</capability>`)
	}
	b.WriteString(`</capabilities>`)
	if sessionID != "" {
		b.WriteString(`<session-id>`)
		xml.EscapeText(&b, []byte(sessionID))
		b.WriteString(`</session-id>`)
	}
	b.WriteString(`</hello>`)
	return []byte(b.String()), nil
}
