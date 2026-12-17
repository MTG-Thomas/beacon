// Package control implements the observed callhome control exchange.
//
// Control JSON runs on channel 0 as JSON-RPC 2.0 with string request ids.
// Observed methods:
//
//	Probe -> manager: agent-hello, services-notification, token-request
//	manager -> Probe: session-request, termination-request
//
// The native services-notification used the misspelled field "jsronrpc".
// That typo is tolerated on receipt and never emitted: builders in this
// package always write "jsonrpc", and ValidateEmission rejects the typo.
package control

import (
	"bytes"
	"encoding/json"
	"errors"
)

// Method names frozen by the observed exchange.
const (
	MethodAgentHello           = "agent-hello"
	MethodServicesNotification = "services-notification"
	MethodSessionRequest       = "session-request"
	MethodTerminationRequest   = "termination-request"
	MethodTokenRequest         = "token-request"
	legacyVersionField         = "jsronrpc"
)

// Message is one control request or reply. Result and Params stay opaque
// until the caller knows the method they belong to.
type Message struct {
	Version string          `json:"jsonrpc"`
	ID      string          `json:"id"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   json.RawMessage `json:"error,omitempty"`
	// LegacyVersion reports whether the wire form carried the native
	// "jsronrpc" typo. It is receipt information only and is never
	// serialized back out.
	LegacyVersion bool `json:"-"`
}

// DecodeWire parses a received control body. The native typo is tolerated
// here: a missing "jsonrpc" falls back to "jsronrpc" before validation.
func DecodeWire(body []byte) (Message, error) {
	var wire struct {
		Message
		LegacyVersion string `json:"jsronrpc"`
	}
	if err := json.Unmarshal(body, &wire); err != nil {
		return Message{}, errors.New("invalid callhome control JSON")
	}
	m := wire.Message
	if m.Version == "" && wire.LegacyVersion != "" {
		m.Version = wire.LegacyVersion
		m.LegacyVersion = true
	}
	if err := checkShape(m); err != nil {
		return Message{}, err
	}
	return m, nil
}

// ValidateEmission checks a body we are about to send. Emission is strict:
// the typo field is rejected even where receipt would tolerate it.
func ValidateEmission(body []byte) error {
	if bytes.Contains(body, []byte(`"`+legacyVersionField+`"`)) {
		return errors.New("control emission must not carry jsronrpc typo")
	}
	var m Message
	if err := json.Unmarshal(body, &m); err != nil {
		return errors.New("invalid callhome control JSON")
	}
	m.LegacyVersion = false
	return checkShape(m)
}

func checkShape(m Message) error {
	if m.Version != "2.0" || m.ID == "" {
		return errors.New("invalid callhome control version or request ID")
	}
	if m.Method != "" {
		if m.Result == nil && m.Error == nil {
			return nil
		}
	} else if m.Params == nil && (m.Result == nil) != (m.Error == nil) {
		return nil
	}
	return errors.New("invalid callhome request or reply shape")
}

// EncodeRequest builds a canonical request body. The version field is
// always "jsonrpc"; there is no option to emit the typo.
func EncodeRequest(id, method string, params any) ([]byte, error) {
	var raw json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return nil, err
		}
		raw = b
	}
	return json.Marshal(Message{Version: "2.0", ID: id, Method: method, Params: raw})
}

// EncodeReply builds a canonical success-reply body.
func EncodeReply(id string, result any) ([]byte, error) {
	b, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	return json.Marshal(Message{Version: "2.0", ID: id, Result: b})
}

// UDI identifies the probe. The manager address is operator-supplied and
// never part of this parameter set.
type UDI struct {
	DevicePID string `json:"device-pid,omitempty"`
	DeviceSN  string `json:"device-sn,omitempty"`
	PID       string `json:"pid"`
	SN        string `json:"sn"`
	VID       string `json:"vid"`
}

// AgentHelloParams carries the probe identity announcement.
type AgentHelloParams struct {
	MAC     string `json:"mac"`
	UDI     UDI    `json:"udi"`
	Version string `json:"version"`
}

// AgentHelloResult is the manager's reply to agent-hello.
type AgentHelloResult struct {
	Version string `json:"version"`
}

// Transport describes one service endpoint offered by the probe.
type Transport struct {
	APIVersion string `json:"api-version"`
	FQDNOrIP   string `json:"fqdn-or-ip"`
	Port       int    `json:"port"`
	Protocol   string `json:"protocol"`
}

// ServiceEntry is one entry of services-notification.
type ServiceEntry struct {
	Transport Transport `json:"transport"`
	Type      string    `json:"type"`
}

// ServicesNotificationParams lists probe services (observed: netconf).
type ServicesNotificationParams struct {
	Services []ServiceEntry `json:"services"`
}

// SessionRequestParams binds a NETCONF channel to a device session.
type SessionRequestParams struct {
	Protocol  string `json:"protocol"`
	Port      int    `json:"port"`
	IP        string `json:"ip"`
	SessionID int    `json:"session-id"`
}

// TerminationRequestParams retires one device session.
type TerminationRequestParams struct {
	SessionID int `json:"session-id"`
}

// TokenResult carries the refreshed callhome bearer token.
type TokenResult struct {
	JWTToken string `json:"jwt-token"`
}

// ParseAgentHello validates the agent-hello parameter shape.
func ParseAgentHello(m Message) (AgentHelloParams, error) {
	var p AgentHelloParams
	if m.Method != MethodAgentHello {
		return p, errors.New("not an agent-hello request")
	}
	if err := json.Unmarshal(m.Params, &p); err != nil {
		return p, errors.New("invalid agent-hello params")
	}
	if p.MAC == "" || p.UDI.PID == "" || p.UDI.SN == "" || p.UDI.VID == "" || p.Version == "" {
		return p, errors.New("incomplete agent-hello identity")
	}
	return p, nil
}

// ParseServicesNotification validates the services-notification shape.
func ParseServicesNotification(m Message) (ServicesNotificationParams, error) {
	var p ServicesNotificationParams
	if m.Method != MethodServicesNotification {
		return p, errors.New("not a services-notification request")
	}
	if err := json.Unmarshal(m.Params, &p); err != nil {
		return p, errors.New("invalid services-notification params")
	}
	if len(p.Services) == 0 {
		return p, errors.New("services-notification lists no services")
	}
	for _, s := range p.Services {
		if s.Type == "" || s.Transport.Protocol == "" || s.Transport.FQDNOrIP == "" || s.Transport.Port <= 0 {
			return p, errors.New("incomplete service entry")
		}
	}
	return p, nil
}

// ParseSessionRequest validates the session-request parameter shape.
func ParseSessionRequest(m Message) (SessionRequestParams, error) {
	var p SessionRequestParams
	if m.Method != MethodSessionRequest {
		return p, errors.New("not a session-request")
	}
	if err := json.Unmarshal(m.Params, &p); err != nil {
		return p, errors.New("invalid session-request params")
	}
	if p.Protocol == "" || p.IP == "" || p.Port <= 0 {
		return p, errors.New("incomplete session-request binding")
	}
	return p, nil
}

// ParseTerminationRequest validates the termination-request shape.
func ParseTerminationRequest(m Message) (TerminationRequestParams, error) {
	var p TerminationRequestParams
	if m.Method != MethodTerminationRequest {
		return p, errors.New("not a termination-request")
	}
	if err := json.Unmarshal(m.Params, &p); err != nil {
		return p, errors.New("invalid termination-request params")
	}
	return p, nil
}

// ParseTokenResult validates the token-request reply shape.
func ParseTokenResult(m Message) (TokenResult, error) {
	var r TokenResult
	if m.Method != "" || m.Result == nil {
		return r, errors.New("not a token-request reply")
	}
	if err := json.Unmarshal(m.Result, &r); err != nil {
		return r, errors.New("invalid token-request result")
	}
	if r.JWTToken == "" {
		return r, errors.New("token-request reply carries no token")
	}
	return r, nil
}
