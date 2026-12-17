package callhome

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
)

// ControlMessage describes a callhome control envelope. Result and Params
// stay opaque until the caller knows the request or method they belong to.
type ControlMessage struct {
	Version string          `json:"jsonrpc"`
	ID      string          `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
	Result  json.RawMessage `json:"result"`
	Error   json.RawMessage `json:"error"`
}

// DecodeControl decodes one control envelope. It requires KindControl on
// channel 0, jsonrpc 2.0, and a non-empty string ID. Requests carry a
// method with neither result nor error; replies carry exactly one of
// result/error with no method and no params. The native jsronrpc typo is
// tolerated on receipt for services-notification and never emitted.
func (e Envelope) DecodeControl() (ControlMessage, error) {
	var message ControlMessage
	if e.Kind != KindControl || e.Channel != 0 {
		return message, errors.New("callhome: expected control envelope on channel zero")
	}
	var wire struct {
		ControlMessage
		LegacyVersion string `json:"jsronrpc"`
	}
	if err := json.Unmarshal(e.Payload, &wire); err != nil {
		return ControlMessage{}, errors.New("callhome: invalid control JSON")
	}
	message = wire.ControlMessage
	if message.Version == "" && message.Method == "services-notification" {
		message.Version = wire.LegacyVersion
	}
	if message.Version != "2.0" || message.ID == "" {
		return ControlMessage{}, errors.New("callhome: invalid control version or request ID")
	}
	if message.Method != "" {
		if message.Result == nil && message.Error == nil {
			return message, nil
		}
	} else if message.Params == nil && (message.Result == nil) != (message.Error == nil) {
		return message, nil
	}
	return ControlMessage{}, errors.New("callhome: invalid control request or reply shape")
}

// UDI mirrors the probe enrollment identity.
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

// HelloResult carries the manager version in the agent-hello reply.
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
// and normalized to their decimal form.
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
	return errors.New("callhome: session-id must be a string or number")
}

// MarshalJSON always emits the string form.
func (s SessionID) MarshalJSON() ([]byte, error) {
	return json.Marshal(string(s))
}

func (s SessionID) String() string { return string(s) }

// SessionRequestParams opens one Beacon-observed channel. In this P0
// accept the synthetic fake-probe drives the method inbound so the
// manager can record the channel; the manager-initiated direction is
// qualified separately.
type SessionRequestParams struct {
	Protocol  string    `json:"protocol"`
	Port      int       `json:"port"`
	IP        string    `json:"ip"`
	SessionID SessionID `json:"session-id"`
}

// TerminationRequestParams closes one channel.
type TerminationRequestParams struct {
	SessionID SessionID `json:"session-id"`
}

// TokenResult carries the refreshed JWT. The value is opaque: it is
// stored by the probe, never logged, and never appears in errors.
type TokenResult struct {
	JWTToken string `json:"jwt-token"`
}

func validSessionRequest(p *SessionRequestParams) bool {
	return p.Protocol == "TCP" && p.Port >= 1 && p.Port <= 65535 && p.IP != "" && p.SessionID != ""
}

// parseDecimalChannel parses a session-id as a relay channel: decimal
// digits only, 1..0xffffff. String and legacy numeric forms both arrive
// here normalized to their decimal string (see SessionID).
func parseDecimalChannel(id string) (uint32, bool) {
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

func decodeStrictParams(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("callhome: trailing data after params")
		}
		return err
	}
	return nil
}

// parseSessionRequestParams strictly validates one relay session-request
// params object against the frozen contract in contracts/relay: exact
// field set, TCP, port range, non-empty dial host in ip (IP literal or
// hostname), and a decimal channel session-id.
func parseSessionRequestParams(raw json.RawMessage) (SessionRequestParams, uint32, error) {
	var p SessionRequestParams
	if err := decodeStrictParams(raw, &p); err != nil || !validSessionRequest(&p) {
		return SessionRequestParams{}, 0, errors.New("callhome: invalid session-request params")
	}
	ch, ok := parseDecimalChannel(string(p.SessionID))
	if !ok {
		return SessionRequestParams{}, 0, errors.New("callhome: invalid session-request params")
	}
	return p, ch, nil
}

// parseTerminationRequestParams strictly validates one termination-request
// params object and returns the channel it names.
func parseTerminationRequestParams(raw json.RawMessage) (TerminationRequestParams, uint32, error) {
	var p TerminationRequestParams
	if err := decodeStrictParams(raw, &p); err != nil || p.SessionID == "" {
		return TerminationRequestParams{}, 0, errors.New("callhome: invalid termination-request params")
	}
	ch, ok := parseDecimalChannel(string(p.SessionID))
	if !ok {
		return TerminationRequestParams{}, 0, errors.New("callhome: invalid termination-request params")
	}
	return p, ch, nil
}

// wireRequest omits absent result/error members so the peer codec (which
// rejects explicit nulls the same way ours does) accepts the frame.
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

type rpcErrorBody struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func encodeResult(id string, result any) ([]byte, error) {
	rb, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	return json.Marshal(wireResult{Version: "2.0", ID: id, Result: rb})
}

func encodeError(id string, code int, message string) ([]byte, error) {
	eb, err := json.Marshal(rpcErrorBody{Code: code, Message: message})
	if err != nil {
		return nil, err
	}
	return json.Marshal(wireError{Version: "2.0", ID: id, Error: eb})
}
