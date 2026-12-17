// Package relay freezes the Relay Session wire contract.
//
// A Relay Session is Manager-requested: the Manager allocates a Channel >= 1
// on an existing callhome Connection, monotonically increasing per
// Connection and never reusing a number, sets session-id to that channel's
// decimal string, and sends session-request on channel 0. The Probe dials
// the device (10s timeout) and splices raw bytes as 0x21 envelopes on that
// Channel. The independent fixtures are in testdata.
//
// Lifecycle rules frozen here (golden fixtures in testdata/ are the shared
// oracle for the contracts, manager, and go-probe modules; neither
// implementation module imports this package):
//
//   - session-request params are exactly
//     {"protocol":"TCP","port":<int>,"ip":"<host>","session-id":"<decimal>"}.
//     The wire field is named ip but carries a dial host: an IP literal or a
//     hostname, resolved by the Probe's dialer. Empty is rejected.
//   - Emission always writes session-id as a decimal string. Receipt also
//     accepts a JSON number (observed legacy shape) and normalizes it to the
//     decimal string of the same channel. Non-decimal strings, channel 0,
//     and channels above 0xffffff are rejected everywhere.
//   - Params objects are strict: unknown fields and trailing data after the
//     single JSON value are rejected on receipt by both sides.
//   - On Device dial success the Probe binds the channel and replies
//     {"result":{}}; on dial failure (including a dial aborted by
//     termination, which still owes its request exactly one reply) it
//     replies a JSON-RPC error with code -32000 and binds nothing.
//   - termination-request params {"session-id":"<decimal>"} close the
//     Device connection, unbind the channel, and reply {"result":{}}. It
//     is idempotent for unknown (but well-formed decimal) session ids.
//     Well-formed means the strict shape above: a non-decimal session-id
//     is invalid params (-32602), never a silent no-op.
//   - Peer EOF signal (Probe -> Manager): when the Device connection
//     reaches EOF or a Probe-side relay write to the Device fails, the
//     Probe sends termination-request for that session-id to the Manager
//     (exactly once per session). The Manager replies {"result":{}} and
//     routes the session to end-of-file so blocked readers drain buffered
//     bytes then see io.EOF instead of blocking. A zero-length 0x21
//     envelope was considered and rejected: envelope boundaries are
//     arbitrary stream chunking, so an empty payload is a legal data
//     chunk and overloading it as a sentinel would be fragile; the
//     termination-request is the existing lifecycle verb, names the
//     session explicitly, and its reply keeps the one-reply rule. The
//     Probe sends it without waiting for the reply (mirroring the
//     Manager's own termination send); the reply, if any, is discarded.
//   - Serialization: no data envelope for a channel is delivered to the
//     application after that channel's session has ended on either side.
//     Late bytes for an ever-allocated channel are dropped, never
//     rerouted to another session or fed to NETCONF framing.
package relay

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/MTG-Thomas/beacon/contracts/control"
	"github.com/MTG-Thomas/beacon/contracts/envelope"
)

// DeviceDialTimeout bounds one Probe-side Device dial started by
// session-request.
const DeviceDialTimeout = 10 * time.Second

// DialErrorCode is the JSON-RPC error code for a failed Device dial,
// including a dial aborted before it completed.
const DialErrorCode = -32000

// SessionID is a relay session-id on the wire. Emission is always the
// decimal string form; receipt also accepts a JSON number (observed
// legacy shape) and normalizes it to its decimal string form.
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
	return errors.New("relay: session-id must be a string or number")
}

// MarshalJSON always emits the string form.
func (s SessionID) MarshalJSON() ([]byte, error) {
	return json.Marshal(string(s))
}

// Frozen parameter shapes, observed from the session-request exchange.
type SessionRequest struct {
	Protocol string    `json:"protocol"`
	Port     int       `json:"port"`
	IP       string    `json:"ip"`
	Session  SessionID `json:"session-id"`
}

type TerminationRequest struct {
	Session SessionID `json:"session-id"`
}

// Result is the empty success object both requests reply with.
type result struct{}

// BuildSessionRequest renders the exact params object for channel.
func BuildSessionRequest(channel uint32, ip string, port int) ([]byte, SessionRequest, error) {
	if channel < 1 || channel > 0xffffff {
		return nil, SessionRequest{}, errors.New("relay: channel must be 1..0xffffff")
	}
	if port < 1 || port > 65535 {
		return nil, SessionRequest{}, errors.New("relay: port must be 1..65535")
	}
	if ip == "" {
		return nil, SessionRequest{}, errors.New("relay: ip is required")
	}
	req := SessionRequest{Protocol: "TCP", Port: port, IP: ip, Session: SessionID(strconv.FormatUint(uint64(channel), 10))}
	body, err := json.Marshal(req)
	if err != nil {
		return nil, SessionRequest{}, err
	}
	return body, req, nil
}

// BuildTermination renders the termination params object.
func BuildTermination(channel uint32) ([]byte, TerminationRequest, error) {
	if channel < 1 || channel > 0xffffff {
		return nil, TerminationRequest{}, errors.New("relay: channel must be 1..0xffffff")
	}
	req := TerminationRequest{Session: SessionID(strconv.FormatUint(uint64(channel), 10))}
	body, err := json.Marshal(req)
	if err != nil {
		return nil, TerminationRequest{}, err
	}
	return body, req, nil
}

func decodeStrict(params []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(params))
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

// ParseSessionRequest validates a received params object and returns the
// channel it names. Protocol must be TCP; the session id must name a
// decimal channel 1..0xffffff (string or legacy number form). The ip
// value is a dial host (IP literal or hostname) and must be non-empty.
func ParseSessionRequest(params []byte) (SessionRequest, uint32, error) {
	var p SessionRequest
	if err := decodeStrict(params, &p); err != nil {
		return SessionRequest{}, 0, errors.New("relay: invalid session-request params")
	}
	if p.Protocol != "TCP" {
		return SessionRequest{}, 0, errors.New("relay: protocol must be TCP")
	}
	if p.Port < 1 || p.Port > 65535 {
		return SessionRequest{}, 0, errors.New("relay: port out of range")
	}
	if p.IP == "" {
		return SessionRequest{}, 0, errors.New("relay: ip is required")
	}
	ch, err := channelOf(string(p.Session))
	if err != nil {
		return SessionRequest{}, 0, err
	}
	return p, ch, nil
}

// ParseTermination validates a received termination params object and
// returns the channel it names.
func ParseTermination(params []byte) (uint32, error) {
	var p TerminationRequest
	if err := decodeStrict(params, &p); err != nil {
		return 0, errors.New("relay: invalid termination-request params")
	}
	return channelOf(string(p.Session))
}

func channelOf(session string) (uint32, error) {
	if session == "" {
		return 0, errors.New("relay: session-id must be a decimal channel 1..0xffffff")
	}
	for i := 0; i < len(session); i++ {
		if session[i] < '0' || session[i] > '9' {
			return 0, errors.New("relay: session-id must be a decimal channel 1..0xffffff")
		}
	}
	n, err := strconv.ParseUint(session, 10, 32)
	if err != nil || n < 1 || n > 0xffffff {
		return 0, errors.New("relay: session-id must be a decimal channel 1..0xffffff")
	}
	return uint32(n), nil
}

// ValidateDataChannel checks that bytes for a Relay Session use the data kind
// on a legal channel. Channel 0 is control and is never a relay stream.
func ValidateDataChannel(kind byte, channel uint32) error {
	if kind != envelope.KindNETCONF {
		return fmt.Errorf("relay: data kind 0x%02x is not NETCONF", kind)
	}
	if channel < 1 || channel > 0xffffff {
		return errors.New("relay: data channel must be 1..0xffffff")
	}
	return nil
}

// Method names come from the control contract; re-exported so call sites do
// not invent spellings.
var (
	MethodSessionRequest     = control.MethodSessionRequest
	MethodTerminationRequest = control.MethodTerminationRequest
)
