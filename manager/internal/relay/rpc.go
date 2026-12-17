package relay

import (
	"encoding/json"
	"errors"
)

// Control methods on channel 0.
const (
	MethodSessionRequest     = "session-request"
	MethodTerminationRequest = "termination-request"
)

// sessionRequestParams is the frozen session-request shape. SessionID
// is the decimal string of the allocated Channel.
type sessionRequestParams struct {
	Protocol  string `json:"protocol"`
	Port      int    `json:"port"`
	IP        string `json:"ip"`
	SessionID string `json:"session-id"`
}

// terminationRequestParams is the frozen termination-request shape.
type terminationRequestParams struct {
	SessionID string `json:"session-id"`
}

type rpcRequest struct {
	Version string `json:"jsonrpc"`
	ID      string `json:"id"`
	Method  string `json:"method"`
	Params  any    `json:"params"`
}

// encodeRequest marshals one JSON-RPC 2.0 request with a string id.
// The jsronrpc typo is never emitted.
func encodeRequest(id, method string, params any) ([]byte, error) {
	return json.Marshal(rpcRequest{Version: "2.0", ID: id, Method: method, Params: params})
}

// ParseReply parses one inbound control payload as a JSON-RPC reply
// and returns its correlation id. Requests (a present method) and
// malformed shapes are errors so callers can fall through to request
// handling. The native jsronrpc typo is tolerated on receipt, never
// emitted. Error bodies without a numeric code are rejected.
func ParseReply(payload []byte) (string, Reply, error) {
	var wire struct {
		Version string          `json:"jsonrpc"`
		Legacy  string          `json:"jsronrpc"`
		ID      string          `json:"id"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params"`
		Result  json.RawMessage `json:"result"`
		Error   json.RawMessage `json:"error"`
	}
	if err := json.Unmarshal(payload, &wire); err != nil {
		return "", Reply{}, errors.New("relay: invalid control JSON")
	}
	version := wire.Version
	if version == "" {
		version = wire.Legacy
	}
	if version != "2.0" || wire.ID == "" || wire.Method != "" || wire.Params != nil {
		return "", Reply{}, errors.New("relay: not a control reply")
	}
	if (wire.Result == nil) == (wire.Error == nil) {
		return "", Reply{}, errors.New("relay: reply carries both or neither of result/error")
	}
	if wire.Result != nil {
		return wire.ID, Reply{Result: append([]byte(nil), wire.Result...)}, nil
	}
	var body struct {
		Code    *int   `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(wire.Error, &body); err != nil || body.Code == nil {
		return "", Reply{}, errors.New("relay: invalid rpc error body")
	}
	return wire.ID, Reply{Err: &RPCError{Code: *body.Code, Message: body.Message}}, nil
}
