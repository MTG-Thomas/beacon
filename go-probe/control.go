package main

import (
	"encoding/json"
	"errors"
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

func (e Envelope) DecodeControl() (ControlMessage, error) {
	var message ControlMessage
	if e.Kind != KindControl || e.Channel != 0 {
		return message, errors.New("expected callhome control envelope on channel zero")
	}
	var wire struct {
		ControlMessage
		LegacyVersion string `json:"jsronrpc"`
	}
	if err := json.Unmarshal(e.Payload, &wire); err != nil {
		return ControlMessage{}, errors.New("invalid callhome control JSON")
	}
	message = wire.ControlMessage
	if message.Version == "" && message.Method == "services-notification" {
		message.Version = wire.LegacyVersion
	}
	if message.Version != "2.0" || message.ID == "" {
		return ControlMessage{}, errors.New("invalid callhome control version or request ID")
	}
	if message.Method != "" {
		if message.Result == nil && message.Error == nil {
			return message, nil
		}
	} else if message.Params == nil && (message.Result == nil) != (message.Error == nil) {
		return message, nil
	}
	return ControlMessage{}, errors.New("invalid callhome request or reply shape")
}
