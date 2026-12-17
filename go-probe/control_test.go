package main

import "testing"

func TestDecodeObservedControlShapes(t *testing.T) {
	for _, tc := range []struct {
		payload string
		valid   bool
	}{
		{`{"jsonrpc":"2.0","id":"1","method":"session-request","params":{"session-id":1}}`, true},
		{`{"jsronrpc":"2.0","id":"2","method":"services-notification","params":{"services":[]}}`, true},
		{`{"jsonrpc":"2.0","id":"2","result":{}}`, true},
		{`{"jsronrpc":"2.0","id":"1","method":"session-request"}`, false},
		{`{"jsonrpc":"2.0","id":"3","result":{},"error":{}}`, false},
	} {
		e := Envelope{Kind: KindControl, Payload: []byte(tc.payload)}
		if _, err := e.DecodeControl(); (err == nil) != tc.valid {
			t.Errorf("DecodeControl(%s) = %v, want valid=%t", tc.payload, err, tc.valid)
		}
	}
}
