package control

import (
	"strings"
	"testing"
)

// Golden pairs use synthetic identities only. Request bodies model the
// observed parameter structure; reply bodies model the observed result
// structure. No captured bytes appear here.
func TestGoldenPairs(t *testing.T) {
	agentParams := AgentHelloParams{
		MAC:     "02:42:ac:12:00:07",
		UDI:     UDI{PID: "L-CBD-PRB=", SN: "synthetic-network-id", VID: "2.12.1.20260729"},
		Version: "2.12.1.20260729",
	}
	servicesParams := ServicesNotificationParams{Services: []ServiceEntry{{
		Transport: Transport{APIVersion: "1.0", FQDNOrIP: "127.0.0.1", Port: 8443, Protocol: "TCP"},
		Type:      "netconf",
	}}}
	sessionParams := SessionRequestParams{Protocol: "TCP", Port: 8443, IP: "127.0.0.1", SessionID: 1}
	terminationParams := TerminationRequestParams{SessionID: 2}

	t.Run("agent-hello", func(t *testing.T) {
		req, err := EncodeRequest("1", MethodAgentHello, agentParams)
		if err != nil {
			t.Fatal(err)
		}
		m, err := DecodeWire(req)
		if err != nil {
			t.Fatal(err)
		}
		p, err := ParseAgentHello(m)
		if err != nil {
			t.Fatal(err)
		}
		if p.UDI.PID != "L-CBD-PRB=" || p.UDI.SN != "synthetic-network-id" {
			t.Fatalf("udi lost: %+v", p.UDI)
		}
		rep, err := EncodeReply("1", AgentHelloResult{Version: "2.12.1"})
		if err != nil {
			t.Fatal(err)
		}
		rm, err := DecodeWire(rep)
		if err != nil || rm.Method != "" || rm.ID != "1" {
			t.Fatalf("reply: %+v %v", rm, err)
		}
	})

	t.Run("services-notification", func(t *testing.T) {
		req, err := EncodeRequest("2", MethodServicesNotification, servicesParams)
		if err != nil {
			t.Fatal(err)
		}
		m, err := DecodeWire(req)
		if err != nil {
			t.Fatal(err)
		}
		p, err := ParseServicesNotification(m)
		if err != nil {
			t.Fatal(err)
		}
		if p.Services[0].Type != "netconf" || p.Services[0].Transport.Protocol != "TCP" {
			t.Fatalf("service lost: %+v", p.Services[0])
		}
		// Empty result is the observed reply shape.
		rep, err := EncodeReply("2", map[string]any{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := DecodeWire(rep); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("session-request", func(t *testing.T) {
		req, err := EncodeRequest("3", MethodSessionRequest, sessionParams)
		if err != nil {
			t.Fatal(err)
		}
		m, err := DecodeWire(req)
		if err != nil {
			t.Fatal(err)
		}
		p, err := ParseSessionRequest(m)
		if err != nil {
			t.Fatal(err)
		}
		if p.SessionID != 1 || p.Protocol != "TCP" {
			t.Fatalf("binding lost: %+v", p)
		}
	})

	t.Run("termination-request", func(t *testing.T) {
		req, err := EncodeRequest("4", MethodTerminationRequest, terminationParams)
		if err != nil {
			t.Fatal(err)
		}
		m, err := DecodeWire(req)
		if err != nil {
			t.Fatal(err)
		}
		p, err := ParseTerminationRequest(m)
		if err != nil {
			t.Fatal(err)
		}
		if p.SessionID != 2 {
			t.Fatalf("session-id lost: %+v", p)
		}
	})

	t.Run("token-request", func(t *testing.T) {
		// Observed: empty params, reply result carries jwt-token.
		req, err := EncodeRequest("5", MethodTokenRequest, map[string]any{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := DecodeWire(req); err != nil {
			t.Fatal(err)
		}
		rep, err := EncodeReply("5", TokenResult{JWTToken: "synthetic.header.synthetic"})
		if err != nil {
			t.Fatal(err)
		}
		rm, err := DecodeWire(rep)
		if err != nil {
			t.Fatal(err)
		}
		r, err := ParseTokenResult(rm)
		if err != nil || r.JWTToken == "" {
			t.Fatalf("token lost: %+v %v", r, err)
		}
	})
}

// The native typo is tolerated on receipt: the observed
// services-notification arrived with "jsronrpc" instead of "jsonrpc".
func TestTypoToleratedOnReceipt(t *testing.T) {
	for _, payload := range []string{
		`{"jsronrpc":"2.0","id":"2","method":"services-notification","params":{"services":[{"transport":{"api-version":"1.0","fqdn-or-ip":"127.0.0.1","port":8443,"protocol":"TCP"},"type":"netconf"}]}}`,
		`{"jsronrpc":"2.0","id":"9","method":"agent-hello","params":{"mac":"02:42:ac:12:00:07","udi":{"pid":"L-CBD-PRB=","sn":"s","vid":"v"},"version":"v"}}`,
	} {
		m, err := DecodeWire([]byte(payload))
		if err != nil {
			t.Fatalf("typo receipt rejected: %v", err)
		}
		if !m.LegacyVersion || m.Version != "2.0" {
			t.Fatalf("typo not flagged: %+v", m)
		}
	}
}

func TestNegativeControl(t *testing.T) {
	// The typo is never emitted: strict emission validation rejects it,
	// and no builder in this package can produce it.
	for _, payload := range []string{
		`{"jsronrpc":"2.0","id":"2","method":"services-notification","params":{"services":[]}}`,
		`{"jsonrpc":"2.0","id":"2","method":"services-notification","params":{"services":[]},"jsronrpc":"2.0"}`,
	} {
		if err := ValidateEmission([]byte(payload)); err == nil {
			t.Fatalf("emit typo accepted: %s", payload)
		}
	}
	for _, tc := range []struct {
		name    string
		payload string
	}{
		{"missing version", `{"id":"1","method":"session-request","params":{"session-id":1}}`},
		{"missing id", `{"jsonrpc":"2.0","method":"session-request","params":{"session-id":1}}`},
		{"request with result", `{"jsonrpc":"2.0","id":"1","method":"session-request","result":{}}`},
		{"reply with method and error", `{"jsonrpc":"2.0","id":"3","method":"x","error":{}}`},
		{"reply with both result and error", `{"jsonrpc":"2.0","id":"3","result":{},"error":{}}`},
		{"reply with neither", `{"jsonrpc":"2.0","id":"3"}`},
		{"not json", `not json`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := DecodeWire([]byte(tc.payload)); err == nil {
				t.Fatalf("accepted: %s", tc.payload)
			}
			if err := ValidateEmission([]byte(tc.payload)); err == nil && tc.name != "not json" {
				// Emission validation agrees, except it also rejects
				// non-JSON, which DecodeWire already covers.
				t.Fatalf("emission accepted: %s", tc.payload)
			}
		})
	}

	// Incomplete identities and bindings are rejected by the typed parsers.
	incomplete, _ := EncodeRequest("1", MethodAgentHello, AgentHelloParams{MAC: "m"})
	if m, err := DecodeWire(incomplete); err != nil {
		t.Fatal(err)
	} else if _, err := ParseAgentHello(m); err == nil {
		t.Fatal("incomplete agent-hello accepted")
	}
	emptyServices, _ := EncodeRequest("2", MethodServicesNotification, ServicesNotificationParams{})
	if m, err := DecodeWire(emptyServices); err != nil {
		t.Fatal(err)
	} else if _, err := ParseServicesNotification(m); err == nil {
		t.Fatal("empty services-notification accepted")
	}
	badSession, _ := EncodeRequest("3", MethodSessionRequest, SessionRequestParams{Protocol: "TCP"})
	if m, err := DecodeWire(badSession); err != nil {
		t.Fatal(err)
	} else if _, err := ParseSessionRequest(m); err == nil {
		t.Fatal("incomplete session-request accepted")
	}
	emptyToken, _ := EncodeReply("5", TokenResult{})
	if m, err := DecodeWire(emptyToken); err != nil {
		t.Fatal(err)
	} else if _, err := ParseTokenResult(m); err == nil {
		t.Fatal("empty token-request reply accepted")
	}

	// Builders never emit the typo.
	for _, body := range [][]byte{incomplete, emptyServices, badSession, emptyToken} {
		if strings.Contains(string(body), legacyVersionField) {
			t.Fatal("builder emitted typo")
		}
		if err := ValidateEmission(body); err != nil {
			t.Fatalf("builder output fails emission check: %v", err)
		}
	}
}
