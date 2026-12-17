package callhome

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/MTG-Thomas/beacon/manager/internal/session"
	"github.com/MTG-Thomas/beacon/manager/internal/store"
)

func readRelayGolden(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("../../../contracts/relay/testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return []byte(strings.TrimSpace(string(b)))
}

// Both manager-side relay parsers validate against the shared golden
// fixtures in contracts/relay/testdata (the same files the contracts
// oracle and go-probe parsers check): hostname dial hosts and legacy
// numeric session-ids are accepted; unknown fields, non-decimal ids,
// and trailing data are rejected.
func TestRelayParsersAgainstGoldenFixtures(t *testing.T) {
	for _, tc := range []struct {
		name   string
		wantCh uint32
		wantIP string
	}{
		{"session_request.json", 7, "192.0.2.77"},
		{"session_request_hostname.json", 8, "device-77.example.invalid"},
		{"session_request_numeric_id.json", 7, "192.0.2.77"},
	} {
		p, ch, err := parseSessionRequestParams(json.RawMessage(readRelayGolden(t, tc.name)))
		if err != nil || ch != tc.wantCh || p.IP != tc.wantIP {
			t.Errorf("%s: parseSessionRequestParams = %+v ch=%d err=%v", tc.name, p, ch, err)
		}
	}
	for _, name := range []string{
		"session_request_unknown_field.json",
		"session_request_nondecimal.json",
		"session_request_trailing.json",
	} {
		if _, _, err := parseSessionRequestParams(json.RawMessage(readRelayGolden(t, name))); err == nil {
			t.Errorf("%s: session-request accepted, want rejection", name)
		}
	}
	for _, tc := range []struct {
		name   string
		wantCh uint32
	}{
		{"termination_request.json", 7},
		{"termination_request_numeric_id.json", 7},
	} {
		_, ch, err := parseTerminationRequestParams(json.RawMessage(readRelayGolden(t, tc.name)))
		if err != nil || ch != tc.wantCh {
			t.Errorf("%s: parseTerminationRequestParams ch=%d err=%v", tc.name, ch, err)
		}
	}
	for _, name := range []string{
		"termination_request_unknown_field.json",
		"termination_request_nondecimal.json",
		"termination_request_trailing.json",
	} {
		if _, _, err := parseTerminationRequestParams(json.RawMessage(readRelayGolden(t, name))); err == nil {
			t.Errorf("%s: termination accepted, want rejection", name)
		}
	}
}

// A strict-params violation on the wire is a -32602 reply, records
// nothing, and leaves the Connection usable.
func TestStrictRelayParamsRejectedConnectionStaysUp(t *testing.T) {
	keys, kid, secret := testKeys()
	now := fixedTestTime()
	reg := session.New(fixedClock())
	st := store.NewMemory()
	caPEM, cert := testPKI(t)
	s, err := New(Config{Keys: keys, Registry: reg, Store: st, Now: fixedClock(), Cert: cert})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := s.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { _ = s.Serve(ln) }()
	mac := "02:00:5e:10:00:61"
	p := dialProbe(t, ln.Addr().String(), caPEM, signFor(t, kid, secret, mac, now))
	defer p.conn.Close()
	_ = sendControl(t, p, "1", "agent-hello", map[string]any{
		"mac": mac, "udi": map[string]any{"pid": "L-CBD-PRB=", "sn": "s"}, "version": "v",
	})

	body, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": "2", "method": "termination-request",
		"params": map[string]any{"session-id": "ghost"},
	})
	clientWriteBinary(t, p, mustEnvelope(t, KindControl, 0, body))
	msg := clientReadMessage(t, p)
	envs, err := SplitEnvelopes(msg)
	if err != nil || len(envs) != 1 {
		t.Fatalf("reply envelopes: %v (%d)", err, len(envs))
	}
	rep, err := envs[0].DecodeControl()
	if err != nil || rep.Error == nil {
		t.Fatalf("non-decimal termination accepted: %+v %v", rep, err)
	}
	if !strings.Contains(string(rep.Error), "-32602") {
		t.Fatalf("non-decimal termination error = %s, want -32602", rep.Error)
	}
	// Connection still usable: token-request succeeds after.
	tokRep := sendControl(t, p, "3", "token-request", map[string]any{})
	if tokRep.Error != nil {
		t.Fatalf("token-request after rejection: %s", tokRep.Error)
	}
}
