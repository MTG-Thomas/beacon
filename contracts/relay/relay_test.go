package relay

import (
	"os"
	"strings"
	"testing"

	"github.com/MTG-Thomas/beacon/contracts/envelope"
)

func readTestdata(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return []byte(strings.TrimSpace(string(b)))
}

func TestSessionRequestGolden(t *testing.T) {
	body, req, err := BuildSessionRequest(7, "192.0.2.79", 443)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"protocol":"TCP","port":443,"ip":"192.0.2.79","session-id":"7"}`
	if string(body) != want {
		t.Fatalf("params = %s, want %s", body, want)
	}
	if req.Session != "7" {
		t.Fatalf("session = %q", req.Session)
	}
	got, ch, err := ParseSessionRequest(body)
	if err != nil || ch != 7 || got.IP != "192.0.2.79" || got.Port != 443 {
		t.Fatalf("round trip = %+v ch=%d err=%v", got, ch, err)
	}
}

func TestTerminationGolden(t *testing.T) {
	body, _, err := BuildTermination(7)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != `{"session-id":"7"}` {
		t.Fatalf("params = %s", body)
	}
	ch, err := ParseTermination(body)
	if err != nil || ch != 7 {
		t.Fatalf("ch=%d err=%v", ch, err)
	}
}

func TestRejectsInvalid(t *testing.T) {
	if _, _, err := BuildSessionRequest(0, "192.0.2.1", 22); err == nil {
		t.Fatal("channel 0 must be rejected (control)")
	}
	if _, _, err := BuildSessionRequest(1, "", 22); err == nil {
		t.Fatal("empty ip must be rejected")
	}
	if _, _, err := BuildSessionRequest(1, "192.0.2.1", 0); err == nil {
		t.Fatal("port 0 must be rejected")
	}
	bad := []struct {
		name string
		body string
	}{
		{"udp", `{"protocol":"UDP","port":22,"ip":"192.0.2.1","session-id":"1"}`},
		{"nondecimal", `{"protocol":"TCP","port":22,"ip":"192.0.2.1","session-id":"one"}`},
		{"zero", `{"protocol":"TCP","port":22,"ip":"192.0.2.1","session-id":"0"}`},
		{"too-large", `{"protocol":"TCP","port":22,"ip":"192.0.2.1","session-id":"16777216"}`},
		{"unknown-field", `{"protocol":"TCP","port":22,"ip":"192.0.2.1","session-id":"1","extra":true}`},
	}
	for _, c := range bad {
		if _, _, err := ParseSessionRequest([]byte(c.body)); err == nil {
			t.Errorf("%s: expected rejection", c.name)
		}
	}
}

// TestGoldenFixtures is the shared oracle the manager and go-probe relay
// parsers validate against (each reads these same testdata files).
func TestGoldenFixtures(t *testing.T) {
	// Valid session-requests: builders reproduce the canonical (string-id)
	// fixtures byte for byte; the numeric-id legacy form parses to the
	// same channel; a hostname in the ip field is a valid dial host.
	for _, tc := range []struct {
		name   string
		wantCh uint32
		wantIP string
		canon  string // canonical fixture a builder must reproduce; "" skips
	}{
		{"session_request.json", 7, "192.0.2.77", "session_request.json"},
		{"session_request_hostname.json", 8, "device-77.example.invalid", "session_request_hostname.json"},
		{"session_request_numeric_id.json", 7, "192.0.2.77", "session_request.json"},
	} {
		body := readTestdata(t, tc.name)
		got, ch, err := ParseSessionRequest(body)
		if err != nil || ch != tc.wantCh || got.IP != tc.wantIP {
			t.Errorf("%s: ParseSessionRequest = %+v ch=%d err=%v", tc.name, got, ch, err)
			continue
		}
		if tc.canon != "" {
			built, _, err := BuildSessionRequest(tc.wantCh, tc.wantIP, 830)
			if err != nil {
				t.Fatal(err)
			}
			if want := readTestdata(t, tc.canon); string(built) != string(want) {
				t.Errorf("%s: built = %s, want %s", tc.name, built, want)
			}
		}
	}
	for _, tc := range []struct {
		name   string
		wantCh uint32
		canon  string
	}{
		{"termination_request.json", 7, "termination_request.json"},
		{"termination_request_numeric_id.json", 7, "termination_request.json"},
	} {
		body := readTestdata(t, tc.name)
		ch, err := ParseTermination(body)
		if err != nil || ch != tc.wantCh {
			t.Errorf("%s: ParseTermination ch=%d err=%v", tc.name, ch, err)
			continue
		}
		built, _, err := BuildTermination(tc.wantCh)
		if err != nil {
			t.Fatal(err)
		}
		if want := readTestdata(t, tc.canon); string(built) != string(want) {
			t.Errorf("%s: built = %s, want %s", tc.name, built, want)
		}
	}
	// Invalid fixtures are rejected by the strict relay parsers on every
	// side: unknown fields, non-decimal ids, trailing data.
	for _, name := range []string{
		"session_request_unknown_field.json",
		"session_request_nondecimal.json",
		"session_request_trailing.json",
	} {
		if _, _, err := ParseSessionRequest(readTestdata(t, name)); err == nil {
			t.Errorf("%s: session-request accepted, want rejection", name)
		}
	}
	for _, name := range []string{
		"termination_request_unknown_field.json",
		"termination_request_nondecimal.json",
		"termination_request_trailing.json",
	} {
		if _, err := ParseTermination(readTestdata(t, name)); err == nil {
			t.Errorf("%s: termination accepted, want rejection", name)
		}
	}
}

func TestValidateDataChannel(t *testing.T) {
	if err := ValidateDataChannel(envelope.KindNETCONF, 1); err != nil {
		t.Fatal(err)
	}
	if err := ValidateDataChannel(envelope.KindControl, 1); err == nil {
		t.Fatal("control kind must not carry a relay stream")
	}
	if err := ValidateDataChannel(envelope.KindNETCONF, 0); err == nil {
		t.Fatal("channel 0 is control")
	}
}
