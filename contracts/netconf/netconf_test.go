package netconf

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// Synthetic hellos. Capability URIs under urn:example:beacon stand in for
// the shipped controller models whose exact bytes were never qualified
// beyond "standard capabilities and vendor controller models".
const beaconHello = `<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">` +
	`<capabilities>` +
	`<capability>urn:ietf:params:netconf:base:1.0</capability>` +
	`<capability>urn:ietf:params:netconf:capability:startup:1.0</capability>` +
	`</capabilities>` +
	`<session-id>7</session-id></hello>`

const probeHello = `<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">` +
	`<capabilities>` +
	`<capability>urn:ietf:params:netconf:base:1.1</capability>` +
	`<capability>urn:ietf:params:netconf:base:1.0</capability>` +
	`<capability>urn:example:beacon:controller-oa-system</capability>` +
	`<capability>urn:example:beacon:controller-oa-device-action</capability>` +
	`<capability>urn:example:beacon:controller-oa-topology</capability>` +
	`</capabilities></hello>`

func TestHelloPair(t *testing.T) {
	beacon, err := ParseHello([]byte(beaconHello))
	if err != nil {
		t.Fatal(err)
	}
	if err := RequireBase10(beacon); err != nil {
		t.Fatal(err)
	}
	if beacon.Advertises(Base11) {
		t.Fatal("beacon hello must advertise base 1.0 only")
	}
	if beacon.SessionID != "7" {
		t.Fatalf("session-id lost: %q", beacon.SessionID)
	}

	probe, err := ParseHello([]byte(probeHello))
	if err != nil {
		t.Fatal(err)
	}
	if err := RequireBase10(probe); err != nil {
		t.Fatal(err)
	}
	if !probe.Advertises(Base11) {
		t.Fatal("probe hello must offer base 1.1 as well")
	}
	if probe.SessionID != "" {
		t.Fatalf("client hello carries no session-id, got %q", probe.SessionID)
	}
	for _, uri := range []string{
		"urn:example:beacon:controller-oa-system",
		"urn:example:beacon:controller-oa-device-action",
		"urn:example:beacon:controller-oa-topology",
	} {
		if !probe.Advertises(uri) {
			t.Fatalf("controller capability missing: %s", uri)
		}
	}
}

func TestHelloNegative(t *testing.T) {
	for _, tc := range []struct {
		name string
		doc  string
	}{
		{"not xml", "hello"},
		{"no capabilities", `<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><session-id>1</session-id></hello>`},
		{"empty capabilities", `<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities></capabilities></hello>`},
	} {
		if _, err := ParseHello([]byte(tc.doc)); err == nil {
			t.Fatalf("%s accepted", tc.name)
		}
	}
	// Well-formed but base-1.1-only: parses, then the session must refuse
	// to proceed on framing grounds.
	only11, err := ParseHello([]byte(
		`<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities>` +
			`<capability>urn:ietf:params:netconf:base:1.1</capability>` +
			`</capabilities><session-id>3</session-id></hello>`))
	if err != nil {
		t.Fatal(err)
	}
	if err := RequireBase10(only11); !errors.Is(err, ErrNoBase10) {
		t.Fatalf("base 1.1-only hello: err = %v", err)
	}
}

func pushAll(t *testing.T, f *Framer10, parts ...string) []string {
	t.Helper()
	var got []string
	for _, p := range parts {
		msgs, err := f.Push([]byte(p))
		if err != nil {
			t.Fatalf("push %q: %v", p, err)
		}
		for _, m := range msgs {
			got = append(got, string(m))
		}
	}
	return got
}

// The delimiter split lands at every offset, including inside envelope
// payload boundaries: the channel is a byte stream.
func TestDelimiterSplitAtEveryOffset(t *testing.T) {
	a := `<rpc-reply message-id="1"><ok/></rpc-reply>`
	b := `<notification><eventTime>synthetic</eventTime></notification>`
	stream := a + "]]>]]>" + b + "]]>]]>"
	for cut1 := 0; cut1 <= len(stream); cut1++ {
		for cut2 := cut1; cut2 <= len(stream); cut2++ {
			f := NewFramer10(1024)
			got := pushAll(t, f, stream[:cut1], stream[cut1:cut2], stream[cut2:])
			if len(got) != 2 || got[0] != a || got[1] != b {
				t.Fatalf("cuts %d,%d: got %q", cut1, cut2, got)
			}
			if f.Buffered() != 0 {
				t.Fatalf("cuts %d,%d: %d bytes left", cut1, cut2, f.Buffered())
			}
		}
	}
}

// One payload may carry several messages, and a trailing partial message
// waits for the next envelope without losing bytes.
func TestManyMessagesOnePushAndPending(t *testing.T) {
	f := NewFramer10(64)
	got := pushAll(t, f, "<a/>]]>]]>]]>]]>\n<b/>\n]]>]]><c")
	want := []string{"<a/>", "", "\n<b/>\n"}
	if len(got) != len(want) || strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got %q", got)
	}
	if f.Buffered() != 2 {
		t.Fatalf("pending %d", f.Buffered())
	}
	if got := pushAll(t, f, "/>]]>]]>"); len(got) != 1 || got[0] != "<c/>" {
		t.Fatalf("got %q", got)
	}
}

// Partial delimiter lookalikes inside the body must not end the message,
// even fed one byte at a time.
func TestPartialLookalikesByteAtATime(t *testing.T) {
	body := `<data>]]> ]]>] ]]>]]</data>`
	stream := body + "]]>]]>"
	f := NewFramer10(1024)
	var parts []string
	for i := range stream {
		parts = append(parts, stream[i:i+1])
	}
	got := pushAll(t, f, parts...)
	if len(got) != 1 || got[0] != body {
		t.Fatalf("got %q", got)
	}
}

// Full hello round trip through envelope-sized chunks: encode, split the
// delimiter across two payloads, reassemble, parse.
func TestHelloAcrossSplitPayloads(t *testing.T) {
	wire, err := EncodeNETCONF10([]byte(beaconHello), 0)
	if err != nil {
		t.Fatal(err)
	}
	// Split inside the trailing delimiter.
	cut := len(wire) - 3
	f := NewFramer10(0)
	var got [][]byte
	for _, p := range [][]byte{wire[:cut], wire[cut:]} {
		msgs, err := f.Push(p)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, msgs...)
	}
	if len(got) != 1 || !bytes.Equal(got[0], []byte(beaconHello)) {
		t.Fatalf("got %q", got)
	}
	h, err := ParseHello(got[0])
	if err != nil || h.SessionID != "7" {
		t.Fatalf("hello: %+v %v", h, err)
	}
}

func TestNegativeFraming(t *testing.T) {
	// Oversize without a delimiter trips once the bound is exceeded, the
	// error is sticky, and the buffer is released.
	f := NewFramer10(16)
	if _, err := f.Push([]byte(strings.Repeat("x", 16) + "]]>]]")); err != nil {
		t.Fatalf("premature: %v", err)
	}
	if _, err := f.Push([]byte("x")); !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("err = %v", err)
	}
	if f.Buffered() != 0 {
		t.Fatal("buffer retained after oversize")
	}
	if msgs, err := f.Push([]byte("<ok/>]]>]]>")); err == nil || msgs != nil {
		t.Fatalf("not sticky: %q %v", msgs, err)
	}

	// A message containing the delimiter can never be encoded.
	if _, err := EncodeNETCONF10([]byte("a]]>]]>b"), 0); !errors.Is(err, ErrDelimiterInBody) {
		t.Fatalf("delimiter in body: %v", err)
	}
	if _, err := EncodeNETCONF10(make([]byte, 9), 8); !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("oversize encode: %v", err)
	}
}
