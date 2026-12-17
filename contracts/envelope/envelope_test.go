package envelope

import (
	"bytes"
	"io"
	"testing"
)

// Observed header bytes from the isolated native Probe capture. Bodies are
// synthetic padding: no captured credentials or vendor data in fixtures.
func TestObservedHeaders(t *testing.T) {
	for _, tc := range []struct {
		name    string
		header  []byte
		kind    byte
		channel uint32
		n       int
	}{
		{"control channel 0", []byte{0x22, 0, 0, 0, 0, 0x41}, KindControl, 0, 65},
		{"netconf channel 1", []byte{0x21, 0, 0, 1, 0, 0x9d}, KindNETCONF, 1, 157},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire := append(append([]byte{}, tc.header...), bytes.Repeat([]byte{'x'}, tc.n)...)
			e, err := Read(bytes.NewReader(wire))
			if err != nil {
				t.Fatal(err)
			}
			if e.Kind != tc.kind || e.Channel != tc.channel || len(e.Payload) != tc.n {
				t.Fatalf("decoded %+v, want kind %#02x channel %d len %d", e, tc.kind, tc.channel, tc.n)
			}
			back, err := e.MarshalBinary()
			if err != nil || !bytes.Equal(back, wire) {
				t.Fatal("round trip differs")
			}
		})
	}
}

func TestHeaderBoundaries(t *testing.T) {
	// Largest encodable channel and payload round-trip exactly.
	e := Envelope{Kind: KindNETCONF, Channel: 0xffffff, Payload: []byte("hello")}
	wire, err := e.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if len(wire) != 6+5 {
		t.Fatalf("wire len %d", len(wire))
	}
	back, err := Read(bytes.NewReader(wire))
	if err != nil || back.Channel != 0xffffff {
		t.Fatalf("boundary round trip: %+v %v", back, err)
	}

	// Back-to-back frames on one stream keep channel boundaries.
	stream := bytes.NewBuffer(nil)
	for _, ch := range []uint32{1, 0xffffff, 0} {
		b, err := (Envelope{Kind: KindControl, Channel: ch, Payload: []byte("{}")}).MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		stream.Write(b)
	}
	for _, ch := range []uint32{1, 0xffffff, 0} {
		got, err := Read(stream)
		if err != nil || got.Channel != ch || got.Kind != KindControl {
			t.Fatalf("stream frame: %+v %v", got, err)
		}
	}
	if _, err := Read(stream); err != io.EOF {
		t.Fatalf("expected EOF, got %v", err)
	}
}

func TestNegativeEnvelope(t *testing.T) {
	// Unknown kinds are rejected on encode and on decode.
	for _, kind := range []byte{0x00, 0x20, 0x23, 0xff} {
		if _, err := (Envelope{Kind: kind}).MarshalBinary(); err == nil {
			t.Fatalf("kind %#02x accepted on encode", kind)
		}
		if _, err := Read(bytes.NewReader([]byte{kind, 0, 0, 0, 0, 0})); err == nil {
			t.Fatalf("kind %#02x accepted on decode", kind)
		}
	}
	// Oversize channel and oversize payload are rejected on encode.
	if _, err := (Envelope{Kind: KindControl, Channel: 0x1000000}).MarshalBinary(); err == nil {
		t.Fatal("24-bit channel overflow accepted")
	}
	if _, err := (Envelope{Kind: KindNETCONF, Payload: make([]byte, MaxPayload+1)}).MarshalBinary(); err == nil {
		t.Fatal("oversize payload accepted")
	}
	// Truncated headers and truncated bodies are rejected on decode.
	for _, wire := range [][]byte{
		{0x21},
		{0x21, 0, 0, 1},
		{0x21, 0, 0, 1, 0, 2, 'x'},       // declares 2, carries 1
		{0x22, 0, 0, 0, 0, 1},            // declares 1, carries 0
		{0x20, 0, 0, 0, 0, 0},            // unknown kind, full header
		{0x22, 0, 0, 0, 0x41, 0x41, 'x'}, // declares 0x4141, carries 1
	} {
		if _, err := Read(bytes.NewReader(wire)); err == nil {
			t.Fatalf("truncated wire %x accepted", wire)
		}
	}
}
