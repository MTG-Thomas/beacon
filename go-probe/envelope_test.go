package main

import (
	"bytes"
	"io"
	"testing"
)

func TestObservedEnvelopeHeaders(t *testing.T) {
	// Header/length examples from the isolated native Probe capture. The bodies
	// are synthetic padding: no captured credentials or vendor data in fixtures.
	for _, tc := range []struct {
		header  []byte
		kind    byte
		channel uint32
		n       int
	}{
		{[]byte{0x22, 0, 0, 0, 0, 0x41}, KindControl, 0, 65},
		{[]byte{0x21, 0, 0, 1, 0, 0x9d}, KindNETCONF, 1, 157},
	} {
		wire := append(append([]byte{}, tc.header...), bytes.Repeat([]byte{'x'}, tc.n)...)
		e, err := ReadEnvelope(bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		if e.Kind != tc.kind || e.Channel != tc.channel || len(e.Payload) != tc.n {
			t.Fatal("decoded header differs")
		}
		b, err := e.MarshalBinary()
		if err != nil || !bytes.Equal(b, wire) {
			t.Fatal("round trip differs")
		}
	}
}

func TestEnvelopeBoundsAndTruncation(t *testing.T) {
	for _, e := range []Envelope{{Kind: 0x20}, {Kind: KindControl, Channel: 0x1000000}, {Kind: KindNETCONF, Payload: make([]byte, MaxPayload+1)}} {
		if _, err := e.MarshalBinary(); err == nil {
			t.Fatal("invalid envelope accepted")
		}
	}
	for _, b := range [][]byte{{0x21}, {0x21, 0, 0, 1, 0, 2, 'x'}, {0x20, 0, 0, 0, 0, 0}} {
		if _, err := ReadEnvelope(bytes.NewReader(b)); err == nil {
			t.Fatal("invalid wire accepted")
		}
	}
	stream := bytes.NewBuffer(nil)
	for _, ch := range []uint32{1, 0xffffff} {
		b, _ := (Envelope{Kind: KindNETCONF, Channel: ch, Payload: []byte("hello")}).MarshalBinary()
		stream.Write(b)
	}
	for _, ch := range []uint32{1, 0xffffff} {
		e, err := ReadEnvelope(stream)
		if err != nil || e.Channel != ch {
			t.Fatal("stream boundary lost")
		}
	}
	if _, err := ReadEnvelope(stream); err != io.EOF {
		t.Fatalf("expected EOF, got %v", err)
	}
}
