package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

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

func TestFramer10DelimiterSplitAtEveryOffset(t *testing.T) {
	// Synthetic XML; no captured data.
	a := `<rpc-reply message-id="1"><ok/></rpc-reply>`
	b := `<notification><eventTime>x</eventTime></notification>`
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

func TestFramer10ByteAtATimeAndPartialLookalikes(t *testing.T) {
	// "]]>", "]]>]" and "]]>]]" inside the body must not end the message.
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

func TestFramer10OverlappingDelimiterPrefix(t *testing.T) {
	// "]]]>]]>" ends the body with "]" — the scan must not skip the real start.
	f := NewFramer10(64)
	got := pushAll(t, f, "<a/>]", "]]>]]>")
	if len(got) != 1 || got[0] != "<a/>]" {
		t.Fatalf("got %q", got)
	}
}

func TestFramer10ManyMessagesOnePushAndPending(t *testing.T) {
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

func TestFramer10ExactLimitAccepted(t *testing.T) {
	msg := strings.Repeat("x", 16)
	f := NewFramer10(16)
	// Message then delimiter one byte at a time: the partial tail must be
	// held without tripping the bound.
	got := pushAll(t, f, msg, "]", "]", ">", "]", "]", ">")
	if len(got) != 1 || got[0] != msg {
		t.Fatalf("got %q", got)
	}
}

func TestFramer10OversizeWithoutDelimiter(t *testing.T) {
	f := NewFramer10(16)
	// max+5 bytes could still be max bytes plus a partial delimiter.
	if _, err := f.Push([]byte(strings.Repeat("x", 16) + "]]>]]")); err != nil {
		t.Fatalf("premature: %v", err)
	}
	if _, err := f.Push([]byte("x")); !errors.Is(err, ErrNETCONFMessageTooLarge) {
		t.Fatalf("err = %v", err)
	}
	if f.Buffered() != 0 {
		t.Fatal("buffer retained after oversize")
	}
	// Sticky: no resynchronization on later input.
	if msgs, err := f.Push([]byte("<ok/>]]>]]>")); err == nil || msgs != nil {
		t.Fatalf("not sticky: %q %v", msgs, err)
	}
}

func TestFramer10OversizeWithDelimiterInSamePush(t *testing.T) {
	f := NewFramer10(8)
	msgs, err := f.Push([]byte("<ok/>]]>]]>" + strings.Repeat("y", 9) + "]]>]]>"))
	if !errors.Is(err, ErrNETCONFMessageTooLarge) {
		t.Fatalf("err = %v", err)
	}
	if len(msgs) != 1 || string(msgs[0]) != "<ok/>" {
		t.Fatalf("earlier message lost: %q", msgs)
	}
}

func TestFramer10MemoryBounded(t *testing.T) {
	f := NewFramer10(1024)
	chunk := bytes.Repeat([]byte("z"), 100)
	for i := 0; i < 100; i++ {
		if _, err := f.Push(chunk); err != nil {
			if f.Buffered() != 0 {
				t.Fatal("buffer retained")
			}
			return
		}
		if f.Buffered() > 1024+5 {
			t.Fatalf("buffered %d", f.Buffered())
		}
	}
	t.Fatal("oversize never detected")
}

func TestFramer10ReturnedMessagesAreOwned(t *testing.T) {
	f := NewFramer10(64)
	in := []byte("<a/>]]>]]>")
	msgs, _ := f.Push(in)
	in[1] = 'X'
	f.Push([]byte("<bbbbbb/>]]>]]>"))
	if string(msgs[0]) != "<a/>" {
		t.Fatalf("aliased: %q", msgs[0])
	}
}

func TestFramer10AcrossEnvelopes(t *testing.T) {
	// Encode, carry in NETCONF envelopes with the delimiter split, decode.
	msg := []byte(`<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"/>`)
	wire, err := EncodeNETCONF10(msg, 0)
	if err != nil {
		t.Fatal(err)
	}
	cut := len(wire) - 3
	var stream bytes.Buffer
	for _, p := range [][]byte{wire[:cut], wire[cut:]} {
		b, err := Envelope{Kind: KindNETCONF, Channel: 1, Payload: p}.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		stream.Write(b)
	}
	f := NewFramer10(0)
	var got [][]byte
	for stream.Len() > 0 {
		e, err := ReadEnvelope(&stream)
		if err != nil {
			t.Fatal(err)
		}
		m, err := f.Push(e.Payload)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, m...)
	}
	if len(got) != 1 || !bytes.Equal(got[0], msg) {
		t.Fatalf("got %q", got)
	}
}

func TestEncodeNETCONF10(t *testing.T) {
	if _, err := EncodeNETCONF10([]byte("a]]>]]>b"), 0); !errors.Is(err, ErrNETCONFDelimiterInBody) {
		t.Fatalf("delimiter: %v", err)
	}
	if _, err := EncodeNETCONF10(make([]byte, 9), 8); !errors.Is(err, ErrNETCONFMessageTooLarge) {
		t.Fatalf("size: %v", err)
	}
	if b, err := EncodeNETCONF10([]byte("<x/>"), 8); err != nil || string(b) != "<x/>]]>]]>" {
		t.Fatalf("%q %v", b, err)
	}
}
