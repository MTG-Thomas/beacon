// Package netconf implements the observed NETCONF session framing.
//
// Beacon's hello advertised NETCONF base 1.0; the native probe offered
// 1.0 and 1.1 plus standard and vendor controller capabilities. The
// session uses base 1.0 end-of-message framing (RFC 6242 section 4.3):
// "]]>]]>" terminates each message. A message, or its delimiter, may be
// split across envelopes, and one envelope payload may carry several
// messages, so each channel feeds its payloads in order to its own
// Framer10. Base 1.1 chunked framing was not observed and is out of scope.
package netconf

import (
	"bytes"
	"encoding/xml"
	"errors"
)

// NETCONF base capability URIs.
const (
	Base10 = "urn:ietf:params:netconf:base:1.0"
	Base11 = "urn:ietf:params:netconf:base:1.1"
)

var delimiter = []byte("]]>]]>")

// DefaultMaxMessage bounds one reassembled message. Provisional: no
// observed reply approaches it, but controller data replies can be large.
const DefaultMaxMessage = 16 << 20

var (
	ErrMessageTooLarge = errors.New("netconf 1.0 message exceeds limit")
	ErrDelimiterInBody = errors.New("netconf 1.0 message contains end-of-message delimiter")
	ErrNoBase10        = errors.New("netconf hello advertises no base 1.0 capability")
	ErrNoCapabilities  = errors.New("netconf hello lists no capabilities")
)

// Framer10 reassembles base 1.0 messages from an ordered byte stream.
// It is not safe for concurrent use. After an oversize error the stream
// has no resynchronization point the framer can trust, so the error is
// sticky: the caller must close the channel.
type Framer10 struct {
	max     int
	buf     []byte
	scanned int // prefix of buf already known not to start a delimiter
	err     error
}

// NewFramer10 returns a framer bounded to max bytes per message, excluding
// the delimiter. max <= 0 selects DefaultMaxMessage.
func NewFramer10(max int) *Framer10 {
	if max <= 0 {
		max = DefaultMaxMessage
	}
	return &Framer10{max: max}
}

// Push appends stream bytes and returns every message completed by them,
// in order, without delimiters. Returned slices are owned by the caller.
// Messages completed before an error in the same call are still returned.
func (f *Framer10) Push(p []byte) ([][]byte, error) {
	if f.err != nil {
		return nil, f.err
	}
	f.buf = append(f.buf, p...)
	var out [][]byte
	for {
		i := bytes.Index(f.buf[f.scanned:], delimiter)
		if i < 0 {
			break
		}
		end := f.scanned + i
		if end > f.max {
			f.fail()
			return out, f.err
		}
		msg := make([]byte, end)
		copy(msg, f.buf[:end])
		out = append(out, msg)
		f.buf = f.buf[end+len(delimiter):]
		f.scanned = 0
	}
	// A delimiter may begin in the last len-1 bytes; rescan those next time.
	if n := len(f.buf) - (len(delimiter) - 1); n > f.scanned {
		f.scanned = n
	}
	// Even if the pending tail completes a delimiter, the message is
	// already longer than max once more than max+len-1 bytes are held.
	if f.scanned > f.max {
		f.fail()
		return out, f.err
	}
	if len(f.buf) == 0 {
		f.buf = nil // release consumed capacity
	}
	return out, nil
}

// Buffered reports bytes held for an incomplete message.
func (f *Framer10) Buffered() int { return len(f.buf) }

func (f *Framer10) fail() {
	f.err = ErrMessageTooLarge
	f.buf = nil
	f.scanned = 0
}

// EncodeNETCONF10 appends the base 1.0 delimiter to msg. It rejects
// messages over max (DefaultMaxMessage if max <= 0) and messages containing
// the delimiter, which RFC 6242 forbids and which would desynchronize the
// peer. Splitting the result into envelope payloads is the caller's job.
func EncodeNETCONF10(msg []byte, max int) ([]byte, error) {
	if max <= 0 {
		max = DefaultMaxMessage
	}
	if len(msg) > max {
		return nil, ErrMessageTooLarge
	}
	if bytes.Contains(msg, delimiter) {
		return nil, ErrDelimiterInBody
	}
	b := make([]byte, 0, len(msg)+len(delimiter))
	return append(append(b, msg...), delimiter...), nil
}

// Hello is a parsed NETCONF <hello>: the capability set plus the
// server-supplied session id (absent from a client hello).
type Hello struct {
	Capabilities []string
	SessionID    string
}

// Advertises reports whether uri is among the hello capabilities.
func (h Hello) Advertises(uri string) bool {
	for _, c := range h.Capabilities {
		if c == uri {
			return true
		}
	}
	return false
}

// ParseHello parses a <hello> document and requires at least one
// capability. Base 1.0 presence is checked by RequireBase10 so callers
// can distinguish "malformed" from "incompatible".
func ParseHello(doc []byte) (Hello, error) {
	var wire struct {
		XMLName      xml.Name `xml:"hello"`
		Capabilities struct {
			Capability []string `xml:"capability"`
		} `xml:"capabilities"`
		SessionID string `xml:"session-id"`
	}
	if err := xml.Unmarshal(doc, &wire); err != nil {
		return Hello{}, errors.New("invalid netconf hello")
	}
	if len(wire.Capabilities.Capability) == 0 {
		return Hello{}, ErrNoCapabilities
	}
	return Hello{Capabilities: wire.Capabilities.Capability, SessionID: wire.SessionID}, nil
}

// RequireBase10 rejects a hello that does not offer base 1.0, the only
// framing this package (and the observed session) implements.
func RequireBase10(h Hello) error {
	if !h.Advertises(Base10) {
		return ErrNoBase10
	}
	return nil
}
