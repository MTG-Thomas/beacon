// Package envelope implements the observed callhome v2 application frame.
//
// Both directions use binary WebSocket messages with a six-byte header:
// kind (0x21 NETCONF | 0x22 control), a 24-bit big-endian channel and a
// 16-bit big-endian body length excluding the header. WebSocket fragments
// must be reassembled before this codec runs, and each channel is a byte
// stream rather than one RPC per envelope, so callers feed each channel's
// payloads in order to the matching reassembler (see contracts/netconf).
//
// Only small channel values were observed, so the full channel range has
// no qualified semantics beyond the 24-bit bound enforced here.
package envelope

import (
	"encoding/binary"
	"errors"
	"io"
)

const (
	KindNETCONF byte = 0x21
	KindControl byte = 0x22
	// MaxPayload is the largest body a 16-bit length can describe.
	MaxPayload = 65535
)

// Envelope is one decoded application frame.
type Envelope struct {
	Kind    byte
	Channel uint32
	Payload []byte
}

// Read decodes one frame. Short or truncated input, unknown kinds and
// overlong bodies are rejected; callers must treat the stream as corrupt.
func Read(r io.Reader) (Envelope, error) {
	var e Envelope
	var h [6]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return e, err
	}
	if h[0] != KindNETCONF && h[0] != KindControl {
		return e, errors.New("unknown callhome envelope kind")
	}
	e.Kind = h[0]
	e.Channel = uint32(h[1])<<16 | uint32(h[2])<<8 | uint32(h[3])
	e.Payload = make([]byte, int(binary.BigEndian.Uint16(h[4:])))
	if _, err := io.ReadFull(r, e.Payload); err != nil {
		return Envelope{}, err
	}
	return e, nil
}

// MarshalBinary encodes one frame. Unknown kinds, channels above 24 bits
// and bodies above MaxPayload are rejected.
func (e Envelope) MarshalBinary() ([]byte, error) {
	if e.Kind != KindNETCONF && e.Kind != KindControl {
		return nil, errors.New("unknown callhome envelope kind")
	}
	if e.Channel > 0xffffff || len(e.Payload) > MaxPayload {
		return nil, errors.New("callhome envelope exceeds wire bounds")
	}
	b := make([]byte, 6+len(e.Payload))
	b[0] = e.Kind
	b[1] = byte(e.Channel >> 16)
	b[2] = byte(e.Channel >> 8)
	b[3] = byte(e.Channel)
	binary.BigEndian.PutUint16(b[4:6], uint16(len(e.Payload)))
	copy(b[6:], e.Payload)
	return b, nil
}
