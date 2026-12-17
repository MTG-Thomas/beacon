package callhome

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
)

// Wire envelope kinds. See contracts/envelope.
const (
	KindNETCONF byte = 0x21
	KindControl byte = 0x22
	// MaxPayload bounds one envelope body (16-bit length field).
	MaxPayload = 65535
)

// Envelope is one 6-byte-header callhome application frame: kind,
// 3-byte big-endian channel, 2-byte big-endian body length.
type Envelope struct {
	Kind    byte
	Channel uint32
	Payload []byte
}

// ReadEnvelope reads one envelope from r. Unknown kinds are rejected
// without echoing bytes.
func ReadEnvelope(r io.Reader) (Envelope, error) {
	var e Envelope
	var h [6]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return e, err
	}
	if h[0] != KindNETCONF && h[0] != KindControl {
		return e, errors.New("callhome: unknown envelope kind")
	}
	e.Kind = h[0]
	e.Channel = uint32(h[1])<<16 | uint32(h[2])<<8 | uint32(h[3])
	e.Payload = make([]byte, int(binary.BigEndian.Uint16(h[4:])))
	if _, err := io.ReadFull(r, e.Payload); err != nil {
		return Envelope{}, err
	}
	return e, nil
}

// MarshalBinary encodes one envelope. Bounds mirror the probe codec so
// either side rejects the same wire.
func (e Envelope) MarshalBinary() ([]byte, error) {
	if e.Kind != KindNETCONF && e.Kind != KindControl {
		return nil, errors.New("callhome: unknown envelope kind")
	}
	if e.Channel > 0xffffff || len(e.Payload) > MaxPayload {
		return nil, errors.New("callhome: envelope exceeds wire bounds")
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

// SplitEnvelopes splits a reassembled WebSocket message payload into its
// constituent envelopes in order. A trailing partial envelope is an error:
// callers that span messages must use EnvelopeStream instead.
func SplitEnvelopes(msg []byte) ([]Envelope, error) {
	var out []Envelope
	r := bytes.NewReader(msg)
	for r.Len() >= 6 {
		// Peek the declared length to detect truncation early.
		hdr := make([]byte, 6)
		if _, err := io.ReadFull(r, hdr); err != nil {
			return out, err
		}
		if hdr[0] != KindNETCONF && hdr[0] != KindControl {
			return out, errors.New("callhome: unknown envelope kind")
		}
		n := int(binary.BigEndian.Uint16(hdr[4:6]))
		if r.Len() < n {
			return out, errors.New("callhome: truncated envelope")
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(r, payload); err != nil {
			return out, err
		}
		out = append(out, Envelope{
			Kind:    hdr[0],
			Channel: uint32(hdr[1])<<16 | uint32(hdr[2])<<8 | uint32(hdr[3]),
			Payload: payload,
		})
	}
	if r.Len() != 0 {
		return out, errors.New("callhome: truncated envelope header")
	}
	return out, nil
}
