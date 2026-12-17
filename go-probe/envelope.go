package main

import (
	"encoding/binary"
	"errors"
	"io"
)

// Captured callhome/v2 application frames have a six-byte header: kind,
// three-byte channel, two-byte big-endian length. This codec is provisional:
// channel lifecycle/control semantics still require protocol qualification.
// Feed reassembled WebSocket binary message payloads, not individual fragments.
const (
	KindNETCONF byte = 0x21
	KindControl byte = 0x22
	MaxPayload       = 65535
)

type Envelope struct {
	Kind    byte
	Channel uint32
	Payload []byte
}

func ReadEnvelope(r io.Reader) (Envelope, error) {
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
