package callhome

import (
	"bytes"
	"errors"
)

// NETCONF base 1.0 end-of-message framing (RFC 6242 section 4.3) over the
// callhome NETCONF channel. Envelope payloads are a byte stream: a message,
// or its "]]>]]>" delimiter, may be split across envelopes, and one payload
// may carry several messages. Each channel gets its own Framer with these
// semantics; base 1.1 chunked framing is not implemented. Completed
// messages are counted by the server and never parsed here.
var netconf10Delimiter = []byte("]]>]]>")

// DefaultMaxNETCONFMessage bounds one reassembled message.
const DefaultMaxNETCONFMessage = 16 << 20

var (
	ErrNETCONFMessageTooLarge = errors.New("callhome: netconf 1.0 message exceeds limit")
	ErrNETCONFDelimiterInBody = errors.New("callhome: netconf 1.0 message contains end-of-message delimiter")
)

// Framer10 reassembles base 1.0 messages. It is not safe for concurrent
// use; each channel owns one. After an oversize error the stream has no
// resynchronization point the framer can trust, so the error is sticky;
// the caller closes the channel.
type Framer10 struct {
	max     int
	buf     []byte
	scanned int
	err     error
}

// NewFramer10 returns a framer bounded to max bytes per message (excluding
// the delimiter). max <= 0 selects DefaultMaxNETCONFMessage.
func NewFramer10(max int) *Framer10 {
	if max <= 0 {
		max = DefaultMaxNETCONFMessage
	}
	return &Framer10{max: max}
}

// Push appends stream bytes and returns every message completed by them, in
// order, without delimiters. Returned slices are owned by the caller. Bytes
// are the raw message (leading/trailing whitespace preserved); an empty
// message between delimiters is returned as an empty, non-nil slice.
// Messages completed before an error in the same call are still returned.
func (f *Framer10) Push(p []byte) ([][]byte, error) {
	if f.err != nil {
		return nil, f.err
	}
	f.buf = append(f.buf, p...)
	var out [][]byte
	for {
		i := bytes.Index(f.buf[f.scanned:], netconf10Delimiter)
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
		f.buf = f.buf[end+len(netconf10Delimiter):]
		f.scanned = 0
	}
	if n := len(f.buf) - (len(netconf10Delimiter) - 1); n > f.scanned {
		f.scanned = n
	}
	if f.scanned > f.max {
		f.fail()
		return out, f.err
	}
	if len(f.buf) == 0 {
		f.buf = nil
	}
	return out, nil
}

// Buffered reports bytes held for an incomplete message.
func (f *Framer10) Buffered() int { return len(f.buf) }

func (f *Framer10) fail() {
	f.err = ErrNETCONFMessageTooLarge
	f.buf = nil
	f.scanned = 0
}
