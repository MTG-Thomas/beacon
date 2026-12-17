package relay

import (
	"io"
	"net"
	"sync"
	"time"
)

// maxBufferedBytes bounds unread inbound bytes per Relay Session. A
// Device that sends faster than the reader drains is cut off with
// ErrStreamOverflow instead of growing memory without bound; the bound
// matches the largest reassembled NETCONF message the manager accepts.
const maxBufferedBytes = 16 << 20

// Stream is the inbound half of one Relay Session: the reassembling
// byte queue for one bound Channel. Payload bytes arrive through
// Deliver (called by the Binder from the Connection read loop) in
// arbitrary envelope splits and are read back as a plain stream.
// A Stream is owned by exactly one relayConn; it is safe for
// concurrent Deliver and Read.
type Stream struct {
	mu            sync.Mutex
	cond          *sync.Cond
	buf           []byte
	readDeadline  time.Time
	writeDeadline time.Time
	localClosed   bool // owner closed: reads fail, buffer discarded
	peerEOF       bool // peer ended: buffer drains, then io.EOF
	overflowErr   error
}

func newStream() *Stream {
	s := &Stream{}
	s.cond = sync.NewCond(&s.mu)
	return s
}

// Deliver appends one inbound payload. It reports false once the
// stream is locally closed or overflowed, in which case the Binder
// drops the bytes (the Channel is already unbound or dying).
func (s *Stream) Deliver(payload []byte) bool {
	if len(payload) == 0 {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.localClosed || s.overflowErr != nil || s.peerEOF {
		return false
	}
	if len(s.buf)+len(payload) > maxBufferedBytes {
		s.overflowErr = ErrStreamOverflow
		s.buf = nil
		s.cond.Broadcast()
		return false
	}
	s.buf = append(s.buf, payload...)
	s.cond.Broadcast()
	return true
}

// peerClose marks end-of-file after the buffered bytes drain.
func (s *Stream) peerClose() {
	s.mu.Lock()
	s.peerEOF = true
	s.cond.Broadcast()
	s.mu.Unlock()
}

// discard closes the stream locally: buffered bytes are dropped and
// blocked reads wake with net.ErrClosed.
func (s *Stream) discard() {
	s.mu.Lock()
	s.localClosed = true
	s.buf = nil
	s.cond.Broadcast()
	s.mu.Unlock()
}

// read returns the next stream bytes, honoring the read deadline.
// Buffered data is returned even past the deadline (as on a TCP
// connection); the deadline only bounds the wait for more data.
func (s *Stream) read(p []byte) (int, error) {
	if len(p) == 0 {
		s.mu.Lock()
		closed := s.localClosed
		s.mu.Unlock()
		if closed {
			return 0, net.ErrClosed
		}
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for {
		if len(s.buf) > 0 {
			n := copy(p, s.buf)
			copy(s.buf, s.buf[n:])
			if len(s.buf) == n {
				s.buf = nil
			} else {
				s.buf = s.buf[:len(s.buf)-n]
			}
			return n, nil
		}
		if s.localClosed {
			return 0, net.ErrClosed
		}
		if s.overflowErr != nil {
			return 0, s.overflowErr
		}
		if s.peerEOF {
			return 0, io.EOF
		}
		wait := -1 * time.Second
		if !s.readDeadline.IsZero() {
			d := time.Until(s.readDeadline)
			if d <= 0 {
				return 0, timeoutError{}
			}
			wait = d
		}
		var timer *time.Timer
		if wait >= 0 {
			// Wake at the deadline even if no data arrives. The
			// timer is stopped when Wait returns for any reason;
			// a late fire only adds a harmless extra broadcast.
			timer = time.AfterFunc(wait, func() {
				s.mu.Lock()
				s.cond.Broadcast()
				s.mu.Unlock()
			})
		}
		s.cond.Wait()
		if timer != nil {
			timer.Stop()
		}
	}
}

func (s *Stream) setReadDeadline(t time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.localClosed {
		return net.ErrClosed
	}
	s.readDeadline = t
	s.cond.Broadcast()
	return nil
}

func (s *Stream) setWriteDeadline(t time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.localClosed {
		return net.ErrClosed
	}
	s.writeDeadline = t
	return nil
}

// writeState reports whether a write may proceed now.
func (s *Stream) writeState() (closed bool, timedOut bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.localClosed {
		return true, false
	}
	if !s.writeDeadline.IsZero() && !time.Now().Before(s.writeDeadline) {
		return false, true
	}
	return false, false
}

func (s *Stream) isLocalClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.localClosed
}
