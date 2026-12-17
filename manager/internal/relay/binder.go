package relay

import "sync"

// Binder is the reference SessionBinder: one per Connection. It maps
// Channels to inbound Streams and request ids to pending reply slots.
// The zero value is not usable; construct with NewBinder. Binder is
// safe for concurrent use.
type Binder struct {
	mu       sync.Mutex
	sessions map[uint32]*Stream
	pending  map[string]chan Reply
	// allocated is the tombstone set of every Channel ever bound on
	// this Connection. Channels are allocated monotonically and never
	// reused, so a tombstone is retained for the life of the Binder:
	// late bytes for a closed, cancelled, or overflowed channel are
	// recognized as dead-relay bytes and dropped, never fed to NETCONF
	// framing and never rerouted to a later session.
	allocated map[uint32]struct{}
	closed    bool
}

var _ SessionBinder = (*Binder)(nil)

// NewBinder returns an open binder for one Connection.
func NewBinder() *Binder {
	return &Binder{
		sessions:  map[uint32]*Stream{},
		pending:   map[string]chan Reply{},
		allocated: map[uint32]struct{}{},
	}
}

// Bind claims channel for inbound data. Binding the same channel twice
// or after CloseAll is an error.
func (b *Binder) Bind(channel uint32) (*Stream, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil, ErrConnectionClosed
	}
	if _, ok := b.sessions[channel]; ok {
		return nil, ErrChannelInUse
	}
	s := newStream()
	b.sessions[channel] = s
	b.allocated[channel] = struct{}{}
	return s, nil
}

// EverAllocated reports whether channel was ever bound on this Binder
// (a live, closed, cancelled, overflowed, or peer-ended relay channel).
// The Connection's data routing uses it to drop dead-channel bytes
// instead of growing a NETCONF framer for them: overflowed relay bytes
// must never reach Framer10, whose sticky overflow would otherwise
// close the whole Connection.
func (b *Binder) EverAllocated(channel uint32) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	_, ok := b.allocated[channel]
	return ok
}

// Unbind releases channel and discards its stream: blocked reads wake
// with net.ErrClosed. Unbinding an unknown channel is a no-op.
func (b *Binder) Unbind(channel uint32) {
	b.mu.Lock()
	s, ok := b.sessions[channel]
	if ok {
		delete(b.sessions, channel)
	}
	b.mu.Unlock()
	if ok {
		s.discard()
	}
}

// DeliverData appends payload to the stream bound to channel. It
// reports false when nothing is bound there; the bytes are dropped,
// never rerouted to another session.
func (b *Binder) DeliverData(channel uint32, payload []byte) bool {
	b.mu.Lock()
	s, ok := b.sessions[channel]
	b.mu.Unlock()
	if !ok {
		return false
	}
	return s.Deliver(payload)
}

// CloseSession marks one bound stream at end-of-file (buffered bytes
// drain first). Unknown channels are a no-op.
func (b *Binder) CloseSession(channel uint32) {
	b.mu.Lock()
	s, ok := b.sessions[channel]
	b.mu.Unlock()
	if ok {
		s.peerClose()
	}
}

// CloseAll ends the binder: every bound stream reaches EOF after its
// buffered bytes, every pending reply completes with
// ErrConnectionClosed, and later Bind/RegisterReply calls fail. It is
// idempotent.
func (b *Binder) CloseAll() {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	b.closed = true
	sessions := b.sessions
	b.sessions = map[uint32]*Stream{}
	pending := b.pending
	b.pending = map[string]chan Reply{}
	b.mu.Unlock()
	for _, s := range sessions {
		s.peerClose()
	}
	for _, ch := range pending {
		select {
		case ch <- Reply{Err: &RPCError{Code: -32000, Message: ErrConnectionClosed.Error(), cause: ErrConnectionClosed}}:
		default:
		}
	}
}

// RegisterReply reserves a buffered reply slot for id. Registering the
// same id twice or after CloseAll is an error.
func (b *Binder) RegisterReply(id string) (<-chan Reply, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil, ErrConnectionClosed
	}
	if _, ok := b.pending[id]; ok {
		return nil, ErrDuplicateReply
	}
	ch := make(chan Reply, 1)
	b.pending[id] = ch
	return ch, nil
}

// DeliverReply completes the pending request id without blocking. It
// reports false for unknown, cancelled, or already-completed ids.
func (b *Binder) DeliverReply(id string, reply Reply) bool {
	b.mu.Lock()
	ch, ok := b.pending[id]
	if ok {
		delete(b.pending, id)
	}
	b.mu.Unlock()
	if !ok {
		return false
	}
	select {
	case ch <- reply:
		return true
	default:
		return false
	}
}

// CancelReply drops the pending slot for id, if any. A reply arriving
// afterwards reports false.
func (b *Binder) CancelReply(id string) {
	b.mu.Lock()
	delete(b.pending, id)
	b.mu.Unlock()
}

// ActiveSessions returns the number of currently bound sessions:
// Channels claimed by Bind and not yet released by Unbind or CloseAll.
// A peer-ended session (CloseSession) stays counted until the owner
// unbinds it on Close — it still occupies the binding. Diagnostic
// helper for metrics; routing uses DeliverData. Cheap: one map length
// under mu, no allocation.
func (b *Binder) ActiveSessions() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.sessions)
}

// Bound reports whether a session is bound to channel. It is a
// diagnostic helper (tests, metrics); routing uses DeliverData.
func (b *Binder) Bound(channel uint32) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	_, ok := b.sessions[channel]
	return ok
}
