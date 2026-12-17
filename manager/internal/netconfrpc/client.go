package netconfrpc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"
)

// DirectSession is a NETCONF 1.0 session over a caller-provided framed
// byte stream to a device the caller explicitly dialed (for example the
// SSH "netconf" subsystem channel opened by `beacon netconf-set`). It is
// the write-capable counterpart to the callhome Poller: Poll stays
// read-only over established callhome channels, while a DirectSession
// performs hello, <get>, and guarded <edit-config> on the byte stream it
// is handed. It never dials by itself and never sees credentials.
//
// Wire behavior: hello exchange with base 1.0 required (the manager
// advertises base 1.0 only; a base-1.1-only peer is rejected), then
// sequential RPCs matched by message-id. Every read and write carries a
// bounded deadline (Timeout, default DefaultDirectTimeout).
type DirectSession struct {
	conn    Transport
	framer  *Framer10
	timeout time.Duration

	next   uint64
	hello  *Hello
	queued [][]byte
}

// Transport is the framed byte stream a DirectSession sends NETCONF 1.0
// messages over. net.Conn satisfies it; the SSH subsystem adapter in the
// beacon command wraps an ssh.Channel plus the underlying TCP connection
// (for deadlines) to satisfy it.
type Transport interface {
	io.Reader
	io.Writer
	io.Closer
	SetDeadline(time.Time) error
}

// DefaultDirectTimeout bounds a whole direct-session operation when the
// caller does not set one.
const DefaultDirectTimeout = 30 * time.Second

// NewDirectSession binds a DirectSession to an established transport.
// timeout <= 0 selects DefaultDirectTimeout.
func NewDirectSession(conn Transport, timeout time.Duration) *DirectSession {
	if timeout <= 0 {
		timeout = DefaultDirectTimeout
	}
	return &DirectSession{conn: conn, framer: NewFramer10(0), timeout: timeout}
}

// Hello returns the validated peer hello, or nil before Handshake.
func (s *DirectSession) Hello() *Hello { return s.hello }

// Handshake sends the manager (client) hello advertising base 1.0 only
// and validates the peer hello: it must parse and advertise base 1.0.
// Controller-capability gating (RequireController) deliberately does not
// apply to direct sessions: that synthetic advertisement gates callhome
// discovery only, and real standard-model devices do not send it.
func (s *DirectSession) Handshake(ctx context.Context) (*Hello, error) {
	if s.hello != nil {
		return s.hello, nil
	}
	doc, err := BuildHello([]string{Base10}, "")
	if err != nil {
		return nil, err
	}
	if err := s.writeMsg(ctx, doc); err != nil {
		return nil, fmt.Errorf("netconfrpc: hello write failed: %w", err)
	}
	// The peer hello may already be queued behind messages that arrived
	// with the transport becoming readable; scan a bounded number.
	for i := 0; i < 16; i++ {
		msg, err := s.readMsg(ctx)
		if err != nil {
			return nil, fmt.Errorf("netconfrpc: peer hello read failed: %w", err)
		}
		h, err := ParseHello(msg)
		if err == nil {
			if err := RequireBase10(h); err != nil {
				return nil, err
			}
			s.hello = &h
			return s.hello, nil
		}
		// Not a hello: keep scanning (bounded) for the peer hello.
	}
	return nil, errors.New("netconfrpc: peer hello not received")
}

func (s *DirectSession) nextID() string {
	s.next++
	return fmt.Sprintf("%d", s.next)
}

func (s *DirectSession) writeMsg(ctx context.Context, msg []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	wire, err := EncodeNETCONF10(msg, 0)
	if err != nil {
		return err
	}
	_ = s.conn.SetDeadline(time.Now().Add(s.timeout))
	for len(wire) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := s.conn.Write(wire)
		if err != nil {
			return err
		}
		wire = wire[n:]
	}
	return nil
}

func (s *DirectSession) readMsg(ctx context.Context) ([]byte, error) {
	if len(s.queued) > 0 {
		m := s.queued[0]
		s.queued = s.queued[1:]
		return m, nil
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		_ = s.conn.SetDeadline(time.Now().Add(s.timeout))
		buf := make([]byte, 8192)
		n, err := s.conn.Read(buf)
		if err != nil {
			return nil, err
		}
		msgs, err := s.framer.Push(buf[:n])
		if err != nil {
			return nil, err
		}
		if len(msgs) == 0 {
			continue
		}
		if len(msgs) > 1 {
			s.queued = append(s.queued, msgs[1:]...)
		}
		return msgs[0], nil
	}
}

// rpc sends doc and reads until the reply with message-id wantID arrives.
// Late hellos and notifications are skipped; a bounded number of
// mismatched replies is tolerated before failing. It returns the parsed
// reply and the raw reply document.
func (s *DirectSession) rpc(ctx context.Context, doc []byte, wantID string) (Reply, []byte, error) {
	if err := s.writeMsg(ctx, doc); err != nil {
		return Reply{}, nil, err
	}
	for i := 0; i < 32; i++ {
		msg, err := s.readMsg(ctx)
		if err != nil {
			return Reply{}, nil, err
		}
		if _, herr := ParseHello(msg); herr == nil {
			continue // late/duplicate hello after handshake
		}
		rep, perr := ParseReply(msg)
		if perr != nil {
			continue // notification or other non-reply message
		}
		if rep.MessageID != wantID {
			continue
		}
		return rep, msg, nil
	}
	return Reply{}, nil, fmt.Errorf("netconfrpc: no reply for message-id %q", wantID)
}

// GetTarget reads the current leaf value at target via a subtree-filter
// <get>. present is false when the leaf (or a key predicate) is absent.
func (s *DirectSession) GetTarget(ctx context.Context, target string) (string, bool, error) {
	id := s.nextID()
	doc, err := BuildTargetGet(id, target)
	if err != nil {
		return "", false, err
	}
	rep, raw, err := s.rpc(ctx, doc, id)
	if err != nil {
		return "", false, err
	}
	if rerr := rep.Err(); rerr != nil {
		return "", false, rerr
	}
	return ExtractTargetValue(raw, target)
}

// EditTarget applies one <edit-config> operation at target and returns
// the first rpc-error when the device rejects it. A reply that is
// neither ok nor rpc-error is an error: edit-config success must be
// explicit.
func (s *DirectSession) EditTarget(ctx context.Context, operation, target, value string) error {
	id := s.nextID()
	doc, err := BuildEditConfig(id, operation, target, value)
	if err != nil {
		return err
	}
	rep, _, err := s.rpc(ctx, doc, id)
	if err != nil {
		return err
	}
	if rerr := rep.Err(); rerr != nil {
		return rerr
	}
	if !rep.OK {
		return errors.New("netconfrpc: edit-config reply is neither ok nor rpc-error")
	}
	return nil
}

// CloseSession best-effort sends <close-session/> and awaits its reply
// with a fresh bounded context derived from ctx. Errors are returned for
// honesty but callers typically ignore them on teardown paths.
func (s *DirectSession) CloseSession(ctx context.Context) error {
	id := s.nextID()
	doc := []byte(fmt.Sprintf(`<rpc message-id="%s" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><close-session/></rpc>`, id))
	rep, _, err := s.rpc(ctx, doc, id)
	if err != nil {
		return err
	}
	if rerr := rep.Err(); rerr != nil {
		return rerr
	}
	return nil
}

// SetRequest is one guarded leaf write: read old, edit, read back, and
// roll back when the readback does not match the requested value.
type SetRequest struct {
	Target string
	Value  string
	// Operation is the edit operation for the main write ("" = merge).
	Operation string
	// RollbackValue, when non-nil, replaces the captured old value as
	// the auto-rollback target: a non-empty value is merged back, an
	// explicitly empty value deletes the leaf. When nil the captured
	// old value is used (merge) or, if the leaf was absent, deleted.
	RollbackValue *string
}

// SetResult reports what a SetLeaf attempt observed. OK is true only
// when the edit was accepted and the readback matched the requested
// value. RolledBack reports an automatic rollback edit after a failed
// verification; Rollback is the value it restored ("" when it deleted).
type SetResult struct {
	Target          string
	Module          string
	Old             string
	OldPresent      bool
	New             string
	Readback        string
	ReadbackPresent bool
	OK              bool
	RolledBack      bool
	Rollback        string
}

// SetLeaf performs the guarded write sequence over the session:
//
//  1. read the old leaf value (GetTarget),
//  2. apply the edit (default merge),
//  3. read back and require an exact match with the requested value.
//
// A rejected edit (rpc-error) changes nothing on the device (edit-config
// is atomic), so no rollback is attempted and the rpc-error is returned.
// A readback mismatch triggers an automatic rollback edit (captured old,
// or RollbackValue when supplied) followed by a rollback readback; the
// result reports RolledBack and the returned error describes the
// mismatch. Manual rollback is simply a second SetLeaf whose Value is
// the original old value.
func (s *DirectSession) SetLeaf(ctx context.Context, req SetRequest) (SetResult, error) {
	res := SetResult{Target: req.Target, New: req.Value}
	parsed, err := ParseEditTarget(req.Target)
	if err != nil {
		return res, err
	}
	res.Module = parsed.Module
	op := req.Operation
	if op == "" {
		op = EditMerge
	}
	if err := ValidateEditOperation(op); err != nil {
		return res, err
	}
	if s.hello == nil {
		if _, err := s.Handshake(ctx); err != nil {
			return res, err
		}
	}
	old, oldPresent, err := s.GetTarget(ctx, req.Target)
	if err != nil {
		return res, fmt.Errorf("netconfrpc: read old value failed: %w", err)
	}
	res.Old, res.OldPresent = old, oldPresent

	if err := s.EditTarget(ctx, op, req.Target, req.Value); err != nil {
		return res, err
	}
	got, present, err := s.GetTarget(ctx, req.Target)
	if err != nil {
		return res, fmt.Errorf("netconfrpc: readback failed: %w", err)
	}
	res.Readback, res.ReadbackPresent = got, present
	verified := got == req.Value && (op != EditDelete && op != EditRemove || !present || got == "")
	if verified {
		res.OK = true
		return res, nil
	}

	// Readback mismatch: roll back.
	rbValue, rbDelete := res.Old, !res.OldPresent
	if req.RollbackValue != nil {
		rbValue = *req.RollbackValue
		rbDelete = rbValue == ""
	}
	rbOp := EditMerge
	if rbDelete {
		rbOp = EditDelete
	}
	if rbErr := s.EditTarget(ctx, rbOp, req.Target, rbValue); rbErr != nil {
		return res, fmt.Errorf("netconfrpc: readback %q != requested %q and rollback failed: %w", got, req.Value, rbErr)
	}
	res.RolledBack = true
	res.Rollback = rbValue
	if _, _, rbErr := s.GetTarget(ctx, req.Target); rbErr != nil {
		return res, fmt.Errorf("netconfrpc: readback %q != requested %q; rollback applied but its readback failed: %w", got, req.Value, rbErr)
	}
	return res, fmt.Errorf("netconfrpc: readback %q != requested %q (rolled back to %q)", got, req.Value, rbValue)
}
