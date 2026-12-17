package relay_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/relay"
)

// fakeSender is the ChannelSender port fake: it records every envelope
// and optionally answers control requests synchronously through the
// binder, exactly as a Probe reply would arrive on channel 0.
type fakeSender struct {
	mu      sync.Mutex
	envs    []relay.Envelope
	respond func(env relay.Envelope)
	sendErr error
}

func (f *fakeSender) SendEnvelope(env relay.Envelope) error {
	cp := relay.Envelope{Kind: env.Kind, Channel: env.Channel, Payload: append([]byte(nil), env.Payload...)}
	f.mu.Lock()
	f.envs = append(f.envs, cp)
	respond := f.respond
	sendErr := f.sendErr
	f.mu.Unlock()
	if sendErr != nil {
		return sendErr
	}
	if respond != nil {
		respond(cp)
	}
	return nil
}

func (f *fakeSender) setRespond(fn func(env relay.Envelope)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.respond = fn
}

func (f *fakeSender) snapshot() []relay.Envelope {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]relay.Envelope(nil), f.envs...)
}

func (f *fakeSender) dataOn(channel uint32) []byte {
	var out []byte
	for _, e := range f.snapshot() {
		if e.Kind == relay.KindData && e.Channel == channel {
			out = append(out, e.Payload...)
		}
	}
	return out
}

type controlReq struct {
	Version string `json:"jsonrpc"`
	ID      string `json:"id"`
	Method  string `json:"method"`
	Params  struct {
		Protocol  string `json:"protocol"`
		Port      int    `json:"port"`
		IP        string `json:"ip"`
		SessionID string `json:"session-id"`
	} `json:"params"`
}

func (f *fakeSender) control() []controlReq {
	var out []controlReq
	for _, e := range f.snapshot() {
		if e.Kind != relay.KindControl {
			continue
		}
		var r controlReq
		if err := json.Unmarshal(e.Payload, &r); err != nil {
			panic(err)
		}
		out = append(out, r)
	}
	return out
}

func parseControl(env relay.Envelope) (controlReq, bool) {
	if env.Kind != relay.KindControl {
		return controlReq{}, false
	}
	var r controlReq
	if err := json.Unmarshal(env.Payload, &r); err != nil {
		return controlReq{}, false
	}
	return r, true
}

func okResponder(b *relay.Binder) func(relay.Envelope) {
	return func(env relay.Envelope) {
		if req, ok := parseControl(env); ok {
			b.DeliverReply(req.ID, relay.Reply{Result: []byte(`{}`)})
		}
	}
}

func errResponder(b *relay.Binder, code int, msg string) func(relay.Envelope) {
	return func(env relay.Envelope) {
		if req, ok := parseControl(env); ok {
			b.DeliverReply(req.ID, relay.Reply{Err: &relay.RPCError{Code: code, Message: msg}})
		}
	}
}

func newTestDialer(t *testing.T) (*relay.RelayDialer, *relay.Binder, *fakeSender) {
	t.Helper()
	binder := relay.NewBinder()
	sender := &fakeSender{respond: okResponder(binder)}
	d, err := relay.NewRelayDialer(sender, binder, relay.WithDialTimeout(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	return d, binder, sender
}

func TestDialSuccessSendsFrozenSessionRequest(t *testing.T) {
	d, binder, sender := newTestDialer(t)
	conn, err := d.Dial("tcp", "192.0.2.10:830")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	ctrls := sender.control()
	if len(ctrls) != 1 {
		t.Fatalf("control envelopes = %d, want 1", len(ctrls))
	}
	req := ctrls[0]
	if req.Version != "2.0" {
		t.Fatalf("jsonrpc = %q, want 2.0", req.Version)
	}
	if req.ID == "" {
		t.Fatal("string id is empty")
	}
	if req.Method != "session-request" {
		t.Fatalf("method = %q, want session-request", req.Method)
	}
	if req.Params.Protocol != "TCP" || req.Params.IP != "192.0.2.10" || req.Params.Port != 830 {
		t.Fatalf("params = %+v", req.Params)
	}
	if req.Params.SessionID != "1" {
		t.Fatalf("session-id = %q, want %q (channel 1)", req.Params.SessionID, "1")
	}
	// Wire kind/channel of the single control envelope.
	env := sender.snapshot()[0]
	if env.Kind != 0x22 || env.Channel != 0 {
		t.Fatalf("control envelope kind/ch = %#x/%d, want 0x22/0", env.Kind, env.Channel)
	}
	if !binder.Bound(1) {
		t.Fatal("channel 1 not bound after successful dial")
	}
	if got := conn.RemoteAddr().String(); got != "192.0.2.10:830" {
		t.Fatalf("RemoteAddr = %q", got)
	}

	// Data path: write splits at 65535, read reassembles.
	big := make([]byte, 70000)
	for i := range big {
		big[i] = byte(i % 251)
	}
	if n, err := conn.Write(big); err != nil || n != len(big) {
		t.Fatalf("write = %d, %v", n, err)
	}
	dataEnvs := 0
	for _, e := range sender.snapshot() {
		if e.Kind == relay.KindData {
			dataEnvs++
			if e.Channel != 1 {
				t.Fatalf("data channel = %d, want 1", e.Channel)
			}
			if len(e.Payload) > relay.MaxPayload {
				t.Fatalf("payload %d exceeds MaxPayload", len(e.Payload))
			}
		}
	}
	if dataEnvs != 2 {
		t.Fatalf("data envelopes = %d, want 2 (65535 + 4465)", dataEnvs)
	}
	if !bytes.Equal(sender.dataOn(1), big) {
		t.Fatal("recorded data differs from written bytes")
	}

	// Inbound bytes arrive as a stream.
	if !binder.DeliverData(1, []byte("hello ")) || !binder.DeliverData(1, []byte("relay")) {
		t.Fatal("DeliverData to bound channel returned false")
	}
	buf := make([]byte, 11)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "hello relay" {
		t.Fatalf("read %q, want %q", buf, "hello relay")
	}
}

func TestDialErrorPropagationAndChannelMonotonic(t *testing.T) {
	d, binder, sender := newTestDialer(t)
	sender.setRespond(errResponder(binder, -32000, "device unreachable"))

	_, err := d.Dial("tcp", "192.0.2.10:830")
	if err == nil {
		t.Fatal("dial succeeded against error responder")
	}
	var rpcErr *relay.RPCError
	if !errors.As(err, &rpcErr) {
		t.Fatalf("error %v does not wrap *RPCError", err)
	}
	if rpcErr.Code != -32000 || rpcErr.Message != "device unreachable" {
		t.Fatalf("rpc error = %+v, want -32000 device unreachable", rpcErr)
	}
	if binder.Bound(1) {
		t.Fatal("failed dial left channel 1 bound")
	}
	if binder.DeliverData(1, []byte("stale")) {
		t.Fatal("stale bytes accepted on failed channel")
	}

	// The next dial never reuses channel 1.
	sender.setRespond(okResponder(binder))
	conn, err := d.Dial("tcp", "192.0.2.10:831")
	if err != nil {
		t.Fatalf("second dial: %v", err)
	}
	defer conn.Close()
	ctrls := sender.control()
	last := ctrls[len(ctrls)-1]
	if last.Params.SessionID != "2" {
		t.Fatalf("second session-id = %q, want %q (monotonic, no reuse)", last.Params.SessionID, "2")
	}
}

func TestDialRejectsBadAddressWithoutSending(t *testing.T) {
	d, _, sender := newTestDialer(t)
	for _, tc := range []struct{ network, addr string }{
		{"udp", "127.0.0.1:830"},
		{"tcp", "127.0.0.1"},
		{"tcp", ":830"},
		{"tcp", "127.0.0.1:0"},
		{"tcp", "127.0.0.1:70000"},
		{"tcp", "127.0.0.1:ssh"},
	} {
		if _, err := d.Dial(tc.network, tc.addr); err == nil {
			t.Errorf("Dial(%q, %q) succeeded, want error", tc.network, tc.addr)
		}
	}
	if got := len(sender.snapshot()); got != 0 {
		t.Fatalf("invalid dials sent %d envelopes, want 0", got)
	}
	// Validation happens before allocation: first good dial is channel 1.
	conn, err := d.Dial("tcp", "127.0.0.1:830")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if got := sender.control()[0].Params.SessionID; got != "1" {
		t.Fatalf("first session-id = %q, want 1", got)
	}
}

func TestNewRelayDialerRequiresPorts(t *testing.T) {
	if _, err := relay.NewRelayDialer(nil, relay.NewBinder()); err == nil {
		t.Fatal("nil sender accepted")
	}
	if _, err := relay.NewRelayDialer(&fakeSender{}, nil); err == nil {
		t.Fatal("nil binder accepted")
	}
}

func TestStreamReassemblyAcrossOddSplits(t *testing.T) {
	d, binder, _ := newTestDialer(t)
	conn, err := d.Dial("tcp", "192.0.2.10:830")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	payload := make([]byte, 0, 4096)
	for i := 0; i < 4096; i++ {
		payload = append(payload, byte((i*37)%256))
	}
	// Odd split pattern: 1, 2, 3, 5, 8, 13, ... plus a zero-length chunk.
	sizes := []int{1, 2, 3, 5, 8, 13, 21, 1, 1, 64, 0, 3, 511, 7, 1024, 2}
	off := 0
	for _, sz := range sizes {
		if off >= len(payload) {
			break
		}
		end := off + sz
		if end > len(payload) {
			end = len(payload)
		}
		if !binder.DeliverData(1, payload[off:end]) {
			t.Fatal("DeliverData returned false mid-stream")
		}
		off = end
	}
	if !binder.DeliverData(1, payload[off:]) {
		t.Fatal("DeliverData returned false for tail")
	}

	// Small reads must walk the stream without loss or duplication.
	var got []byte
	buf := make([]byte, 7)
	for len(got) < len(payload) {
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("read at %d: %v", len(got), err)
		}
		got = append(got, buf[:n]...)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("reassembled stream differs from delivered bytes")
	}
}

func TestConcurrentSessionsNoLeakage(t *testing.T) {
	d, binder, sender := newTestDialer(t)
	const sessions = 4
	conns := make([]net.Conn, sessions)
	for i := range conns {
		c, err := d.Dial("tcp", fmt.Sprintf("192.0.2.1%d:830", i))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		conns[i] = c
	}

	var wg sync.WaitGroup
	errs := make(chan error, sessions*2)
	for i, c := range conns {
		want := []byte(fmt.Sprintf("session-%d-", i) + strings.Repeat(string(rune('a'+i)), 5000))
		wg.Add(1)
		go func(c net.Conn, want []byte) {
			defer wg.Done()
			if _, err := c.Write(want); err != nil {
				errs <- err
				return
			}
			got := make([]byte, len(want))
			if _, err := io.ReadFull(c, got); err != nil {
				errs <- err
				return
			}
			if !bytes.Equal(got, want) {
				errs <- fmt.Errorf("session bytes mismatch: got %q...", got[:16])
			}
		}(c, want)
		// Deliver this session's inbound bytes on its own channel only,
		// in odd splits, concurrently with the other sessions.
		wg.Add(1)
		go func(ch uint32, want []byte) {
			defer wg.Done()
			for off := 0; off < len(want); {
				n := 333
				if off+n > len(want) {
					n = len(want) - off
				}
				binder.DeliverData(ch, want[off:off+n])
				off += n
			}
		}(uint32(i+1), want)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}

	// Outbound bytes for session i landed only on channel i+1.
	for i := range conns {
		want := []byte(fmt.Sprintf("session-%d-", i) + strings.Repeat(string(rune('a'+i)), 5000))
		if got := sender.dataOn(uint32(i + 1)); !bytes.Equal(got, want) {
			t.Errorf("channel %d outbound = %q..., want session-%d payload", i+1, got[:16], i)
		}
	}
}

func TestNoDataLeakageBetweenChannels(t *testing.T) {
	d, binder, sender := newTestDialer(t)
	a, err := d.Dial("tcp", "192.0.2.10:830")
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := d.Dial("tcp", "192.0.2.11:830")
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	if !binder.DeliverData(1, []byte("for-a-only")) {
		t.Fatal("deliver to A failed")
	}
	// B must time out, not receive A's bytes.
	_ = b.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	if _, err := b.Read(make([]byte, 16)); err == nil {
		t.Fatal("B read A's bytes (leakage)")
	}
	buf := make([]byte, len("for-a-only"))
	if _, err := io.ReadFull(a, buf); err != nil || string(buf) != "for-a-only" {
		t.Fatalf("A read = %q, %v", buf, err)
	}

	// Unknown channel bytes are dropped, never rerouted.
	if binder.DeliverData(99, []byte("stray")) {
		t.Fatal("DeliverData accepted unbound channel 99")
	}
	_ = a.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	if _, err := a.Read(make([]byte, 16)); err == nil {
		t.Fatal("A read stray channel-99 bytes (leakage)")
	}

	// Writes stay on their own channel.
	if _, err := a.Write([]byte("from-a")); err != nil {
		t.Fatal(err)
	}
	if got := sender.dataOn(2); len(got) != 0 {
		t.Fatalf("A's write appeared on channel 2: %q", got)
	}
}

func TestCloseSendsTerminationExactlyOnce(t *testing.T) {
	d, binder, sender := newTestDialer(t)
	conn, err := d.Dial("tcp", "192.0.2.10:830")
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if binder.Bound(1) {
		t.Fatal("channel still bound after Close")
	}
	var terms []controlReq
	for _, r := range sender.control() {
		if r.Method == "termination-request" {
			terms = append(terms, r)
		}
	}
	if len(terms) != 1 {
		t.Fatalf("termination-requests = %d, want exactly 1", len(terms))
	}
	if terms[0].Params.SessionID != "1" {
		t.Fatalf("termination session-id = %q, want 1", terms[0].Params.SessionID)
	}
	// Termination rides channel 0 as control.
	for _, e := range sender.snapshot() {
		if e.Kind == relay.KindControl && bytes.Contains(e.Payload, []byte("termination-request")) && e.Channel != 0 {
			t.Fatalf("termination on channel %d, want 0", e.Channel)
		}
	}

	if err := conn.Close(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("second Close err = %v, want net.ErrClosed", err)
	}
	count := 0
	for _, r := range sender.control() {
		if r.Method == "termination-request" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("termination-requests after double Close = %d, want 1", count)
	}
	if _, err := conn.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Write after Close err = %v, want net.ErrClosed", err)
	}
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Read after Close err = %v, want net.ErrClosed", err)
	}
}

func TestDeadlineBehavior(t *testing.T) {
	d, binder, sender := newTestDialer(t)
	conn, err := d.Dial("tcp", "192.0.2.10:830")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// Read deadline times out a blocked Read with a net.Error timeout.
	if err := conn.SetReadDeadline(time.Now().Add(60 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err = conn.Read(make([]byte, 8))
	if err == nil {
		t.Fatal("blocked Read succeeded with no data")
	}
	var nerr net.Error
	if !errors.As(err, &nerr) || !nerr.Timeout() {
		t.Fatalf("read err = %v, want net.Error timeout", err)
	}
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read err %v does not match os.ErrDeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("read deadline took %v", elapsed)
	}

	// Expiry does not poison the conn: clear and read delivered data.
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	binder.DeliverData(1, []byte("after-timeout"))
	buf := make([]byte, len("after-timeout"))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read after deadline clear: %v", err)
	}

	// Buffered data reads even after the deadline passes (TCP-like);
	// the next empty Read times out.
	binder.DeliverData(1, []byte("buffered"))
	if err := conn.SetDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	buf2 := make([]byte, len("buffered"))
	if _, err := io.ReadFull(conn, buf2); err != nil || string(buf2) != "buffered" {
		t.Fatalf("buffered read past deadline = %q, %v", buf2, err)
	}
	if _, err := conn.Read(make([]byte, 4)); err == nil {
		t.Fatal("empty Read past deadline succeeded")
	} else if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("empty past-deadline Read err = %v", err)
	}

	// Write deadline in the past fails before sending anything.
	before := len(sender.dataOn(1))
	if _, err := conn.Write([]byte("never-sent")); err == nil {
		t.Fatal("Write past write deadline succeeded")
	} else if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("write err = %v, want deadline exceeded", err)
	}
	if got := len(sender.dataOn(1)); got != before {
		t.Fatalf("past-deadline write sent %d bytes", got-before)
	}

	// Clearing deadlines restores writes.
	if err := conn.SetDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("sent-now")); err != nil {
		t.Fatalf("write after clear: %v", err)
	}
	if !bytes.HasSuffix(sender.dataOn(1), []byte("sent-now")) {
		t.Fatal("cleared-deadline write not recorded")
	}
}

func TestDialContextTimeoutBindsNothing(t *testing.T) {
	binder := relay.NewBinder()
	sender := &fakeSender{} // never replies
	d, err := relay.NewRelayDialer(sender, binder, relay.WithDialTimeout(-1))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	_, err = d.DialContext(ctx, "tcp", "192.0.2.10:830")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("dial err = %v, want context.DeadlineExceeded", err)
	}
	if binder.Bound(1) {
		t.Fatal("timed-out dial left channel bound")
	}
	// Late reply and late bytes for channel 1 are dropped.
	req := sender.control()[0]
	if binder.DeliverReply(req.ID, relay.Reply{Result: []byte(`{}`)}) {
		t.Fatal("late reply accepted after timeout")
	}
	if binder.DeliverData(1, []byte("late")) {
		t.Fatal("late data accepted after timeout")
	}
	// Dialer timeout (not just ctx) also bounds Dial.
	d2, err := relay.NewRelayDialer(sender, binder, relay.WithDialTimeout(60*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := d2.Dial("tcp", "192.0.2.10:830"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("dialer-timeout err = %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("dialer timeout not honored promptly")
	}
}

func TestSendFailureDuringDial(t *testing.T) {
	binder := relay.NewBinder()
	boom := errors.New("fake sender down")
	sender := &fakeSender{sendErr: boom}
	d, err := relay.NewRelayDialer(sender, binder)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Dial("tcp", "192.0.2.10:830"); !errors.Is(err, boom) {
		t.Fatalf("dial err = %v, want wrapped sender error", err)
	}
	if binder.Bound(1) {
		t.Fatal("send-failed dial left channel bound")
	}
}

func TestCloseAllUnblocksDialAndEndsSessions(t *testing.T) {
	// Pending dial fails with ErrConnectionClosed.
	binder := relay.NewBinder()
	sender := &fakeSender{}
	d, err := relay.NewRelayDialer(sender, binder, relay.WithDialTimeout(-1))
	if err != nil {
		t.Fatal(err)
	}
	dialErr := make(chan error, 1)
	go func() {
		_, err := d.Dial("tcp", "192.0.2.10:830")
		dialErr <- err
	}()
	// Wait until the session-request is on the wire.
	deadline := time.Now().Add(2 * time.Second)
	for len(sender.snapshot()) == 0 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	binder.CloseAll()
	select {
	case err := <-dialErr:
		if !errors.Is(err, relay.ErrConnectionClosed) {
			t.Fatalf("pending dial err = %v, want ErrConnectionClosed", err)
		}
		var rpcErr *relay.RPCError
		if !errors.As(err, &rpcErr) || rpcErr.Code != -32000 {
			t.Fatalf("pending dial err = %v, want rpc -32000 wrapping closed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("pending dial not released by CloseAll")
	}
	if _, err := d.Dial("tcp", "192.0.2.10:830"); !errors.Is(err, relay.ErrConnectionClosed) {
		t.Fatalf("dial after CloseAll err = %v", err)
	}

	// Open session: buffered bytes drain, then io.EOF.
	d2, binder2, _ := newTestDialer(t)
	conn, err := d2.Dial("tcp", "192.0.2.10:830")
	if err != nil {
		t.Fatal(err)
	}
	binder2.DeliverData(1, []byte("partial"))
	binder2.CloseAll()
	buf := make([]byte, len("partial"))
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "partial" {
		t.Fatalf("drain after CloseAll = %q, %v", buf, err)
	}
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("read after drain err = %v, want io.EOF", err)
	}
	_ = conn.Close()
}

func TestPeerCloseSessionEOF(t *testing.T) {
	d, binder, _ := newTestDialer(t)
	conn, err := d.Dial("tcp", "192.0.2.10:830")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	binder.DeliverData(1, []byte("bye"))
	binder.CloseSession(1)
	buf := make([]byte, 3)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(buf); !errors.Is(err, io.EOF) {
		t.Fatalf("err = %v, want io.EOF", err)
	}
}

func TestZeroLengthIO(t *testing.T) {
	d, _, sender := newTestDialer(t)
	conn, err := d.Dial("tcp", "192.0.2.10:830")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	before := len(sender.snapshot())
	if n, err := conn.Write(nil); n != 0 || err != nil {
		t.Fatalf("zero Write = %d, %v", n, err)
	}
	if n, err := conn.Read(make([]byte, 0)); n != 0 || err != nil {
		t.Fatalf("zero Read = %d, %v", n, err)
	}
	if got := len(sender.snapshot()); got != before {
		t.Fatalf("zero-length IO sent envelopes: %d -> %d", before, got)
	}
}

func TestParseReplyShapes(t *testing.T) {
	id, rep, err := relay.ParseReply([]byte(`{"jsonrpc":"2.0","id":"42","result":{}}`))
	if err != nil || id != "42" || string(rep.Result) != "{}" || rep.Err != nil {
		t.Fatalf("result reply: id=%q rep=%+v err=%v", id, rep, err)
	}
	id, rep, err = relay.ParseReply([]byte(`{"jsonrpc":"2.0","id":"43","error":{"code":-32000,"message":"device unreachable"}}`))
	if err != nil || id != "43" || rep.Err == nil || rep.Err.Code != -32000 {
		t.Fatalf("error reply: id=%q rep=%+v err=%v", id, rep, err)
	}
	// Native typo tolerated on receipt.
	if _, _, err := relay.ParseReply([]byte(`{"jsronrpc":"2.0","id":"44","result":{}}`)); err != nil {
		t.Fatalf("jsronrpc reply rejected: %v", err)
	}
	for name, payload := range map[string]string{
		"request":         `{"jsonrpc":"2.0","id":"1","method":"session-request","params":{}}`,
		"both":            `{"jsonrpc":"2.0","id":"1","result":{},"error":{"code":-1,"message":"x"}}`,
		"neither":         `{"jsonrpc":"2.0","id":"1"}`,
		"missing-id":      `{"jsonrpc":"2.0","result":{}}`,
		"bad-version":     `{"jsonrpc":"1.0","id":"1","result":{}}`,
		"error-no-code":   `{"jsonrpc":"2.0","id":"1","error":{"message":"x"}}`,
		"params-on-reply": `{"jsonrpc":"2.0","id":"1","result":{},"params":{}}`,
		"not-json":        `nope`,
	} {
		if _, _, err := relay.ParseReply([]byte(payload)); err == nil {
			t.Errorf("%s: malformed reply accepted", name)
		}
	}
	// Session-id is the decimal channel string by construction.
	if got := strconv.Itoa(7); got != "7" {
		t.Fatalf("decimal sanity: %q", got)
	}
}
