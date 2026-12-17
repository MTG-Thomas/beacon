package relay_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/relay"
)

func countTerminations(sender *fakeSender) []controlReq {
	var terms []controlReq
	for _, r := range sender.control() {
		if r.Method == "termination-request" {
			terms = append(terms, r)
		}
	}
	return terms
}

// H2: a dial cancelled after the session-request was sent sends
// termination-request exactly once; late replies/bytes are dropped.
func TestCancelledDialSendsTerminationExactlyOnce(t *testing.T) {
	binder := relay.NewBinder()
	sender := &fakeSender{} // never replies
	d, err := relay.NewRelayDialer(sender, binder, relay.WithDialTimeout(-1))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	dialErr := make(chan error, 1)
	go func() {
		_, err := d.DialContext(ctx, "tcp", "192.0.2.10:830")
		dialErr <- err
	}()
	deadline := time.Now().Add(2 * time.Second)
	for len(sender.snapshot()) == 0 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if len(sender.snapshot()) == 0 {
		t.Fatal("session-request never sent")
	}
	reqID := sender.control()[0].ID
	cancel()
	select {
	case err := <-dialErr:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled dial err = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancelled dial did not return")
	}
	terms := countTerminations(sender)
	if len(terms) != 1 {
		t.Fatalf("terminations after cancel = %d, want exactly 1 (%v)", len(terms), terms)
	}
	if terms[0].Params.SessionID != "1" {
		t.Fatalf("termination session-id = %q, want 1", terms[0].Params.SessionID)
	}
	time.Sleep(50 * time.Millisecond)
	if n := len(countTerminations(sender)); n != 1 {
		t.Fatalf("terminations after settle = %d, want exactly 1", n)
	}
	if binder.Bound(1) {
		t.Fatal("cancelled dial left channel bound")
	}
	if binder.DeliverReply(reqID, relay.Reply{Result: []byte(`{}`)}) {
		t.Fatal("late reply accepted after cancel-termination")
	}
	if binder.DeliverData(1, []byte("late")) {
		t.Fatal("late data accepted after cancel-termination")
	}
}

// H2 race: the Probe reply lands at the same instant the caller
// cancels. Either select branch may win, but the invariant holds on
// every iteration: context error, no conn, exactly one termination.
func TestReplyVsCancelRaceTerminatesExactlyOnce(t *testing.T) {
	for iter := 0; iter < 40; iter++ {
		binder := relay.NewBinder()
		sender := &fakeSender{}
		ctx, cancel := context.WithCancel(context.Background())
		sender.setRespond(func(env relay.Envelope) {
			if req, ok := parseControl(env); ok && req.Method == "session-request" {
				binder.DeliverReply(req.ID, relay.Reply{Result: []byte(`{}`)})
				cancel()
			}
		})
		d, err := relay.NewRelayDialer(sender, binder, relay.WithDialTimeout(-1))
		if err != nil {
			t.Fatal(err)
		}
		conn, err := d.DialContext(ctx, "tcp", "192.0.2.10:830")
		cancel()
		if conn != nil {
			_ = conn.Close()
			t.Fatalf("iter %d: cancelled-after-reply dial returned a conn", iter)
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("iter %d: dial err = %v, want context.Canceled", iter, err)
		}
		if terms := countTerminations(sender); len(terms) != 1 {
			t.Fatalf("iter %d: terminations = %d, want exactly 1", iter, len(terms))
		}
		if binder.Bound(1) {
			t.Fatalf("iter %d: channel left bound", iter)
		}
	}
}

// L1: Close after CloseAll makes reads fail with ErrClosed semantics
// (not a drained EOF), whether or not buffered bytes were read first.
func TestCloseAfterCloseAllReadsFailErrClosed(t *testing.T) {
	d, binder, _ := newTestDialer(t)
	conn, err := d.Dial("tcp", "192.0.2.10:830")
	if err != nil {
		t.Fatal(err)
	}
	binder.DeliverData(1, []byte("partial"))
	binder.CloseAll()
	if err := conn.Close(); err != nil {
		t.Fatalf("Close after CloseAll: %v", err)
	}
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("read after Close-after-CloseAll err = %v, want net.ErrClosed", err)
	}
}

// L2: no data is delivered or sent after termination for a channel.
func TestNoDataAfterTermination(t *testing.T) {
	// Local Close path: writes after Close fail and nothing reaches
	// the sender after the termination envelope; inbound late bytes
	// are dropped.
	d, binder, sender := newTestDialer(t)
	conn, err := d.Dial("tcp", "192.0.2.10:830")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("before")); err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("after")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("write after Close err = %v, want net.ErrClosed", err)
	}
	if binder.DeliverData(1, []byte("late-inbound")) {
		t.Fatal("inbound data delivered after Close")
	}
	envs := sender.snapshot()
	termIdx := -1
	for i, e := range envs {
		if e.Kind == relay.KindControl && bytes.Contains(e.Payload, []byte("termination-request")) {
			termIdx = i
		}
	}
	if termIdx < 0 {
		t.Fatal("no termination envelope recorded")
	}
	for _, e := range envs[termIdx+1:] {
		if e.Kind == relay.KindData {
			t.Fatalf("data envelope sent after termination: %q", e.Payload)
		}
	}

	// Peer-EOF path: CloseSession drains buffered bytes, then EOF;
	// later inbound bytes are dropped, never delivered.
	d2, binder2, _ := newTestDialer(t)
	c2, err := d2.Dial("tcp", "192.0.2.10:830")
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	binder2.DeliverData(1, []byte("before"))
	binder2.CloseSession(1)
	if binder2.DeliverData(1, []byte("after")) {
		t.Fatal("inbound data delivered after peer EOF")
	}
	buf := make([]byte, len("before"))
	if _, err := io.ReadFull(c2, buf); err != nil || string(buf) != "before" {
		t.Fatalf("drain = %q, %v", buf, err)
	}
	if _, err := c2.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("read after drain err = %v, want io.EOF", err)
	}
}

// H3 (binder level): tombstones survive Close; an overflowed channel
// stays tombstoned and rejects late bytes; never-allocated channels
// are not tombstoned.
func TestEverAllocatedTombstonesAndOverflow(t *testing.T) {
	d, binder, _ := newTestDialer(t)
	c1, err := d.Dial("tcp", "192.0.2.10:830")
	if err != nil {
		t.Fatal(err)
	}
	if !binder.EverAllocated(1) || binder.EverAllocated(2) {
		t.Fatalf("tombstones after dial 1: 1=%v 2=%v, want true/false",
			binder.EverAllocated(1), binder.EverAllocated(2))
	}
	if err := c1.Close(); err != nil {
		t.Fatal(err)
	}
	if !binder.EverAllocated(1) {
		t.Fatal("channel 1 tombstone lost after Close")
	}
	if binder.DeliverData(1, []byte("late")) {
		t.Fatal("late bytes accepted on closed channel")
	}

	c2, err := d.Dial("tcp", "192.0.2.10:831")
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if !binder.EverAllocated(2) {
		t.Fatal("channel 2 not tombstoned after dial")
	}
	chunk := make([]byte, 65535)
	for i := range chunk {
		chunk[i] = 'x'
	}
	overflowed := false
	for i := 0; i < 300; i++ {
		if !binder.DeliverData(2, chunk) {
			overflowed = true
			break
		}
	}
	if !overflowed {
		t.Fatal("stream never overflowed")
	}
	if _, err := c2.Read(make([]byte, 1)); !errors.Is(err, relay.ErrStreamOverflow) {
		t.Fatalf("read after overflow err = %v, want ErrStreamOverflow", err)
	}
	if binder.DeliverData(2, []byte("late")) {
		t.Fatal("late bytes accepted on overflowed channel")
	}
	if !binder.EverAllocated(2) {
		t.Fatal("overflowed channel 2 tombstone lost")
	}
	if binder.EverAllocated(3) {
		t.Fatal("never-allocated channel 3 tombstoned")
	}
}

func readRelayGolden(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("../../../contracts/relay/testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

type paramsCapture struct {
	Params json.RawMessage `json:"params"`
}

func controlParamsBytes(t *testing.T, env relay.Envelope) string {
	t.Helper()
	var c paramsCapture
	if err := json.Unmarshal(env.Payload, &c); err != nil {
		t.Fatalf("control payload decode: %v", err)
	}
	return string(c.Params)
}

// The dialer's emitted params match the shared golden fixtures byte
// for byte, including the hostname-in-ip dial form.
func TestDialerEmissionMatchesGoldenFixtures(t *testing.T) {
	d, _, sender := newTestDialer(t)
	var conns []net.Conn
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()
	for i := 0; i < 7; i++ {
		c, err := d.Dial("tcp", "192.0.2.77:830")
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}
	envs := sender.snapshot()
	paramsSeen := make([]string, 0, len(envs))
	for _, e := range envs {
		if e.Kind == relay.KindControl {
			paramsSeen = append(paramsSeen, controlParamsBytes(t, e))
		}
	}
	if got, want := paramsSeen[6], readRelayGolden(t, "session_request.json"); got != want {
		t.Fatalf("channel 7 session-request params = %s, want golden %s", got, want)
	}
	// Termination for channel 7 matches its golden fixture.
	if err := conns[6].Close(); err != nil {
		t.Fatal(err)
	}
	envs = sender.snapshot()
	last := envs[len(envs)-1]
	if last.Kind != relay.KindControl {
		t.Fatalf("last envelope kind = %#x, want control", last.Kind)
	}
	if got, want := controlParamsBytes(t, last), readRelayGolden(t, "termination_request.json"); got != want {
		t.Fatalf("termination params = %s, want golden %s", got, want)
	}
	// Channel 8 with a hostname dial host matches the hostname fixture.
	c8, err := d.Dial("tcp", "device-77.example.invalid:830")
	if err != nil {
		t.Fatalf("hostname dial: %v", err)
	}
	conns = append(conns, c8)
	envs = sender.snapshot()
	if got, want := controlParamsBytes(t, envs[len(envs)-1]), readRelayGolden(t, "session_request_hostname.json"); got != want {
		t.Fatalf("hostname session-request params = %s, want golden %s", got, want)
	}
}
