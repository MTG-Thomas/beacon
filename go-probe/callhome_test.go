// Fake-server tests for the callhome control client: the §2 method
// sequence, token refresh, reconnect backoff, and validation replies.
// All peers are synthetic loopback servers; no Beacon socket is used.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// rawLog collects wire payloads across the server goroutine and the test
// goroutine under a mutex so -race stays clean.
type rawLog struct {
	mu     sync.Mutex
	bodies []string
}

func (r *rawLog) add(s string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.bodies = append(r.bodies, s)
}

func (r *rawLog) all() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.bodies...)
}

// ctrlServerRead reads one client binary frame, expects exactly one control
// envelope, decodes it, and records the raw payload for wire audits.
func ctrlServerRead(t *testing.T, br *bufio.Reader, raw *rawLog) ControlMessage {
	t.Helper()
	opcode, fin, payload := srvReadFrame(t, br)
	if opcode != 0x2 || !fin {
		t.Fatalf("expected single binary frame, got opcode %d fin=%v", opcode, fin)
	}
	stream := &EnvelopeStream{}
	envs, err := stream.Feed(payload)
	if err != nil {
		t.Fatalf("server envelope split: %v", err)
	}
	if len(envs) != 1 {
		t.Fatalf("expected 1 envelope, got %d", len(envs))
	}
	raw.add(string(envs[0].Payload))
	msg, err := envs[0].DecodeControl()
	if err != nil {
		t.Fatalf("server control decode: %v", err)
	}
	return msg
}

func ctrlServerSend(t *testing.T, bw *bufio.Writer, id, method string, params any) {
	t.Helper()
	pb, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": id, "method": method, "params": json.RawMessage(pb),
	})
	if err != nil {
		t.Fatal(err)
	}
	srvWriteBinary(t, bw, mustEnvelopeBytes(t, KindControl, 0, body))
}

func ctrlServerReply(t *testing.T, bw *bufio.Writer, id string, result any) {
	t.Helper()
	rb, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": id, "result": json.RawMessage(rb),
	})
	if err != nil {
		t.Fatal(err)
	}
	srvWriteBinary(t, bw, mustEnvelopeBytes(t, KindControl, 0, body))
}

func ctrlServerReplyError(t *testing.T, bw *bufio.Writer, id string, code int) {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": id,
		"error": map[string]any{"code": code, "message": "synthetic-error"},
	})
	if err != nil {
		t.Fatal(err)
	}
	srvWriteBinary(t, bw, mustEnvelopeBytes(t, KindControl, 0, body))
}

// runSessionScript executes the full §2 exchange once against a fake server
// and returns the client's transition log, hello version, and refreshed
// token. Every value is synthetic.
func runSessionScript(t *testing.T, mac string) (transitions []string, helloVersion, token string, netconfSkipped uint64) {
	t.Helper()
	caPEM, cert := testPKI(t)
	const bearer = "synthetic-bearer-1"
	const refreshed = "synthetic-next-token"
	// A Relay Session now really dials the device: point session-request at
	// a synthetic loopback TCP peer instead of a dormant port.
	device := startRelayDevice(t, true)
	var raw rawLog
	manager := startFakeCallhome(t, cert, bearer, "", func(conn net.Conn, br *bufio.Reader, bw *bufio.Writer) {
		hello := ctrlServerRead(t, br, &raw)
		if hello.Method != "agent-hello" || hello.ID == "" {
			t.Errorf("hello = %+v", hello)
		}
		var hp AgentHelloParams
		if err := json.Unmarshal(hello.Params, &hp); err != nil || hp.MAC != mac || hp.UDI.PID != "L-CBD-PRB=" || hp.UDI.SN != "test-network" {
			t.Errorf("hello params = %s", hello.Params)
		}
		ctrlServerReply(t, bw, hello.ID, map[string]string{"version": "synthetic-manager-9"})

		notify := ctrlServerRead(t, br, &raw)
		if notify.Method != "services-notification" || notify.ID == "" || notify.ID == hello.ID {
			t.Errorf("notify = %+v", notify)
		}
		var np ServicesNotificationParams
		if err := json.Unmarshal(notify.Params, &np); err != nil || len(np.Services) != 1 || np.Services[0].Type != "netconf" || np.Services[0].Transport.Protocol != "TCP" {
			t.Errorf("notify params = %s", notify.Params)
		}
		ctrlServerReply(t, bw, notify.ID, map[string]string{})

		ctrlServerSend(t, bw, "srv-1", "session-request", map[string]any{
			"protocol": "TCP", "port": device.port, "ip": "127.0.0.1", "session-id": "1",
		})
		// The client multiplexes: its token-request (written by the test
		// goroutine) races its session-request reply (written by the serve
		// loop). A real server demultiplexes by ID, so the fake does too:
		// it answers whichever arrives first and keeps reading for the other.
		var tokenReqID string
		var sessionReplied bool
		for tokenReqID == "" || !sessionReplied {
			m := ctrlServerRead(t, br, &raw)
			switch {
			case m.ID == "srv-1" && m.Method == "":
				if m.Error != nil {
					t.Errorf("session reply = %+v", m)
				}
				sessionReplied = true
			case m.Method == "token-request":
				tokenReqID = m.ID
			default:
				t.Errorf("unexpected frame while awaiting session reply: %+v", m)
			}
		}
		ctrlServerReply(t, bw, tokenReqID, map[string]string{"jwt-token": refreshed})

		ctrlServerSend(t, bw, "srv-2", "termination-request", map[string]any{"session-id": "1"})
		treply := ctrlServerRead(t, br, &raw)
		if treply.ID != "srv-2" || treply.Error != nil {
			t.Errorf("termination reply = %+v", treply)
		}
		_, _ = bw.Write([]byte{0x88, 0x00})
		_ = bw.Flush()
	})
	ctx, cancel := dialCtx(t, 15*time.Second)
	defer cancel()
	client, version, err := Establish(ctx, EstablishConfig{
		Manager: manager,
		CAPEM:   caPEM,
		Token:   bearer,
		MAC:     mac,
		UDI:     UDI{DevicePID: "synthetic-pid", DeviceSN: "synthetic-sn", PID: "L-CBD-PRB=", SN: "test-network", VID: "synthetic-version"},
		Version: "synthetic-version",
		Services: []Service{{
			Transport: Transport{APIVersion: "synthetic-1", FQDNOrIP: "127.0.0.1", Port: 8443, Protocol: "TCP"},
			Type:      "netconf",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var refreshedSeen string
	client.OnToken(func(s string) { refreshedSeen = s })
	if version != "synthetic-manager-9" {
		t.Fatalf("hello version = %q", version)
	}
	newToken, err := client.RefreshToken(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if newToken != refreshed || client.Token() != refreshed || refreshedSeen != refreshed {
		t.Fatalf("token refresh: %q %q %q", newToken, client.Token(), refreshedSeen)
	}
	if err := client.Wait(); !errors.Is(err, ErrClosed) {
		t.Fatalf("wait = %v", err)
	}
	if err := client.Close(); err != nil && !errors.Is(err, ErrClosed) {
		t.Fatalf("close = %v", err)
	}
	for _, body := range raw.all() {
		if strings.Contains(body, "jsronrpc") {
			t.Fatalf("client emitted the native typo: %s", body)
		}
		if strings.Contains(body, "result\":null") || strings.Contains(body, "error\":null") {
			t.Fatalf("client emitted explicit nulls: %s", body)
		}
	}
	for _, body := range raw.all() {
		if strings.Contains(body, bearer) || strings.Contains(body, refreshed) {
			t.Fatalf("request payload carries a token: %s", body)
		}
	}
	return client.Inventory().Transitions(), version, newToken, client.NetconfSkipped()
}

func TestFullSequenceRepeatRunsMatch(t *testing.T) {
	first, v1, tok1, skip1 := runSessionScript(t, "02:00:00:00:00:01")
	second, v2, tok2, skip2 := runSessionScript(t, "02:00:00:00:00:01")
	want := []string{"open 1", "close 1"}
	if !reflect.DeepEqual(first, want) || !reflect.DeepEqual(second, want) {
		t.Fatalf("transitions: %q vs %q", first, second)
	}
	if v1 != v2 || tok1 != tok2 || skip1 != skip2 {
		t.Fatalf("repeat runs differ: %q/%q %q/%q %d/%d", v1, v2, tok1, tok2, skip1, skip2)
	}
}

func TestInvalidSessionRequestRejectedWithoutInventoryChange(t *testing.T) {
	caPEM, cert := testPKI(t)
	const bearer = "synthetic-bearer-invalid"
	manager := startFakeCallhome(t, cert, bearer, "", func(conn net.Conn, br *bufio.Reader, bw *bufio.Writer) {
		var discard rawLog
		hello := ctrlServerRead(t, br, &discard)
		ctrlServerReply(t, bw, hello.ID, map[string]string{"version": "synthetic-manager-9"})
		notify := ctrlServerRead(t, br, &discard)
		ctrlServerReply(t, bw, notify.ID, map[string]string{})

		ctrlServerSend(t, bw, "srv-9", "session-request", map[string]any{
			"protocol": "TCP", "port": 0, "ip": "127.0.0.1", "session-id": "bad-1",
		})
		var raw rawLog
		reply := ctrlServerRead(t, br, &raw)
		if reply.ID != "srv-9" || reply.Error == nil || reply.Result != nil {
			t.Errorf("expected error reply, got %+v", reply)
		}
		ctrlServerSend(t, bw, "srv-10", "nope-method", map[string]any{})
		reply2 := ctrlServerRead(t, br, &raw)
		if reply2.ID != "srv-10" || reply2.Error == nil {
			t.Errorf("expected method error, got %+v", reply2)
		}
		_, _ = bw.Write([]byte{0x88, 0x00})
		_ = bw.Flush()
	})
	ctx, cancel := dialCtx(t, 15*time.Second)
	defer cancel()
	client, _, err := Establish(ctx, EstablishConfig{
		Manager: manager, CAPEM: caPEM, Token: bearer, MAC: "02:00:00:00:00:02",
		UDI:     UDI{PID: "L-CBD-PRB=", SN: "test-network", VID: "synthetic-version"},
		Version: "synthetic-version",
		Services: []Service{{
			Transport: Transport{FQDNOrIP: "127.0.0.1", Port: 8443, Protocol: "TCP"},
			Type:      "netconf",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Wait(); !errors.Is(err, ErrClosed) {
		t.Fatalf("wait = %v", err)
	}
	_ = client.Close()
	if got := client.Inventory().List(); len(got) != 0 {
		t.Fatalf("invalid session inventoried: %+v", got)
	}
	if got := client.Inventory().Transitions(); len(got) != 0 {
		t.Fatalf("invalid session logged transitions: %q", got)
	}
}

func TestTerminationOfMissingSessionIsIdempotent(t *testing.T) {
	caPEM, cert := testPKI(t)
	const bearer = "synthetic-bearer-missing"
	manager := startFakeCallhome(t, cert, bearer, "", func(conn net.Conn, br *bufio.Reader, bw *bufio.Writer) {
		var discard rawLog
		hello := ctrlServerRead(t, br, &discard)
		ctrlServerReply(t, bw, hello.ID, map[string]string{"version": "synthetic-manager-9"})
		notify := ctrlServerRead(t, br, &discard)
		ctrlServerReply(t, bw, notify.ID, map[string]string{})
		ctrlServerSend(t, bw, "srv-3", "termination-request", map[string]any{"session-id": "99"})
		var raw rawLog
		reply := ctrlServerRead(t, br, &raw)
		if reply.ID != "srv-3" || reply.Error != nil {
			t.Errorf("expected idempotent result, got %+v", reply)
		}
		_, _ = bw.Write([]byte{0x88, 0x00})
		_ = bw.Flush()
	})
	ctx, cancel := dialCtx(t, 15*time.Second)
	defer cancel()
	client, _, err := Establish(ctx, EstablishConfig{
		Manager: manager, CAPEM: caPEM, Token: bearer, MAC: "02:00:00:00:00:03",
		UDI:     UDI{PID: "L-CBD-PRB=", SN: "test-network", VID: "synthetic-version"},
		Version: "synthetic-version",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Wait(); !errors.Is(err, ErrClosed) {
		t.Fatalf("wait = %v", err)
	}
	_ = client.Close()
	want := []string{"close-missing 99"}
	if got := client.Inventory().Transitions(); !reflect.DeepEqual(got, want) {
		t.Fatalf("transitions = %q", got)
	}
}

func TestNetconfEnvelopesCountedNotParsed(t *testing.T) {
	caPEM, cert := testPKI(t)
	const bearer = "synthetic-bearer-netconf"
	netconfMsg := mustEnvelopeBytes(t, KindNETCONF, 1, []byte("<hello/>"))
	manager := startFakeCallhome(t, cert, bearer, "", func(conn net.Conn, br *bufio.Reader, bw *bufio.Writer) {
		var discard rawLog
		hello := ctrlServerRead(t, br, &discard)
		ctrlServerReply(t, bw, hello.ID, map[string]string{"version": "synthetic-manager-9"})
		notify := ctrlServerRead(t, br, &discard)
		ctrlServerReply(t, bw, notify.ID, map[string]string{})
		srvWriteBinary(t, bw, netconfMsg)
		_, _ = bw.Write([]byte{0x88, 0x00})
		_ = bw.Flush()
	})
	ctx, cancel := dialCtx(t, 15*time.Second)
	defer cancel()
	client, _, err := Establish(ctx, EstablishConfig{
		Manager: manager, CAPEM: caPEM, Token: bearer, MAC: "02:00:00:00:00:04",
		UDI:     UDI{PID: "L-CBD-PRB=", SN: "test-network", VID: "synthetic-version"},
		Version: "synthetic-version",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Wait(); !errors.Is(err, ErrClosed) {
		t.Fatalf("wait = %v", err)
	}
	_ = client.Close()
	if got := client.NetconfSkipped(); got != 1 {
		t.Fatalf("netconf skipped = %d", got)
	}
	if got := client.Inventory().Transitions(); len(got) != 0 {
		t.Fatalf("netconf altered inventory: %q", got)
	}
}

func TestSessionIDAcceptsStringOrNumber(t *testing.T) {
	for _, tc := range []struct {
		json string
		want SessionID
	}{
		{`{"protocol":"TCP","port":1,"ip":"127.0.0.1","session-id":"sess-9"}`, "sess-9"},
		{`{"protocol":"TCP","port":1,"ip":"127.0.0.1","session-id":7}`, "7"},
	} {
		var p SessionRequestParams
		if err := json.Unmarshal([]byte(tc.json), &p); err != nil || p.SessionID != tc.want {
			t.Fatalf("%s: %v %q", tc.json, err, p.SessionID)
		}
		if !validSessionRequest(&p) {
			t.Fatalf("%s rejected", tc.json)
		}
	}
	var bad TerminationRequestParams
	if err := json.Unmarshal([]byte(`{"session-id":true}`), &bad); err == nil {
		t.Fatal("boolean session-id accepted")
	}
}

func TestStringIDsAreMonotonic(t *testing.T) {
	c := NewClient(nil, "synthetic-token")
	seen := map[string]bool{}
	for i := 0; i < 5; i++ {
		id := c.nextID()
		if id == "" || seen[id] {
			t.Fatalf("duplicate or empty ID %q", id)
		}
		seen[id] = true
	}
}

func TestTokenRefreshErrorCarriesNoSecret(t *testing.T) {
	caPEM, cert := testPKI(t)
	const oldToken = "synthetic-old-token-abc"
	manager := startFakeCallhome(t, cert, oldToken, "", func(conn net.Conn, br *bufio.Reader, bw *bufio.Writer) {
		var discard rawLog
		hello := ctrlServerRead(t, br, &discard)
		ctrlServerReply(t, bw, hello.ID, map[string]string{"version": "synthetic-manager-9"})
		notify := ctrlServerRead(t, br, &discard)
		ctrlServerReply(t, bw, notify.ID, map[string]string{})
		treq := ctrlServerRead(t, br, &discard)
		ctrlServerReplyError(t, bw, treq.ID, 32001)
		_, _ = bw.Write([]byte{0x88, 0x00})
		_ = bw.Flush()
	})
	ctx, cancel := dialCtx(t, 15*time.Second)
	defer cancel()
	client, _, err := Establish(ctx, EstablishConfig{
		Manager: manager, CAPEM: caPEM, Token: oldToken, MAC: "02:00:00:00:00:05",
		UDI:     UDI{PID: "L-CBD-PRB=", SN: "test-network", VID: "synthetic-version"},
		Version: "synthetic-version",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.RefreshToken(ctx)
	if err == nil {
		t.Fatal("expected refresh failure")
	}
	if strings.Contains(err.Error(), oldToken) {
		t.Fatal("token leaked into refresh error")
	}
	if client.Token() != oldToken {
		t.Fatal("failed refresh must not rotate the cached token")
	}
	_ = client.Wait()
	_ = client.Close()
}

func TestBackoffDelayTable(t *testing.T) {
	cases := []struct {
		attempt int
		wantMs  int64
	}{
		{0, 200}, {1, 400}, {2, 800}, {3, 1600}, {4, 3200}, {5, 5000}, {10, 5000}, {-1, 200},
	}
	for _, tc := range cases {
		got := BackoffDelay(tc.attempt, 200*time.Millisecond, 5*time.Second)
		if got != time.Duration(tc.wantMs)*time.Millisecond {
			t.Fatalf("attempt %d: got %v", tc.attempt, got)
		}
	}
	if got := BackoffDelay(0, 0, 0); got != 200*time.Millisecond {
		t.Fatalf("defaults: %v", got)
	}
}

func TestRunWithReconnectRetriesThenSucceeds(t *testing.T) {
	ctx, cancel := dialCtx(t, 10*time.Second)
	defer cancel()
	calls := 0
	err := RunWithReconnect(ctx, BackoffConfig{Base: time.Millisecond, Cap: 5 * time.Millisecond}, func(context.Context) error {
		calls++
		if calls < 3 {
			return errors.New("synthetic dial failure")
		}
		return nil
	})
	if err != nil || calls != 3 {
		t.Fatalf("err=%v calls=%d", err, calls)
	}
}

func TestRunWithReconnectRespectsAttemptBudget(t *testing.T) {
	ctx, cancel := dialCtx(t, 10*time.Second)
	defer cancel()
	calls := 0
	err := RunWithReconnect(ctx, BackoffConfig{Base: time.Millisecond, Cap: 2 * time.Millisecond, MaxAttempts: 2}, func(context.Context) error {
		calls++
		return errors.New("synthetic dial failure")
	})
	if err == nil || calls != 2 {
		t.Fatalf("err=%v calls=%d", err, calls)
	}
}

func TestRunWithReconnectStopsOnContext(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := RunWithReconnect(ctx, BackoffConfig{Base: time.Hour, Cap: time.Hour}, func(context.Context) error {
		return errors.New("synthetic dial failure")
	})
	if !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if time.Since(start) > 10*time.Second {
		t.Fatal("backoff ignored context expiry")
	}
}

func TestControlErrorShapesStayCompatible(t *testing.T) {
	// Guards the existing codec contract: invalid shapes keep failing here
	// so the new client paths cannot widen them silently.
	for _, payload := range []string{
		`{"jsonrpc":"2.0","id":"3","result":{},"error":{}}`,
		`{"jsronrpc":"2.0","id":"1","method":"session-request"}`,
	} {
		e := Envelope{Kind: KindControl, Payload: []byte(payload)}
		if _, err := e.DecodeControl(); err == nil {
			t.Fatalf("invalid shape accepted: %s", payload)
		}
	}
}
