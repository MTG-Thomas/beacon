package northbound

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/store"
)

// Synthetic loopback SSE tests: no database, no hardware, stdlib only. The
// injectable MemoryLog stands in for the durable outbox; the durable
// adapters (memstore.Handle, pgstore.Store) satisfy the same EventLog port
// and are covered by the shared replay/order/dedupe semantics here.

type sseEvent struct {
	id   string
	typ  string
	data string
}

func parseSSEStream(t *testing.T, body io.Reader, ch chan<- sseEvent) {
	t.Helper()
	defer close(ch)
	br := bufio.NewReader(body)
	var id, typ string
	var data []string
	flush := func() {
		if id == "" && typ == "" && len(data) == 0 {
			return
		}
		select {
		case ch <- sseEvent{id: id, typ: typ, data: strings.Join(data, "\n")}:
		default:
		}
		id, typ = "", ""
		data = nil
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
		switch {
		case line == "":
			flush()
		case strings.HasPrefix(line, ":"):
			// Keepalive/comment: proves the stream is alive, not an event.
		case strings.HasPrefix(line, "id:"):
			id = strings.TrimSpace(strings.TrimPrefix(line, "id:"))
		case strings.HasPrefix(line, "event:"):
			typ = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		case strings.HasPrefix(line, "data:"):
			data = append(data, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
		}
	}
}

// collectSSE gathers want events or fails after timeout. Caller owns closing
// the response body (which terminates the parser).
func collectSSE(t *testing.T, ch <-chan sseEvent, want int, timeout time.Duration) []sseEvent {
	t.Helper()
	var out []sseEvent
	deadline := time.After(timeout)
	for len(out) < want {
		select {
		case ev, ok := <-ch:
			if !ok {
				t.Fatalf("stream closed after %d/%d events", len(out), want)
			}
			out = append(out, ev)
		case <-deadline:
			t.Fatalf("timed out after %d/%d events", len(out), want)
		}
	}
	return out
}

func eventTestServer(log *MemoryLog, now time.Time) (*Server, string, []byte, []byte) {
	keys, kid, secret := testKeys()
	srv := &Server{
		Store:             store.NewMemory(),
		Keys:              keys,
		Now:               func() time.Time { return now },
		Log:               log,
		PollInterval:      5 * time.Millisecond,
		KeepaliveInterval: 10 * time.Millisecond,
	}
	return srv, kid, secret, keys[kid]
}

func eventToken(t *testing.T, kid string, secret []byte, now time.Time, cid string) string {
	t.Helper()
	tok, err := Sign(kid, secret, Claims{
		Iss: "beacon-test", CID: cid, AppVer: "1.0.0",
		Aud: Audience, IAT: now.Unix(), Exp: now.Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// openStream dials the loopback SSE endpoint and returns the response plus
// the parsed event channel. cancel stops the client; the caller must close
// the body.
func openStream(t *testing.T, tsURL, token, org, lastID string) (context.CancelFunc, *http.Response, <-chan sseEvent) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, tsURL+"/api/v2/event-source", nil)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if org != "" {
		req.Header.Set("X-Ctx-Org-Id", org)
	}
	if lastID != "" {
		req.Header.Set("Last-Event-ID", lastID)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		cancel()
		t.Fatalf("open stream: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		resp.Body.Close()
		cancel()
		t.Fatalf("open stream: status %d, want 200 (body: %s)", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "text/event-stream") {
		resp.Body.Close()
		cancel()
		t.Fatalf("open stream: content-type %q, want text/event-stream", ct)
	}
	ch := make(chan sseEvent, 1024)
	go parseSSEStream(t, resp.Body, ch)
	return cancel, resp, ch
}

func addNodeEvents(t *testing.T, log *MemoryLog, org string, n int, base time.Time) []store.Event {
	t.Helper()
	ctx := context.Background()
	out := make([]store.Event, 0, n)
	for i := 0; i < n; i++ {
		snap := store.NodeSnapshot{
			Instance: "lab", Org: org, NodeID: fmt.Sprintf("node-%03d", i),
			Reachability: "reachable", Health: "ok",
			LastSeen: base.Add(time.Duration(i) * time.Second), Version: int64(i + 1),
		}
		ev, err := log.AppendEvent(ctx, snap)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, ev)
	}
	return out
}

func TestEventSourceAuthMatrix(t *testing.T) {
	now := time.Now()
	log := NewMemoryLog()
	srv, kid, secret, _ := eventTestServer(log, now)
	done := make(chan struct{})
	var closeOnce sync.Once
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srv.Handler().ServeHTTP(w, r)
		closeOnce.Do(func() { close(done) })
	}))
	defer ts.Close()

	good := eventToken(t, kid, secret, now, "cid-stable-1")
	expiredClaims := Claims{Iss: "beacon-test", CID: "cid-stable-1", AppVer: "1.0.0", Aud: Audience, IAT: now.Add(-2 * time.Hour).Unix(), Exp: now.Add(-time.Hour).Unix()}
	expired, _ := Sign(kid, secret, expiredClaims)
	badAud := validClaims(now)
	badAud.Aud = "evil.example.com"
	badAudTok, _ := Sign(kid, secret, badAud)
	noCID := validClaims(now)
	noCID.CID = ""
	noCIDTok, _ := Sign(kid, secret, noCID)

	badSig := good[:len(good)-2] + "AA"

	get := func(token, query string, method string) *http.Response {
		req, _ := http.NewRequest(method, ts.URL+"/api/v2/event-source"+query, nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp
	}

	for name, tok := range map[string]string{
		"no-token":    "",
		"bad-scheme":  "x",
		"bad-sig":     badSig,
		"expired":     expired,
		"bad-aud":     badAudTok,
		"missing-cid": noCIDTok,
	} {
		token := tok
		if name == "bad-scheme" {
			req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v2/event-source", nil)
			req.Header.Set("Authorization", "Token "+good)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Errorf("%s = %d, want 401", name, resp.StatusCode)
			}
			continue
		}
		if resp := get(token, "", http.MethodGet); resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s = %d, want 401", name, resp.StatusCode)
		}
	}
	if resp := get(good, "?token="+good, http.MethodGet); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("query-token = %d, want 401", resp.StatusCode)
	}
	if resp := get(good, "", http.MethodPost); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST = %d, want 405", resp.StatusCode)
	}

	// Valid: 200 event-stream with the stable connection id echoed.
	cancel, resp, _ := openStream(t, ts.URL, good, "", "")
	defer cancel()
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid GET = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("Content-Type = %q, want text/event-stream", ct)
	}
	if cid := resp.Header.Get("X-Connection-ID"); cid != "cid-stable-1" {
		t.Fatalf("X-Connection-ID = %q, want stable cid", cid)
	}
	// Same token, second connection: same stable cid.
	cancel2, resp2, _ := openStream(t, ts.URL, good, "", "")
	defer cancel2()
	defer resp2.Body.Close()
	if cid := resp2.Header.Get("X-Connection-ID"); cid != "cid-stable-1" {
		t.Fatalf("reconnect X-Connection-ID = %q, want stable cid", cid)
	}
}

func TestEventSourceTrailingSlash(t *testing.T) {
	now := time.Now()
	srv, kid, secret, _ := eventTestServer(NewMemoryLog(), now)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v2/event-source/", nil)
	req.Header.Set("Authorization", "Bearer "+eventToken(t, kid, secret, now, "cid-1"))
	ctx, cancel := context.WithCancel(context.Background())
	req = req.WithContext(ctx)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	defer cancel()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("trailing slash GET = %d, want 200", resp.StatusCode)
	}
}

func TestEventSourceOrgScoping(t *testing.T) {
	now := time.Now()
	base := now.Add(-time.Minute)
	log := NewMemoryLog()
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		snap := store.NodeSnapshot{Instance: "lab", Org: "org-sim", NodeID: fmt.Sprintf("sim-%d", i), LastSeen: base}
		if _, err := log.AppendEvent(ctx, snap); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 2; i++ {
		snap := store.NodeSnapshot{Instance: "lab", Org: "org-other", NodeID: fmt.Sprintf("other-%d", i), LastSeen: base}
		if _, err := log.AppendEvent(ctx, snap); err != nil {
			t.Fatal(err)
		}
	}
	srv, kid, secret, _ := eventTestServer(log, now)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	tok := eventToken(t, kid, secret, now, "cid-org")

	// org-sim replay from seq 0: only org-sim events follow.
	cancel, resp, ch := openStream(t, ts.URL, tok, "org-sim", FormatEventID(0))
	defer cancel()
	defer resp.Body.Close()
	evs := collectSSE(t, ch, 2, 5*time.Second)
	cancel()
	resp.Body.Close()
	for _, ev := range evs {
		if ev.typ == "reset" {
			t.Fatalf("org-sim got unexpected reset: %+v", ev)
		}
		var snap store.NodeSnapshot
		if err := json.Unmarshal([]byte(ev.data), &snap); err != nil {
			t.Fatal(err)
		}
		if snap.Org != "org-sim" {
			t.Fatalf("org-sim leaked %+v", snap)
		}
	}
	if evs[0].id != FormatEventID(1) || evs[1].id != FormatEventID(2) {
		t.Fatalf("org-sim replay ids = %q,%q, want evt-1,evt-2 in order", evs[0].id, evs[1].id)
	}

	// Cross-org cursor: the org-other client presenting an org-sim id must
	// get a reset, never the other org's payload.
	cancel2, resp2, ch2 := openStream(t, ts.URL, tok, "org-other", FormatEventID(0))
	defer cancel2()
	defer resp2.Body.Close()
	evs2 := collectSSE(t, ch2, 1, 5*time.Second)
	cancel2()
	resp2.Body.Close()
	if evs2[0].typ != "reset" {
		t.Fatalf("cross-org cursor: first event = %+v, want reset", evs2[0])
	}
	if strings.Contains(evs2[0].data, "org-sim") {
		t.Fatalf("cross-org reset leaked payload: %q", evs2[0].data)
	}

	// Empty org replays every organization.
	cancel3, resp3, ch3 := openStream(t, ts.URL, tok, "", FormatEventID(0))
	defer cancel3()
	defer resp3.Body.Close()
	evs3 := collectSSE(t, ch3, 4, 5*time.Second)
	cancel3()
	resp3.Body.Close()
	for i, ev := range evs3 {
		if want := FormatEventID(uint64(i + 1)); ev.id != want {
			t.Fatalf("unscoped replay[%d] = %q, want %q (stable ordered ids)", i, ev.id, want)
		}
	}
}

func TestEventSourceReplayOrderedNoDuplicates(t *testing.T) {
	now := time.Now()
	log := NewMemoryLog()
	addNodeEvents(t, log, "org-sim", 5, now.Add(-time.Minute))
	srv, kid, secret, _ := eventTestServer(log, now)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	tok := eventToken(t, kid, secret, now, "cid-replay")

	cancel, resp, ch := openStream(t, ts.URL, tok, "org-sim", FormatEventID(1))
	defer cancel()
	defer resp.Body.Close()
	// Replay seq 2..4, then two live appends land on the same stream.
	evs := collectSSE(t, ch, 3, 5*time.Second)
	addNodeEvents(t, log, "org-sim", 2, now)
	evs = append(evs, collectSSE(t, ch, 2, 5*time.Second)...)

	seen := map[string]bool{}
	var last int64 = -1
	for i, ev := range evs {
		if ev.typ == "reset" {
			t.Fatalf("unexpected reset at %d: %+v", i, ev)
		}
		seq, err := ParseEventID(ev.id)
		if err != nil {
			t.Fatalf("event %d has unstable id %q", i, ev.id)
		}
		if seen[ev.id] {
			t.Fatalf("duplicate delivery of %q", ev.id)
		}
		seen[ev.id] = true
		if seq <= last {
			t.Fatalf("out of order at %d: %q after seq %d", i, ev.id, last)
		}
		last = seq
		if ev.typ != "node.upserted" {
			t.Fatalf("event %d type = %q, want node.upserted", i, ev.typ)
		}
	}
	if len(evs) != 5 {
		t.Fatalf("got %d events, want 5 (replay 3 + live 2)", len(evs))
	}
}

func TestEventSourceReconnectNoRedelivery(t *testing.T) {
	now := time.Now()
	log := NewMemoryLog()
	addNodeEvents(t, log, "org-sim", 3, now.Add(-time.Minute))
	srv, kid, secret, _ := eventTestServer(log, now)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	tok := eventToken(t, kid, secret, now, "cid-reconnect")

	// Phase 1: replay from the beginning.
	cancel, resp, ch := openStream(t, ts.URL, tok, "org-sim", FormatEventID(0))
	defer cancel()
	defer resp.Body.Close()
	first := collectSSE(t, ch, 2, 5*time.Second)
	cancel()
	resp.Body.Close()
	last := first[len(first)-1].id

	// Phase 2: reconnect at the last delivered id; only the new event arrives.
	ctx := context.Background()
	snap := store.NodeSnapshot{Instance: "lab", Org: "org-sim", NodeID: "node-new", LastSeen: now}
	if _, err := log.AppendEvent(ctx, snap); err != nil {
		t.Fatal(err)
	}
	cancel2, resp2, ch2 := openStream(t, ts.URL, tok, "org-sim", last)
	defer cancel2()
	defer resp2.Body.Close()
	next := collectSSE(t, ch2, 1, 5*time.Second)
	cancel2()
	resp2.Body.Close()
	if next[0].id == last || next[0].id == first[0].id {
		t.Fatalf("reconnect redelivered %q", next[0].id)
	}
	var got store.NodeSnapshot
	if err := json.Unmarshal([]byte(next[0].data), &got); err != nil {
		t.Fatal(err)
	}
	if got.NodeID != "node-new" {
		t.Fatalf("reconnect delivered %+v, want the single new event", got)
	}
}

func TestEventSourceBeyondWindowResets(t *testing.T) {
	now := time.Now()

	t.Run("expired-age", func(t *testing.T) {
		log := NewMemoryLog()
		ctx := context.Background()
		old := store.NodeSnapshot{Instance: "lab", Org: "org-sim", NodeID: "stale", LastSeen: now.Add(-61 * time.Minute)}
		stale, err := log.AppendEvent(ctx, old)
		if err != nil {
			t.Fatal(err)
		}
		srv, kid, secret, _ := eventTestServer(log, now)
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()
		tok := eventToken(t, kid, secret, now, "cid-age")

		cancel, resp, ch := openStream(t, ts.URL, tok, "org-sim", stale.EventID)
		defer cancel()
		defer resp.Body.Close()
		first := collectSSE(t, ch, 1, 5*time.Second)
		if first[0].typ != "reset" {
			t.Fatalf("stale cursor: first = %+v, want reset", first[0])
		}
		var rp struct {
			Reason string `json:"reason"`
			CID    string `json:"cid"`
			Latest string `json:"latest"`
		}
		if err := json.Unmarshal([]byte(first[0].data), &rp); err != nil {
			t.Fatal(err)
		}
		if rp.Reason != "event-window-expired" || rp.CID != "cid-age" || rp.Latest != stale.EventID {
			t.Fatalf("reset payload = %+v", rp)
		}
		// The stream continues live after the reset on the same connection.
		fresh := store.NodeSnapshot{Instance: "lab", Org: "org-sim", NodeID: "fresh", LastSeen: now}
		live, err := log.AppendEvent(ctx, fresh)
		if err != nil {
			t.Fatal(err)
		}
		next := collectSSE(t, ch, 1, 5*time.Second)
		if next[0].id != live.EventID || next[0].typ != "node.upserted" {
			t.Fatalf("post-reset live = %+v, want %q", next[0], live.EventID)
		}
	})

	t.Run("expired-depth", func(t *testing.T) {
		log := NewMemoryLog()
		addNodeEvents(t, log, "org-sim", 8, now.Add(-time.Minute))
		srv, kid, secret, _ := eventTestServer(log, now)
		srv.MaxReplayEvents = 5
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()
		tok := eventToken(t, kid, secret, now, "cid-depth")

		// Gap 7 > 5: reset. Gap 4 <= 5: full replay.
		cancel, resp, ch := openStream(t, ts.URL, tok, "org-sim", FormatEventID(0))
		defer cancel()
		defer resp.Body.Close()
		first := collectSSE(t, ch, 1, 5*time.Second)
		cancel()
		resp.Body.Close()
		if first[0].typ != "reset" {
			t.Fatalf("deep cursor: first = %+v, want reset", first[0])
		}
		cancel2, resp2, ch2 := openStream(t, ts.URL, tok, "org-sim", FormatEventID(3))
		defer cancel2()
		defer resp2.Body.Close()
		rest := collectSSE(t, ch2, 4, 5*time.Second)
		cancel2()
		resp2.Body.Close()
		for i, ev := range rest {
			if want := FormatEventID(uint64(i + 4)); ev.id != want {
				t.Fatalf("within-window replay[%d] = %q, want %q", i, ev.id, want)
			}
		}
	})

	t.Run("unknown-cursor", func(t *testing.T) {
		log := NewMemoryLog()
		addNodeEvents(t, log, "org-sim", 2, now.Add(-time.Minute))
		srv, kid, secret, _ := eventTestServer(log, now)
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()
		tok := eventToken(t, kid, secret, now, "cid-unknown")
		cancel, resp, ch := openStream(t, ts.URL, tok, "org-sim", FormatEventID(9999))
		defer cancel()
		defer resp.Body.Close()
		first := collectSSE(t, ch, 1, 5*time.Second)
		if first[0].typ != "reset" {
			t.Fatalf("unknown cursor: first = %+v, want reset", first[0])
		}
	})
}

func TestEventSourceMalformedCursor(t *testing.T) {
	now := time.Now()
	srv, kid, secret, _ := eventTestServer(NewMemoryLog(), now)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	tok := eventToken(t, kid, secret, now, "cid-1")
	for _, bad := range []string{"garbage", "evt-abc", "evt--1", "42"} {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v2/event-source", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Last-Event-ID", bad)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("cursor %q = %d, want 400", bad, resp.StatusCode)
		}
	}
}

func TestEventSourceOrderingUnderConcurrentWrites(t *testing.T) {
	now := time.Now()
	log := NewMemoryLog()
	srv, kid, secret, _ := eventTestServer(log, now)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	tok := eventToken(t, kid, secret, now, "cid-concurrent")

	// Live subscription first: the tip is empty, so every concurrent append
	// must arrive exactly once and in seq order.
	cancel, resp, ch := openStream(t, ts.URL, tok, "", "")
	defer cancel()
	defer resp.Body.Close()

	const writers, perWriter = 8, 25
	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perWriter; i++ {
				snap := store.NodeSnapshot{
					Instance: "lab", Org: "org-sim",
					NodeID:   fmt.Sprintf("w%d-n%d", w, i),
					LastSeen: now,
				}
				if _, err := log.AppendEvent(context.Background(), snap); err != nil {
					t.Error(err)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	if latest, err := log.LatestSeq(context.Background(), ""); err != nil || latest != int64(writers*perWriter)-1 {
		t.Fatalf("log tip = %d, %v; want %d (write-side loss)", latest, err, writers*perWriter-1)
	}

	evs := collectSSEPartial(t, ch, writers*perWriter, 15*time.Second)
	seen := map[string]bool{}
	var last int64 = -1
	for _, ev := range evs {
		if ev.typ == "reset" {
			t.Fatalf("unexpected reset: %+v", ev)
		}
		seq, err := ParseEventID(ev.id)
		if err != nil {
			t.Fatalf("unstable id %q", ev.id)
		}
		if seen[ev.id] {
			t.Fatalf("duplicate %q under concurrent writes", ev.id)
		}
		seen[ev.id] = true
		if seq <= last {
			t.Fatalf("out of order: %q after seq %d", ev.id, last)
		}
		last = seq
	}
	var missing []string
	for i := uint64(0); i < uint64(writers*perWriter); i++ {
		id := FormatEventID(i)
		if !seen[id] {
			missing = append(missing, id)
		}
	}
	if len(missing) > 0 {
		t.Fatalf("delivered %d/%d; missing %v (last seq %d)",
			len(evs), writers*perWriter, missing, last)
	}
}

// collectSSEPartial drains up to timeout and returns whatever arrived,
// so a loss failure names the missing ids instead of just a count.
func collectSSEPartial(t *testing.T, ch <-chan sseEvent, want int, timeout time.Duration) []sseEvent {
	t.Helper()
	var out []sseEvent
	deadline := time.After(timeout)
	for len(out) < want {
		select {
		case ev, ok := <-ch:
			if !ok {
				return out
			}
			out = append(out, ev)
		case <-deadline:
			return out
		}
	}
	return out
}

// stallWriter simulates a slow consumer at the HTTP layer: every body write
// drains slowly, so a producer that outruns it must hit the bounded queue
// and disconnect instead of buffering the backlog.
type stallWriter struct {
	header http.Header
	status int
	mu     sync.Mutex
	writes int
	delay  time.Duration
}

func (w *stallWriter) Header() http.Header { return w.header }
func (w *stallWriter) WriteHeader(s int)   { w.status = s }
func (w *stallWriter) Write(b []byte) (int, error) {
	time.Sleep(w.delay)
	w.mu.Lock()
	w.writes++
	w.mu.Unlock()
	return len(b), nil
}
func (w *stallWriter) Flush() {}
func (w *stallWriter) count() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.writes
}

func TestEventSourceSlowConsumerDisconnects(t *testing.T) {
	now := time.Now()
	log := NewMemoryLog()
	addNodeEvents(t, log, "org-sim", 10, now.Add(-time.Minute))
	srv, kid, secret, _ := eventTestServer(log, now)
	srv.BufferSize = 1
	srv.PollInterval = time.Millisecond
	srv.KeepaliveInterval = time.Hour

	tok := eventToken(t, kid, secret, now, "cid-slow")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "/api/v2/event-source", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Last-Event-ID", FormatEventID(0))

	w := &stallWriter{header: make(http.Header), delay: 50 * time.Millisecond}
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.Handler().ServeHTTP(w, req)
	}()
	select {
	case <-done:
		// The server disconnected the stalled consumer on its own: the
		// bounded queue filled instead of growing with the backlog.
	case <-time.After(10 * time.Second):
		t.Fatal("slow consumer was not disconnected: handler never returned (unbounded buffering?)")
	}
	if w.status != http.StatusOK {
		t.Fatalf("status = %d, want 200 before slow disconnect", w.status)
	}
	// 10 events were replayable but the drain stalls at 50ms/write while the
	// producer outruns it in microseconds: a bounded queue (cap 1) must stop
	// after a handful of writes. Draining all 10 (+retry) would prove the
	// backlog was buffered instead of disconnected.
	if n := w.count(); n > 4 {
		t.Fatalf("slow consumer got %d body writes, want <= 4 (bounded queue must disconnect)", n)
	}
}

func TestEventSourceGracefulClose(t *testing.T) {
	now := time.Now()
	log := NewMemoryLog()
	ctx := context.Background()
	for _, id := range []string{"n1", "n2"} {
		snap := store.NodeSnapshot{Instance: "lab", Org: "org-sim", NodeID: id, LastSeen: now.Add(-time.Minute)}
		if _, err := log.AppendEvent(ctx, snap); err != nil {
			t.Fatal(err)
		}
	}
	srv, kid, secret, _ := eventTestServer(log, now)
	closed := make(chan struct{})
	var once sync.Once
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srv.Handler().ServeHTTP(w, r)
		once.Do(func() { close(closed) })
	}))
	defer ts.Close()
	tok := eventToken(t, kid, secret, now, "cid-close")

	cancel, resp, ch := openStream(t, ts.URL, tok, "org-sim", FormatEventID(0))
	defer cancel()
	defer resp.Body.Close()
	collectSSE(t, ch, 1, 5*time.Second)
	// Client goes away: the handler (and its producer goroutine) must exit.
	cancel()
	resp.Body.Close()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("handler did not return after client close (goroutine leak?)")
	}
}

func TestEventIDFormatRoundTrip(t *testing.T) {
	for _, seq := range []uint64{0, 1, 9, 10, 9999, 10000, 1000000} {
		id := FormatEventID(seq)
		got, err := ParseEventID(id)
		if err != nil || uint64(got) != seq {
			t.Fatalf("round trip %d -> %q -> %d,%v", seq, id, got, err)
		}
	}
	// Zero-padded ids order lexically by seq.
	prev := ""
	for seq := uint64(0); seq < 200; seq++ {
		id := FormatEventID(seq)
		if id <= prev {
			t.Fatalf("ids not ordered: %q after %q", id, prev)
		}
		prev = id
	}
	for _, bad := range []string{"", "evt-", "evt-abc", "42", "evt--1"} {
		if _, err := ParseEventID(bad); err == nil {
			t.Fatalf("ParseEventID(%q) = nil, want error", bad)
		}
	}
}
