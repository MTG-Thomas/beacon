package live

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/agentwire"
	"github.com/MTG-Thomas/beacon/manager/internal/fleet"
)

var (
	edge   = fleet.Key{Site: "lab", Target: "edge-1"}
	closet = fleet.Key{Site: "lab", Target: "edge-2"}
	signer = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
)

const readTimeout = time.Second

type intake struct {
	mu   sync.Mutex
	runs []string
	keys []fleet.Key
	err  error
}

func (i *intake) AcceptLive(_ context.Context, key fleet.Key, run string, _ time.Time, _ []byte) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.runs, i.keys = append(i.runs, run), append(i.keys, key)
	return i.err
}

type site struct {
	*testing.T
	hub    *Hub
	store  *intake
	server *httptest.Server
	stamp  atomic.Int64
}

func start(t *testing.T, change func(*Hub)) *site {
	t.Helper()
	store := &intake{}
	hub := New(store, []fleet.Agent{{ID: "lab-agent", PublicKey: signer.Public().(ed25519.PublicKey), Targets: []fleet.Key{edge, closet}}})
	hub.hold, hub.answer = 10*time.Second, 10*time.Second
	if change != nil {
		change(hub)
	}
	server := httptest.NewUnstartedServer(hub)
	// Shorter than a poll, as in the manager. It also covers the TLS handshake.
	server.Config.ReadTimeout = readTimeout
	server.StartTLS()
	t.Cleanup(server.Close)
	s := &site{T: t, hub: hub, store: store, server: server}
	s.stamp.Store(time.Now().UnixMilli())
	return s
}

func (s *site) send(ctx context.Context, request agentwire.Request) (int, []byte) {
	body, _ := json.Marshal(request)
	return s.post(ctx, "lab-agent", signer, time.UnixMilli(s.stamp.Add(1)), body)
}

func (s *site) post(ctx context.Context, agent string, key ed25519.PrivateKey, at time.Time, body []byte) (int, []byte) {
	req, _ := http.NewRequestWithContext(ctx, "POST", s.server.URL+agentwire.Path, bytes.NewReader(body))
	stamp, sig := agentwire.Sign(key, agent, at, body)
	req.Header.Set(agentwire.HeaderAgent, agent)
	req.Header.Set(agentwire.HeaderTime, stamp)
	req.Header.Set(agentwire.HeaderSignature, sig)
	res, err := s.server.Client().Do(req)
	if err != nil {
		return 0, nil
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	return res.StatusCode, raw
}

func (s *site) online() {
	s.Helper()
	for range 200 {
		if _, ok := s.hub.Online(edge); ok {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	s.Fatal("the agent never connected")
}

// answer polls until one job arrives and replies to it.
func (s *site) answer(reply func(agentwire.Job) agentwire.Request) <-chan int {
	status := make(chan int, 1)
	go func() {
		for range 20 {
			code, raw := s.send(context.Background(), agentwire.Request{Op: agentwire.OpPoll})
			if code == http.StatusNoContent {
				continue
			}
			var job agentwire.Job
			_ = json.Unmarshal(raw, &job)
			code, _ = s.send(context.Background(), reply(job))
			status <- code
			return
		}
		status <- 0
	}()
	return status
}

func observed(job agentwire.Job) agentwire.Request {
	return agentwire.Request{Op: agentwire.OpResult, Job: job.ID, Observation: json.RawMessage(`{"ok":true}`)}
}

func TestRefreshReturnsOnceTheReadingIsStored(t *testing.T) {
	s := start(t, nil)
	status := s.answer(observed)
	s.online()
	time.Sleep(readTimeout + 250*time.Millisecond)
	if err := s.hub.Refresh(t.Context(), edge); err != nil {
		t.Fatal(err)
	}
	if code := <-status; code != http.StatusNoContent {
		t.Fatal(code)
	}
	if len(s.store.runs) != 1 || s.store.keys[0] != edge {
		t.Fatal(s.store.runs, s.store.keys)
	}
	// A second click right away gets the reading that just arrived.
	if err := s.hub.Refresh(t.Context(), edge); err != nil || len(s.store.runs) != 1 {
		t.Fatal(err, s.store.runs)
	}
}

func TestSimultaneousRefreshesShareOneRead(t *testing.T) {
	s := start(t, nil)
	s.answer(func(j agentwire.Job) agentwire.Request {
		time.Sleep(200 * time.Millisecond)
		return observed(j)
	})
	s.online()
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if err := s.hub.Refresh(t.Context(), edge); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if len(s.store.runs) != 1 {
		t.Fatal(s.store.runs)
	}
}

func TestRefusalsReachTheCaller(t *testing.T) {
	for refused, want := range map[string]error{
		agentwire.RefusedLogin: ErrLogin, agentwire.RefusedNoLogin: ErrLogin,
		agentwire.RefusedRead: ErrFailed, agentwire.RefusedUnassigned: ErrUnassigned, "new code": ErrFailed,
	} {
		s := start(t, nil)
		s.answer(func(j agentwire.Job) agentwire.Request {
			return agentwire.Request{Op: agentwire.OpResult, Job: j.ID, Refused: refused}
		})
		s.online()
		if err := s.hub.Refresh(t.Context(), edge); !errors.Is(err, want) || len(s.store.runs) != 0 {
			t.Errorf("%s: %v", refused, err)
		}
	}
}

func TestRejectedObservationFailsTheRefresh(t *testing.T) {
	s := start(t, nil)
	s.store.err = errors.New("mismatched serial")
	status := s.answer(observed)
	s.online()
	if err := s.hub.Refresh(t.Context(), edge); !errors.Is(err, ErrFailed) {
		t.Fatal(err)
	}
	if code := <-status; code != http.StatusUnprocessableEntity {
		t.Fatal(code)
	}
}

func TestOfflineUnassignedAndSilentAgents(t *testing.T) {
	s := start(t, func(h *Hub) { h.answer = 150 * time.Millisecond })
	if err := s.hub.Refresh(t.Context(), edge); !errors.Is(err, ErrOffline) {
		t.Fatal(err)
	}
	if err := s.hub.Refresh(t.Context(), fleet.Key{Site: "lab", Target: "other"}); !errors.Is(err, ErrUnassigned) {
		t.Fatal(err)
	}
	go s.send(context.Background(), agentwire.Request{Op: agentwire.OpPoll}) // takes the job and never answers
	s.online()
	if err := s.hub.Refresh(t.Context(), edge); !errors.Is(err, ErrTimeout) {
		t.Fatal(err)
	}
	// The abandoned job is closed: a late answer changes nothing.
	if code, _ := s.send(t.Context(), agentwire.Request{Op: agentwire.OpResult, Job: "gone"}); code != http.StatusGone {
		t.Fatal(code)
	}
}

func TestOnlyTheNewestPollGetsAJob(t *testing.T) {
	s := start(t, nil)
	first := make(chan int, 1)
	go func() {
		code, _ := s.send(context.Background(), agentwire.Request{Op: agentwire.OpPoll})
		first <- code
	}()
	s.online()
	s.answer(observed)
	// Not 204: two copies of an agent would displace each other nonstop.
	if code := <-first; code != http.StatusConflict {
		t.Fatal("the replaced poll must make its agent wait", code)
	}
	if err := s.hub.Refresh(t.Context(), edge); err != nil {
		t.Fatal(err)
	}
}

func TestTwoSwitchesAtOnce(t *testing.T) {
	s := start(t, nil)
	go func() {
		var wg sync.WaitGroup
		for range 2 {
			_, raw := s.send(context.Background(), agentwire.Request{Op: agentwire.OpPoll})
			var job agentwire.Job
			_ = json.Unmarshal(raw, &job)
			wg.Go(func() { s.send(context.Background(), observed(job)) })
		}
		wg.Wait()
	}()
	s.online()
	var wg sync.WaitGroup
	for _, k := range []fleet.Key{edge, closet} {
		wg.Go(func() {
			if err := s.hub.Refresh(t.Context(), k); err != nil {
				t.Error(k, err)
			}
		})
	}
	wg.Wait()
	if len(s.store.runs) != 2 {
		t.Fatal(s.store.keys)
	}
}

func TestAuthentication(t *testing.T) {
	s := start(t, func(h *Hub) { h.hold = 20 * time.Millisecond })
	body := []byte(`{"op":"poll"}`)
	at := time.Now()
	if code, _ := s.post(t.Context(), "lab-agent", signer, at, body); code != http.StatusNoContent {
		t.Fatal(code)
	}
	stranger := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32))
	for name, got := range map[string]func() (int, []byte){
		"replay":       func() (int, []byte) { return s.post(t.Context(), "lab-agent", signer, at, body) },
		"stranger":     func() (int, []byte) { return s.post(t.Context(), "lab-agent", stranger, at.Add(1e6), body) },
		"unknown name": func() (int, []byte) { return s.post(t.Context(), "nobody", signer, at.Add(2e6), body) },
		"old":          func() (int, []byte) { return s.post(t.Context(), "lab-agent", signer, at.Add(-2*time.Minute), body) },
		"not JSON":     func() (int, []byte) { return s.post(t.Context(), "lab-agent", signer, at.Add(3e6), []byte("{")) },
		"oversized": func() (int, []byte) {
			return s.post(t.Context(), "lab-agent", signer, at.Add(4e6), make([]byte, agentwire.MaxBody+1))
		},
	} {
		if code, _ := got(); code != http.StatusUnauthorized {
			t.Errorf("%s: %d", name, code)
		}
	}
	if code, _ := s.post(t.Context(), "lab-agent", signer, at.Add(5e6), []byte(`{"op":"write"}`)); code != http.StatusBadRequest {
		t.Error("accepted an unknown operation", code)
	}
	for _, r := range []*http.Request{
		httptest.NewRequest("GET", "https://beacon"+agentwire.Path, nil),
		httptest.NewRequest("POST", "http://beacon"+agentwire.Path, nil),
		httptest.NewRequest("POST", "https://beacon"+agentwire.Path+"?x=1", nil),
	} {
		w := httptest.NewRecorder()
		s.hub.ServeHTTP(w, r)
		if w.Code != http.StatusMethodNotAllowed && w.Code != http.StatusNotFound {
			t.Error(r.Method, r.URL, w.Code)
		}
	}
}

func TestLaterReadingIsReported(t *testing.T) {
	s := start(t, nil)
	s.store.err = fleet.ErrSuperseded
	status := s.answer(observed)
	s.online()
	if err := s.hub.Refresh(t.Context(), edge); !errors.Is(err, ErrOlder) {
		t.Fatal(err)
	}
	if code := <-status; code != http.StatusNoContent {
		t.Fatal(code)
	}
}

func TestShutdownEndsIdlePolls(t *testing.T) {
	s := start(t, func(h *Hub) { h.hold = time.Minute })
	go s.send(context.Background(), agentwire.Request{Op: agentwire.OpPoll})
	s.online()
	began := time.Now()
	if err := s.server.Config.Shutdown(t.Context()); err != nil || time.Since(began) > 5*time.Second {
		t.Fatal(err, time.Since(began))
	}
	w := httptest.NewRecorder()
	s.hub.poll(w, httptest.NewRequest("POST", "https://beacon"+agentwire.Path, nil), s.hub.agents["lab-agent"])
	if w.Code != http.StatusServiceUnavailable {
		t.Fatal("accepted a poll while stopping", w.Code)
	}
}

func TestShutdownEndsOpenRefreshes(t *testing.T) {
	s := start(t, func(h *Hub) { h.hold, h.answer = time.Minute, time.Minute })
	go s.send(context.Background(), agentwire.Request{Op: agentwire.OpPoll})
	s.online()
	done := make(chan error, 1)
	go func() { done <- s.hub.Refresh(context.Background(), edge) }()
	for range 200 {
		s.hub.mu.Lock()
		open := len(s.hub.agents["lab-agent"].open)
		s.hub.mu.Unlock()
		if open == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	s.hub.stop()
	select {
	case err := <-done:
		if !errors.Is(err, ErrOffline) {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a refresh outlived the shutdown")
	}
	if err := s.hub.Refresh(t.Context(), closet); !errors.Is(err, ErrOffline) {
		t.Fatal("accepted a refresh while stopping", err)
	}
}

func TestReplayMemoryIsBounded(t *testing.T) {
	hub := New(&intake{}, []fleet.Agent{{ID: "a", Targets: []fleet.Key{edge}}})
	a, now := hub.agents["a"], time.Now()
	for i := range maxReplays {
		if !hub.unused(a, strconv.Itoa(i), now) {
			t.Fatal("refused a new request", i)
		}
	}
	if hub.unused(a, "one more", now) || hub.unused(a, "0", now) {
		t.Fatal("accepted a replay or grew without limit")
	}
	later := now.Add(2*agentwire.MaxSkew + time.Second)
	if !hub.unused(a, "later", later) || len(a.replays) != 1 {
		t.Fatal("never recovers", len(a.replays))
	}
}

func TestReadingAgentStaysOnline(t *testing.T) {
	s := start(t, nil)
	go s.send(context.Background(), agentwire.Request{Op: agentwire.OpPoll})
	s.online()
	go func() { _ = s.hub.Refresh(context.Background(), edge) }()
	s.hub.now = func() time.Time { return time.Now().Add(reconnectWithin + time.Second) }
	for range 200 {
		s.hub.mu.Lock()
		a := s.hub.agents["lab-agent"]
		taken := len(a.open) == 1 && len(a.queue) == 0 && a.drop == nil
		s.hub.mu.Unlock()
		if taken {
			if _, online := s.hub.Online(edge); !online {
				t.Fatal("an agent that is reading looks offline")
			}
			s.hub.mu.Lock()
			s.hub.now = func() time.Time { return time.Now().Add(answerWithin + 3*reconnectWithin) }
			s.hub.mu.Unlock()
			if _, online := s.hub.Online(edge); online {
				t.Fatal("an agent that never came back looks online")
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the job was never taken")
}

func TestNoAgentsNoHub(t *testing.T) {
	if New(&intake{}, nil) != nil {
		t.Fatal("created a hub without agents")
	}
}
