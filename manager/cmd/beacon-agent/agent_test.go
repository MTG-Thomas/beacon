package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/agentwire"
	"github.com/MTG-Thomas/beacon/manager/internal/c1200"
	"github.com/MTG-Thomas/beacon/manager/internal/fleet"
	"github.com/MTG-Thomas/beacon/manager/internal/live"
)

const password = "synthetic-switch-password"

var edge = fleet.Key{Site: "lab", Target: "edge-1"}

type intake struct {
	mu  sync.Mutex
	raw []string
}

func (i *intake) AcceptLive(_ context.Context, key fleet.Key, _ string, _ time.Time, raw []byte) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	if key != edge {
		return errors.New("wrong switch")
	}
	i.raw = append(i.raw, string(raw))
	return nil
}

type lab struct {
	*testing.T
	hub    *live.Hub
	store  *intake
	agent  *agent
	dir    string
	logs   *logs
	login  atomic.Pointer[agentwire.Login]
	asked  atomic.Int32
	reads  atomic.Int32
	result func(agentwire.Login) ([]byte, error)
	extra  string        // further logins in the reply
	hold   chan struct{} // blocks the logins endpoint until closed
}

type logs struct {
	mu    sync.Mutex
	lines []string
}

func (l *logs) add(line string) { l.mu.Lock(); defer l.mu.Unlock(); l.lines = append(l.lines, line) }
func (l *logs) all() string     { l.mu.Lock(); defer l.mu.Unlock(); return strings.Join(l.lines, "\n") }

func newLab(t *testing.T) *lab {
	t.Helper()
	l := &lab{T: t, store: &intake{}, dir: t.TempDir(), logs: &logs{}}
	k, err := createKeys(l.dir)
	if err != nil {
		t.Fatal(err)
	}
	l.login.Store(&agentwire.Login{Username: "reader", Password: password, ExpiresAt: time.Now().Add(24 * time.Hour).Unix()})
	l.result = func(agentwire.Login) ([]byte, error) { return []byte("{\"reading\":1}\n"), nil }
	l.hub = live.New(l.store, []fleet.Agent{{ID: "lab-agent", PublicKey: k.signing.Public().(ed25519.PublicKey), Targets: []fleet.Key{edge}}})
	manager := httptest.NewTLSServer(l.hub)
	t.Cleanup(manager.Close)
	logins := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.asked.Add(1)
		if l.hold != nil {
			<-l.hold
		}
		var req map[string]string
		raw, _ := io.ReadAll(r.Body)
		sig, _ := base64.StdEncoding.DecodeString("")
		if json.Unmarshal(raw, &req) == nil {
			sig, _ = base64.StdEncoding.DecodeString(req["signature"])
		}
		if r.Header.Get("X-Bifrost-Key") != "endpoint-key-0123456789" ||
			!ed25519.Verify(k.signing.Public().(ed25519.PublicKey), agentwire.LoginsMessage(req["agent"], req["stamp"]), sig) {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		sealed, _ := agentwire.SealLogin(k.sealing.PublicKey(), "lab-agent", "lab", "edge-1", *l.login.Load())
		fmt.Fprintf(w, `{"status":"Success","execution_id":"x","result":{"logins":[{"site":"lab","target_id":"edge-1","sealed":%q}%s]}}`, sealed, l.extra)
	}))
	t.Cleanup(logins.Close)
	c := config{Agent: "lab-agent", Manager: manager.URL, Logins: logins.URL + "/logins", LoginsKey: "endpoint-key-0123456789"}
	targets := map[targetKey]target{{"lab", "edge-1"}: {Site: "lab", TargetID: "edge-1", IP: "192.0.2.7", Protocol: "sg-xml", PinSHA256: strings.Repeat("a", 64)}}
	l.agent = newAgent(c, k, targets, l.logs.add)
	l.agent.client.Transport = manager.Client().Transport
	l.agent.vault.client.Transport = logins.Client().Transport
	l.agent.gap = 0
	l.agent.readers = map[string]reader{"sg-xml": func(_ context.Context, _ target, login agentwire.Login) ([]byte, error) {
		l.reads.Add(1)
		return l.result(login)
	}}
	return l
}

func (l *lab) run() {
	l.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { l.agent.run(ctx); close(done) }()
	l.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			l.Error("the agent did not stop")
		}
	})
	l.until("connect", func() bool {
		_, online := l.hub.Online(edge)
		_, ready := l.agent.vault.get(targetKey{"lab", "edge-1"})
		return online && ready
	})
}

func (l *lab) until(what string, ok func() bool) {
	l.Helper()
	for range 400 {
		if ok() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	l.Fatal("never saw: " + what + "\n" + l.logs.all())
}

func TestRefreshReadsTheAssignedSwitch(t *testing.T) {
	l := newLab(t)
	l.result = func(login agentwire.Login) ([]byte, error) {
		if login.Password != password {
			return nil, errors.New("wrong login")
		}
		return []byte("{\"reading\":1}\n"), nil
	}
	l.run()
	began := time.Now()
	if err := l.hub.Refresh(t.Context(), edge); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(began); took > time.Second {
		t.Error("overhead beyond the switch read:", took)
	}
	if !slices.Equal(l.store.raw, []string{`{"reading":1}`}) {
		t.Fatal(l.store.raw)
	}
	files, err := filepath.Glob(filepath.Join(l.dir, "*"))
	if err != nil || len(files) != 1 {
		t.Fatal("unexpected files", files, err)
	}
	if raw, _ := os.ReadFile(files[0]); bytes.Contains(raw, []byte(password)) || strings.Contains(l.logs.all(), password) {
		t.Fatal("a switch password left memory")
	}
}

func TestRefusedLoginIsNotTriedAgain(t *testing.T) {
	l := newLab(t)
	l.result = func(login agentwire.Login) ([]byte, error) {
		if login.Password == password {
			return nil, fmt.Errorf("wrapped: %w", c1200.ErrLogin)
		}
		return []byte(`{}`), nil
	}
	l.run()
	for range 3 {
		if err := l.hub.Refresh(t.Context(), edge); !errors.Is(err, live.ErrLogin) {
			t.Fatal(err)
		}
	}
	if n := l.reads.Load(); n != 1 {
		t.Fatal("repeated a refused login", n)
	}
	// The same login from the coordinator stays refused. A changed one is used.
	if err := l.agent.vault.renew(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := l.hub.Refresh(t.Context(), edge); !errors.Is(err, live.ErrLogin) || l.reads.Load() != 1 {
		t.Fatal(err, l.reads.Load())
	}
	// A busy switch can turn down a good login, so the refusal does not last.
	l.agent.vault.mu.Lock()
	l.agent.vault.now = func() time.Time { return time.Now().Add(renewEvery - time.Minute) }
	l.agent.vault.mu.Unlock()
	if _, ok := l.agent.vault.get(targetKey{"lab", "edge-1"}); ok {
		t.Fatal("tried a refused login too soon")
	}
	l.agent.vault.mu.Lock()
	l.agent.vault.now = func() time.Time { return time.Now().Add(renewEvery + time.Minute) }
	l.agent.vault.mu.Unlock()
	if _, ok := l.agent.vault.get(targetKey{"lab", "edge-1"}); !ok {
		t.Fatal("a refused login never recovers")
	}
	l.agent.vault.mu.Lock()
	l.agent.vault.now = time.Now
	l.agent.vault.mu.Unlock()
	next := *l.login.Load()
	next.Password = "rotated"
	l.login.Store(&next)
	if err := l.agent.vault.renew(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := l.hub.Refresh(t.Context(), edge); err != nil || l.reads.Load() != 2 {
		t.Fatal(err, l.reads.Load())
	}
}

// A manager that answers every poll at once must not exhaust this machine.
func TestJobsAreBounded(t *testing.T) {
	l := newLab(t)
	var polls, answers atomic.Int32
	hostile := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req agentwire.Request
		raw, _ := io.ReadAll(r.Body)
		if json.Unmarshal(raw, &req) == nil && req.Op == agentwire.OpPoll {
			polls.Add(1)
			fmt.Fprint(w, `{"id":"x","site":"lab","target_id":"unknown"}`)
			return
		}
		answers.Add(1)
		<-r.Context().Done() // never finishes
	}))
	t.Cleanup(hostile.Close)
	l.agent.cfg.Manager = hostile.URL
	l.agent.client.Transport = hostile.Client().Transport
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	l.agent.run(ctx)
	if polls.Load() != 1 || answers.Load() != 1 {
		t.Fatal("unbounded jobs", polls.Load(), answers.Load())
	}
}

func TestDisplacedCopyWaits(t *testing.T) {
	l := newLab(t)
	l.run()
	other := newAgent(l.agent.cfg, l.agent.keys, l.agent.targets, l.logs.add)
	other.client.Transport = l.agent.client.Transport
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	if _, err := other.poll(ctx); err == nil {
		t.Fatal("the second copy never held the connection")
	}
	l.until("wait", func() bool { return strings.Contains(l.logs.all(), "another copy of this agent is connected") })
}

func TestClockProblems(t *testing.T) {
	l := newLab(t)
	l.agent.lastStamp = time.Now().Add(time.Hour).UnixMilli() // signed before a correction
	if ahead := time.Until(l.agent.stamp()); ahead > time.Second {
		t.Fatal("still signs a corrected clock's time", ahead)
	}
	if a, b := l.agent.stamp(), l.agent.stamp(); !b.After(a) {
		t.Fatal("repeated a time")
	}
	early := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Date", time.Now().Add(-time.Minute).UTC().Format(http.TimeFormat))
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(early.Close)
	l.agent.cfg.Manager = early.URL
	l.agent.client.Transport = early.Client().Transport
	if _, err := l.agent.poll(t.Context()); err == nil || !strings.Contains(err.Error(), "clock differs") {
		t.Fatal(err)
	}
}

func TestUnassignedSwitchIsNeverContacted(t *testing.T) {
	l := newLab(t)
	if _, refused := l.agent.read(t.Context(), targetKey{"lab", "edge-2"}); refused != agentwire.RefusedUnassigned || l.reads.Load() != 0 {
		t.Fatal(refused)
	}
	// Nobody supplies a login for this one.
	l.agent.vault.cfg.LoginsKey = "wrong"
	if _, refused := l.agent.read(t.Context(), targetKey{"lab", "edge-1"}); refused != agentwire.RefusedNoLogin || l.reads.Load() != 0 {
		t.Fatal("read without a login", refused)
	}
}

func TestSwitchErrorsStayPrivate(t *testing.T) {
	l := newLab(t)
	l.result = func(agentwire.Login) ([]byte, error) { return nil, errors.New("switch said: secret banner") }
	l.run()
	if err := l.hub.Refresh(t.Context(), edge); !errors.Is(err, live.ErrFailed) {
		t.Fatal(err)
	}
	l.until("refusal", func() bool { return strings.Contains(l.logs.all(), "refresh refused: read_failed") })
	if strings.Contains(l.logs.all(), "banner") {
		t.Fatal(l.logs.all())
	}
}

func TestOneUnreadableLoginDoesNotBlockTheOthers(t *testing.T) {
	l := newLab(t)
	l.extra = `,{"site":"lab","target_id":"edge-2","sealed":"AAAA"}`
	if err := l.agent.vault.renew(t.Context()); err == nil {
		t.Fatal("hid an unreadable login")
	}
	if _, ok := l.agent.vault.get(targetKey{"lab", "edge-1"}); !ok {
		t.Fatal("lost the readable login")
	}
	if _, ok := l.agent.vault.get(targetKey{"lab", "edge-2"}); ok {
		t.Fatal("used an unreadable login")
	}
}

func TestRefreshAsksForAMissingOrChangedLogin(t *testing.T) {
	l := newLab(t)
	k := targetKey{"lab", "edge-1"}
	bad := "old"
	l.result = func(login agentwire.Login) ([]byte, error) {
		if login.Password == bad {
			return nil, c1200.ErrLogin
		}
		return []byte(`{}`), nil
	}
	// The login arrived after the last hourly request.
	if _, refused := l.agent.read(t.Context(), k); refused != "" || l.asked.Load() != 1 {
		t.Fatal(refused, l.asked.Load())
	}
	// The switch now turns that login down. Clicking again asks only once.
	bad = password
	if _, refused := l.agent.read(t.Context(), k); refused != agentwire.RefusedLogin {
		t.Fatal(refused)
	}
	for range 3 {
		if _, refused := l.agent.read(t.Context(), k); refused != agentwire.RefusedNoLogin || l.asked.Load() != 1 {
			t.Fatal(refused, l.asked.Load())
		}
	}
	next := *l.login.Load()
	next.Password = "rotated"
	l.login.Store(&next)
	l.agent.vault.now = func() time.Time { return time.Now().Add(askGap) }
	if _, refused := l.agent.read(t.Context(), k); refused != "" || l.asked.Load() != 2 {
		t.Fatal(refused, l.asked.Load())
	}
	if n := l.reads.Load(); n != 3 {
		t.Fatal("repeated a refused login", n)
	}
}

func TestSwitchesShareOneLoginRequest(t *testing.T) {
	l := newLab(t)
	k := targetKey{"lab", "edge-1"}
	l.hold = make(chan struct{})
	got := make(chan bool, 2)
	ask := func() { _, ok := l.agent.vault.ask(t.Context(), k); got <- ok }
	go ask()
	l.until("the first request", func() bool { return l.asked.Load() == 1 })
	go ask()
	select {
	case <-got:
		t.Fatal("answered before the request under way")
	case <-time.After(50 * time.Millisecond):
	}
	close(l.hold)
	if !<-got || !<-got || l.asked.Load() != 1 {
		t.Fatal("did not share one answer", l.asked.Load())
	}
}

func TestAHangingLoginEndpointDoesNotHoldARefresh(t *testing.T) {
	l := newLab(t)
	l.hold = make(chan struct{})
	defer close(l.hold)
	defer func(d time.Duration) { askWithin = d }(askWithin)
	askWithin = 50 * time.Millisecond
	began := time.Now()
	if _, refused := l.agent.read(t.Context(), targetKey{"lab", "edge-1"}); refused != agentwire.RefusedNoLogin {
		t.Fatal(refused)
	}
	if took := time.Since(began); took > 2*time.Second {
		t.Fatal("held the refresh for", took)
	}
}

func TestMissingLoginIsReported(t *testing.T) {
	l := newLab(t)
	l.agent.vault.cfg.Targets = []target{{Site: "lab", TargetID: "edge-1"}, {Site: "lab", TargetID: "edge-2"}}
	if err := l.agent.vault.renew(t.Context()); err == nil || !strings.Contains(err.Error(), "no login yet") {
		t.Fatal(err)
	}
	if _, ok := l.agent.vault.get(targetKey{"lab", "edge-1"}); !ok {
		t.Fatal("lost the login that did arrive")
	}
}

func TestLoginExpires(t *testing.T) {
	l := newLab(t)
	if err := l.agent.vault.renew(t.Context()); err != nil {
		t.Fatal(err)
	}
	k := targetKey{"lab", "edge-1"}
	if _, ok := l.agent.vault.get(k); !ok {
		t.Fatal("no login")
	}
	l.agent.vault.now = func() time.Time { return time.Now().Add(25 * time.Hour) }
	if _, ok := l.agent.vault.get(k); ok {
		t.Fatal("used an expired login")
	}
}

func TestIdentityIsCreatedOnceAndPrintsOnlyPublicKeys(t *testing.T) {
	dir := t.TempDir()
	var first, second bytes.Buffer
	if err := run([]string{"identity", "--dir", dir}, &first); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"identity", "--dir", dir}, &second); err != nil || first.String() != second.String() {
		t.Fatal("identity changed", err)
	}
	var id identity
	raw, _ := os.ReadFile(filepath.Join(dir, identityFile))
	if json.Unmarshal(raw, &id) != nil || id.Signing == "" || strings.Contains(first.String(), id.Signing) || strings.Contains(first.String(), id.Sealing) {
		t.Fatal("printed a private key")
	}
}

func TestConfig(t *testing.T) {
	good := `{"agent":"lab-agent","manager":"https://beacon.example.test","logins":"https://jobs.example.test/api/endpoints/x","logins_key":"0123456789abcdef",
"targets":[{"site":"lab","target_id":"edge-1","ip":"192.0.2.7","protocol":"sg-xml","pin_sha256":"` + strings.Repeat("a", 64) + `"}]}`
	check := func(text string) error {
		dir := t.TempDir()
		if _, err := createKeys(dir); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, configFile), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		return run([]string{"check", "--dir", dir}, io.Discard)
	}
	if err := check(good); err != nil {
		t.Fatal(err)
	}
	for _, change := range [][2]string{
		{`"https://beacon.example.test"`, `"http://beacon.example.test"`},
		{`"https://beacon.example.test"`, `"https://beacon.example.test/path"`},
		{`"https://jobs.example.test/api/endpoints/x"`, `"https://jobs.example.test"`},
		{`"https://jobs`, `"https://user:pass@jobs`},
		{`"0123456789abcdef"`, `"short"`},
		{`"192.0.2.7"`, `"127.0.0.1"`},
		{`"192.0.2.7"`, `"edge.example.test"`},
		{`"sg-xml"`, `"snmpv2c"`},
		{strings.Repeat("a", 64), ""},
		{`"targets":[`, `"command":"whoami","targets":[`},
		{`"agent":"lab-agent"`, `"agent":"lab agent"`},
	} {
		if err := check(strings.Replace(good, change[0], change[1], 1)); err == nil {
			t.Errorf("accepted %s", change[1])
		}
	}
}
