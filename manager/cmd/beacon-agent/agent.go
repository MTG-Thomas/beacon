package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/agentwire"
	"github.com/MTG-Thomas/beacon/manager/internal/c1200"
)

const (
	renewEvery   = time.Hour
	renewRetry   = 2 * time.Minute
	firstBackoff = time.Second
	maxBackoff   = time.Minute
)

type agent struct {
	cfg     config
	keys    keys
	targets map[targetKey]target
	vault   *vault
	client  *http.Client
	readers map[string]reader
	log     func(string)

	mu        sync.Mutex
	lastStamp int64
	busy      map[targetKey]bool
}

// host brackets IPv6 literals for a URL.
func host(ip string) string {
	if a, err := netip.ParseAddr(ip); err == nil && a.Is6() {
		return "[" + ip + "]"
	}
	return ip
}

func newClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		// A redirect could carry a key or a reading to another host.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func newAgent(c config, k keys, targets map[targetKey]target, log func(string)) *agent {
	return &agent{
		cfg: c, keys: k, targets: targets, vault: newVault(c, k, newClient(30*time.Second)),
		client: newClient(agentwire.Hold + 25*time.Second), readers: readers, log: log,
		busy: map[targetKey]bool{},
	}
}

func pause(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// run serves requests until the context ends. It never exits for a network
// failure: it backs off and reconnects.
func (a *agent) run(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()
	wg.Go(func() {
		reported, retry := "", renewRetry
		for {
			wait, state := renewEvery, "switch logins renewed"
			if err := a.vault.renew(ctx); err != nil {
				wait, state = retry, err.Error()
				retry = min(2*retry, renewEvery)
			} else {
				retry = renewRetry
			}
			if state != reported && ctx.Err() == nil {
				a.log(state)
				reported = state
			}
			if !pause(ctx, wait) {
				return
			}
		}
	})
	backoff, connected := firstBackoff, false
	for ctx.Err() == nil {
		job, err := a.poll(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if connected || backoff == firstBackoff {
				a.log("manager connection lost: " + err.Error())
			}
			connected = false
			if !pause(ctx, backoff) {
				return
			}
			backoff = min(2*backoff, maxBackoff)
			continue
		}
		if !connected {
			a.log("connected to the manager")
		}
		backoff, connected = firstBackoff, true
		if job != nil {
			// Poll again at once: a slow switch must not make the site look offline.
			wg.Go(func() { a.serve(ctx, *job) })
		}
	}
}

// stamp never repeats, because the manager rejects a reused one as a replay.
func (a *agent) stamp() time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.lastStamp = max(a.lastStamp+1, time.Now().UnixMilli())
	return time.UnixMilli(a.lastStamp)
}

func (a *agent) call(ctx context.Context, request agentwire.Request) (int, []byte, error) {
	body, err := json.Marshal(request)
	if err != nil {
		return 0, nil, errors.New("invalid request")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.cfg.Manager+agentwire.Path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, errors.New("invalid manager origin")
	}
	stamp, signature := agentwire.Sign(a.keys.signing, a.cfg.Agent, a.stamp(), body)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(agentwire.HeaderAgent, a.cfg.Agent)
	req.Header.Set(agentwire.HeaderTime, stamp)
	req.Header.Set(agentwire.HeaderSignature, signature)
	res, err := a.client.Do(req)
	if err != nil {
		return 0, nil, errors.New("manager unreachable")
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 4097))
	if err != nil || len(raw) > 4096 {
		return 0, nil, errors.New("invalid manager response")
	}
	return res.StatusCode, raw, nil
}

func (a *agent) poll(ctx context.Context) (*agentwire.Job, error) {
	status, raw, err := a.call(ctx, agentwire.Request{Op: agentwire.OpPoll})
	switch {
	case err != nil:
		return nil, err
	case status == http.StatusNoContent:
		return nil, nil
	case status == http.StatusUnauthorized:
		return nil, errors.New("manager does not accept this agent")
	case status != http.StatusOK:
		return nil, errors.New("manager unavailable")
	}
	var job agentwire.Job
	if json.Unmarshal(raw, &job) != nil || job.ID == "" {
		return nil, errors.New("invalid manager response")
	}
	return &job, nil
}

func (a *agent) serve(ctx context.Context, job agentwire.Job) {
	answer := agentwire.Request{Op: agentwire.OpResult, Job: job.ID}
	answer.Observation, answer.Refused = a.read(ctx, targetKey{job.Site, job.Target})
	status, _, err := a.call(ctx, answer)
	switch {
	case answer.Refused != "":
		a.log("refresh refused: " + answer.Refused)
	case err != nil || status != http.StatusNoContent:
		a.log("the manager did not accept a reading")
	}
}

// read resolves the name locally. The manager cannot supply an address.
func (a *agent) read(ctx context.Context, k targetKey) (json.RawMessage, string) {
	t, ok := a.targets[k]
	if !ok {
		return nil, agentwire.RefusedUnassigned
	}
	a.mu.Lock()
	if a.busy[k] {
		a.mu.Unlock()
		return nil, agentwire.RefusedRead
	}
	a.busy[k] = true
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		delete(a.busy, k)
		a.mu.Unlock()
	}()

	login, ok := a.vault.get(k)
	if !ok {
		return nil, agentwire.RefusedNoLogin
	}
	ctx, cancel := context.WithTimeout(ctx, switchTimeout+5*time.Second)
	defer cancel()
	body, err := a.readers[t.Protocol](ctx, t, login)
	switch {
	case errors.Is(err, c1200.ErrLogin):
		a.vault.refuse(k, login)
		return nil, agentwire.RefusedLogin
	case err != nil:
		return nil, agentwire.RefusedRead // a switch message may hold sensitive text
	}
	return bytes.TrimSpace(body), ""
}
