package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/agentwire"
)

// vault holds switch logins in memory only. A restart fetches them again.
type vault struct {
	cfg    config
	keys   keys
	client *http.Client
	now    func() time.Time

	asking sync.Mutex // held while a refresh requests the logins
	asked  time.Time

	mu      sync.Mutex
	logins  map[targetKey]agentwire.Login
	refused map[targetKey]refusal
}

// refusal remembers a login the switch turned down. It is not tried again until
// the coordinator supplies a different one or an hour passes. Repeated refreshes
// then cannot lock the account, and a switch that was only busy recovers.
type refusal struct {
	login agentwire.Login
	until time.Time
}

func newVault(c config, k keys, client *http.Client) *vault {
	return &vault{
		cfg: c, keys: k, client: client, now: time.Now,
		logins: map[targetKey]agentwire.Login{}, refused: map[targetKey]refusal{},
	}
}

func same(a, b agentwire.Login) bool { return a.Username == b.Username && a.Password == b.Password }

func (v *vault) get(k targetKey) (agentwire.Login, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	login, ok := v.logins[k]
	if ok && login.ExpiresAt <= v.now().Unix() {
		delete(v.logins, k)
		ok = false
	}
	if bad, tried := v.refused[k]; ok && tried && same(bad.login, login) && v.now().Before(bad.until) {
		ok = false
	}
	if !ok {
		return agentwire.Login{}, false
	}
	return login, true
}

// ask requests the logins again for a refresh that has none to use, because one
// may have arrived or changed since the hourly request. Someone is waiting, so it
// is brief, and it runs at most once a minute however often they press the button.
// Another switch's refresh waits for a request under way and shares its answer.
func (v *vault) ask(ctx context.Context, k targetKey) (agentwire.Login, bool) {
	v.asking.Lock()
	defer v.asking.Unlock()
	if v.now().Sub(v.asked) >= askGap {
		v.asked = v.now()
		ctx, cancel := context.WithTimeout(ctx, askWithin)
		defer cancel()
		_ = v.renew(ctx) // the hourly request reports a lasting failure
	}
	return v.get(k)
}

func (v *vault) refuse(k targetKey, login agentwire.Login) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.refused[k] = refusal{login, v.now().Add(renewEvery)}
}

// renew fetches every sealed login. A failed fetch keeps the current ones until
// they expire, and a login the coordinator no longer returns is dropped.
func (v *vault) renew(ctx context.Context) error {
	stamp := strconv.FormatInt(v.now().UnixMilli(), 10)
	body, err := json.Marshal(map[string]string{
		"agent": v.cfg.Agent, "stamp": stamp,
		"signature": base64.StdEncoding.EncodeToString(ed25519.Sign(v.keys.signing, agentwire.LoginsMessage(v.cfg.Agent, stamp))),
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.cfg.Logins, bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid logins endpoint")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Bifrost-Key", v.cfg.LoginsKey)
	res, err := v.client.Do(req)
	if err != nil {
		return errors.New("logins endpoint unreachable")
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxFile+1))
	if err != nil || len(raw) > maxFile || res.StatusCode != http.StatusOK {
		return errors.New("logins endpoint refused the request")
	}
	var reply struct {
		Status string `json:"status"`
		Result struct {
			Logins []struct {
				Site   string `json:"site"`
				Target string `json:"target_id"`
				Sealed string `json:"sealed"`
			} `json:"logins"`
		} `json:"result"`
	}
	if json.Unmarshal(raw, &reply) != nil || reply.Status != "Success" {
		return errors.New("logins endpoint returned no logins")
	}
	fresh, unopened := map[targetKey]agentwire.Login{}, false
	for _, l := range reply.Result.Logins {
		login, err := agentwire.OpenLogin(v.keys.sealing, v.cfg.Agent, l.Site, l.Target, l.Sealed, v.now())
		if err != nil {
			unopened = true // the other switches keep working
			continue
		}
		fresh[targetKey{l.Site, l.Target}] = login
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.logins = fresh
	if unopened {
		return errors.New("a sealed login could not be opened")
	}
	for _, t := range v.cfg.Targets {
		if _, ok := fresh[targetKey{t.Site, t.TargetID}]; !ok {
			return errors.New("a switch has no login yet") // ask again soon
		}
	}
	return nil
}
