package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	errExchange = errors.New("runner exchange rejected")
	errNoAck    = errors.New("runner acknowledgement unconfirmed")
	errIdle     = errors.New("no reading was requested")
)

// A host schedule starts just after the coordinator's slot. Keep asking until
// the coordinator can no longer grant that slot, then leave it to the next one.
const (
	nextWindow   = 140 * time.Second
	nextInterval = 10 * time.Second
)

type runner struct {
	profile, request string
	cfg              runnerConfig
	client           *http.Client
	interval         time.Duration
}

// The platform envelope is extensible. Protocol objects have exact, unique,
// case-sensitive keys. encoding/json alone accepts duplicated keys and aliases.
type fields map[string]json.RawMessage

func object(data []byte) fields {
	if !utf8.Valid(data) || !json.Valid(data) {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if token, _ := dec.Token(); token != json.Delim('{') {
		return nil
	}
	m := fields{}
	for dec.More() {
		token, _ := dec.Token()
		k, ok := token.(string)
		var v json.RawMessage
		if !ok || m[k] != nil || dec.Decode(&v) != nil {
			return nil
		}
		m[k] = v
	}
	return m
}

func (m fields) text(name string) string {
	var value string
	if json.Unmarshal(m[name], &value) != nil {
		return ""
	}
	return value
}

func base64Bytes(s string) []byte {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil || base64.StdEncoding.EncodeToString(raw) != s {
		return nil
	}
	return raw
}

func mac(key []byte, parts ...string) []byte {
	h := hmac.New(sha256.New, key)
	io.WriteString(h, strings.Join(parts, "\n"))
	return h.Sum(nil)
}

func (r *runner) message(op, payload string) []byte {
	key := mac(r.cfg.secret, "beacon.runner/v1", "proof", r.request)
	proof := mac(key, r.profile, op, payload)
	data, _ := json.Marshal(map[string]string{
		"profile": r.profile, "request_id": r.request, "op": op, "payload": payload, "mac": hex.EncodeToString(proof),
	})
	return data
}

// Only a transport failure, a transient response, or a waiting start may
// retry, always with identical bytes. No redirect can carry the API key.
func (r *runner) exchange(ctx context.Context, data []byte) (fields, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.cfg.endpoint, bytes.NewReader(data))
	if err != nil {
		return nil, errExchange
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Bifrost-Key", r.cfg.apiKey)
	res, err := r.client.Do(req)
	if err != nil {
		return nil, errNoAck
	}
	defer res.Body.Close()
	if res.StatusCode >= 500 || res.StatusCode == 429 || res.StatusCode == 408 {
		return nil, errNoAck
	}
	if res.StatusCode != http.StatusOK {
		return nil, errExchange
	}
	const limit = 16 << 10
	body, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return nil, errNoAck
	}
	if len(body) > limit {
		return nil, errExchange
	}
	outer := object(body)
	result := object(outer["result"])
	if outer.text("status") != "Success" || (outer["error"] != nil && string(outer["error"]) != "null") ||
		result.text("request_id") != r.request {
		return nil, errExchange
	}
	return result, nil
}

func (r *runner) send(ctx context.Context, data []byte, start bool) (fields, error) {
	attempts := 3
	if start {
		attempts = 30
	}
	for i := 0; i < attempts; i++ {
		if i > 0 {
			select {
			case <-ctx.Done():
				return nil, errNoAck
			case <-time.After(r.interval):
			}
		}
		result, err := r.exchange(ctx, data)
		if err == errNoAck || (start && len(result) == 2 && result.text("status") == "waiting") {
			continue
		}
		return result, err
	}
	return nil, errNoAck
}

func newUUID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", errExchange
	}
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], nil
}

// next asks which request is open for this profile. The answer grants nothing:
// start still has to prove the same profile secret for that exact request.
func (r *runner) next(ctx context.Context, window, interval time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, window)
	defer cancel()
	key := mac(r.cfg.secret, "beacon.runner/v1", "next", r.profile)
	last := errIdle
	for {
		nonce, err := newUUID()
		if err != nil {
			return "", err
		}
		ask := *r
		ask.request = nonce
		data, _ := json.Marshal(map[string]string{
			"profile": r.profile, "request_id": nonce, "op": "next", "payload": nonce,
			"mac": hex.EncodeToString(mac(key, r.profile, "next", nonce)),
		})
		result, err := ask.exchange(ctx, data)
		switch {
		case err == nil && len(result) == 3 && result.text("status") == "ready" && validUUID(result.text("job")):
			return result.text("job"), nil
		case err == nil && len(result) == 2 && result.text("status") == "idle":
			last = errIdle
		case err == nil:
			return "", errExchange
		case ctx.Err() == nil:
			last = err
		}
		// A refusal can clear within the window, for example while the
		// coordinator creates the slot. It is never answered with a login.
		select {
		case <-ctx.Done():
			return "", last
		case <-time.After(interval):
		}
	}
}

type grant struct {
	username, password string
	expires            int64
}

// Only the RSA public modulus leaves this invocation. Bind both the offer
// and the response independently of the exchange worker's request proof.
func (r *runner) start(ctx context.Context) (grant, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return grant{}, errExchange
	}
	modulus := base64.StdEncoding.EncodeToString(key.N.Bytes())
	cfg := r.cfg
	binding := mac(cfg.secret, "beacon.runner/v1", "key", r.profile, r.request, modulus, cfg.ip, cfg.target, cfg.pin, cfg.digest)
	raw, _ := json.Marshal(map[string]string{
		"modulus": modulus, "ip": cfg.ip, "target_id": cfg.target, "pin_sha256": cfg.pin,
		"collector_sha256": cfg.digest, "binding": hex.EncodeToString(binding),
	})
	result, err := r.send(ctx, r.message("start", base64.StdEncoding.EncodeToString(raw)), true)
	if err != nil {
		return grant{}, err
	}
	return r.openGrant(key, result, time.Now().Unix())
}

func (r *runner) openGrant(key *rsa.PrivateKey, result fields, now int64) (grant, error) {
	var expires int64
	if len(result) != 6 || result.text("status") != "granted" || result.text("request_id") != r.request ||
		json.Unmarshal(result["expires_at"], &expires) != nil || expires <= now || expires > now+180 {
		return grant{}, errExchange
	}
	user, pass := result.text("username"), result.text("password")
	want := mac(r.cfg.secret, "beacon.runner/v1", "grant", r.profile, r.request, strconv.FormatInt(expires, 10), user, pass)
	if !hmac.Equal([]byte(hex.EncodeToString(want)), []byte(result.text("binding"))) {
		return grant{}, errExchange
	}
	open := func(sealed string) string {
		b := base64Bytes(sealed)
		if len(b) != key.Size() {
			return ""
		}
		value, err := rsa.DecryptOAEP(sha256.New(), nil, key, b, nil)
		if err != nil || !utf8.Valid(value) || bytes.IndexByte(value, 0) >= 0 {
			return ""
		}
		return string(value)
	}
	g := grant{open(user), open(pass), expires}
	if g.username == "" || g.password == "" {
		return grant{}, errExchange
	}
	return g, nil
}

func (r *runner) seal(plain []byte) (string, error) {
	key := mac(r.cfg.secret, "beacon.runner/v1", "report", r.request)
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", errExchange
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return "", errExchange
	}
	data := aead.Seal(nil, nil, plain, []byte(r.profile+"\n"+r.request))
	return base64.StdEncoding.EncodeToString(data), nil
}
