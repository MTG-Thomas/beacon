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
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	labProfile = "b7155f1a-b290-4f85-8378-6caa562c2415"
	labRequest = "84fa2cb1-c5e1-5db5-82d1-dd4309c51252"
	labPin     = "0000000000000000000000000000000000000000000000000000000000000001"
	labDigest  = "0000000000000000000000000000000000000000000000000000000000000002"
)

func TestRunnerArguments(t *testing.T) {
	for _, args := range [][]string{
		{"--runner"},
		{"--profile", labProfile, "--request-id", labRequest},
		{"--runner", "--profile", "../bad", "--request-id", labRequest},
		{"--runner", "--profile", labProfile, "--request-id", labRequest, "--snapshot"},
		{"--runner", "--profile", labProfile, "--request-id", labRequest, "--base-url", "https://192.0.2.1"},
		{"--runner", "--profile", labProfile, "--request-id", strings.ToUpper(labRequest)},
		{"--runner", "--profile", labProfile, "--next", labRequest},
		{"--runner", "--profile", "../bad", "--next"},
		{"--runner", "--profile", labProfile, "--next", "--snapshot"},
	} {
		var out bytes.Buffer
		if err := run(args, &out); err == nil || out.Len() != 0 {
			t.Fatal("accepted invalid runner invocation")
		}
	}
}

func labMAC(key []byte, text string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(text))
	return h.Sum(nil)
}

// Independent synthetic endpoint. No production wire helpers compute expected fields.
type labEndpoint struct {
	mu                             sync.Mutex
	t                              *testing.T
	firstStart, firstFinish, plain []byte
	starts, finishes               int
	loseAck                        bool
}

func (s *labEndpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fault := func(reason string) { s.t.Error(reason); w.WriteHeader(400) }
	raw, err := io.ReadAll(r.Body)
	var m map[string]string
	if err != nil || r.Method != "POST" || r.Header.Get("X-Bifrost-Key") != "synthetic" || r.Header.Get("Content-Type") != "application/json" || json.Unmarshal(raw, &m) != nil || len(m) != 5 || m["request_id"] != labRequest || m["profile"] != labProfile {
		fault("wire envelope")
		return
	}
	secret := bytes.Repeat([]byte{5}, 32)
	auth := labMAC(secret, "beacon.runner/v1\nproof\n"+labRequest)
	payload := m["payload"]
	want := labMAC(auth, labProfile+"\n"+m["op"]+"\n"+payload)
	if hex.EncodeToString(want) != m["mac"] {
		fault("request MAC")
		return
	}
	data, err := base64.StdEncoding.Strict().DecodeString(payload)
	if err != nil {
		fault("payload encoding")
		return
	}
	result := map[string]any{"request_id": labRequest}
	switch m["op"] {
	case "start":
		s.starts++
		var hello map[string]string
		if json.Unmarshal(data, &hello) != nil || len(hello) != 6 || hello["ip"] != "192.0.2.79" || hello["target_id"] != "lab-edge" || hello["pin_sha256"] != labPin || hello["collector_sha256"] != labDigest {
			fault("wrong switch binding")
			return
		}
		keyMAC := labMAC(secret, "beacon.runner/v1\nkey\n"+labProfile+"\n"+labRequest+"\n"+hello["modulus"]+"\n192.0.2.79\nlab-edge\n"+labPin+"\n"+labDigest)
		if hello["binding"] != hex.EncodeToString(keyMAC) {
			fault("hello binding")
			return
		}
		modulus, err := base64.StdEncoding.DecodeString(hello["modulus"])
		if err != nil || len(modulus) != 384 {
			fault("RSA modulus")
			return
		}
		if s.starts == 1 {
			s.firstStart = raw
			result["status"] = "waiting"
			break
		}
		if !bytes.Equal(raw, s.firstStart) {
			fault("nonidentical start")
			return
		}
		pub := rsa.PublicKey{N: new(big.Int).SetBytes(modulus), E: 65537}
		encrypt := func(s string) string {
			b, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &pub, []byte(s), nil)
			if err != nil {
				fault("test encryption")
			}
			return base64.StdEncoding.EncodeToString(b)
		}
		u, p := encrypt("fixture-user"), encrypt("fixture-secret")
		expires := time.Now().Unix() + 80
		result["status"], result["username"], result["password"], result["expires_at"] = "granted", u, p, expires
		result["binding"] = hex.EncodeToString(labMAC(secret, "beacon.runner/v1\ngrant\n"+labProfile+"\n"+labRequest+"\n"+strconv.FormatInt(expires, 10)+"\n"+u+"\n"+p))
	case "finish":
		s.finishes++
		if s.firstFinish == nil {
			s.firstFinish = raw
		}
		if !bytes.Equal(raw, s.firstFinish) || len(data) < 28 {
			fault("nonidentical finish")
			return
		}
		key := labMAC(secret, "beacon.runner/v1\nreport\n"+labRequest)
		block, _ := aes.NewCipher(key)
		gcm, _ := cipher.NewGCM(block)
		s.plain, err = gcm.Open(nil, data[:12], data[12:], []byte(labProfile+"\n"+labRequest))
		if err != nil {
			fault("terminal report encryption")
			return
		}
		if s.loseAck {
			w.WriteHeader(503)
			return
		}
		result["status"], result["sha256"] = "accepted", fmt.Sprintf("%x", sha256.Sum256([]byte(payload)))
	default:
		fault("unexpected operation")
		return
	}
	json.NewEncoder(w).Encode(map[string]any{"status": "Success", "result": result, "duration": 5})
}

func TestRunnerLostAck(t *testing.T) {
	lab := &labEndpoint{t: t, loseAck: true}
	server := httptest.NewTLSServer(lab)
	defer server.Close()
	path := filepath.Join(t.TempDir(), labRequest+".json")
	r := runner{profile: labProfile, request: labRequest, client: server.Client(), interval: time.Millisecond,
		cfg: runnerConfig{endpoint: server.URL, apiKey: "synthetic", secret: bytes.Repeat([]byte{5}, 32), ip: "192.0.2.79", target: "lab-edge", pin: labPin, digest: labDigest}}
	plain, err := os.ReadFile("testdata/snapshot-v3.json")
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	collect := func(ctx context.Context, user, pass string) ([]byte, error) {
		count++
		if user != "fixture-user" || pass != "fixture-secret" {
			t.Error("ephemeral secrets did not round-trip")
		}
		if _, err := os.Stat(path); err != nil {
			t.Error("missing pre-login fence")
		}
		return plain, nil
	}
	if err := r.execute(t.Context(), path, collect); err == nil {
		t.Fatal("lost ack was treated as success")
	}
	spool, err := os.ReadFile(path)
	if err != nil || bytes.Contains(spool, []byte("fixture-")) || bytes.Contains(spool, []byte("lab-edge")) || bytes.Contains(spool, []byte("synthetic")) {
		t.Fatal("missing or unsafe stored result")
	}
	lab.mu.Lock()
	lab.loseAck = false
	lab.mu.Unlock()
	for range 2 {
		restart := r
		if err := restart.execute(t.Context(), path, collect); err != nil {
			t.Fatal(err)
		}
	}
	lab.mu.Lock()
	defer lab.mu.Unlock()
	if count != 1 || lab.starts != 2 || lab.finishes < 3 || !bytes.Equal(lab.plain, plain) {
		t.Fatal("replayed switch read or changed snapshot")
	}
}

func TestRunnerConfig(t *testing.T) {
	src := map[string]string{
		"endpoint": "https://example.invalid/runner", "api_key": "synthetic",
		"ip": "192.0.2.79", "target_id": "lab-edge", "pin_sha256": labPin,
		"collector_sha256": labDigest, "secret": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{5}, 32)),
	}
	raw, _ := json.Marshal(src)
	c, err := parseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "binary")
	if err := os.WriteFile(file, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if c.verifyImage(file) == nil {
		t.Fatal("accepted wrong image")
	}
	c.digest = fmt.Sprintf("%x", sha256.Sum256([]byte("fixture")))
	if c.verifyImage(file) != nil {
		t.Fatal("rejected matching image")
	}
	if _, err := parseConfig(append([]byte(`{"secret":"test",`), raw[1:]...)); err == nil {
		t.Fatal("accepted duplicate key")
	}
	for key, values := range map[string][]string{
		"endpoint": {"http://example.invalid", "https://a@example.invalid", "https://example.invalid?unsafe", "https://example.invalid/#", "https:/bad"},
		"api_key":  {"", "value\r\nX-Test: a"}, "ip": {"switch.invalid", "192.0.2.79:443", "::ffff:192.0.2.79"},
		"target_id": {"bad\nid"}, "pin_sha256": {"invalid"}, "collector_sha256": {strings.Repeat("F", 64)}, "secret": {"AA==", src["secret"] + "\n"},
	} {
		prev := src[key]
		for _, v := range values {
			src[key] = v
			data, _ := json.Marshal(src)
			if _, err := parseConfig(data); err == nil {
				t.Fatalf("accepted invalid %s", key)
			}
		}
		src[key] = prev
	}
}

func TestRunnerGrantBinding(t *testing.T) {
	r := runner{profile: labProfile, request: labRequest, cfg: runnerConfig{secret: bytes.Repeat([]byte{5}, 32)}}
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	b, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &key.PublicKey, []byte("fixture"), nil)
	if err != nil {
		t.Fatal(err)
	}
	value := base64.StdEncoding.EncodeToString(b)
	grant := map[string]any{
		"status": "granted", "request_id": labRequest, "username": value, "password": value, "expires_at": 120,
		"binding": hex.EncodeToString(labMAC(r.cfg.secret, "beacon.runner/v1\ngrant\n"+labProfile+"\n"+labRequest+"\n120\n"+value+"\n"+value)),
	}
	check := func(now int64) error {
		data, _ := json.Marshal(grant)
		_, err := r.openGrant(key, object(data), now)
		return err
	}
	if check(100) != nil || check(120) == nil {
		t.Fatal("grant expiry")
	}
	for k, v := range map[string]any{"status": "waiting", "extra": "unexpected", "request_id": labProfile, "expires_at": 121, "binding": labDigest, "username": "bad", "password": "bad"} {
		old := grant[k]
		grant[k] = v
		if check(100) == nil {
			t.Fatalf("accepted changed %s", k)
		}
		if old == nil {
			delete(grant, k)
		} else {
			grant[k] = old
		}
	}
}

func TestRunnerNoRedirect(t *testing.T) {
	unexpected := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("redirect followed") }))
	defer unexpected.Close()
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, unexpected.URL, http.StatusTemporaryRedirect)
	}))
	defer origin.Close()
	client := exchangeClient()
	client.Transport = origin.Client().Transport
	defer client.CloseIdleConnections()
	r := runner{profile: labProfile, request: labRequest, client: client, cfg: runnerConfig{endpoint: origin.URL, apiKey: "synthetic"}}
	if _, err := r.send(t.Context(), []byte("{}"), false); err != errExchange {
		t.Fatal("failed to reject redirect")
	}
}

func TestRunnerInterruptedAndNewSlot(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, labRequest+".json")
	if !reserve(path) || reserve(path) {
		t.Fatal("nonexclusive fence")
	}
	r := runner{profile: labProfile, request: labRequest, cfg: runnerConfig{secret: bytes.Repeat([]byte{5}, 32)}}
	for _, state := range []string{"", `{}`, `{"accepted":true,"sha256":"test"}`} {
		if err := os.WriteFile(path, []byte(state), 0600); err != nil {
			t.Fatal(err)
		}
		if err := r.execute(t.Context(), path, nil); err != errReceipt {
			t.Fatal("reopened an interrupted read")
		}
	}
	other := filepath.Join(dir, labProfile+".json")
	if !reserve(other) {
		t.Fatal("old slot blocked the next request")
	}
	then := time.Now().Add(-25 * time.Hour)
	if err := os.Chtimes(path, then, then); err != nil {
		t.Fatal(err)
	}
	prune(dir, time.Now())
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("old receipt left behind")
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatal("fresh receipt removed")
	}
}

func TestRunnerMalformedReceipts(t *testing.T) {
	r := runner{request: labRequest, profile: labProfile, cfg: runnerConfig{secret: bytes.Repeat([]byte{7}, 32)}}
	path := filepath.Join(t.TempDir(), labRequest+".json")
	payload, err := r.seal([]byte("test"))
	if err != nil {
		t.Fatal(err)
	}
	good := receipt{SHA256: sum(payload), Message: r.message("finish", payload)}
	good.Tag = r.receiptTag(good)
	if !r.validReceipt(good) {
		t.Fatal("rejected original")
	}
	for _, mutate := range []func(*receipt){
		func(rec *receipt) { rec.Message = r.message("start", payload) },
		func(rec *receipt) { rec.Message = r.message("finish", "changed") },
		func(rec *receipt) { rec.SHA256 = labDigest },
		func(rec *receipt) { rec.Failed = true },
		func(rec *receipt) { rec.Accepted = true },
	} {
		changed := good
		mutate(&changed)
		data, _ := json.Marshal(changed)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		if err := r.execute(t.Context(), path, nil); err != errReceipt {
			t.Fatal("accepted tampered receipt")
		}
	}
}

func TestRunnerFailedCollection(t *testing.T) {
	lab := &labEndpoint{t: t}
	server := httptest.NewTLSServer(lab)
	defer server.Close()
	path := filepath.Join(t.TempDir(), labRequest+".json")
	r := runner{profile: labProfile, request: labRequest, client: server.Client(), interval: time.Millisecond,
		cfg: runnerConfig{endpoint: server.URL, apiKey: "synthetic", secret: bytes.Repeat([]byte{5}, 32), ip: "192.0.2.79", target: "lab-edge", pin: labPin, digest: labDigest}}
	count := 0
	collect := func(context.Context, string, string) ([]byte, error) {
		count++
		return []byte("prohibited"), fmt.Errorf("sensitive device detail")
	}
	for range 2 {
		if err := r.execute(t.Context(), path, collect); err != errRead {
			t.Fatal("failed collection not retained as failure")
		}
	}
	lab.mu.Lock()
	defer lab.mu.Unlock()
	if count != 1 || lab.finishes != 1 || string(lab.plain) != `{"error":"collection_failed"}` {
		t.Fatal("incorrect failure report")
	}
}

func TestNextFindsOnlyAnOpenRequest(t *testing.T) {
	secret := bytes.Repeat([]byte{5}, 32)
	ready := map[string]any{"status": "ready", "job": labRequest}
	idle := map[string]any{"status": "idle"}
	for name, tc := range map[string]struct {
		answers []map[string]any // nil is a refusal; the last answer repeats
		want    string
		err     error
	}{
		"waits for the slot":     {[]map[string]any{nil, idle, ready}, labRequest, nil},
		"stays idle":             {[]map[string]any{idle}, "", errIdle},
		"reports a refusal":      {[]map[string]any{nil}, "", errExchange},
		"rejects a bad job":      {[]map[string]any{{"status": "ready", "job": "../x"}}, "", errExchange},
		"rejects an extra field": {[]map[string]any{{"status": "idle", "run": "x"}}, "", errExchange},
	} {
		t.Run(name, func(t *testing.T) {
			var mu sync.Mutex
			seen := map[string]bool{}
			calls := 0
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				var m map[string]string
				if json.NewDecoder(r.Body).Decode(&m) != nil || len(m) != 5 || m["op"] != "next" || m["profile"] != labProfile || m["payload"] != m["request_id"] || !validUUID(m["request_id"]) || seen[m["request_id"]] {
					t.Error("wire envelope")
				}
				seen[m["request_id"]] = true
				key := labMAC(secret, "beacon.runner/v1\nnext\n"+labProfile)
				if m["mac"] != hex.EncodeToString(labMAC(key, labProfile+"\nnext\n"+m["request_id"])) {
					t.Error("request MAC")
				}
				answer := tc.answers[min(calls, len(tc.answers)-1)]
				calls++
				if answer == nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				result := map[string]any{"request_id": m["request_id"]}
				for k, v := range answer {
					result[k] = v
				}
				json.NewEncoder(w).Encode(map[string]any{"status": "Success", "result": result})
			}))
			defer server.Close()
			r := runner{profile: labProfile, client: server.Client(), cfg: runnerConfig{endpoint: server.URL, apiKey: "synthetic", secret: secret}}
			got, err := r.next(t.Context(), 300*time.Millisecond, 5*time.Millisecond)
			if got != tc.want || err != tc.err {
				t.Fatalf("got %q, %v", got, err)
			}
		})
	}
}
