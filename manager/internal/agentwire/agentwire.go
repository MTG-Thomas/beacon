// Package agentwire defines what a site agent and the manager say to each
// other, and how a coordinator hands an agent a switch login.
//
// An agent only makes outbound HTTPS requests. It holds one poll open, receives
// the name of an assigned switch, reads it and posts the observation. A job
// never carries an address, a command or a credential: the agent resolves the
// name against its own configuration or refuses.
package agentwire

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	// Path is the only route an agent uses. Expose nothing else to agents.
	Path = "/beacon/v1/agent"
	// MaxBody leaves room for one maximum observation and its envelope.
	MaxBody = 72 << 10
	// MaxSkew bounds clock difference and the replay window. A reading may be at
	// most 30 seconds off, so an agent that can connect can also deliver.
	MaxSkew = 25 * time.Second
	// Hold is how long the manager keeps an idle poll open. Proxies in between
	// must allow a longer silence than this.
	Hold = 50 * time.Second

	HeaderAgent     = "X-Beacon-Agent"
	HeaderTime      = "X-Beacon-Time"
	HeaderSignature = "X-Beacon-Signature"

	OpPoll   = "poll"
	OpResult = "result"
)

// Refusals an agent can report. Free text from a switch never leaves the agent.
const (
	RefusedUnassigned = "unassigned"
	RefusedNoLogin    = "no_login"
	RefusedLogin      = "login_rejected"
	RefusedRead       = "read_failed"
)

// ID matches site, target and agent identifiers.
var ID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,84}$`)

// Request is the body of every agent call.
type Request struct {
	Op          string          `json:"op"`
	Job         string          `json:"job,omitempty"`
	Refused     string          `json:"refused,omitempty"`
	Observation json.RawMessage `json:"observation,omitempty"`
}

// Job names one assigned switch to read now.
type Job struct {
	ID     string `json:"id"`
	Site   string `json:"site"`
	Target string `json:"target_id"`
}

func message(agent, stamp string, body []byte) []byte {
	sum := sha256.Sum256(body)
	return []byte(strings.Join([]string{"beacon.agent/v1", agent, stamp, hex.EncodeToString(sum[:])}, "\n"))
}

// Sign returns the time and signature headers for one request. Callers must
// never reuse a millisecond, because the manager treats a repeat as a replay.
func Sign(key ed25519.PrivateKey, agent string, at time.Time, body []byte) (stamp, signature string) {
	stamp = strconv.FormatInt(at.UnixMilli(), 10)
	return stamp, base64.StdEncoding.EncodeToString(ed25519.Sign(key, message(agent, stamp, body)))
}

// Verify checks a signature and its freshness. It does not detect replays.
func Verify(key ed25519.PublicKey, agent, stamp, signature string, body []byte, now time.Time) bool {
	ms, err := strconv.ParseInt(stamp, 10, 64)
	if err != nil || strconv.FormatInt(ms, 10) != stamp || len(key) != ed25519.PublicKeySize {
		return false
	}
	if d := now.Sub(time.UnixMilli(ms)); d > MaxSkew || d < -MaxSkew {
		return false
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(signature)
	return err == nil && ed25519.Verify(key, message(agent, stamp, body), sig)
}

// LoginsMessage is what an agent signs to ask a coordinator for its sealed
// logins. The coordinator checks it with the agent's enrolled public key.
func LoginsMessage(agent, stamp string) []byte {
	return []byte("beacon.agent.logins/v1\n" + agent + "\n" + stamp)
}

// Login is one switch account. Agents keep it in memory only.
type Login struct {
	Username  string `json:"username"`
	Password  string `json:"password"`
	ExpiresAt int64  `json:"expires_at"`
}

var errSealed = errors.New("sealed login rejected")

func loginCipher(shared, ephemeral, recipient []byte, agent, site, target string) (cipher.AEAD, error) {
	info := strings.Join([]string{"beacon.login/v1", agent, site, target}, "\n")
	salt := append(append(make([]byte, 0, 64), ephemeral...), recipient...)
	key, err := hkdf.Key(sha256.New, shared, salt, info, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// SealLogin encrypts a login to one agent and one switch: the ephemeral X25519
// public key followed by AES-256-GCM ciphertext. Each ephemeral key encrypts
// once, so the nonce is zero.
func SealLogin(recipient *ecdh.PublicKey, agent, site, target string, login Login) (string, error) {
	ephemeral, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	return sealLogin(ephemeral, recipient, agent, site, target, login)
}

func sealLogin(ephemeral *ecdh.PrivateKey, recipient *ecdh.PublicKey, agent, site, target string, login Login) (string, error) {
	shared, err := ephemeral.ECDH(recipient)
	if err != nil {
		return "", err
	}
	public := ephemeral.PublicKey().Bytes()
	aead, err := loginCipher(shared, public, recipient.Bytes(), agent, site, target)
	if err != nil {
		return "", err
	}
	plain, err := json.Marshal(login)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(aead.Seal(public, make([]byte, aead.NonceSize()), plain, nil)), nil
}

// OpenLogin decrypts a login sealed to this agent for exactly this switch.
func OpenLogin(key *ecdh.PrivateKey, agent, site, target, sealed string, now time.Time) (Login, error) {
	var login Login
	raw, err := base64.StdEncoding.Strict().DecodeString(sealed)
	if err != nil || len(raw) <= 32+16 || len(raw) > 4096 {
		return login, errSealed
	}
	ephemeral, err := ecdh.X25519().NewPublicKey(raw[:32])
	if err != nil {
		return login, errSealed
	}
	shared, err := key.ECDH(ephemeral)
	if err != nil {
		return login, errSealed
	}
	aead, err := loginCipher(shared, raw[:32], key.PublicKey().Bytes(), agent, site, target)
	if err != nil {
		return login, errSealed
	}
	plain, err := aead.Open(nil, make([]byte, aead.NonceSize()), raw[32:], nil)
	if err != nil || json.Unmarshal(plain, &login) != nil ||
		login.Username == "" || login.Password == "" || login.ExpiresAt <= now.Unix() {
		return Login{}, errSealed
	}
	return login, nil
}
