// Package apitoken implements the observed Beacon bearer-token shape.
//
// User access-key ID+secret sign HS256 JWTs; the "kid" header identifies
// the key. Required claims are iss, a stable cid, appver, aud, iat and
// exp, with aud pinned to business-dashboard.cisco.com: branding never
// renames protocol identifiers. Tokens travel as
// "Authorization: Bearer <JWT>"; query-string tokens are rejected in new
// code even where vendor documentation permits them for some SSE clients.
//
// Keys here are synthetic and single-use for tests. Clock skew policy
// (back-dated iat, small future tolerance) follows the enroll helper's
// note that Beacon rejects tokens issued in the future; the exact server
// leeway is unobserved and the tolerance below is provisional.
package apitoken

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Audience is the frozen northbound audience.
const Audience = "business-dashboard.cisco.com"

// Algorithm is the only accepted signing algorithm. "none" and asymmetric
// algorithms are rejected: the observed scheme is HS256 shared secrets.
const Algorithm = "HS256"

// FutureLeeway tolerates modest clock skew on iat. Provisional.
const FutureLeeway = 2 * time.Minute

// Claims are the required Beacon token claims.
type Claims struct {
	Issuer   string `json:"iss"`
	ClientID string `json:"cid"`
	AppVer   string `json:"appver"`
	Audience string `json:"aud"`
	IssuedAt int64  `json:"iat"`
	Expires  int64  `json:"exp"`
}

var b64 = base64.RawURLEncoding

type header struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

// Mint signs claims with the access-key secret. The audience is pinned to
// Audience by construction so no caller can mint a cross-audience token.
func Mint(keyID, secret string, c Claims) (string, error) {
	if keyID == "" || secret == "" {
		return "", errors.New("apitoken: key id and secret are required")
	}
	c.Audience = Audience
	return sign(keyID, secret, c)
}

// sign encodes without audience pinning so tests can craft exact
// wrong-audience vectors.
func sign(keyID, secret string, c Claims) (string, error) {
	if keyID == "" || secret == "" {
		return "", errors.New("apitoken: key id and secret are required")
	}
	hb, err := json.Marshal(header{Alg: Algorithm, Typ: "JWT", Kid: keyID})
	if err != nil {
		return "", err
	}
	cb, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	input := b64.EncodeToString(hb) + "." + b64.EncodeToString(cb)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(input))
	return input + "." + b64.EncodeToString(mac.Sum(nil)), nil
}

// Verify authenticates a bearer token against the access-key secret and
// enforces the required claim shape at time now.
func Verify(token, secret string, now time.Time) (Claims, error) {
	var c Claims
	if secret == "" {
		return c, errors.New("apitoken: secret is required")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return c, errors.New("apitoken: malformed token")
	}
	hb, err := b64.DecodeString(parts[0])
	if err != nil {
		return c, errors.New("apitoken: malformed header")
	}
	var h header
	if err := json.Unmarshal(hb, &h); err != nil {
		return c, errors.New("apitoken: malformed header")
	}
	if h.Alg != Algorithm {
		return c, errors.New("apitoken: unexpected signing algorithm")
	}
	if h.Kid == "" {
		return c, errors.New("apitoken: missing key id")
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(parts[0] + "." + parts[1]))
	sig, err := b64.DecodeString(parts[2])
	if err != nil || !hmac.Equal(mac.Sum(nil), sig) {
		return c, errors.New("apitoken: bad signature")
	}
	cb, err := b64.DecodeString(parts[1])
	if err != nil {
		return c, errors.New("apitoken: malformed claims")
	}
	if err := json.Unmarshal(cb, &c); err != nil {
		return c, errors.New("apitoken: malformed claims")
	}
	if c.Issuer == "" || c.ClientID == "" || c.AppVer == "" {
		return c, errors.New("apitoken: missing iss, cid or appver")
	}
	if c.Audience != Audience {
		return c, errors.New("apitoken: unexpected audience")
	}
	unix := now.Unix()
	if c.Expires <= unix {
		return c, errors.New("apitoken: token expired")
	}
	if c.IssuedAt > unix+int64(FutureLeeway/time.Second) {
		return c, errors.New("apitoken: token issued in the future")
	}
	return c, nil
}
