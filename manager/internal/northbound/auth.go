// Package northbound serves the read-only Beacon manager API consumed by
// automation and the UI. It implements the following contract:
//
//   - Authorization: Bearer HS256 JWT, kid selects the access-key secret.
//     Claims iss, cid, appver, aud, iat, exp are all required and aud must
//     stay business-dashboard.cisco.com.
//   - Tenant selection via explicit x-ctx-org-id; omitting it returns all
//     accessible organizations, a wrong org filters to empty.
//   - Inventory GET /api/v2/nodes with zero-based page/size/total/data,
//     default sort by ID.
//   - Bounded pages/timeouts, TLS verify, no query-string tokens, and no
//     cross-origin redirects.
//
// There are no writes, no enrollment issuance, and no device dial-out here.
package northbound

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Audience is frozen: branding never renames protocol identifiers.
const Audience = "business-dashboard.cisco.com"

// ClockSkew permits small iat/exp drift between signer and verifier.
const ClockSkew = 60 * time.Second

// Claims are the required northbound JWT claims.
type Claims struct {
	Iss    string `json:"iss"`
	CID    string `json:"cid"`
	AppVer string `json:"appver"`
	Aud    string `json:"aud"`
	IAT    int64  `json:"iat"`
	Exp    int64  `json:"exp"`
}

type header struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

var (
	ErrTokenFormat  = errors.New("northbound: malformed token")
	ErrUnknownKey   = errors.New("northbound: unknown key id")
	ErrBadSignature = errors.New("northbound: bad signature")
	ErrBadClaims    = errors.New("northbound: invalid claims")
	ErrExpired      = errors.New("northbound: token expired")
)

// Verify checks an HS256 JWT against the allowlisted key set and returns
// the verified claims. keys maps kid to the raw HMAC secret.
func Verify(token string, keys map[string][]byte, now time.Time) (Claims, error) {
	var c Claims
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return c, ErrTokenFormat
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return c, ErrTokenFormat
	}
	var h header
	if err := json.Unmarshal(hdrBytes, &h); err != nil {
		return c, ErrTokenFormat
	}
	if h.Alg != "HS256" || h.Kid == "" {
		return c, ErrBadClaims
	}
	secret, ok := keys[h.Kid]
	if !ok || len(secret) == 0 {
		return c, ErrUnknownKey
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(parts[0] + "." + parts[1]))
	want := mac.Sum(nil)
	got, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return c, ErrTokenFormat
	}
	if !hmac.Equal(got, want) {
		return c, ErrBadSignature
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return c, ErrTokenFormat
	}
	var typed Claims
	if err := json.Unmarshal(payload, &typed); err != nil {
		return c, ErrTokenFormat
	}
	c = typed
	if c.Iss == "" || c.CID == "" || c.AppVer == "" {
		return c, ErrBadClaims
	}
	if c.Aud != Audience {
		return c, ErrBadClaims
	}
	if c.IAT <= 0 || c.Exp <= 0 || c.Exp <= c.IAT {
		return c, ErrBadClaims
	}
	if now.IsZero() {
		now = time.Now()
	}
	if now.Add(ClockSkew).Unix() < c.IAT {
		return c, ErrBadClaims
	}
	if now.Unix() >= c.Exp {
		return c, ErrExpired
	}
	return c, nil
}

// Sign issues a synthetic HS256 JWT for tests and local fixtures. It must
// never sign production keys: production secrets live in the secret store.
func Sign(kid string, secret []byte, c Claims) (string, error) {
	if kid == "" || len(secret) == 0 {
		return "", errors.New("northbound: kid and secret required")
	}
	hdr, _ := json.Marshal(header{Alg: "HS256", Kid: kid, Typ: "JWT"})
	payload, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(enc))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return enc + "." + sig, nil
}
