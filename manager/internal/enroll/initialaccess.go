// Go Probe bootstrap extension: initial-access token issuance.
//
// This endpoint is a Go probe extension. The native method, claim shape
// and response schema were never observed. A probe against legacy Beacon
// received 401. Native probes do not use this endpoint. This handler is
// our documented invention so the Go Probe enrollment -> run loop works
// without an operator-supplied Bearer token, until an authorized fresh
// native enrollment is captured and the vendor behavior can be matched.
//
// Contract:
//
//	POST /controller/chagent/initial-access/access-tokens
//	JSON body {"key-id":"...","key-secret":"..."} (bounded, no query
//	credentials), or HTTP Basic auth with key-id / key-secret as
//	username / password and an empty body.
//	200 {"access-token":"<HS256 JWT>","token-type":"Bearer",
//	     "expires-in":900}
//	401 {"error":"unauthenticated"} for unknown, revoked, wrong-secret
//	    or missing credentials (one fixed shape, no oracle).
//	400 malformed request, 413 oversized body, 405 wrong method,
//	429 {"error":"too-many-requests"} once a key-id has failed
//	    InitialAccessMaxFailures times within InitialAccessWindow.
//
// The JWT carries iss=beacon, aud=business-dashboard.cisco.com,
// cid=<key-id> (stable for the probe/key), appver, iat and exp with a
// lifetime of at most InitialAccessTTL (15m), signed HS256 with the
// primary BEACON_JWT_KEYS kid. Secrets never appear in errors or logs:
// this handler writes no log lines at all.
package enroll

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/northbound"
)

// InitialAccessPath is the Go Probe bootstrap extension path. It reuses
// the path string the native binary names; the contract above is ours.
const InitialAccessPath = "/controller/chagent/initial-access/access-tokens"

// InitialAccessTTL bounds the issued JWT lifetime (exp - iat).
const InitialAccessTTL = 15 * time.Minute

// InitialAccessMaxBody bounds the request body. A key-id plus a hex
// secret needs far less; anything larger is rejected unread.
const InitialAccessMaxBody = 8 << 10

// InitialAccessMaxFailures and InitialAccessWindow define the simple
// in-memory throttle: per key-id, this many failures inside the window
// trips 429 until the oldest failure ages out. Success clears the count.
const (
	InitialAccessMaxFailures = 10
	InitialAccessWindow      = time.Minute
)

// initialAccessIssuer is the fixed iss claim for extension tokens.
const initialAccessIssuer = "beacon"

// initialAccessAppVer satisfies the northbound claim shape (appver is
// required non-empty by Verify); it is not part of the extension's
// documented claims beyond being present and stable.
const initialAccessAppVer = "beacon-manager"

type initialAccessRequest struct {
	KeyID     string `json:"key-id"`
	KeySecret string `json:"key-secret"`
}

// primaryKID selects the signing key: the configured primary (first
// BEACON_JWT_KEYS entry, plumbed by the binary) when usable, otherwise
// the lexicographically smallest configured kid — the same deterministic
// rule callhome token-request issuance uses, so tests and single-key
// deployments need no extra wiring.
func (h *Handler) primaryKID() (string, []byte, bool) {
	if h.PrimaryKID != "" {
		if secret, ok := h.Keys[h.PrimaryKID]; ok && len(secret) != 0 {
			return h.PrimaryKID, secret, true
		}
	}
	kids := make([]string, 0, len(h.Keys))
	for kid, secret := range h.Keys {
		if kid != "" && len(secret) != 0 {
			kids = append(kids, kid)
		}
	}
	if len(kids) == 0 {
		return "", nil, false
	}
	sort.Strings(kids)
	return kids[0], h.Keys[kids[0]], true
}

// throttleState prunes failures older than the window and reports the
// failure count for keyID plus the retry delay when throttled.
func (h *Handler) throttleState(keyID string, now time.Time) (count int, retryAfter time.Duration) {
	h.iaMu.Lock()
	defer h.iaMu.Unlock()
	h.pruneFailuresLocked(now)
	if h.iaFailures == nil {
		return 0, 0
	}
	fails := h.iaFailures[keyID]
	if len(fails) == 0 {
		return 0, 0
	}
	if len(fails) >= InitialAccessMaxFailures {
		retryAfter = fails[0].Add(InitialAccessWindow).Sub(now)
		if retryAfter < time.Second {
			retryAfter = time.Second
		}
	}
	return len(fails), retryAfter
}

func (h *Handler) recordFailure(keyID string, now time.Time) {
	if keyID == "" {
		return
	}
	h.iaMu.Lock()
	defer h.iaMu.Unlock()
	h.pruneFailuresLocked(now)
	if h.iaFailures == nil {
		h.iaFailures = map[string][]time.Time{}
	}
	h.iaFailures[keyID] = append(h.iaFailures[keyID], now)
}

func (h *Handler) clearFailures(keyID string) {
	if keyID == "" {
		return
	}
	h.iaMu.Lock()
	defer h.iaMu.Unlock()
	delete(h.iaFailures, keyID)
}

// pruneFailuresLocked drops aged-out entries for every key so the map
// cannot grow without bound under a guessing scan. Caller holds iaMu.
func (h *Handler) pruneFailuresLocked(now time.Time) {
	cutoff := now.Add(-InitialAccessWindow)
	for id, fails := range h.iaFailures {
		kept := fails[:0]
		for _, f := range fails {
			if f.After(cutoff) {
				kept = append(kept, f)
			}
		}
		if len(kept) == 0 {
			delete(h.iaFailures, id)
		} else {
			h.iaFailures[id] = kept
		}
	}
}

// rejectUnauthenticated records the failure (when a key-id was presented)
// and writes the single fixed 401 shape. No cause is ever distinguished.
func (h *Handler) rejectUnauthenticated(w http.ResponseWriter, keyID string, now time.Time) {
	h.recordFailure(keyID, now)
	writeError(w, http.StatusUnauthorized, "unauthenticated")
}

// initialAccessCredentials resolves the presented credential pair from
// HTTP Basic auth (preferred when the header is present) or the bounded
// JSON body. Credentials in the query string are never accepted (the
// caller rejects token-like query keys first). Malformed JSON and
// oversized bodies report fixed errors; the returned key-id may be set
// even on failure so the throttle can still key on it, but no error
// string ever contains credential material.
func initialAccessCredentials(w http.ResponseWriter, r *http.Request) (keyID, secret string, status int, errMsg string) {
	basicID, basicSecret, hasBasic := r.BasicAuth()
	if auth := r.Header.Get("Authorization"); auth != "" && !hasBasic && strings.HasPrefix(auth, "Basic ") {
		return "", "", http.StatusUnauthorized, "unauthenticated"
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, InitialAccessMaxBody))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return "", "", http.StatusRequestEntityTooLarge, "request-too-large"
		}
		return "", "", http.StatusBadRequest, "invalid-request"
	}
	var jsonID, jsonSecret string
	hasJSON := false
	if len(strings.TrimSpace(string(body))) > 0 {
		var req initialAccessRequest
		dec := json.NewDecoder(strings.NewReader(string(body)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			return "", "", http.StatusBadRequest, "invalid-request"
		}
		// No trailing data after the single JSON value.
		var extra any
		if err := dec.Decode(&extra); err != io.EOF {
			return "", "", http.StatusBadRequest, "invalid-request"
		}
		jsonID, jsonSecret, hasJSON = req.KeyID, req.KeySecret, true
	}

	switch {
	case hasBasic && hasJSON:
		if basicID != jsonID || basicSecret != jsonSecret {
			return basicID, "", http.StatusBadRequest, "invalid-request"
		}
		return basicID, basicSecret, 0, ""
	case hasBasic:
		return basicID, basicSecret, 0, ""
	case hasJSON:
		return jsonID, jsonSecret, 0, ""
	default:
		return "", "", http.StatusUnauthorized, "unauthenticated"
	}
}

func (h *Handler) handleInitialAccess(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method-not-allowed")
		return
	}
	// No query-string credentials, ever (same discipline as /api/v2).
	q := r.URL.Query()
	for _, k := range []string{"token", "access_token", "jwt", "access-token", "key-id", "key-secret", "access-key-id", "access-key-secret"} {
		if _, ok := q[k]; ok {
			writeError(w, http.StatusUnauthorized, "unauthenticated")
			return
		}
	}
	if h.Issuer == nil || h.Issuer.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "enrollment-unavailable")
		return
	}
	keyID, secret, status, errMsg := initialAccessCredentials(w, r)
	if status != 0 {
		if status == http.StatusUnauthorized && keyID != "" {
			h.rejectUnauthenticated(w, keyID, h.now())
			return
		}
		writeError(w, status, errMsg)
		return
	}
	now := h.now()
	if keyID == "" || secret == "" {
		h.rejectUnauthenticated(w, keyID, now)
		return
	}
	if count, retryAfter := h.throttleState(keyID, now); count >= InitialAccessMaxFailures {
		w.Header().Set("Retry-After", retryAfterSeconds(retryAfter))
		writeError(w, http.StatusTooManyRequests, "too-many-requests")
		return
	}

	ctx := r.Context()
	rec, err := h.Issuer.Store.GetKey(ctx, keyID)
	if err != nil {
		// Dummy constant-time compare keeps unknown keys on the same
		// timing path as a wrong secret.
		var zero [32]byte
		_ = VerifySecret(zero, secret)
		h.rejectUnauthenticated(w, keyID, now)
		return
	}
	if !VerifySecret(rec.SecretHash, secret) {
		h.rejectUnauthenticated(w, keyID, now)
		return
	}
	// The key's Beacon Network must still exist: deleting the network
	// revokes the key (MemoryStore cascades, other stores may not).
	if rec.NetworkID == "" {
		h.rejectUnauthenticated(w, keyID, now)
		return
	}
	if _, err := h.Issuer.Store.GetNetwork(ctx, rec.NetworkID); err != nil {
		h.rejectUnauthenticated(w, keyID, now)
		return
	}

	kid, signingSecret, ok := h.primaryKID()
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "signing-unavailable")
		return
	}
	token, err := northbound.Sign(kid, signingSecret, northbound.Claims{
		Iss:    initialAccessIssuer,
		CID:    rec.KeyID,
		AppVer: initialAccessAppVer,
		Aud:    northbound.Audience,
		IAT:    now.Unix(),
		Exp:    now.Add(InitialAccessTTL).Unix(),
	})
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "signing-unavailable")
		return
	}
	// Successful exchange: record last-used for the admin surface
	// (best-effort; a touch failure never fails the exchange).
	_ = h.Issuer.Store.TouchKey(ctx, rec.KeyID, now.UTC())
	h.clearFailures(keyID)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access-token": token,
		"token-type":   "Bearer",
		"expires-in":   int64(InitialAccessTTL / time.Second),
	})
}

// retryAfterSeconds renders whole seconds (minimum 1) for Retry-After.
func retryAfterSeconds(d time.Duration) string {
	secs := int64((d + time.Second - 1) / time.Second)
	if secs < 1 {
		secs = 1
	}
	return strconv.FormatInt(secs, 10)
}
