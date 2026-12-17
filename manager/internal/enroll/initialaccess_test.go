package enroll

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/northbound"
)

// issueTestKey mints the wizard key for net-001 through the real Issuer
// against the handler's store and returns the revealed id/secret pair.
func issueTestKey(t *testing.T, h *Handler) (keyID, secret string) {
	t.Helper()
	iss, err := h.Issuer.Issue(ctxBG(), "net-001", "", "test-admin", ExpectedProductID, "v1", "net-001")
	if err != nil {
		t.Fatal(err)
	}
	if !iss.IsNew || iss.Secret == "" {
		t.Fatalf("issue = %+v, want new secret", iss)
	}
	return iss.KeyID, iss.Secret
}

func postInitialAccess(t *testing.T, h http.Handler, target, body string, basic bool, keyID, secret string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if basic {
		req.SetBasicAuth(keyID, secret)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func credsBody(keyID, secret string) string {
	b, _ := json.Marshal(map[string]string{"key-id": keyID, "key-secret": secret})
	return string(b)
}

// assertNoLeak fails when any presented secret value appears in the
// response body.
func assertNoLeak(t *testing.T, rec *httptest.ResponseRecorder, secrets ...string) {
	t.Helper()
	body := rec.Body.String()
	for _, s := range secrets {
		if s != "" && strings.Contains(body, s) {
			t.Fatalf("response body leaked a secret: %s", body)
		}
	}
}

func tokenKid(t *testing.T, token string) string {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d parts", len(parts))
	}
	hdr, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	var h struct {
		Kid string `json:"kid"`
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(hdr, &h); err != nil {
		t.Fatal(err)
	}
	if h.Alg != "HS256" {
		t.Fatalf("alg = %q, want HS256", h.Alg)
	}
	return h.Kid
}

func TestInitialAccessSuccessJSON(t *testing.T) {
	now := time.Now()
	h, _, _ := testHandler(t, now)
	keyID, secret := issueTestKey(t, h)
	rec := postInitialAccess(t, h.Handler(), InitialAccessPath, credsBody(keyID, secret), false, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("POST = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
	assertNoLeak(t, rec, secret)
	var resp struct {
		AccessToken string `json:"access-token"`
		TokenType   string `json:"token-type"`
		ExpiresIn   int64  `json:"expires-in"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.AccessToken == "" || resp.TokenType != "Bearer" {
		t.Fatalf("response = %+v", resp)
	}
	if resp.ExpiresIn <= 0 || resp.ExpiresIn > int64(InitialAccessTTL/time.Second) {
		t.Fatalf("expires-in = %d, want (0,%d]", resp.ExpiresIn, InitialAccessTTL/time.Second)
	}
	// The token verifies under the northbound contract with the
	// documented extension claims.
	claims, err := northbound.Verify(resp.AccessToken, h.Keys, now)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Iss != "beacon" || claims.Aud != northbound.Audience || claims.CID != keyID {
		t.Fatalf("claims = %+v", claims)
	}
	if claims.Exp-claims.IAT <= 0 || claims.Exp-claims.IAT > int64(InitialAccessTTL/time.Second) {
		t.Fatalf("lifetime = %d, want <= %ds", claims.Exp-claims.IAT, InitialAccessTTL/time.Second)
	}
	if kid := tokenKid(t, resp.AccessToken); kid != "test-key-1" {
		t.Fatalf("kid = %q, want test-key-1 (only configured key)", kid)
	}
	// Stable cid: a second exchange for the same key yields the same cid.
	rec2 := postInitialAccess(t, h.Handler(), InitialAccessPath, credsBody(keyID, secret), false, "", "")
	var resp2 struct {
		AccessToken string `json:"access-token"`
	}
	_ = json.Unmarshal(rec2.Body.Bytes(), &resp2)
	claims2, err := northbound.Verify(resp2.AccessToken, h.Keys, now)
	if err != nil {
		t.Fatal(err)
	}
	if claims2.CID != claims.CID {
		t.Fatalf("cid not stable: %q vs %q", claims.CID, claims2.CID)
	}
}

func TestInitialAccessSuccessBasicAuth(t *testing.T) {
	now := time.Now()
	h, _, _ := testHandler(t, now)
	keyID, secret := issueTestKey(t, h)
	rec := postInitialAccess(t, h.Handler(), InitialAccessPath, "", true, keyID, secret)
	if rec.Code != http.StatusOK {
		t.Fatalf("Basic POST = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
	assertNoLeak(t, rec, secret)
}

func TestInitialAccessRejects(t *testing.T) {
	now := time.Now()
	h, _, st := testHandler(t, now)
	keyID, secret := issueTestKey(t, h)
	const wrongSecret = "synthetic-WRONG-secret-value-999"
	cases := []struct {
		name   string
		target string
		body   string
		basic  bool
		pid    string
		psec   string
		want   int
	}{
		{"wrong-secret", InitialAccessPath, credsBody(keyID, wrongSecret), false, keyID, wrongSecret, http.StatusUnauthorized},
		{"unknown-key", InitialAccessPath, credsBody("ak-nope", secret), false, "ak-nope", secret, http.StatusUnauthorized},
		{"basic-wrong", InitialAccessPath, "", true, keyID, wrongSecret, http.StatusUnauthorized},
		{"query-token", InitialAccessPath + "?token=x", credsBody(keyID, secret), false, keyID, secret, http.StatusUnauthorized},
		{"query-key-secret", InitialAccessPath + "?access-key-secret=x", credsBody(keyID, secret), false, keyID, secret, http.StatusUnauthorized},
		{"missing-creds", InitialAccessPath, `{}`, false, "", "", http.StatusUnauthorized},
		{"empty-body", InitialAccessPath, "", false, "", "", http.StatusUnauthorized},
		{"malformed-json", InitialAccessPath, `{"key-id":`, false, "", "", http.StatusBadRequest},
		{"unknown-field", InitialAccessPath, `{"key-id":"x","key-secret":"y","extra":1}`, false, "x", "y", http.StatusBadRequest},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// Basic cases carry the pair in the Authorization header.
			basicID, basicSec := "", ""
			if c.basic {
				basicID, basicSec = c.pid, c.psec
				if c.name == "basic-wrong" {
					basicID, basicSec = keyID, wrongSecret
				}
			}
			rec := postInitialAccess(t, h.Handler(), c.target, c.body, c.basic, basicID, basicSec)
			if rec.Code != c.want {
				t.Fatalf("POST %s = %d, want %d (%s)", c.name, rec.Code, c.want, rec.Body.String())
			}
			// Neither the correct nor the presented secret may appear.
			assertNoLeak(t, rec, secret, wrongSecret, c.psec)
		})
	}

	// Wrong method is 405 and also secret-free.
	req := httptest.NewRequest(http.MethodGet, InitialAccessPath, nil)
	rec := httptest.NewRecorder()
	h.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET = %d, want 405", rec.Code)
	}
	assertNoLeak(t, rec, secret)

	// Revoked: deleting the network (same store) kills the key.
	if err := st.DeleteNetwork(ctxBG(), "net-001"); err != nil {
		t.Fatal(err)
	}
	rec = postInitialAccess(t, h.Handler(), InitialAccessPath, credsBody(keyID, secret), false, "", "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked POST = %d, want 401", rec.Code)
	}
	assertNoLeak(t, rec, secret)
}

// ghostStore is a Store whose key exists but whose network does not: the
// network-exists check must still refuse a correct secret.
type ghostStore struct {
	key KeyRecord
}

func (g *ghostStore) GetNetwork(_ context.Context, _ string) (Network, error) {
	return Network{}, ErrNotFound
}
func (g *ghostStore) UpsertNetwork(_ context.Context, _ Network) error { return nil }
func (g *ghostStore) DeleteNetwork(_ context.Context, _ string) error  { return ErrNotFound }
func (g *ghostStore) GetKey(_ context.Context, keyID string) (KeyRecord, error) {
	if keyID == g.key.KeyID {
		return g.key, nil
	}
	return KeyRecord{}, ErrNotFound
}
func (g *ghostStore) GetKeyByNetwork(_ context.Context, _ string) (KeyRecord, error) {
	return KeyRecord{}, ErrNotFound
}
func (g *ghostStore) PutKey(_ context.Context, _ KeyRecord) error { return nil }
func (g *ghostStore) DeleteKeysForNetwork(_ context.Context, _ string) error {
	return nil
}
func (g *ghostStore) ListNetworks(_ context.Context, _ string) ([]Network, error) {
	return nil, nil
}
func (g *ghostStore) TouchKey(_ context.Context, _ string, _ time.Time) error { return nil }

func TestInitialAccessNetworkGoneRefusesCorrectSecret(t *testing.T) {
	now := time.Now()
	keys, _, _ := testAuth(t, now)
	const secret = "synthetic-ghost-secret-123"
	h := &Handler{
		Keys: keys,
		Now:  func() time.Time { return now },
		Issuer: &Issuer{Store: &ghostStore{key: KeyRecord{
			KeyID: "ak-ghost", NetworkID: "net-gone", SecretHash: HashSecret(secret),
		}}},
	}
	rec := postInitialAccess(t, h.Handler(), InitialAccessPath, credsBody("ak-ghost", secret), false, "", "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("ghost-network POST = %d, want 401", rec.Code)
	}
	assertNoLeak(t, rec, secret)
}

func TestInitialAccessThrottle(t *testing.T) {
	base := time.Now()
	cur := base
	h, _, _ := testHandler(t, base)
	h.Now = func() time.Time { return cur }
	keyID, secret := issueTestKey(t, h)
	const wrong = "synthetic-throttle-wrong"
	for i := 0; i < InitialAccessMaxFailures; i++ {
		rec := postInitialAccess(t, h.Handler(), InitialAccessPath, credsBody(keyID, wrong), false, "", "")
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("failure %d = %d, want 401 (%s)", i, rec.Code, rec.Body.String())
		}
		assertNoLeak(t, rec, wrong, secret)
	}
	// At the limit even the correct secret is throttled.
	rec := postInitialAccess(t, h.Handler(), InitialAccessPath, credsBody(keyID, secret), false, "", "")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("throttled = %d, want 429 (%s)", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("429 missing Retry-After")
	}
	assertNoLeak(t, rec, secret, wrong)
	// After the window the same correct exchange succeeds again.
	cur = base.Add(InitialAccessWindow + time.Second)
	rec = postInitialAccess(t, h.Handler(), InitialAccessPath, credsBody(keyID, secret), false, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("post-window = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
}

func TestInitialAccessBoundedBody(t *testing.T) {
	now := time.Now()
	h, _, _ := testHandler(t, now)
	keyID, secret := issueTestKey(t, h)
	// A body padded past the cap is rejected without echoing content.
	padded := fmt.Sprintf(`{"key-id":%q,"key-secret":%q}%s`, keyID, secret, strings.Repeat(" ", InitialAccessMaxBody))
	rec := postInitialAccess(t, h.Handler(), InitialAccessPath, padded, false, "", "")
	if rec.Code != http.StatusRequestEntityTooLarge && rec.Code != http.StatusBadRequest {
		t.Fatalf("oversized = %d, want 413/400", rec.Code)
	}
	assertNoLeak(t, rec, secret)
}

func TestInitialAccessPrimaryKeySelection(t *testing.T) {
	now := time.Now()
	secretA := []byte("synthetic-signing-secret-A-32!!")
	secretB := []byte("synthetic-signing-secret-B-32!!")
	keys := map[string][]byte{"a-key": secretA, "b-key": secretB}
	st := NewMemoryStore()
	if err := st.UpsertNetworkForTest(t, "net-001", "lab", "org-sim"); err != nil {
		t.Fatal(err)
	}
	ca, err := LoadCA(syntheticCAPEM(t))
	if err != nil {
		t.Fatal(err)
	}
	mk := func(primary string) *Handler {
		return &Handler{
			Keys:       keys,
			PrimaryKID: primary,
			Now:        func() time.Time { return now },
			Issuer:     &Issuer{Store: st, CA: ca, Now: func() time.Time { return now }},
			CA:         ca,
		}
	}
	h := mk("")
	keyID, secret := issueTestKey(t, h)
	tokenFor := func(hh *Handler) string {
		rec := postInitialAccess(t, hh.Handler(), InitialAccessPath, credsBody(keyID, secret), false, "", "")
		if rec.Code != http.StatusOK {
			t.Fatalf("POST = %d (%s)", rec.Code, rec.Body.String())
		}
		var resp struct {
			AccessToken string `json:"access-token"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		return resp.AccessToken
	}
	// No configured primary: deterministic lexicographic fallback.
	if kid := tokenKid(t, tokenFor(mk(""))); kid != "a-key" {
		t.Fatalf("fallback kid = %q, want a-key", kid)
	}
	// Configured primary wins over lexical order.
	if kid := tokenKid(t, tokenFor(mk("b-key"))); kid != "b-key" {
		t.Fatalf("primary kid = %q, want b-key", kid)
	}
	// A primary that is not configured falls back instead of failing.
	if kid := tokenKid(t, tokenFor(mk("missing"))); kid != "a-key" {
		t.Fatalf("missing-primary kid = %q, want a-key fallback", kid)
	}
}
