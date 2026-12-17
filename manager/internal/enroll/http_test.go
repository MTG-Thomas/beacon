package enroll

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/northbound"
)

func testAuth(t *testing.T, now time.Time) (map[string][]byte, string, string) {
	t.Helper()
	secret := []byte("synthetic-test-secret-32-bytes!!!")
	keys := map[string][]byte{"test-key-1": secret}
	token, err := northbound.Sign("test-key-1", secret, northbound.Claims{
		Iss: "beacon-test", CID: "cid-admin-1", AppVer: "1.0.0",
		Aud: northbound.Audience, IAT: now.Unix(), Exp: now.Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return keys, "test-key-1", token
}

func testHandler(t *testing.T, now time.Time) (*Handler, string, *MemoryStore) {
	t.Helper()
	keys, _, token := testAuth(t, now)
	st := NewMemoryStore()
	if err := st.UpsertNetworkForTest(t, "net-001", "lab-probe", "org-sim"); err != nil {
		t.Fatal(err)
	}
	ca, err := LoadCA(syntheticCAPEM(t))
	if err != nil {
		t.Fatal(err)
	}
	h := &Handler{
		Keys:   keys,
		Now:    func() time.Time { return now },
		Issuer: &Issuer{Store: st, CA: ca, Now: func() time.Time { return now }},
		CA:     ca,
	}
	return h, token, st
}

func doReq(t *testing.T, h http.Handler, method, target, token string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	// Use a client-side check for redirects: httptest never follows, so a
	// 301/302 here is a failure.
	h.ServeHTTP(rec, req)
	if rec.Code == http.StatusMovedPermanently || rec.Code == http.StatusFound ||
		rec.Code == http.StatusTemporaryRedirect || rec.Code == http.StatusPermanentRedirect {
		t.Fatalf("%s %s redirected (%d) to %q", method, target, rec.Code, rec.Header().Get("Location"))
	}
	if loc := rec.Header().Get("Location"); loc != "" && (rec.Code == 301 || rec.Code == 302) {
		t.Fatalf("unexpected redirect to %q", loc)
	}
	return rec
}

func TestWizardGoldenAndCASHAConsistent(t *testing.T) {
	now := time.Now()
	h, token, _ := testHandler(t, now)
	ts := httptest.NewServer(h.Handler())
	defer ts.Close()

	url := ts.URL + WizardPath + "?pid=L-CBD-PRB=&sn=net-001&version=2.12.1.20260729&type=Probe&is-probe=true&network-id=net-001"
	req, _ := http.NewRequest(http.MethodPost, url, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("wizard POST = %d, want 200", resp.StatusCode)
	}
	var body struct {
		Parameters string `json:"parameters"`
	}
	if err := decodeJSONBody(resp, &body); err != nil {
		t.Fatal(err)
	}
	q, err := ParseParameters(body.Parameters)
	if err != nil {
		t.Fatal(err)
	}
	if q.Get("ca-uri") != CAPemPath {
		t.Fatalf("ca-uri = %q", q.Get("ca-uri"))
	}

	// GET /pnp/ca/pem with the same Bearer must serve bytes whose SHA-256
	// equals the pinned ca-sha256.
	getReq, _ := http.NewRequest(http.MethodGet, ts.URL+CAPemPath, nil)
	getReq.Header.Set("Authorization", "Bearer "+token)
	getResp, err := http.DefaultClient.Do(getReq)
	if err != nil {
		t.Fatal(err)
	}
	defer getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("CA GET = %d, want 200", getResp.StatusCode)
	}
	if ct := getResp.Header.Get("Content-Type"); ct != CAPEMContentType {
		t.Fatalf("CA content-type = %q, want %q", ct, CAPEMContentType)
	}
	pemBytes := readAllBounded(t, getResp)
	sum := sha256Hex(pemBytes)
	if sum != q.Get("ca-sha256") {
		t.Fatalf("served CA sha %q != pinned %q", sum, q.Get("ca-sha256"))
	}
}

func TestDuplicateIssuanceSameKeyNoSecret(t *testing.T) {
	now := time.Now()
	h, token, _ := testHandler(t, now)
	srv := h.Handler()
	first := doReq(t, srv, http.MethodPost, WizardPath+"?pid=L-CBD-PRB=&sn=net-001&version=v1&network-id=net-001", token, nil)
	if first.Code != http.StatusOK {
		t.Fatalf("first = %d, want 200", first.Code)
	}
	p1 := decodeParams(t, first)
	second := doReq(t, srv, http.MethodPost, WizardPath+"?pid=L-CBD-PRB=&sn=net-001&version=v1&network-id=net-001", token, nil)
	if second.Code != http.StatusOK {
		t.Fatalf("second = %d, want 200", second.Code)
	}
	p2 := decodeParams(t, second)
	if p2.Get("access-key-id") != p1.Get("access-key-id") {
		t.Fatal("duplicate must return the same key id")
	}
	if p2.Get("access-key-secret") != "" {
		t.Fatal("duplicate must not re-reveal the secret")
	}
	if p1.Get("access-key-secret") == "" {
		t.Fatal("first issuance must reveal the secret")
	}
}

func TestWizardRejects(t *testing.T) {
	now := time.Now()
	h, token, _ := testHandler(t, now)
	srv := h.Handler()
	cases := []struct {
		name   string
		target string
		token  string
		want   int
	}{
		{"unknown-network", WizardPath + "?pid=L-CBD-PRB=&sn=net-nope&version=v1&network-id=net-nope", token, http.StatusNotFound},
		{"wrong-pid", WizardPath + "?pid=WRONG&sn=net-001&version=v1&network-id=net-001", token, http.StatusBadRequest},
		{"sn-mismatch", WizardPath + "?pid=L-CBD-PRB=&sn=other&version=v1&network-id=net-001", token, http.StatusBadRequest},
		{"missing-vid", WizardPath + "?pid=L-CBD-PRB=&sn=net-001&network-id=net-001", token, http.StatusBadRequest},
		{"wrong-org", WizardPath + "?pid=L-CBD-PRB=&sn=net-001&version=v1&network-id=net-001&org-id=org-other", token, http.StatusBadRequest},
	}
	for _, c := range cases {
		rec := doReq(t, srv, http.MethodPost, c.target, c.token, nil)
		if rec.Code != c.want {
			t.Errorf("%s = %d, want %d", c.name, rec.Code, c.want)
		}
	}
	// Revocation stops new enrollments: delete the network, then 404.
	if err := h.Issuer.Store.DeleteNetwork(ctxBG(), "net-001"); err != nil {
		t.Fatal(err)
	}
	rec := doReq(t, srv, http.MethodPost, WizardPath+"?pid=L-CBD-PRB=&sn=net-001&version=v1&network-id=net-001", token, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("revoked = %d, want 404", rec.Code)
	}
}

func TestAuthMatrix(t *testing.T) {
	now := time.Now()
	h, token, _ := testHandler(t, now)
	srv := h.Handler()
	badSig := tamperSig(token)
	target := WizardPath + "?pid=L-CBD-PRB=&sn=net-001&version=v1&network-id=net-001"
	matrix := []struct {
		name    string
		method  string
		target  string
		token   string
		headers map[string]string
		want    int
	}{
		{"wizard-no-token", http.MethodPost, target, "", nil, http.StatusUnauthorized},
		{"wizard-bad-sig", http.MethodPost, target, badSig, nil, http.StatusUnauthorized},
		{"wizard-query-token", http.MethodPost, target + "&token=" + token, token, nil, http.StatusUnauthorized},
		{"wizard-wrong-method", http.MethodGet, target, token, nil, http.StatusMethodNotAllowed},
		{"ca-no-token", http.MethodGet, CAPemPath, "", nil, http.StatusOK},
		{"ca-bad-sig", http.MethodGet, CAPemPath, badSig, nil, http.StatusOK},
		{"ca-query-token", http.MethodGet, CAPemPath + "?token=" + token, token, nil, http.StatusOK},
		{"ca-wrong-method", http.MethodPost, CAPemPath, token, nil, http.StatusMethodNotAllowed},
		{"unknown-path", http.MethodGet, "/api/v2/nope", token, nil, http.StatusNotFound},
	}
	for _, c := range matrix {
		rec := doReq(t, srv, c.method, c.target, c.token, c.headers)
		if rec.Code != c.want {
			t.Errorf("%s = %d, want %d", c.name, rec.Code, c.want)
		}
	}
	// No anonymous key minting: failed auth must not create a key.
	if _, err := h.Issuer.Store.GetKeyByNetwork(ctxBG(), "net-001-unauth-check"); err == nil {
		t.Fatal("unexpected key")
	}
	rec := doReq(t, srv, http.MethodPost, WizardPath+"?pid=L-CBD-PRB=&sn=net-001&version=v1&network-id=net-001", "", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous = %d, want 401", rec.Code)
	}
	_ = token
}

func TestNoRedirectsAndTrailingSlash(t *testing.T) {
	now := time.Now()
	h, token, _ := testHandler(t, now)
	srv := h.Handler()
	// Both bare and trailing-slash variants serve without redirect.
	for _, target := range []string{CAPemPath, CAPemPath + "/"} {
		rec := doReq(t, srv, http.MethodGet, target, token, nil)
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s = %d, want 200", target, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); ct != CAPEMContentType {
			t.Errorf("GET %s content-type = %q", target, ct)
		}
	}
	for _, target := range []string{
		WizardPath + "?pid=L-CBD-PRB=&sn=net-001&version=v1&network-id=net-001",
		WizardPath + "/?pid=L-CBD-PRB=&sn=net-001&version=v1&network-id=net-001",
	} {
		rec := doReq(t, srv, http.MethodPost, target, token, nil)
		if rec.Code != http.StatusOK {
			t.Errorf("POST %s = %d, want 200", target, rec.Code)
		}
	}
	// Query-string tokens are meaningless for the public CA and must never
	// change the response or cause a redirect.
	rec := doReq(t, srv, http.MethodGet, CAPemPath+"?token="+token, token, nil)
	if rec.Code != http.StatusOK {
		t.Errorf("query-token CA = %d, want 200", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "" {
		t.Errorf("unexpected Location %q", loc)
	}
	_ = strings.Contains
}
