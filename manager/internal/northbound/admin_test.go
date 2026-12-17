package northbound

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeNetworkStore is an in-memory NetworkStore for admin handler tests.
// It filters by org like the enrollment adapter and records nothing:
// the handler under test must do the scoping/failing-closed itself.
type fakeNetworkStore struct {
	mu      sync.Mutex
	infos   []NetworkInfo
	details map[string]NetworkDetail
	err     error
}

func (f *fakeNetworkStore) ListNetworks(_ context.Context, org string) ([]NetworkInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	out := []NetworkInfo{}
	for _, n := range f.infos {
		if org == "" || n.Org == org {
			cp := n
			out = append(out, cp)
		}
	}
	return out, nil
}

func (f *fakeNetworkStore) GetNetwork(_ context.Context, id string) (NetworkDetail, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return NetworkDetail{}, false, f.err
	}
	d, ok := f.details[id]
	return d, ok, nil
}

type fakeProbeStore struct {
	mu     sync.Mutex
	probes []ProbeInfo
	err    error
}

func (f *fakeProbeStore) ActiveProbes(_ context.Context) ([]ProbeInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	out := make([]ProbeInfo, len(f.probes))
	copy(out, f.probes)
	return out, nil
}

func adminTestServer(t *testing.T, now time.Time) (*Server, string, http.Handler) {
	t.Helper()
	keys, kid, secret := testKeys()
	created := now.Add(-time.Hour).UTC()
	used := now.Add(-time.Minute).UTC()
	nets := &fakeNetworkStore{
		infos: []NetworkInfo{
			{ID: "net-001", Name: "HQ", Org: "org-sim", KeyID: "ak-001", KeyState: KeyStateActive, KeyCreatedAt: &created, KeyLastUsedAt: &used},
			{ID: "net-002", Name: "Lab", Org: "org-sim", KeyState: KeyStateAbsent},
			{ID: "net-003", Name: "Other", Org: "org-other", KeyID: "ak-003", KeyState: KeyStateActive, KeyCreatedAt: &created},
		},
		details: map[string]NetworkDetail{
			"net-001": {NetworkInfo: NetworkInfo{ID: "net-001", Name: "HQ", Org: "org-sim", KeyID: "ak-001", KeyState: KeyStateActive, KeyCreatedAt: &created, KeyLastUsedAt: &used}, ProbeCount: 2},
			"net-002": {NetworkInfo: NetworkInfo{ID: "net-002", Name: "Lab", Org: "org-sim", KeyState: KeyStateAbsent}, ProbeCount: 0},
		},
	}
	probes := &fakeProbeStore{probes: []ProbeInfo{
		{ProbeID: "aa:01", NodeID: "aa:01", NetworkID: "net-001", Org: "org-sim", ConnectedAt: now.Add(-time.Minute).UTC(), RemoteIP: "198.51.100.9", Services: []ProbeService{{Type: "netconf", Protocol: "TCP", Port: 830}}},
		{ProbeID: "bb:02", NodeID: "bb:02", NetworkID: "net-003", Org: "org-other", ConnectedAt: now.Add(-time.Minute).UTC(), RemoteIP: "198.51.100.10", Services: []ProbeService{}},
	}}
	srv := &Server{Keys: keys, Now: func() time.Time { return now }, Networks: nets, Probes: probes}
	token, err := Sign(kid, secret, validClaims(now))
	if err != nil {
		t.Fatal(err)
	}
	return srv, token, srv.Handler()
}

func adminGet(t *testing.T, h http.Handler, target, token, org string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if org != "" {
		req.Header.Set("X-Ctx-Org-Id", org)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	resp := rec.Result()
	defer resp.Body.Close()
	buf, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(buf)
}

const secretSentinel = "SENTINEL-SECRET-DO-NOT-LEAK-9f3a"

func assertNoSecret(t *testing.T, where, body string) {
	t.Helper()
	if strings.Contains(body, secretSentinel) {
		t.Errorf("%s leaked the sentinel secret", where)
	}
	if strings.Contains(body, `"secret"`) || strings.Contains(body, "access-key-secret") || strings.Contains(body, "secret_hash") {
		t.Errorf("%s contains a secret-bearing field: %s", where, body)
	}
}

func TestNetworksListShapeAndOrgScope(t *testing.T) {
	now := time.Now()
	_, token, h := adminTestServer(t, now)

	code, body := adminGet(t, h, "/api/v2/networks?page=0&size=2", token, "")
	if code != http.StatusOK {
		t.Fatalf("list = %d (%s)", code, body)
	}
	assertNoSecret(t, "networks list", body)
	for _, want := range []string{`"page":0`, `"size":2`, `"total":3`, `"id":"net-001"`, `"key_id":"ak-001"`, `"key_state":"active"`, `"key_created_at"`, `"key_last_used_at"`} {
		if !strings.Contains(body, want) {
			t.Errorf("list missing %q: %s", want, body)
		}
	}
	if strings.Contains(body, "net-003") {
		t.Error("page 0 size 2 leaked net-003")
	}

	// Org scope: header filters; wrong org is empty (never a leak).
	code, body = adminGet(t, h, "/api/v2/networks?page=0&size=50", token, "org-sim")
	if code != http.StatusOK || !strings.Contains(body, `"total":2`) || strings.Contains(body, "net-003") {
		t.Fatalf("org-sim list = %d %s", code, body)
	}
	code, body = adminGet(t, h, "/api/v2/networks?page=0&size=50", token, "org-unknown")
	if code != http.StatusOK || !strings.Contains(body, `"total":0`) || !strings.Contains(body, `"data":[]`) {
		t.Fatalf("wrong-org list = %d %s, want empty", code, body)
	}
	if strings.Contains(body, "net-001") {
		t.Error("wrong-org list leaked net-001")
	}
}

func TestNetworkAbsentKeyFlagged(t *testing.T) {
	now := time.Now()
	_, token, h := adminTestServer(t, now)
	code, body := adminGet(t, h, "/api/v2/networks/net-002", token, "")
	if code != http.StatusOK {
		t.Fatalf("detail = %d (%s)", code, body)
	}
	assertNoSecret(t, "network detail", body)
	if !strings.Contains(body, `"key_state":"absent"`) || !strings.Contains(body, `"probe_count":0`) {
		t.Errorf("absent-key detail = %s", body)
	}
	if strings.Contains(body, "key_created_at") {
		t.Errorf("absent key must omit created-at: %s", body)
	}
	code, body = adminGet(t, h, "/api/v2/networks/net-001", token, "")
	if code != http.StatusOK || !strings.Contains(body, `"probe_count":2`) {
		t.Fatalf("detail = %d %s", code, body)
	}
}

func TestNetworkDetailNotFoundAndCrossOrg(t *testing.T) {
	now := time.Now()
	_, token, h := adminTestServer(t, now)
	if code, _ := adminGet(t, h, "/api/v2/networks/net-999", token, ""); code != http.StatusNotFound {
		t.Fatalf("missing network = %d, want 404", code)
	}
	// Cross-org detail is indistinguishable from missing (no oracle).
	if code, body := adminGet(t, h, "/api/v2/networks/net-001", token, "org-other"); code != http.StatusNotFound {
		t.Fatalf("cross-org detail = %d (%s), want 404", code, body)
	}
	if code, _ := adminGet(t, h, "/api/v2/networks/net-001/extra", token, ""); code != http.StatusNotFound {
		t.Fatalf("deep path = %d, want 404", code)
	}
	_LONG := "/api/v2/networks/" + strings.Repeat("a", 200)
	if code, _ := adminGet(t, h, _LONG, token, ""); code != http.StatusNotFound {
		t.Fatalf("oversize id = %d, want 404", code)
	}
}

func TestProbesListShapeAndOrgScope(t *testing.T) {
	now := time.Now()
	_, token, h := adminTestServer(t, now)
	code, body := adminGet(t, h, "/api/v2/probes?page=0&size=50", token, "")
	if code != http.StatusOK {
		t.Fatalf("probes = %d (%s)", code, body)
	}
	assertNoSecret(t, "probes list", body)
	for _, want := range []string{`"total":2`, `"probe_id":"aa:01"`, `"node_id":"aa:01"`, `"network_id":"net-001"`, `"remote_ip":"198.51.100.9"`, `"connected_at"`, `"type":"netconf"`} {
		if !strings.Contains(body, want) {
			t.Errorf("probes missing %q: %s", want, body)
		}
	}
	if strings.Contains(body, "198.51.100.9:") {
		t.Error("remote_ip leaked a port")
	}
	code, body = adminGet(t, h, "/api/v2/probes?page=0&size=50", token, "org-sim")
	if code != http.StatusOK || !strings.Contains(body, `"total":1`) || strings.Contains(body, "bb:02") {
		t.Fatalf("org probes = %d %s", code, body)
	}
	code, body = adminGet(t, h, "/api/v2/probes?page=0&size=50", token, "org-unknown")
	if code != http.StatusOK || !strings.Contains(body, `"total":0`) {
		t.Fatalf("wrong-org probes = %d %s", code, body)
	}
	if code, _ := adminGet(t, h, "/api/v2/probes/aa:01", token, ""); code != http.StatusNotFound {
		t.Fatalf("probe subpath = %d, want 404", code)
	}
}

func TestAdminAuthDiscipline(t *testing.T) {
	now := time.Now()
	keys, kid, secret := testKeys()
	srv, token, h := adminTestServer(t, now)
	paths := []string{"/api/v2/networks", "/api/v2/networks/net-001", "/api/v2/probes"}

	// No token -> 401 on every admin path.
	for _, p := range paths {
		if code, _ := adminGet(t, h, p, "", ""); code != http.StatusUnauthorized {
			t.Errorf("%s no-token = %d, want 401", p, code)
		}
	}
	// Query-string token fails closed even with a valid header.
	for _, p := range paths {
		if code, _ := adminGet(t, h, p+"?token="+token, token, ""); code != http.StatusUnauthorized {
			t.Errorf("%s query-token = %d, want 401", p, code)
		}
	}
	// Wrong audience -> 401.
	badAud, err := Sign(kid, secret, Claims{Iss: "beacon-test", CID: "cid-stable-1", AppVer: "1.0.0", Aud: "evil.example.com", IAT: now.Unix(), Exp: now.Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range paths {
		if code, _ := adminGet(t, h, p, badAud, ""); code != http.StatusUnauthorized {
			t.Errorf("%s bad-aud = %d, want 401", p, code)
		}
	}
	// Expired -> 401.
	exp, err := Sign(kid, secret, Claims{Iss: "beacon-test", CID: "cid-stable-1", AppVer: "1.0.0", Aud: Audience, IAT: now.Add(-2 * time.Hour).Unix(), Exp: now.Add(-time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := adminGet(t, h, "/api/v2/networks", exp, ""); code != http.StatusUnauthorized {
		t.Errorf("expired = %d, want 401", code)
	}
	_ = keys
	_ = srv
}

func TestAdminMethodBoundsAndEmpty(t *testing.T) {
	now := time.Now()
	_, token, h := adminTestServer(t, now)

	for _, p := range []string{"/api/v2/networks", "/api/v2/probes"} {
		req := httptest.NewRequest(http.MethodPost, p, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("POST %s = %d, want 405", p, rec.Code)
		}
	}
	for _, target := range []string{
		"/api/v2/networks?page=-1", "/api/v2/networks?size=0", "/api/v2/networks?size=1000",
		"/api/v2/networks?page=9999", "/api/v2/networks?sort=evil",
		"/api/v2/probes?page=-1", "/api/v2/probes?size=0", "/api/v2/probes?sort=evil",
	} {
		if code, _ := adminGet(t, h, target, token, ""); code != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", target, code)
		}
	}
	// Trailing-slash variants serve the list (no redirects).
	for _, p := range []string{"/api/v2/networks/", "/api/v2/networks/net-001/", "/api/v2/probes/"} {
		if code, body := adminGet(t, h, p, token, ""); code != http.StatusOK {
			t.Errorf("%s = %d (%s), want 200", p, code, body)
		}
	}
	// Nil sources serve empty pages, still authenticated.
	keys, _, _ := testKeys()
	empty := &Server{Keys: keys, Now: func() time.Time { return now }}
	eh := empty.Handler()
	if code, body := adminGet(t, eh, "/api/v2/networks", token, ""); code != http.StatusOK || !strings.Contains(body, `"total":0`) {
		t.Fatalf("nil networks = %d %s", code, body)
	}
	if code, body := adminGet(t, eh, "/api/v2/probes", token, ""); code != http.StatusOK || !strings.Contains(body, `"total":0`) {
		t.Fatalf("nil probes = %d %s", code, body)
	}
	if code, _ := adminGet(t, eh, "/api/v2/networks/net-001", token, ""); code != http.StatusNotFound {
		t.Fatalf("nil detail = %d, want 404", code)
	}
}

func TestAdminStoreError(t *testing.T) {
	now := time.Now()
	keys, kid, secret := testKeys()
	srv := &Server{
		Keys: keys, Now: func() time.Time { return now },
		Networks: &fakeNetworkStore{err: errors.New("boom")},
		Probes:   &fakeProbeStore{err: errors.New("boom")},
	}
	token, err := Sign(kid, secret, validClaims(now))
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	for _, p := range []string{"/api/v2/networks", "/api/v2/networks/net-001", "/api/v2/probes"} {
		code, body := adminGet(t, h, p, token, "")
		if code != http.StatusInternalServerError || strings.Contains(body, "boom") {
			t.Fatalf("%s = %d %s, want 500 store-error without cause", p, code, body)
		}
	}
}

func TestReaderAdminRoundTrip(t *testing.T) {
	now := time.Now()
	srv, _, h := adminTestServer(t, now)
	ts := httptest.NewServer(h)
	defer ts.Close()
	_, kid, secret := testKeys()
	_ = srv
	r := &Reader{BaseURL: ts.URL, OrgID: "org-sim", KeyID: kid, Secret: secret, Iss: "beacon-test", CID: "cid-stable-1", AppVer: "1.0.0", Now: func() time.Time { return now }}

	page, err := r.ListNetworks(context.Background(), 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 2 || len(page.Data) != 2 || page.Data[0].ID != "net-001" || page.Data[0].KeyState != KeyStateActive {
		t.Fatalf("networks page = %+v", page)
	}
	detail, err := r.GetNetwork(context.Background(), "net-001")
	if err != nil {
		t.Fatal(err)
	}
	if detail.ProbeCount != 2 || detail.KeyID != "ak-001" {
		t.Fatalf("detail = %+v", detail)
	}
	if _, err := r.GetNetwork(context.Background(), "net-999"); err == nil {
		t.Fatal("missing network must error")
	}
	probes, err := r.ListProbes(context.Background(), 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if probes.Total != 1 || probes.Data[0].ProbeID != "aa:01" || probes.Data[0].RemoteIP != "198.51.100.9" {
		t.Fatalf("probes page = %+v", probes)
	}
	// Cross-org reader sees an empty world, not an error oracle.
	r2 := &Reader{BaseURL: ts.URL, OrgID: "org-unknown", KeyID: kid, Secret: secret, Iss: "beacon-test", CID: "cid-stable-1", AppVer: "1.0.0", Now: func() time.Time { return now }}
	p2, err := r2.ListNetworks(context.Background(), 0, 50)
	if err != nil || p2.Total != 0 {
		t.Fatalf("cross-org networks = %+v, %v", p2, err)
	}
	if _, err := r2.GetNetwork(context.Background(), "net-001"); err == nil {
		t.Fatal("cross-org detail must error (404)")
	}
}

// TestAdminConcurrentReads is race-detector fodder over a real server.
func TestAdminConcurrentReads(t *testing.T) {
	now := time.Now()
	_, token, h := adminTestServer(t, now)
	ts := httptest.NewServer(h)
	defer ts.Close()
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for _, p := range []string{"/api/v2/networks?page=0&size=50", "/api/v2/networks/net-001", "/api/v2/probes?page=0&size=50"} {
				req, _ := http.NewRequest(http.MethodGet, ts.URL+p, nil)
				req.Header.Set("Authorization", "Bearer "+token)
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Error(err)
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Errorf("%s = %d", p, resp.StatusCode)
					return
				}
			}
		}()
	}
	wg.Wait()
	var probePage ProbePage
	_ = json.Unmarshal([]byte(`{"data":[]}`), &probePage)
}
