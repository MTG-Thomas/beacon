package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/callhome"
	"github.com/MTG-Thomas/beacon/manager/internal/enroll"
	"github.com/MTG-Thomas/beacon/manager/internal/northbound"
	"github.com/MTG-Thomas/beacon/manager/internal/session"
	"github.com/MTG-Thomas/beacon/manager/internal/store"
	"github.com/MTG-Thomas/beacon/manager/internal/topology"
)

// TestAdminSurfaceNoSecretAndLastUsed wires the real enrollment store,
// session registry, and adapters through buildMux, then proves the
// read-only surface end to end: org scope, key-state flags, probe
// count, last-used stamping after a real initial-access exchange, port
// redaction on remote addresses — and that the issued secret (and its
// stored hash) appears in NO response, API or UI.
func TestAdminSurfaceNoSecretAndLastUsed(t *testing.T) {
	now := time.Now()
	_, caPEM, _, _, err := mintLabCerts([]string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, now)
	if err != nil {
		t.Fatal(err)
	}
	keys, adminToken := testKeys(t)
	ca, err := enroll.LoadCA(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	enrollStore := enroll.NewMemoryStore()
	for _, n := range []enroll.Network{
		{ID: "net-admin-01", Name: "HQ", OrgID: "org-sim"},
		{ID: "net-admin-02", Name: "Lab", OrgID: "org-sim"},
		{ID: "net-admin-03", Name: "Other", OrgID: "org-other"},
	} {
		if err := enrollStore.UpsertNetwork(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	issuer := &enroll.Issuer{Store: enrollStore, CA: ca}
	iss, err := issuer.Issue(ctx, "net-admin-01", "org-sim", "admin", enroll.ExpectedProductID, "v1", "net-admin-01")
	if err != nil || !iss.IsNew || iss.Secret == "" {
		t.Fatalf("issue = %+v, %v", iss, err)
	}
	secret, keyID := iss.Secret, iss.KeyID
	sum := sha256.Sum256([]byte(secret))
	hashHex := hex.EncodeToString(sum[:])

	reg := session.New(nil)
	for _, mac := range []string{"aa:01", "aa:02"} {
		if _, err := reg.Hello(mac, session.UDI{PID: enroll.ExpectedProductID, SN: "net-admin-01"}, "v1"); err != nil {
			t.Fatal(err)
		}
	}

	networksAdmin := &networkAdminAdapter{store: enrollStore, countProbes: registryProbeCounter(reg)}
	probesAdmin := &probeAdminAdapter{
		active: func() []callhome.ProbeSnapshot {
			return []callhome.ProbeSnapshot{{
				MAC: "aa:01", NodeID: "aa:01", NetworkID: "net-admin-01",
				ConnectedAt: now.UTC(), RemoteIP: "198.51.100.9:51234",
				Services: []callhome.ProbeServiceSnapshot{{Type: "netconf", Protocol: "TCP", Port: 830}},
			}}
		},
		store: enrollStore,
	}
	pnp := (&enroll.Handler{Keys: keys, Issuer: issuer, CA: ca, PrimaryKID: "lab-admin"}).Handler()
	mux := buildMux(muxDeps{
		store: store.NewMemory(), topo: topology.NewStore(),
		keys: keys, log: northbound.NewMemoryLog(), pnp: pnp,
		networks: networksAdmin, probes: probesAdmin,
		now: func() time.Time { return now },
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	assertClean := func(where, body string) {
		t.Helper()
		if strings.Contains(body, secret) {
			t.Errorf("%s leaked the issued secret", where)
		}
		if strings.Contains(body, hashHex) {
			t.Errorf("%s leaked the stored secret hash", where)
		}
		if strings.Contains(body, "access-key-secret") {
			t.Errorf("%s leaked a secret-bearing field", where)
		}
	}
	get := func(path, org string, auth bool) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, ts.URL+path, nil)
		if auth {
			req.Header.Set("Authorization", "Bearer "+adminToken)
		}
		if org != "" {
			req.Header.Set("X-Ctx-Org-Id", org)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		buf, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return resp.StatusCode, string(buf)
	}

	// API list: org-scoped, states flagged, no secret anywhere.
	code, body := get("/api/v2/networks?page=0&size=50", "org-sim", true)
	if code != http.StatusOK {
		t.Fatalf("networks = %d (%s)", code, body)
	}
	assertClean("networks list", body)
	for _, want := range []string{`"total":2`, `"key_id":"` + keyID + `"`, `"key_state":"active"`, `"key_state":"absent"`, `"key_created_at"`} {
		if !strings.Contains(body, want) {
			t.Errorf("networks list missing %q: %s", want, body)
		}
	}
	if strings.Contains(body, "net-admin-03") {
		t.Error("org-sim list leaked org-other network")
	}
	if strings.Contains(body, "key_last_used_at") {
		t.Errorf("never-used key must omit last-used: %s", body)
	}

	// API detail: probe count + metadata, still no secret.
	code, body = get("/api/v2/networks/net-admin-01", "org-sim", true)
	if code != http.StatusOK {
		t.Fatalf("detail = %d (%s)", code, body)
	}
	assertClean("network detail", body)
	if !strings.Contains(body, `"probe_count":2`) {
		t.Errorf("detail missing probe count 2: %s", body)
	}

	// Unauthenticated + wrong-org discipline.
	if code, _ := get("/api/v2/networks", "", false); code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated = %d, want 401", code)
	}
	code, body = get("/api/v2/networks?page=0&size=50", "org-unknown", true)
	if code != http.StatusOK || !strings.Contains(body, `"total":0`) || strings.Contains(body, "net-admin-01") {
		t.Fatalf("wrong-org = %d %s", code, body)
	}

	// Probes: org resolved via the network; the port is redacted even
	// though the snapshot carried host:port (adapter last-mile check).
	code, body = get("/api/v2/probes?page=0&size=50", "org-sim", true)
	if code != http.StatusOK {
		t.Fatalf("probes = %d (%s)", code, body)
	}
	assertClean("probes list", body)
	for _, want := range []string{`"probe_id":"aa:01"`, `"network_id":"net-admin-01"`, `"org":"org-sim"`, `"remote_ip":"198.51.100.9"`} {
		if !strings.Contains(body, want) {
			t.Errorf("probes missing %q: %s", want, body)
		}
	}
	if strings.Contains(body, "51234") {
		t.Error("probes leaked the remote port")
	}

	// Real initial-access exchange stamps last-used on the same store.
	creds, _ := json.Marshal(map[string]string{"key-id": keyID, "key-secret": secret})
	iaReq, _ := http.NewRequest(http.MethodPost, ts.URL+enroll.InitialAccessPath, strings.NewReader(string(creds)))
	iaReq.Header.Set("Content-Type", "application/json")
	iaResp, err := http.DefaultClient.Do(iaReq)
	if err != nil {
		t.Fatal(err)
	}
	iaBody, _ := io.ReadAll(io.LimitReader(iaResp.Body, 1<<20))
	_ = iaResp.Body.Close()
	if iaResp.StatusCode != http.StatusOK {
		t.Fatalf("initial-access = %d (%s)", iaResp.StatusCode, iaBody)
	}
	code, body = get("/api/v2/networks/net-admin-01", "org-sim", true)
	if code != http.StatusOK || !strings.Contains(body, `"key_last_used_at"`) {
		t.Fatalf("detail after exchange = %d %s, want last-used stamped", code, body)
	}
	assertClean("detail after exchange", body)

	// UI pages over the same adapters: listed, still secret-free.
	code, body = get("/networks?org=org-sim", "", false)
	if code != http.StatusOK {
		t.Fatalf("UI /networks = %d (%s)", code, body)
	}
	assertClean("UI networks", body)
	if !strings.Contains(body, keyID) || !strings.Contains(body, "net-admin-01") {
		t.Errorf("UI networks missing seeded rows: %.200s", body)
	}
	code, body = get("/probes?org=org-sim", "", false)
	if code != http.StatusOK {
		t.Fatalf("UI /probes = %d (%s)", code, body)
	}
	assertClean("UI probes", body)
	if !strings.Contains(body, "aa:01") || !strings.Contains(body, "198.51.100.9") || strings.Contains(body, "51234") {
		t.Errorf("UI probes = %.300s", body)
	}

	// Revocation: deleting the keys flips the flag to absent.
	if err := enrollStore.DeleteKeysForNetwork(ctx, "net-admin-01"); err != nil {
		t.Fatal(err)
	}
	code, body = get("/api/v2/networks/net-admin-01", "org-sim", true)
	if code != http.StatusOK || !strings.Contains(body, `"key_state":"absent"`) {
		t.Fatalf("revoked detail = %d %s", code, body)
	}
	assertClean("revoked detail", body)
}
