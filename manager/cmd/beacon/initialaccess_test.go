package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/enroll"
	"github.com/MTG-Thomas/beacon/manager/internal/northbound"
	"github.com/MTG-Thomas/beacon/manager/internal/store"
	"github.com/MTG-Thomas/beacon/manager/internal/topology"
)

// TestInitialAccessSharesEnrollStore proves the manager wiring: one
// enroll MemoryStore instance backs both the frozen wizard issuance
// (through the pnp handler mounted by buildMux) and the Go Probe
// initial-access extension. A key the wizard mints exchanges for a
// bootstrap token, and deleting the network in that same store revokes
// the exchange. No secret reaches any response beyond the one-time
// wizard parameters and the issued token itself.
func TestInitialAccessSharesEnrollStore(t *testing.T) {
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
	enrollStore := enroll.NewMemoryStore()
	if err := enrollStore.UpsertNetwork(context.Background(), enroll.Network{
		ID: "lab-probe-01", Name: "lab-probe", OrgID: "lab",
	}); err != nil {
		t.Fatal(err)
	}
	issuer := &enroll.Issuer{Store: enrollStore, CA: ca}
	pnp := (&enroll.Handler{Keys: keys, Issuer: issuer, CA: ca, PrimaryKID: "lab-admin"}).Handler()

	mux := buildMux(muxDeps{
		store: store.NewMemory(), topo: topology.NewStore(),
		keys: keys, log: northbound.NewMemoryLog(),
		pnp: pnp, now: func() time.Time { return now },
	})
	srv := &http.Server{Handler: mux}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()
	base := "http://" + ln.Addr().String()

	// 1. Wizard issuance through the mounted pnp handler mints the key
	// in the shared store and reveals the secret once.
	wizURL := base + enroll.WizardPath + "?pid=L-CBD-PRB=&sn=lab-probe-01&version=v1&network-id=lab-probe-01"
	req, _ := http.NewRequest(http.MethodPost, wizURL, nil)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	wizBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("wizard = %d (%s)", resp.StatusCode, wizBody)
	}
	var wrapper struct {
		Parameters string `json:"parameters"`
	}
	if err := json.Unmarshal(wizBody, &wrapper); err != nil {
		t.Fatal(err)
	}
	params, err := url.ParseQuery(wrapper.Parameters)
	if err != nil {
		t.Fatal(err)
	}
	keyID, secret := params.Get("access-key-id"), params.Get("access-key-secret")
	if keyID == "" || secret == "" {
		t.Fatalf("wizard parameters missing key material: %s", wrapper.Parameters)
	}

	// The same instance holds the key hash now.
	if _, err := enrollStore.GetKey(context.Background(), keyID); err != nil {
		t.Fatalf("shared store missing wizard key: %v", err)
	}

	// 2. Initial-access exchange through the same mux succeeds and the
	// JWT carries the extension claims under the primary kid.
	creds, _ := json.Marshal(map[string]string{"key-id": keyID, "key-secret": secret})
	iaReq, _ := http.NewRequest(http.MethodPost, base+enroll.InitialAccessPath, strings.NewReader(string(creds)))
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
	if strings.Contains(string(iaBody), secret) {
		t.Fatal("initial-access response leaked the access-key secret")
	}
	var tok struct {
		AccessToken string `json:"access-token"`
	}
	if err := json.Unmarshal(iaBody, &tok); err != nil {
		t.Fatal(err)
	}
	claims, err := northbound.Verify(tok.AccessToken, keys, now)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Iss != "beacon" || claims.CID != keyID || claims.Aud != northbound.Audience {
		t.Fatalf("claims = %+v", claims)
	}

	// 3. Revocation through the same store instance refuses exchange.
	if err := enrollStore.DeleteNetwork(context.Background(), "lab-probe-01"); err != nil {
		t.Fatal(err)
	}
	iaReq2, _ := http.NewRequest(http.MethodPost, base+enroll.InitialAccessPath, strings.NewReader(string(creds)))
	iaReq2.Header.Set("Content-Type", "application/json")
	iaResp2, err := http.DefaultClient.Do(iaReq2)
	if err != nil {
		t.Fatal(err)
	}
	body2, _ := io.ReadAll(io.LimitReader(iaResp2.Body, 1<<20))
	_ = iaResp2.Body.Close()
	if iaResp2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked initial-access = %d, want 401 (%s)", iaResp2.StatusCode, body2)
	}
	if strings.Contains(string(body2), secret) {
		t.Fatal("revoked response leaked the secret")
	}
}
