package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/northbound"
	"github.com/MTG-Thomas/beacon/manager/internal/store"
	"github.com/MTG-Thomas/beacon/manager/internal/topology"
)

// testKeys returns a deterministic JWT key set plus a Bearer token minted
// the same way automation signs them.
func testKeys(t *testing.T) (map[string][]byte, string) {
	t.Helper()
	secret := bytes.Repeat([]byte{0x5a}, 32)
	keys := map[string][]byte{"lab-admin": secret}
	tok, err := northbound.Sign("lab-admin", secret, northbound.Claims{
		Iss: "lab", CID: "lab", AppVer: "0.1", Aud: northbound.Audience,
		IAT: time.Now().Add(-time.Minute).Unix(), Exp: time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return keys, tok
}

// serveTLS serves mux over a real TLS listener with min TLS 1.2, mirroring
// serveBoth's construction (tls.NewListener, shared timeouts).
func serveTLS(t *testing.T, mux http.Handler, cert tls.Certificate) (string, func()) {
	t.Helper()
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn := tls.NewListener(rawLn, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	})
	srv := newHTTPServer(rawLn.Addr().String(), mux)
	go func() { _ = srv.Serve(tlsLn) }()
	return rawLn.Addr().String(), func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}
}

func tlsClient(t *testing.T, caPEM []byte) *http.Client {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("CA PEM unusable as roots")
	}
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy: nil,
			TLSClientConfig: &tls.Config{
				RootCAs:    pool,
				MinVersion: tls.VersionTLS12,
			},
		},
	}
}

func TestTLSServesHealthzAndCAOverTLS(t *testing.T) {
	now := time.Now()
	_, caPEM, srvPEM, srvKeyPEM, err := mintLabCerts(
		[]string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, now)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(caPEM)
	pin := hex.EncodeToString(sum[:])
	issuer, err := newLabIssuer("lab-probe-01", "lab-probe", pin)
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := testKeys(t)
	mux := buildMux(muxDeps{
		store: store.NewMemory(), topo: topology.NewStore(),
		keys: keys, log: northbound.NewMemoryLog(),
		caPEM: caPEM, issuer: issuer,
	})
	cert, err := tls.X509KeyPair(srvPEM, srvKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	addr, closeSrv := serveTLS(t, mux, cert)
	defer closeSrv()

	client := tlsClient(t, caPEM)
	for _, path := range []string{"/healthz", "/pnp/ca/pem"} {
		resp, err := client.Get("https://" + addr + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20+1))
		_ = resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", path, resp.StatusCode)
		}
		if resp.TLS == nil || resp.TLS.Version < tls.VersionTLS12 {
			t.Fatalf("GET %s: TLS %x below 1.2", path, resp.TLS.Version)
		}
		switch path {
		case "/healthz":
			// Additive over the historical {"status":"ok"} shape:
			// status stays first/ok, backend/store fields join it.
			h := decodeHealthBody(t, body)
			if h.Status != "ok" || h.Backend != "memory" || !h.StoreOK {
				t.Fatalf("healthz body = %q, want status ok backend memory store_ok true", body)
			}
		case "/pnp/ca/pem":
			if !bytes.Equal(body, caPEM) {
				t.Fatal("served CA bytes differ from the pinned file")
			}
		}
	}

	// The presented leaf must carry the requested SANs and verify against
	// the pinned CA for the loopback address, exactly as the probe's
	// hostname verify does.
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	leafBlock, _ := pem.Decode(srvPEM)
	leaf, err := x509.ParseCertificate(leafBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "localhost" {
		t.Fatalf("DNS SANs = %v, want [localhost]", leaf.DNSNames)
	}
	if len(leaf.IPAddresses) != 1 || !leaf.IPAddresses[0].Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("IP SANs = %v, want [127.0.0.1]", leaf.IPAddresses)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool}); err != nil {
		t.Fatalf("leaf does not chain to the CA: %v", err)
	}
	sum2 := sha256.Sum256(caPEM)
	if hex.EncodeToString(sum2[:]) != pin {
		t.Fatal("CA SHA-256 recomputed from the served file mismatches the pin")
	}
}

func TestEnrollmentParametersRoundTripShape(t *testing.T) {
	_, caPEM, _, _, err := mintLabCerts(
		[]string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(caPEM)
	pin := hex.EncodeToString(sum[:])
	issuer, err := newLabIssuer("lab-probe-01", "lab-probe", pin)
	if err != nil {
		t.Fatal(err)
	}
	keys, token := testKeys(t)
	mux := buildMux(muxDeps{
		store: store.NewMemory(), topo: topology.NewStore(),
		keys: keys, log: northbound.NewMemoryLog(),
		caPEM: caPEM, issuer: issuer,
	})
	srv := &http.Server{Handler: mux}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { _ = srv.Serve(ln) }()

	post := func(t *testing.T, target, auth string, body io.Reader) (int, []byte) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, "http://"+ln.Addr().String()+target, body)
		if err != nil {
			t.Fatal(err)
		}
		if auth != "" {
			req.Header.Set("Authorization", "Bearer "+auth)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return resp.StatusCode, data
	}

	// No token, wrong token, and query-string tokens all fail closed.
	if code, _ := post(t, "/api/v2/enrollment/parameters?network-id=lab-probe-01", "", nil); code != http.StatusUnauthorized {
		t.Fatalf("no token = %d, want 401", code)
	}
	if code, _ := post(t, "/api/v2/enrollment/parameters?network-id=lab-probe-01", "bad", nil); code != http.StatusUnauthorized {
		t.Fatalf("bad token = %d, want 401", code)
	}
	if code, _ := post(t, "/api/v2/enrollment/parameters?network-id=lab-probe-01&token=x", token, nil); code != http.StatusUnauthorized {
		t.Fatalf("query token = %d, want 401", code)
	}
	// Unknown networks 404; GET is rejected (POST mirrors the wizard leg).
	if code, _ := post(t, "/api/v2/enrollment/parameters?network-id=nope", token, nil); code != http.StatusNotFound {
		t.Fatalf("unknown network = %d, want 404", code)
	}
	req, _ := http.NewRequest(http.MethodGet, "http://"+ln.Addr().String()+"/api/v2/enrollment/parameters?network-id=lab-probe-01", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET = %d, want 405", resp.StatusCode)
	}

	// The happy path returns the frozen parameter set: the probe's
	// parseParameters constraints (ca-uri exactly /pnp/ca/pem, 64-hex
	// ca-sha256, all six keys present exactly once) hold.
	code, data := post(t, "/api/v2/enrollment/parameters?network-id=lab-probe-01", token, nil)
	if code != http.StatusOK {
		t.Fatalf("issue = %d, want 200 (%s)", code, data)
	}
	var wrapper struct {
		Parameters string `json:"parameters"`
	}
	if err := json.Unmarshal(data, &wrapper); err != nil || wrapper.Parameters == "" {
		t.Fatalf("bad wrapper: %s", data)
	}
	q, err := url.ParseQuery(wrapper.Parameters)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"ca-uri", "ca-sha256", "access-key-id", "access-key-secret", "network-id", "network-name"} {
		if len(q[k]) != 1 || q[k][0] == "" {
			t.Fatalf("parameter %s missing or duplicated", k)
		}
	}
	if q.Get("ca-uri") != "/pnp/ca/pem" {
		t.Fatalf("ca-uri = %q", q.Get("ca-uri"))
	}
	if q.Get("ca-sha256") != pin {
		t.Fatal("ca-sha256 mismatches the served CA file")
	}
	if q.Get("network-id") != "lab-probe-01" || q.Get("network-name") != "lab-probe" {
		t.Fatalf("network fields = %q/%q", q.Get("network-id"), q.Get("network-name"))
	}

	// Re-issuing returns the same key: per-network stability without
	// storing a second secret.
	_, data2 := post(t, "/api/v2/enrollment/parameters?network-id=lab-probe-01", token, nil)
	if string(data2) != string(data) {
		t.Fatal("re-issue returned a different parameter set")
	}
}

func TestDisabledFlagsLeavePlainPathUnchanged(t *testing.T) {
	keys, token := testKeys(t)
	mux := buildMux(muxDeps{
		store: store.NewMemory(), topo: topology.NewStore(),
		keys: keys, log: northbound.NewMemoryLog(),
	})
	srv := &http.Server{Handler: mux}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { _ = srv.Serve(ln) }()
	base := "http://" + ln.Addr().String()

	resp, err := http.Get(base + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	// The historical status field is preserved; the new fields are
	// additive (asserted in health_test.go).
	h := decodeHealthBody(t, body)
	if resp.StatusCode != http.StatusOK || h.Status != "ok" || h.Backend != "memory" || !h.StoreOK {
		t.Fatalf("healthz = %d %q", resp.StatusCode, body)
	}
	// Lab-only routes stay unmounted when unconfigured: same 404 the
	// historical mux returned for unknown paths.
	for _, path := range []string{"/pnp/ca/pem", "/api/v2/enrollment/parameters?network-id=x"} {
		r, err := http.Get(base + path)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, r.Body)
		_ = r.Body.Close()
		if r.StatusCode != http.StatusNotFound {
			t.Fatalf("GET %s = %d, want 404", path, r.StatusCode)
		}
	}
	// Existing auth discipline is untouched: bearerless nodes stays 401.
	r, err := http.Get(base + "/api/v2/nodes")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, r.Body)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("nodes without token = %d, want 401", r.StatusCode)
	}
	_ = token
}

func TestGenCertWritesKey0600AndValidChain(t *testing.T) {
	dir := t.TempDir()
	outDir := filepath.Join(dir, "certs")
	var out, errOut bytes.Buffer
	if err := runGenCert([]string{"--dir", outDir, "--host", "beacon-lab", "--ip", "127.0.0.1,::1"}, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	caPEM, err := os.ReadFile(filepath.Join(outDir, "ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	srvPEM, err := os.ReadFile(filepath.Join(outDir, "server.pem"))
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := os.ReadFile(filepath.Join(outDir, "server.key"))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(filepath.Join(outDir, "server.key")); err != nil {
			t.Fatal(err)
		} else if fi.Mode().Perm()&0077 != 0 {
			t.Fatalf("server.key perm = %o, want 0600", fi.Mode().Perm())
		}
	}
	caBlock, _ := pem.Decode(caPEM)
	ca, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !ca.IsCA {
		t.Fatal("CA missing IsCA")
	}
	srvBlock, _ := pem.Decode(srvPEM)
	leaf, err := x509.ParseCertificate(srvBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "beacon-lab" {
		t.Fatalf("DNS SANs = %v", leaf.DNSNames)
	}
	if len(leaf.IPAddresses) != 2 {
		t.Fatalf("IP SANs = %v", leaf.IPAddresses)
	}
	if valid := leaf.NotAfter.Sub(leaf.NotBefore); valid < 7300*24*time.Hour || valid > 7300*24*time.Hour+2*time.Hour {
		t.Fatalf("validity = %v, want ~7300 days", valid)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool}); err != nil {
		t.Fatalf("leaf does not chain to the CA: %v", err)
	}
	if _, err := tls.X509KeyPair(srvPEM, keyPEM); err != nil {
		t.Fatalf("key does not match leaf: %v", err)
	}
	// The printed pin is the lowercase hex of the CA file bytes (the PnP
	// form), and no key material reaches the output.
	sum := sha256.Sum256(caPEM)
	wantPin := hex.EncodeToString(sum[:])
	if !strings.Contains(out.String(), "ca-sha256 "+wantPin) {
		t.Fatalf("output missing pin:\n%s", out.String())
	}
	if strings.Contains(out.String(), "PRIVATE KEY") || strings.Contains(errOut.String(), "PRIVATE KEY") {
		t.Fatal("key material leaked into output")
	}
}

func TestNoSecretsLogged(t *testing.T) {
	issuer, err := newLabIssuer("lab-probe-01", "lab-probe", strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	line := enrollmentLogLine(issuer, strings.Repeat("a", 64))
	if strings.Contains(line, issuer.keySecret) {
		t.Fatal("issuance log carries the access-key secret")
	}
	if !strings.Contains(line, "lab-probe-01") || !strings.Contains(line, issuer.keyID) {
		t.Fatalf("audit line lost network/key identity: %q", line)
	}
	var out, errOut bytes.Buffer
	if err := runGenCert([]string{"--dir", t.TempDir()}, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	combined := out.String() + errOut.String()
	if strings.Contains(combined, "PRIVATE KEY") || strings.Contains(combined, "BEGIN EC") {
		t.Fatal("gen-cert leaked key material")
	}
}

// TestLabIssuerFixedSecret: a fixed lab secret makes issuance
// deterministic across manager restarts (same parameters secret), a
// random one still varies, and malformed values fail closed without
// echoing the value.
func TestLabIssuerFixedSecret(t *testing.T) {
	pin := strings.Repeat("a", 64)
	fixed := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x2b}, 32))
	a, err := newLabIssuerWithSecret("lab-probe-01", "lab-probe", pin, fixed)
	if err != nil {
		t.Fatal(err)
	}
	b, err := newLabIssuerWithSecret("lab-probe-01", "lab-probe", pin, fixed)
	if err != nil {
		t.Fatal(err)
	}
	if a.keySecret != fixed || b.keySecret != fixed {
		t.Fatal("fixed lab secret not carried verbatim")
	}
	if a.parameters() != b.parameters() {
		t.Fatal("fixed-secret parameters differ across issuer instances (restart would strand the probe)")
	}
	if _, err := newLabIssuerWithSecret("lab-probe-01", "lab-probe", pin, "not!base64url"); err == nil {
		t.Fatal("undecodable fixed secret accepted")
	} else if strings.Contains(err.Error(), "not!base64url") {
		t.Fatal("fixed-secret error echoes the value")
	}
	short := base64.RawURLEncoding.EncodeToString([]byte("tiny"))
	if _, err := newLabIssuerWithSecret("lab-probe-01", "lab-probe", pin, short); err == nil {
		t.Fatal("short fixed secret accepted")
	}
	r1, err := newLabIssuer("lab-probe-01", "lab-probe", pin)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := newLabIssuer("lab-probe-01", "lab-probe", pin)
	if err != nil {
		t.Fatal(err)
	}
	if r1.keySecret == r2.keySecret {
		t.Fatal("random lab secrets collided")
	}
}

func TestTLSConfigRequiresPairAndEnforcesMinVersion(t *testing.T) {
	if _, err := tlsConfigForListener("", ""); err == nil {
		t.Fatal("empty pair accepted")
	}
	dir := t.TempDir()
	var out, errOut bytes.Buffer
	if err := runGenCert([]string{"--dir", dir}, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	cfg, err := tlsConfigForListener(filepath.Join(dir, "server.pem"), filepath.Join(dir, "server.key"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("MinVersion = %x, want TLS 1.2", cfg.MinVersion)
	}
	if len(cfg.Certificates) != 1 {
		t.Fatal("expected one loaded certificate")
	}
}
