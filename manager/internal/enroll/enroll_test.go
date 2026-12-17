package enroll

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"
)

// syntheticCAPEM builds a synthetic self-signed cert PEM for tests only.
// Never a capture, never hardware.
func syntheticCAPEM(t *testing.T) []byte {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "synthetic-pnp-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func testSetup(t *testing.T) (*MemoryStore, *CA, *Issuer) {
	t.Helper()
	st := NewMemoryStore()
	ctx := context.Background()
	if err := st.UpsertNetwork(ctx, Network{ID: "net-001", Name: "lab-probe", OrgID: "org-sim"}); err != nil {
		t.Fatal(err)
	}
	ca, err := LoadCA(syntheticCAPEM(t))
	if err != nil {
		t.Fatal(err)
	}
	iss := &Issuer{Store: st, CA: ca, Now: func() time.Time { return time.Unix(1700000000, 0).UTC() }}
	return st, ca, iss
}

type competingIssuer struct{ *MemoryStore }

func (s competingIssuer) PutKey(ctx context.Context, k KeyRecord) error {
	other := k
	other.KeyID = "winner"
	other.SecretHash = HashSecret("different")
	if err := s.MemoryStore.PutKey(ctx, other); err != nil {
		return err
	}
	return s.MemoryStore.PutKey(ctx, k)
}

func TestConcurrentIssuanceReturnsOnlyWinningBinding(t *testing.T) {
	st, _, iss := testSetup(t)
	iss.Store = competingIssuer{st}
	result, err := iss.Issue(t.Context(), "net-001", "org-sim", "lab", ExpectedProductID, "v1", "net-001")
	if err != nil || result.IsNew || result.Secret != "" || result.KeyID != "winner" {
		t.Fatal("expected the existing binding with no secret", err)
	}
	q, err := url.ParseQuery(result.Parameters)
	if err != nil || q.Get("access-key-secret") != "" || q.Get("access-key-id") != "winner" {
		t.Fatal("unsafe duplicate parameters", err)
	}
}

func TestGoldenParameterString(t *testing.T) {
	ctx := context.Background()
	_, ca, iss := testSetup(t)
	iss1, err := iss.Issue(ctx, "net-001", "org-sim", "admin-1", ExpectedProductID, "2.12.1.20260729", "net-001")
	if err != nil {
		t.Fatal(err)
	}
	if !iss1.IsNew || iss1.Secret == "" {
		t.Fatal("first issuance must be new with a revealed secret")
	}
	raw := iss1.Parameters
	q, err := url.ParseQuery(raw)
	if err != nil {
		t.Fatal(err)
	}
	// Exact six-key shape matching go-probe parseParameters expectations.
	wantKeys := []string{"access-key-id", "access-key-secret", "ca-sha256", "ca-uri", "network-id", "network-name"}
	if len(q) != len(wantKeys) {
		t.Fatalf("parameters has %d keys, want %d: %v", len(q), len(wantKeys), q)
	}
	for _, k := range wantKeys {
		if len(q[k]) != 1 || q.Get(k) == "" {
			t.Fatalf("missing or duplicate parameter %s in %q", k, raw)
		}
	}
	if got := q.Get("ca-uri"); got != CAURI {
		t.Fatalf("ca-uri = %q, want %q", got, CAURI)
	}
	if got := q.Get("network-id"); got != "net-001" {
		t.Fatalf("network-id = %q", got)
	}
	if got := q.Get("network-name"); got != "lab-probe" {
		t.Fatalf("network-name = %q", got)
	}
	if got := q.Get("access-key-id"); got != iss1.KeyID {
		t.Fatalf("access-key-id mismatch")
	}
	if got := q.Get("access-key-secret"); got != iss1.Secret {
		t.Fatalf("access-key-secret mismatch")
	}
	// ca-sha256 must be hex SHA-256 of the exact served PEM bytes.
	sum := sha256.Sum256(ca.PEM())
	if got := q.Get("ca-sha256"); got != hex.EncodeToString(sum[:]) {
		t.Fatalf("ca-sha256 mismatch: got %q", got)
	}
	if got := q.Get("ca-sha256"); got != ca.SHA256Hex() {
		t.Fatalf("ca-sha256 != CA.SHA256Hex()")
	}
	// URL-encoding round-trips network names with spaces.
	if _, err := ParseParameters(raw); err != nil {
		t.Fatalf("ParseParameters rejected golden string: %v", err)
	}
	if !strings.Contains(raw, "ca-uri=%2Fpnp%2Fca%2Fpem") {
		t.Fatalf("ca-uri not correctly URL-encoded in %q", raw)
	}
}

func TestURLKnownEncodingNetworkName(t *testing.T) {
	ctx := context.Background()
	st := NewMemoryStore()
	if err := st.UpsertNetwork(ctx, Network{ID: "net-space", Name: "lab probe edge", OrgID: "org-sim"}); err != nil {
		t.Fatal(err)
	}
	ca, err := LoadCA(syntheticCAPEM(t))
	if err != nil {
		t.Fatal(err)
	}
	iss := &Issuer{Store: st, CA: ca}
	out, err := iss.Issue(ctx, "net-space", "", "admin-1", ExpectedProductID, "v1", "net-space")
	if err != nil {
		t.Fatal(err)
	}
	q, err := url.ParseQuery(out.Parameters)
	if err != nil {
		t.Fatal(err)
	}
	if q.Get("network-name") != "lab probe edge" {
		t.Fatalf("network-name round-trip = %q", q.Get("network-name"))
	}
}

func TestKeyShownOnceThenHashVerifies(t *testing.T) {
	ctx := context.Background()
	st, _, iss := testSetup(t)
	first, err := iss.Issue(ctx, "net-001", "", "admin-1", ExpectedProductID, "v1", "net-001")
	if err != nil {
		t.Fatal(err)
	}
	// Stored record keeps only a hash, never the secret.
	rec, err := st.GetKey(ctx, first.KeyID)
	if err != nil {
		t.Fatal(err)
	}
	if string(rec.SecretHash[:]) == first.Secret {
		t.Fatal("store must not keep the raw secret")
	}
	if !VerifySecret(rec.SecretHash, first.Secret) {
		t.Fatal("stored hash must verify the revealed secret")
	}
	if VerifySecret(rec.SecretHash, "wrong-secret") {
		t.Fatal("wrong secret must not verify")
	}
	if !rec.NeverExpires {
		t.Fatal("keys must be never-expiring by default")
	}
	if !iss.Verify(ctx, first.KeyID, first.Secret) {
		t.Fatal("Issuer.Verify must accept the revealed secret")
	}
	if iss.Verify(ctx, first.KeyID, "wrong-secret") {
		t.Fatal("Issuer.Verify must reject wrong secret")
	}
	// Duplicate issuance returns the same live key without re-revealing.
	second, err := iss.Issue(ctx, "net-001", "", "admin-1", ExpectedProductID, "v1", "net-001")
	if err != nil {
		t.Fatal(err)
	}
	if second.IsNew {
		t.Fatal("duplicate issuance must not be new")
	}
	if second.KeyID != first.KeyID {
		t.Fatalf("duplicate KeyID = %q, want %q", second.KeyID, first.KeyID)
	}
	if second.Secret != "" {
		t.Fatal("duplicate issuance must not re-reveal the secret")
	}
	q, err := url.ParseQuery(second.Parameters)
	if err != nil {
		t.Fatal(err)
	}
	if q.Get("access-key-id") != first.KeyID {
		t.Fatal("duplicate parameters must carry the same key id")
	}
	if q.Get("access-key-secret") != "" {
		t.Fatal("duplicate parameters must carry an empty secret")
	}
	// Stored hash still verifies the original secret only.
	if !iss.Verify(ctx, first.KeyID, first.Secret) {
		t.Fatal("original secret must still verify after duplicate issuance")
	}
}

func TestRevocationStopsEnrollments(t *testing.T) {
	ctx := context.Background()
	st, _, iss := testSetup(t)
	first, err := iss.Issue(ctx, "net-001", "", "admin-1", ExpectedProductID, "v1", "net-001")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteNetwork(ctx, "net-001"); err != nil {
		t.Fatal(err)
	}
	// Key is revoked with the network.
	if _, err := st.GetKey(ctx, first.KeyID); err == nil {
		t.Fatal("key must be revoked on network delete")
	}
	if iss.Verify(ctx, first.KeyID, first.Secret) {
		t.Fatal("revoked key must not verify")
	}
	if _, err := iss.Issue(ctx, "net-001", "", "admin-1", ExpectedProductID, "v1", "net-001"); err == nil {
		t.Fatal("issuance after revocation must fail")
	}
}

func TestRevokeKeysOnly(t *testing.T) {
	ctx := context.Background()
	_, _, iss := testSetup(t)
	first, err := iss.Issue(ctx, "net-001", "", "admin-1", ExpectedProductID, "v1", "net-001")
	if err != nil {
		t.Fatal(err)
	}
	if err := iss.RevokeNetwork(ctx, "net-001"); err != nil {
		t.Fatal(err)
	}
	if iss.Verify(ctx, first.KeyID, first.Secret) {
		t.Fatal("revoked key must not verify")
	}
	// Network row remains so a fresh key can be minted (new secret, new id).
	second, err := iss.Issue(ctx, "net-001", "", "admin-1", ExpectedProductID, "v1", "net-001")
	if err != nil {
		t.Fatal(err)
	}
	if !second.IsNew || second.Secret == "" {
		t.Fatal("post-revoke issuance must mint a fresh revealed secret")
	}
	if second.KeyID == first.KeyID {
		t.Fatal("post-revoke key must differ")
	}
}

func TestWrongNetworkOrPIDRejected(t *testing.T) {
	ctx := context.Background()
	_, _, iss := testSetup(t)
	cases := map[string]func() error{
		"unknown-network": func() error {
			_, err := iss.Issue(ctx, "net-nope", "", "admin-1", ExpectedProductID, "v1", "net-nope")
			return err
		},
		"empty-network": func() error {
			_, err := iss.Issue(ctx, "", "", "admin-1", ExpectedProductID, "v1", "")
			return err
		},
		"wrong-pid": func() error {
			_, err := iss.Issue(ctx, "net-001", "", "admin-1", "WRONG", "v1", "net-001")
			return err
		},
		"empty-pid": func() error {
			_, err := iss.Issue(ctx, "net-001", "", "admin-1", "", "v1", "net-001")
			return err
		},
		"sn-mismatch": func() error {
			_, err := iss.Issue(ctx, "net-001", "", "admin-1", ExpectedProductID, "v1", "other-net")
			return err
		},
		"empty-vid": func() error {
			_, err := iss.Issue(ctx, "net-001", "", "admin-1", ExpectedProductID, "", "net-001")
			return err
		},
		"wrong-org": func() error {
			_, err := iss.Issue(ctx, "net-001", "org-other", "admin-1", ExpectedProductID, "v1", "net-001")
			return err
		},
	}
	for name, fn := range cases {
		if err := fn(); err == nil {
			t.Errorf("%s: expected rejection", name)
		}
	}
	// Correct org hint passes.
	if _, err := iss.Issue(ctx, "net-001", "org-sim", "admin-1", ExpectedProductID, "v1", "net-001"); err != nil {
		t.Fatalf("valid org hint rejected: %v", err)
	}
}

func TestValidateNetworkRejected(t *testing.T) {
	ctx := context.Background()
	st := NewMemoryStore()
	for _, n := range []Network{
		{ID: "", Name: "x", OrgID: "o"},
		{ID: "bad/id", Name: "x", OrgID: "o"},
		{ID: "ok", Name: "", OrgID: "o"},
		{ID: "ok", Name: "x", OrgID: ""},
	} {
		if err := st.UpsertNetwork(ctx, n); err == nil {
			t.Errorf("%+v: expected rejection", n)
		}
	}
}
