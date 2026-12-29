package observationpull

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/fleet"
)

const (
	testRun       = "bbfff205-8d20-52e3-80c7-5e46563e3f54"
	testSite      = "lab"
	testEndpoint  = "/api/endpoints/0ada6a54-be8b-498f-a843-bead8388fba2"
	testToken     = "synthetic-endpoint_key"
	emptyResponse = `{"status":"Success","result":{"version":1,"empty":true}}`
)

var (
	transportKey = bytes.Repeat([]byte{7}, 32)
	signingKey   = bytes.Repeat([]byte{9}, 32)
)

func snapshot(now time.Time) string {
	return fmt.Sprintf(`{"schema_version":3,"target_id":"edge","target":"192.0.2.7","protocol":"c1200-xml",
 "observed_at":%q,"fields":{"model":"C1200-48P-4G","serial":"SN1","name":"switch","firmware":"4.1.3.36",
 "ports":[{"name":"gi1","status":"up","details":{"kind":"physical","if_index":1}}]}}
`, now.UTC().Format(time.RFC3339Nano))
}

func signed(raw string) string {
	mac := hmac.New(sha256.New, signingKey)
	io.WriteString(mac, "beacon.observation/v1\nlab\n"+testRun+"\n"+raw)
	return fmt.Sprintf(`{"site":"lab","run":%q,"body":%q,"signature":"sha256=%s"}`,
		testRun, base64.StdEncoding.EncodeToString([]byte(raw)), hex.EncodeToString(mac.Sum(nil)))
}

// Synthetic sender, independent of the puller's parsing and key files.
func sealed(t *testing.T, plain string) string {
	t.Helper()
	b, err := aes.NewCipher(transportKey)
	if err != nil {
		t.Fatal(err)
	}
	a, err := cipher.NewGCM(b)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, 12)
	rand.Read(nonce)
	payload := a.Seal(nil, nonce, []byte(plain), []byte("beacon.delivery/v1\nlab"))
	return fmt.Sprintf(`{"execution_id":"synthetic","status":"Success","error":null,"duration_ms":40,"result":{"version":1,"nonce":%q,"ciphertext":%q}}`,
		base64.StdEncoding.EncodeToString(nonce), base64.StdEncoding.EncodeToString(payload))
}

func file(t *testing.T, data string) string {
	t.Helper()
	name := filepath.Join(t.TempDir(), "mount")
	if err := os.WriteFile(name, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return name
}

type fakeStore struct {
	fleet.Store
	records atomic.Int32
}

func (*fakeStore) RegisterFleet(context.Context, []fleet.Device) error { return nil }
func (f *fakeStore) Record(_ context.Context, _ fleet.Device, id string, _ [32]byte, _ fleet.Sample) (fleet.Receipt, error) {
	if id != testRun {
		return fleet.Receipt{}, fleet.ErrConflict
	}
	return fleet.Receipt{EventID: "evt-0000000001", Duplicate: f.records.Add(1) > 1}, nil
}

func TestPullEndToEnd(t *testing.T) {
	raw := snapshot(time.Now())
	report := sealed(t, signed(raw))
	var fetches atomic.Int32
	endpoint := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		if err != nil || r.Method != "POST" || r.RequestURI != testEndpoint || string(data) != "{}" ||
			r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-Bifrost-Key") != testToken ||
			r.Header.Get("X-Beacon-Signature") != "" || r.Header.Get("Authorization") != "" {
			t.Error("unexpected workflow call")
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		if fetches.Add(1) == 1 {
			io.WriteString(w, emptyResponse)
			return
		}
		io.WriteString(w, report)
	}))
	defer endpoint.Close()
	store := new(fakeStore)
	manifest := `{"sites":[{"id":"lab","name":"Lab","org":"demo","devices":[{"target_id":"edge","ip":"192.0.2.7","protocol":"c1200-xml","model":"C1200-48P-4G","serial":"SN1"}]}]}`
	service, err := fleet.Open(t.Context(), store, strings.NewReader(manifest), "lab:"+base64.StdEncoding.EncodeToString(signingKey), nil)
	if err != nil {
		t.Fatal(err)
	}
	manager := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Bifrost-Key") != "" || r.Header.Get("Authorization") != "" {
			t.Error("leaked credential")
		}
		// The real intake verifies the signature over the exact bytes,
		// including original whitespace and the final LF.
		service.ServeHTTP(w, r)
	}))
	defer manager.Close()
	roots := x509.NewCertPool()
	roots.AddCert(endpoint.Certificate())
	c := Config{Site: testSite, Endpoint: endpoint.URL + testEndpoint, Manager: manager.URL + "/",
		EndpointKeyFile: file(t, testToken+"\n"),
		DeliveryKeyFile: file(t, base64.StdEncoding.EncodeToString(transportKey)+"\r\n"),
		ManagerCAFile:   file(t, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: manager.Certificate().Raw})))}
	r, err := run(t.Context(), c, roots)
	if err != nil || r != nil || store.records.Load() != 0 {
		t.Fatalf("empty: %v %v", r, err)
	}
	for _, duplicate := range []bool{false, true} {
		r, err = run(t.Context(), c, roots)
		if err != nil || r == nil || r.EventID != "evt-0000000001" || r.Duplicate != duplicate {
			t.Fatalf("receipt: %v %v", r, err)
		}
	}
	if fetches.Load() != 3 || store.records.Load() != 2 {
		t.Fatal("unexpected request count")
	}
	for _, invalid := range []string{"", testToken + "\nextra", "secret\r\ninjected: yes", strings.Repeat("x", 4097)} {
		bad := c
		bad.EndpointKeyFile = file(t, invalid)
		if _, err := run(t.Context(), bad, roots); err == nil || strings.Contains(err.Error(), "secret") {
			t.Error("bad key accepted or leaked")
		}
	}
	bad := c
	bad.ManagerCAFile = file(t, "not a certificate")
	if _, err := run(t.Context(), bad, roots); err == nil {
		t.Error("missing CA accepted")
	}
	bad = c
	bad.DeliveryKeyFile = file(t, base64.StdEncoding.EncodeToString(transportKey[:16]))
	if _, err := run(t.Context(), bad, roots); err == nil {
		t.Error("short key accepted")
	}
	if fetches.Load() != 3 {
		t.Error("invalid local configuration contacted endpoint")
	}
}

// Independent vector from Python cryptography using seed bytes 0 through 31.
func TestPythonReaderProof(t *testing.T) {
	const want = `{"proof":"v1.1800000000.IRF5YlooCbKrNj/TrjFHPT4gbjeG9nKok+/ypWb3BpsnfBEFaYBETMGiGttRYATWGANzY6cIq+z96KAMgRVpAw=="}`
	var seed [ed25519.SeedSize]byte
	for i := range seed {
		seed[i] = byte(i)
	}
	c := Config{
		Site: "demo", Endpoint: "https://example.org/api/endpoints/60c35975-3634-45fb-8f64-47c97596ca5c",
		RequestSigningKeyFile: file(t, base64.StdEncoding.EncodeToString(seed[:])+"\n"),
	}
	body, err := c.requestBody(testToken, transportKey, time.Unix(1800000000, 999999999))
	if err != nil || string(body) != want {
		t.Fatal("reader proof differs from Python vector", err)
	}
}

func TestPullSignedRequest(t *testing.T) {
	pub, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	endpoint := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		data, err := io.ReadAll(r.Body)
		obj := parse(data)
		parts := strings.Split(obj.text("proof"), ".")
		if err != nil || len(obj) != 1 || len(parts) != 3 || parts[0] != "v1" ||
			r.Header.Get("X-Bifrost-Key") != testToken || r.Method != "POST" || r.RequestURI != testEndpoint {
			t.Error("incorrect authenticated request")
			return
		}
		ts, err := strconv.ParseInt(parts[1], 10, 64)
		msg := "beacon.reader/v1\n0ada6a54-be8b-498f-a843-bead8388fba2\nlab\n" + parts[1]
		if age := time.Now().Unix() - ts; err != nil || age < -60 || age > 60 ||
			!ed25519.Verify(pub, []byte(msg), decode64(parts[2])) {
			t.Error("invalid reader proof")
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, emptyResponse)
	}))
	defer endpoint.Close()
	roots := x509.NewCertPool()
	roots.AddCert(endpoint.Certificate())
	c := Config{
		Site: testSite, Endpoint: endpoint.URL + testEndpoint, Manager: "https://beacon.example",
		EndpointKeyFile: file(t, testToken), DeliveryKeyFile: file(t, base64.StdEncoding.EncodeToString(transportKey)),
		RequestSigningKeyFile: file(t, base64.StdEncoding.EncodeToString(private.Seed())),
		ManagerCAFile:         file(t, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: endpoint.Certificate().Raw}))),
	}
	if got, err := run(t.Context(), c, roots); err != nil || got != nil {
		t.Fatal("signed read failed", err)
	}
	for _, tc := range []struct{ token, seed string }{
		{testToken, ""},
		{testToken, "invalid-do-not-log"},
		{testToken, base64.StdEncoding.EncodeToString(private)},
		{testToken, base64.RawStdEncoding.EncodeToString(private.Seed())},
		{testToken, base64.StdEncoding.EncodeToString(transportKey)},
		{strings.Repeat("a", 32), base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("a"), 32))},
		{base64.RawURLEncoding.EncodeToString(private.Seed()), base64.StdEncoding.EncodeToString(private.Seed())},
	} {
		c.EndpointKeyFile, c.RequestSigningKeyFile = file(t, tc.token), file(t, tc.seed)
		if _, err := run(t.Context(), c, roots); err == nil ||
			strings.Contains(err.Error(), tc.token) || tc.seed != "" && strings.Contains(err.Error(), tc.seed) {
			t.Fatal("invalid or reused signing key accepted or disclosed")
		}
	}
	if calls.Load() != 1 {
		t.Fatal("rejected key reached the network")
	}
}

// Synthetic cross-language vector from Bifrost's beacon_reporting.seal,
// using the test keys above and a CRLF-terminated schema 3 observation.
func TestPythonReport(t *testing.T) {
	const ciphertext = "jLEXMOxaK+IaTGoYAI3KK60xfIJSZB5ZLcj5F7jsxKH+rcXu5TzzgdKRRCAbRIUfB18UnVXxPtHlVX0BEcEjQL4Dm0" +
		"RDr2QpMp9oz0bKvCZK4Op/0BhCPWy6yabjF4sey+C0MptfyXtOCwqF7V7H/XYR1OIVAP63luFBwmjKRjoGWuS3Kxky" +
		"UrV99VxxWKyWbJ6JXYwNyqPSTt8iapZA1FZbXmEPKopB7DEJ3fQjgLvfp0Af5ajIhEGQAGyA1QQPRsJvdaFPu2N+Dv" +
		"AjOFq8CvsmFbS4Xbe6MRtVeTckoe+tO2vWmD6IIM7nUaSDZe2U+nWhVUHc5f4gywvPrVr02QOGoZA0o+wwi4NuzSpq" +
		"vySCkmMSOVXZujHTEZM0fihhcyU2yRC/k9zvFfFyJ2qaX6XSJqFmJ39lkMXsQo8ODcqy+sObguXhbu/7rJRiVoFxRv" +
		"fergK3XRLRrr5fe+0x4QbSjhWOECJRj94pPmkmV7epxmOPIi3HjNfSJJsdK/oBM9VAkx6RjJ5fFl+z06IU2b/in4HF" +
		"HJlVvSyhOfSpjlI4+OovnM8bN9DaJs91D9FBIV7ptP5t/Bu8l/Bjw+j0oDr6XD+Hxa+c9WM8aO7E56lH9oKbP25RR2" +
		"Sa81ppN1vqdC5Oc4t2+v4FB+5+a1Y3rwWhdPpxReNLNRWQX/pwdWmNBdKRbfhB7JAaZhB5Dl22qQrRO+5sL5LsFkUY" +
		"eXcfL/Qq0RsdX+Xwanq8HNX5XMK5jSjuzRw="
	const response = `{"status":"Success","result":{"version":1,"nonce":"o2B0w8+P+QTmCl3t","ciphertext":"` + ciphertext + `"}}`
	const original = `{"schema_version":3,"protocol":"c1200-xml","observed_at":"2026-12-16T09:00:00Z","target":"192.0.2.7","target_id":"edge","fields":{"model":"C1200-48P-4G","serial":"SN1","name":"switch","firmware":"4.1.3.36","ports":[{"name":"gi1","status":"up","details":{"kind":"physical","if_index":1}}]}}` + "\r\n"
	d, err := openDelivery([]byte(response), testSite, transportKey, time.Date(2026, 12, 16, 9, 1, 0, 0, time.UTC))
	if err != nil || d == nil || d.run != testRun || string(d.body) != original {
		t.Fatal("Python delivery failed", err)
	}
	mac := hmac.New(sha256.New, signingKey)
	io.WriteString(mac, "beacon.observation/v1\nlab\n"+testRun+"\n"+original)
	if d.signature != "sha256="+hex.EncodeToString(mac.Sum(nil)) {
		t.Fatal("cross-language signature mismatch")
	}
}

func TestInvalidResponses(t *testing.T) {
	now := time.Now()
	raw := snapshot(now)
	plain := signed(raw)
	good := sealed(t, plain)
	replace := func(s, old, new string) string { return strings.Replace(s, old, new, 1) }
	for name, data := range map[string]string{
		"pending":               replace(good, "Success", "Pending"),
		"conflict":              replace(good, `"error":null`, `"error":"private"`),
		"redeclaration":         replace(good, `"result":`, `"result":null,"result":`),
		"trail":                 good + "{}",
		"empty plus ciphertext": replace(good, `"version":1`, `"version":1,"empty":true`),
		"wrong nonce":           replace(good, `"nonce":"`, `"nonce":"A`),
		"wrong version":         replace(good, `"version":1`, `"version":2`),
		"invalid empty":         replace(emptyResponse, `"empty":true`, `"empty":false`),
		"unknown field":         sealed(t, replace(plain, `"site":`, `"oops":null,"site":`)),
		"another site":          sealed(t, replace(plain, `"lab"`, `"other"`)),
		"UUID":                  sealed(t, replace(plain, testRun, strings.ToUpper(testRun))),
		"zero UUID":             sealed(t, replace(plain, testRun, "00000000-0000-0000-0000-000000000000")),
		"missing signature":     sealed(t, replace(plain, "sha256=", "")),
		"base64 newline":        sealed(t, replace(plain, `"body":"`, `"body":"\n`)),
		"duplicate timestamp":   sealed(t, signed(replace(raw, `"observed_at":`, `"observed_at":"2000-01-01T12:00:00Z","observed_at":`))),
		"malformed body":        sealed(t, signed("{}")),
		"future":                sealed(t, signed(snapshot(now.Add(31*time.Second)))),
		"expired":               sealed(t, signed(snapshot(now.Add(-15*time.Minute-time.Second)))),
		"oversized":             sealed(t, signed(raw+strings.Repeat(" ", 65537-len(raw)))),
	} {
		t.Run(name, func(t *testing.T) {
			if r, err := openDelivery([]byte(data), testSite, transportKey, now); r != nil || err == nil || strings.Contains(err.Error(), "private") {
				t.Fatal("invalid report accepted or leaked")
			}
		})
	}
	if _, err := openDelivery([]byte(good), "other", transportKey, now); err == nil {
		t.Error("wrong associated site accepted")
	}
	if _, err := openDelivery([]byte(good), testSite, signingKey, now); err == nil {
		t.Error("wrong key accepted")
	}
	if e, err := receipt([]byte(`{"event_id":"","duplicate":false,"superseded":true}`)); err != nil || !e.Superseded {
		t.Error("a reading older than a live refresh must finish the pickup", e, err)
	}
	for _, bad := range []string{`{"event_id":"evt-1","duplicate":false,"superseded":true}`, `{"event_id":"","duplicate":true,"superseded":true}`, `{"event_id":""}`, `{"event_id":"evt-1"}`, `{"event_id":"wrong","duplicate":true}`, `{"event_id":"evt-1","duplicate":null}`, `{"event_id":"evt-1","duplicate":false,"duplicate":true}`, `{"event_id":"evt-1","duplicate":false,"extra":1}`} {
		if _, err := receipt([]byte(bad)); err == nil {
			t.Fatal("invalid receipt accepted")
		}
	}
}

func TestBoundedHTTPS(t *testing.T) {
	var followed atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/private", 307)
		case "/private":
			followed.Store(true)
		case "/gzip":
			w.Header().Set("Content-Encoding", "gzip")
		case "/oversize":
			w.(http.Flusher).Flush()
			io.WriteString(w, strings.Repeat("x", 81))
		case "/type":
			w.Header().Set("Content-Type", "text/plain")
		case "/denied":
			http.Error(w, "private", 403)
		}
	}))
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	for _, path := range []string{"/redirect", "/oversize", "/type", "/gzip", "/denied", "/untrusted"} {
		certs := roots
		if path == "/untrusted" {
			certs = x509.NewCertPool()
		}
		out, err := post(t.Context(), srv.URL+path, certs, http.Header{"X-Bifrost-Key": {testToken}}, []byte("{}"), 80, time.Second)
		if out != nil || err == nil || strings.Contains(err.Error(), "private") || strings.Contains(err.Error(), testToken) {
			t.Errorf("%s: accepted unsafe response or leaked details", path)
		}
	}
	if followed.Load() {
		t.Error("redirect followed")
	}
}

func TestConfig(t *testing.T) {
	good := Config{Site: testSite, Endpoint: "https://workflow.example" + testEndpoint, Manager: "https://beacon.example"}
	if !good.valid() {
		t.Fatal("valid config rejected")
	}
	for _, ep := range []string{"http://bad.example" + testEndpoint, "https://workflow.example/other", good.Endpoint + "?", good.Endpoint + "#", "https://user@workflow.example" + testEndpoint, "https://beacon.example:443" + testEndpoint, good.Endpoint + "/", "https://a:99999" + testEndpoint} {
		c := good
		c.Endpoint = ep
		if c.valid() {
			t.Error("unsafe endpoint accepted")
		}
	}
	for _, m := range []string{"http://beacon.example", good.Manager + "/path", good.Manager + "?foo=secret", good.Manager + "#fragment"} {
		c := good
		c.Manager = m
		if c.valid() {
			t.Error("unsafe manager accepted")
		}
	}
	c := good
	c.Site = "lab\r\n"
	if c.valid() {
		t.Error("unsafe site accepted")
	}
}
