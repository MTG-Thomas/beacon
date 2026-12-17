// Package observationpull delivers one encrypted Bifrost report to a private
// Beacon manager. The puller never has the key used to sign observations.
package observationpull

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/fleet"
)

type Config struct {
	Site, Endpoint, EndpointKeyFile, DeliveryKeyFile string
	RequestSigningKeyFile                            string
	Manager, ManagerCAFile                           string
}

var (
	siteID      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,84}$`)
	uuid        = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
	workflowKey = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
)

func validID(id string) bool {
	return uuid.MatchString(id) && id != "00000000-0000-0000-0000-000000000000"
}

func origin(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		strings.ContainsAny(raw, "%?#") || strings.HasSuffix(u.Host, ":") || u.String() != raw {
		return nil, errors.New("invalid HTTPS URL")
	}
	if port := u.Port(); port != "" {
		p, err := strconv.ParseUint(port, 10, 16)
		if err != nil || p == 0 || strconv.FormatUint(p, 10) != port {
			return nil, errors.New("invalid HTTPS port")
		}
	}
	return u, nil
}

func (c Config) valid() bool {
	ep, err := origin(c.Endpoint)
	if err != nil || !siteID.MatchString(c.Site) {
		return false
	}
	id, ok := strings.CutPrefix(ep.Path, "/api/endpoints/")
	if !ok || !validID(id) {
		return false
	}
	mgr, err := origin(c.Manager)
	if err != nil || (mgr.Path != "" && mgr.Path != "/") {
		return false
	}
	// Treat an omitted HTTPS port and an explicit 443 as the same origin.
	port := func(u *url.URL) string {
		if u.Port() == "" {
			return "443"
		}
		return u.Port()
	}
	return !strings.EqualFold(strings.TrimSuffix(ep.Hostname(), "."), strings.TrimSuffix(mgr.Hostname(), ".")) ||
		port(ep) != port(mgr)
}

// Run fetches one report. A nil receipt and nil error means the authenticated
// endpoint explicitly reported an empty outbox.
func Run(ctx context.Context, c Config) (*fleet.Receipt, error) {
	return run(ctx, c, nil)
}

// Only tests supply a non-system root pool for the Bifrost connection.
func run(ctx context.Context, c Config, endpointRoots *x509.CertPool) (*fleet.Receipt, error) {
	if !c.valid() {
		return nil, errors.New("expected a site, Bifrost HTTPS workflow endpoint and distinct HTTPS manager origin")
	}
	token := readFile(c.EndpointKeyFile, 4096)
	key := decode64(readFile(c.DeliveryKeyFile, 128))
	if !workflowKey.MatchString(token) || len(key) != 32 {
		return nil, errors.New("missing or invalid workflow or delivery key file")
	}
	intake, err := NewIntake(c.Manager, c.ManagerCAFile)
	if err != nil {
		return nil, err
	}

	body, err := c.requestBody(token, key, time.Now())
	if err != nil {
		return nil, err
	}
	raw, err := post(ctx, c.Endpoint, endpointRoots, http.Header{"X-Bifrost-Key": {token}}, body, 128<<10, 30*time.Second)
	if err != nil {
		return nil, fmt.Errorf("fetch report: %w", err)
	}
	d, err := openDelivery(raw, c.Site, key, time.Now())
	if err != nil || d == nil {
		return nil, err
	}

	return intake.Submit(ctx, c.Site, d.run, d.signature, d.body)
}

// Intake sends already signed reports. It never needs a site signing key.
type Intake struct {
	url   string
	roots *x509.CertPool
}

// NewIntake validates the bare manager origin and its dedicated CA bundle.
func NewIntake(manager, caFile string) (*Intake, error) {
	u, err := origin(manager)
	if err != nil || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("expected HTTPS manager origin")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(readFile(caFile, 1<<20))) {
		return nil, errors.New("missing or invalid manager CA file")
	}
	return &Intake{url: strings.TrimSuffix(manager, "/") + fleet.Path, roots: roots}, nil
}

// Submit sends the exact signed bytes once and verifies the receipt format.
func (i *Intake) Submit(ctx context.Context, site, run, sig string, body []byte) (*fleet.Receipt, error) {
	if !siteID.MatchString(site) || !validID(run) || !signature.MatchString(sig) || !fleet.ValidDelivery(body, time.Now()) {
		return nil, errors.New("invalid signed report")
	}
	headers := http.Header{"X-Beacon-Site": {site}, "X-Beacon-Run": {run}, "X-Beacon-Signature": {sig}}
	raw, err := post(ctx, i.url, i.roots, headers, body, 4096, 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("submit report: %w", err)
	}
	return receipt(raw)
}

// The workflow key authenticates the HTTP request. A separate, optional
// signature survives dispatch to the Bifrost worker as a workflow argument.
func (c Config) requestBody(token string, deliveryKey []byte, now time.Time) ([]byte, error) {
	if c.RequestSigningKeyFile == "" {
		return []byte("{}"), nil
	}
	seed := decode64(readFile(c.RequestSigningKeyFile, 128))
	// Bifrost issues unpadded URL-safe keys. Also reject literal key reuse.
	endpointKey, err := base64.RawURLEncoding.DecodeString(token)
	if len(seed) != ed25519.SeedSize || hmac.Equal(seed, deliveryKey) ||
		hmac.Equal(seed, []byte(token)) || (err == nil && hmac.Equal(seed, endpointKey)) {
		return nil, errors.New("missing, invalid or reused request signing key")
	}
	// Config.valid has checked the exact endpoint path and canonical UUID.
	stamp := strconv.FormatInt(now.Unix(), 10)
	message := "beacon.reader/v1\n" + path.Base(c.Endpoint) + "\n" + c.Site + "\n" + stamp
	sig := ed25519.Sign(ed25519.NewKeyFromSeed(seed), []byte(message))
	return json.Marshal(map[string]string{"proof": "v1." + stamp + "." + base64.StdEncoding.EncodeToString(sig)})
}

func readFile(path string, max int64) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(data)) > max {
		return ""
	}
	return strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
}

// Issue exactly one POST. Direct RoundTrip never follows redirects. The
// dedicated transport ignores environment proxies and has no cookie jar.
func post(ctx context.Context, target string, roots *x509.CertPool, headers http.Header, body []byte, limit int64, timeout time.Duration) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("invalid request")
	}
	req.Header = headers
	req.Header.Set("Content-Type", "application/json")
	tr := &http.Transport{
		TLSClientConfig:    &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		DisableCompression: true, DisableKeepAlives: true, MaxResponseHeaderBytes: 16 << 10,
	}
	res, err := tr.RoundTrip(req)
	if err != nil {
		return nil, errors.New("HTTPS request failed")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", res.StatusCode)
	}
	media, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || len(res.Header.Values("Content-Type")) != 1 ||
		len(res.Header.Values("Content-Encoding")) != 0 || res.ContentLength > limit {
		return nil, errors.New("expected bounded JSON response")
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("incomplete or oversized response")
	}
	return data, nil
}
