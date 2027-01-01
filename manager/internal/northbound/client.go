package northbound

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
	"github.com/MTG-Thomas/beacon/manager/internal/topology"
)

// Client bounds for the Bifrost reader (BeaconReader): short timeouts, a
// capped response body, and no cross-origin redirects.
const (
	ClientTimeout  = 10 * time.Second
	MaxBodyBytes   = 4 << 20
	ClientMaxPages = 100
)

// Reader performs only allowlisted GETs against the shadow manager. It
// signs short-lived JWTs, verifies TLS via the default transport, enforces
// explicit organization scope, bounds response size/page count/timeouts,
// and rejects redirects to another origin. It never provisions access keys
// or changes devices.
type Reader struct {
	BaseURL string
	OrgID   string

	KeyID  string
	Secret []byte
	Iss    string
	CID    string
	AppVer string

	HTTP *http.Client
	Now  func() time.Time
}

func (r *Reader) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func sameOrigin(a, b *url.URL) bool {
	return a.Scheme == b.Scheme && a.Host == b.Host
}

// NewHTTPClient returns a TLS-verifying client that rejects cross-origin
// redirects. InsecureSkipVerify is never set.
func NewHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = ClientTimeout
	}
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) == 0 {
				return nil
			}
			if len(via) >= 3 {
				return errors.New("northbound: too many redirects")
			}
			if !sameOrigin(req.URL, via[0].URL) {
				return errors.New("northbound: cross-origin redirect rejected")
			}
			// Never forward the bearer across a redirect, even same-origin:
			// the caller re-issues per-request headers instead.
			req.Header.Del("Authorization")
			return nil
		},
	}
}

func (r *Reader) client() *http.Client {
	if r.HTTP != nil {
		return r.HTTP
	}
	return NewHTTPClient(ClientTimeout)
}

// Page is one decoded inventory poll with its paging metadata.
type Page struct {
	Page  int              `json:"page"`
	Size  int              `json:"size"`
	Total int              `json:"total"`
	Data  []inventory.Node `json:"data"`
}

// encoding/json calls UnmarshalJSON for every occurrence of a field,
// including null. A later occurrence must never replace earlier evidence.
type pageField struct {
	seen bool
	into any
}

func (f *pageField) UnmarshalJSON(raw []byte) error {
	if f.seen {
		return errors.New("northbound: repeated inventory field")
	}
	f.seen = true
	if f.into != nil {
		return json.Unmarshal(raw, f.into)
	}
	return nil
}

// CheckPageFields checks the fields that establish inventory coverage for
// both readers. Each row gets its own node-id check, so repeated rows are
// still allowed. Extra vendor fields are left to the reader.
func CheckPageFields(body []byte) error {
	var page struct{ Page, Size, Total, Data pageField }
	var rows []struct {
		ID pageField `json:"node-id"`
	}
	page.Data.into = &rows
	return json.Unmarshal(body, &page)
}

// ListNodes fetches a single zero-based page. size is clamped to
// 1..MaxPageSize.
func (r *Reader) ListNodes(ctx context.Context, page, size int) (Page, error) {
	var p Page
	if page < 0 {
		return p, errors.New("northbound: negative page")
	}
	if size < 1 {
		size = DefaultPageSize
	}
	if size > MaxPageSize {
		return p, fmt.Errorf("northbound: size exceeds %d", MaxPageSize)
	}
	if r.BaseURL == "" || r.KeyID == "" || len(r.Secret) == 0 {
		return p, errors.New("northbound: reader not configured")
	}
	base, err := url.Parse(r.BaseURL)
	if err != nil || (base.Scheme != "https" && base.Scheme != "http") {
		return p, errors.New("northbound: invalid base URL")
	}
	u, err := url.Parse(r.BaseURL + "/api/v2/nodes")
	if err != nil {
		return p, err
	}
	q := u.Query()
	q.Set("page", strconv.Itoa(page))
	q.Set("size", strconv.Itoa(size))
	q.Set("sort", "id")
	u.RawQuery = q.Encode()

	now := r.now()
	token, err := Sign(r.KeyID, r.Secret, Claims{
		Iss: r.Iss, CID: r.CID, AppVer: r.AppVer, Aud: Audience,
		IAT: now.Unix(), Exp: now.Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		return p, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return p, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if r.OrgID != "" {
		req.Header.Set("X-Ctx-Org-Id", r.OrgID)
	}
	resp, err := r.client().Do(req)
	if err != nil {
		return p, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return p, fmt.Errorf("northbound: nodes returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxBodyBytes+1))
	if err != nil {
		return p, err
	}
	if len(body) > MaxBodyBytes {
		return p, errors.New("northbound: response too large")
	}
	// Missing or null counters must not decode as a complete empty page zero.
	p.Page, p.Total = -1, -1
	if err := json.Unmarshal(body, &p); err != nil || p.Page < 0 || p.Total < 0 || CheckPageFields(body) != nil {
		return Page{}, errors.New("northbound: invalid nodes payload")
	}
	return p, nil
}

// ListAll completes every page before returning, so callers advance their
// poll checkpoint only on a full poll. A partial poll must not delete or
// mark nodes offline. The page count is bounded by ClientMaxPages.
func (r *Reader) ListAll(ctx context.Context, size int) ([]inventory.Node, error) {
	if size < 1 {
		size = DefaultPageSize
	}
	var all []inventory.Node
	total := -1
	for page := 0; page < ClientMaxPages; page++ {
		p, err := r.ListNodes(ctx, page, size)
		if err != nil {
			return nil, err
		}
		if total < 0 {
			total = p.Total
		}
		all = append(all, p.Data...)
		if len(all) >= total || len(p.Data) == 0 {
			break
		}
	}
	return all, nil
}

// NetworkPage is one decoded Beacon Network list page. Entries carry
// key metadata only; the Reader never provisions or reveals keys.
type NetworkPage struct {
	Page  int           `json:"page"`
	Size  int           `json:"size"`
	Total int           `json:"total"`
	Data  []NetworkInfo `json:"data"`
}

// ProbePage is one decoded active-Probe list page.
type ProbePage struct {
	Page  int         `json:"page"`
	Size  int         `json:"size"`
	Total int         `json:"total"`
	Data  []ProbeInfo `json:"data"`
}

// getJSON performs one signed, org-scoped, bounded GET against path
// (already query-encoded by the caller) and decodes into out. It mirrors
// ListNodes: short-lived HS256 JWT, explicit org scope when configured,
// capped body, cross-origin redirects rejected by the client. The
// caller's ctx bounds the whole exchange.
func (r *Reader) getJSON(ctx context.Context, rawURL string, out any) error {
	if r.BaseURL == "" || r.KeyID == "" || len(r.Secret) == 0 {
		return errors.New("northbound: reader not configured")
	}
	base, err := url.Parse(r.BaseURL)
	if err != nil || (base.Scheme != "https" && base.Scheme != "http") {
		return errors.New("northbound: invalid base URL")
	}
	now := r.now()
	token, err := Sign(r.KeyID, r.Secret, Claims{
		Iss: r.Iss, CID: r.CID, AppVer: r.AppVer, Aud: Audience,
		IAT: now.Unix(), Exp: now.Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if r.OrgID != "" {
		req.Header.Set("X-Ctx-Org-Id", r.OrgID)
	}
	resp, err := r.client().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("northbound: GET %s returned HTTP %d", rawURL, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxBodyBytes+1))
	if err != nil {
		return err
	}
	if len(body) > MaxBodyBytes {
		return errors.New("northbound: response too large")
	}
	if err := json.Unmarshal(body, out); err != nil {
		return errors.New("northbound: invalid payload")
	}
	return nil
}

func adminPageURL(base, path string, page, size int) (string, error) {
	u, err := url.Parse(strings.TrimSuffix(base, "/") + path)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("page", strconv.Itoa(page))
	q.Set("size", strconv.Itoa(size))
	q.Set("sort", "id")
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// ListNetworks fetches one zero-based page of Beacon Networks (org
// scope from Reader.OrgID). size is clamped server-side; >MaxPageSize
// is rejected locally like ListNodes.
func (r *Reader) ListNetworks(ctx context.Context, page, size int) (NetworkPage, error) {
	var p NetworkPage
	if page < 0 {
		return p, errors.New("northbound: negative page")
	}
	if size < 1 {
		size = DefaultPageSize
	}
	if size > MaxPageSize {
		return p, fmt.Errorf("northbound: size exceeds %d", MaxPageSize)
	}
	rawURL, err := adminPageURL(r.BaseURL, "/api/v2/networks", page, size)
	if err != nil {
		return p, err
	}
	if err := r.getJSON(ctx, rawURL, &p); err != nil {
		return p, err
	}
	if p.Data == nil {
		p.Data = []NetworkInfo{}
	}
	return p, nil
}

// GetNetwork fetches one Beacon Network detail (key metadata + Probe
// count) by id. A missing or cross-org id surfaces as an HTTP error
// from the server (404), never as another org's record.
func (r *Reader) GetNetwork(ctx context.Context, id string) (NetworkDetail, error) {
	var d NetworkDetail
	if strings.TrimSpace(id) == "" || strings.Contains(id, "/") {
		return d, errors.New("northbound: invalid network id")
	}
	rawURL := strings.TrimSuffix(r.BaseURL, "/") + "/api/v2/networks/" + url.PathEscape(strings.TrimSpace(id))
	if err := r.getJSON(ctx, rawURL, &d); err != nil {
		return d, err
	}
	return d, nil
}

// ListProbes fetches one zero-based page of active callhome Probes
// (org scope from Reader.OrgID).
func (r *Reader) ListProbes(ctx context.Context, page, size int) (ProbePage, error) {
	var p ProbePage
	if page < 0 {
		return p, errors.New("northbound: negative page")
	}
	if size < 1 {
		size = DefaultPageSize
	}
	if size > MaxPageSize {
		return p, fmt.Errorf("northbound: size exceeds %d", MaxPageSize)
	}
	rawURL, err := adminPageURL(r.BaseURL, "/api/v2/probes", page, size)
	if err != nil {
		return p, err
	}
	if err := r.getJSON(ctx, rawURL, &p); err != nil {
		return p, err
	}
	if p.Data == nil {
		p.Data = []ProbeInfo{}
	}
	return p, nil
}

// TopologyPage is one decoded topology snapshot: the org-scoped link map
// with its member nodes.
type TopologyPage struct {
	Nodes []topology.Node `json:"nodes"`
	Links []topology.Link `json:"links"`
}

// GetTopology fetches the org-scoped topology snapshot in one bounded GET.
// It signs a short-lived JWT, enforces explicit organization scope, bounds
// the response body, and rejects cross-origin redirects, mirroring
// ListNodes. It never provisions access keys or changes devices.
func (r *Reader) GetTopology(ctx context.Context) (TopologyPage, error) {
	var p TopologyPage
	if r.BaseURL == "" || r.KeyID == "" || len(r.Secret) == 0 {
		return p, errors.New("northbound: reader not configured")
	}
	base, err := url.Parse(r.BaseURL)
	if err != nil || (base.Scheme != "https" && base.Scheme != "http") {
		return p, errors.New("northbound: invalid base URL")
	}
	u, err := url.Parse(r.BaseURL + "/api/v2/topology")
	if err != nil {
		return p, err
	}

	now := r.now()
	token, err := Sign(r.KeyID, r.Secret, Claims{
		Iss: r.Iss, CID: r.CID, AppVer: r.AppVer, Aud: Audience,
		IAT: now.Unix(), Exp: now.Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		return p, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return p, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if r.OrgID != "" {
		req.Header.Set("X-Ctx-Org-Id", r.OrgID)
	}
	resp, err := r.client().Do(req)
	if err != nil {
		return p, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return p, fmt.Errorf("northbound: topology returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxBodyBytes+1))
	if err != nil {
		return p, err
	}
	if len(body) > MaxBodyBytes {
		return p, errors.New("northbound: response too large")
	}
	if err := json.Unmarshal(body, &p); err != nil {
		return p, errors.New("northbound: invalid topology payload")
	}
	if p.Nodes == nil {
		p.Nodes = []topology.Node{}
	}
	if p.Links == nil {
		p.Links = []topology.Link{}
	}
	return p, nil
}
