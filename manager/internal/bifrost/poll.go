package bifrost

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
	"github.com/MTG-Thomas/beacon/manager/internal/northbound"
)

// Default claim values for the dual-backend poller when the caller does
// not supply its own. The rewrite's verifier (northbound.Verify) only
// requires iss/cid/appver to be non-empty and pins aud; whether legacy
// Beacon accepts these exact iss/cid values is not live-proven, so the
// poll command exposes --iss/--cid/--appver overrides. The cid is a
// fixed string (stable per the seams contract), never per-request random.
const (
	DefaultIss    = "beacon-bifrost-poll"
	DefaultCID    = "beacon-bifrost-poll"
	DefaultAppVer = "1.0.0"
)

// MappingError reports a source record shape this connector cannot map
// onto the rewrite's northbound node shape. Field names the offending
// source field (for example "ip", "lastSeen", "node-id", or "total") so
// a legacy-vs-rewrite parity gap is actionable instead of silent. The
// detail never echoes field values, secrets, or tokens.
type MappingError struct {
	Field  string
	Detail string
}

func (e *MappingError) Error() string {
	return fmt.Sprintf("bifrost: mapping error: field %q: %s", e.Field, e.Detail)
}

// DualReader is a northbound PageReader that works against both the
// legacy Beacon manager and the rewrite. It signs HS256 JWTs exactly as
// northbound.Reader does (same northbound.Sign call, claims, audience,
// 5-minute expiry, Authorization header, x-ctx-org-id scope, bounded
// body, sort=id paging), but decodes each page generically so legacy
// quirks are handled explicitly instead of being silently coerced by a
// typed struct decode:
//
//   - Carried fields are type-checked and a wrong shape fails with a
//     MappingError naming the field: paging "page"/"total" (int),
//     "size" (int when present), and per-node "node-id" (required
//     non-empty string), "name", "ip", "model", "type", "reachability",
//     "health", "schemaVersion" (strings) and "lastSeen" (RFC3339 time).
//     A null carried field is treated as missing, never fabricated.
//   - Known-but-not-carried rewrite fields ("instance", "org",
//     "labels", "source", "version") and any unknown or extra legacy
//     fields (for example firmware or serial numbers) are ignored
//     unchecked: they never reach a Bifrost observation (see
//     the inventory API contract: no labels, credentials, or raw config).
//     The instance/org on a source record are always replaced by the
//     caller-supplied mapping in the Connector.
//   - Identity presented under a different name ("id" or "nodeId"
//     without "node-id") is a MappingError naming that field, because
//     silently skipping such a node would hide a parity break.
//
// One deliberate divergence from northbound.Reader: on a same-origin
// redirect the reader re-signs and re-sends the bearer (a fresh token
// per hop) instead of stripping it, because a trailing-slash redirect
// is a plausible legacy-mounted-API behavior. Cross-origin redirects
// are still rejected before any bearer can cross origins.
type DualReader struct {
	BaseURL string
	OrgID   string
	KeyID   string
	Secret  []byte
	Iss     string
	CID     string
	AppVer  string

	// AllowInsecureHTTP permits an http:// base URL. Lab loopback
	// only: the bearer token crosses the wire in plaintext. The
	// default (false) refuses http:// outright.
	AllowInsecureHTTP bool

	HTTP *http.Client
	Now  func() time.Time
}

var _ PageReader = (*DualReader)(nil)

func (r *DualReader) now() time.Time {
	if r != nil && r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *DualReader) iss() string {
	if r.Iss != "" {
		return r.Iss
	}
	return DefaultIss
}

func (r *DualReader) cid() string {
	if r.CID != "" {
		return r.CID
	}
	return DefaultCID
}

func (r *DualReader) appVer() string {
	if r.AppVer != "" {
		return r.AppVer
	}
	return DefaultAppVer
}

// Validate checks the reader configuration without network access. The
// http:// refusal lives here so every entry point (library and command)
// fails closed the same way. Error strings are static: they never echo
// the base URL (which could carry userinfo), the secret, or a token.
func (r *DualReader) Validate() error {
	if r == nil {
		return errors.New("bifrost: dual reader is nil")
	}
	if _, err := r.baseURL(); err != nil {
		return err
	}
	if strings.TrimSpace(r.OrgID) == "" {
		return errors.New("bifrost: org is empty (x-ctx-org-id scope is required)")
	}
	if strings.TrimSpace(r.KeyID) == "" {
		return errors.New("bifrost: key-id is empty")
	}
	if len(r.Secret) == 0 {
		return errors.New("bifrost: access key secret is empty")
	}
	return nil
}

func (r *DualReader) baseURL() (string, error) {
	raw := strings.TrimSpace(r.BaseURL)
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", errors.New("bifrost: invalid base URL")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !r.AllowInsecureHTTP {
			return "", errors.New("bifrost: base URL uses http://; refusing to send the bearer token in plaintext (pass --allow-insecure-http only for a lab loopback endpoint)")
		}
	default:
		return "", errors.New("bifrost: invalid base URL")
	}
	return strings.TrimSuffix(raw, "/"), nil
}

// sign issues one HS256 JWT exactly as northbound.Reader.ListNodes
// does: northbound.Sign with the configured iss/cid/appver, the frozen
// audience, iat=now and exp=now+5m. The token is returned to the
// caller for the Authorization header and is never logged or printed.
func (r *DualReader) sign() (string, error) {
	now := r.now()
	return northbound.Sign(r.KeyID, r.Secret, northbound.Claims{
		Iss: r.iss(), CID: r.cid(), AppVer: r.appVer(), Aud: northbound.Audience,
		IAT: now.Unix(), Exp: now.Add(5 * time.Minute).Unix(),
	})
}

func sameOrigin(a, b *url.URL) bool {
	return a.Scheme == b.Scheme && a.Host == b.Host
}

func (r *DualReader) client() *http.Client {
	if r.HTTP != nil {
		return r.HTTP
	}
	return &http.Client{
		Timeout: northbound.ClientTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) == 0 {
				return nil
			}
			if len(via) >= 3 {
				return errors.New("bifrost: too many redirects")
			}
			if !sameOrigin(req.URL, via[0].URL) {
				return errors.New("bifrost: cross-origin redirect rejected")
			}
			// Same-origin only: re-sign so the bearer survives a
			// legitimate trailing-slash style redirect. It is
			// never forwarded cross-origin (rejected above).
			token, err := r.sign()
			if err != nil {
				return err
			}
			req.Header.Set("Authorization", "Bearer "+token)
			return nil
		},
	}
}

// ListNodes fetches one zero-based page (see DualReader for the
// signing, bounds, and mapping-error discipline). size matches
// northbound.Reader: <1 selects the default, >MaxPageSize is an error.
func (r *DualReader) ListNodes(ctx context.Context, page, size int) (northbound.Page, error) {
	var p northbound.Page
	if page < 0 {
		return p, errors.New("bifrost: negative page")
	}
	if size < 1 {
		size = northbound.DefaultPageSize
	}
	if size > northbound.MaxPageSize {
		return p, fmt.Errorf("bifrost: size exceeds %d", northbound.MaxPageSize)
	}
	if err := r.Validate(); err != nil {
		return p, err
	}
	base, err := r.baseURL()
	if err != nil {
		return p, err
	}
	u, err := url.Parse(base + "/api/v2/nodes")
	if err != nil {
		return p, errors.New("bifrost: invalid base URL")
	}
	q := u.Query()
	q.Set("page", strconv.Itoa(page))
	q.Set("size", strconv.Itoa(size))
	q.Set("sort", "id")
	u.RawQuery = q.Encode()

	token, err := r.sign()
	if err != nil {
		return p, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return p, errors.New("bifrost: invalid nodes request")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-Ctx-Org-Id", strings.TrimSpace(r.OrgID))

	resp, err := r.client().Do(req)
	if err != nil {
		return p, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return p, fmt.Errorf("bifrost: nodes returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, northbound.MaxBodyBytes+1))
	if err != nil {
		return p, err
	}
	if len(body) > northbound.MaxBodyBytes {
		return p, errors.New("bifrost: response too large")
	}
	return decodeNodesPage(body, page, size)
}

// --- generic page decoding with field-naming mapping errors ---

func jsonKind(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case string:
		return "string"
	case json.Number, float64:
		return "number"
	case bool:
		return "bool"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	default:
		return "value"
	}
}

func intField(m map[string]any, field string, required bool) (int64, bool, error) {
	v, ok := m[field]
	if !ok || v == nil {
		if required {
			return 0, false, &MappingError{Field: field, Detail: "missing required paging field"}
		}
		return 0, false, nil
	}
	n, ok := v.(json.Number)
	if !ok {
		return 0, false, &MappingError{Field: field, Detail: fmt.Sprintf("want integer, got %s", jsonKind(v))}
	}
	iv, err := n.Int64()
	if err != nil {
		return 0, false, &MappingError{Field: field, Detail: "want integer, got non-integer number"}
	}
	return iv, true, nil
}

func stringField(m map[string]any, field string) (string, error) {
	v, ok := m[field]
	if !ok || v == nil {
		return "", nil
	}
	s, ok := v.(string)
	if !ok {
		return "", &MappingError{Field: field, Detail: fmt.Sprintf("want string, got %s", jsonKind(v))}
	}
	return s, nil
}

func decodeNodesPage(body []byte, wantPage, wantSize int) (northbound.Page, error) {
	var p northbound.Page
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil || northbound.CheckPageFields(body) != nil {
		return p, &MappingError{Field: "data", Detail: "invalid paging object or repeated inventory field"}
	}
	obj, ok := root.(map[string]any)
	if !ok {
		return p, &MappingError{Field: "data", Detail: fmt.Sprintf("want paging object, got %s", jsonKind(root))}
	}
	pageNum, _, err := intField(obj, "page", true)
	if err != nil {
		return p, err
	}
	total, _, err := intField(obj, "total", true)
	if err != nil {
		return p, err
	}
	if total < 0 {
		return p, &MappingError{Field: "total", Detail: "negative total"}
	}
	// The typed reader matches field names case-insensitively. Never
	// apply defaults over an optional field it would have read.
	for name := range obj {
		for _, field := range []string{"size", "data"} {
			if name != field && strings.EqualFold(name, field) {
				return p, &MappingError{Field: field, Detail: "expected lowercase field name"}
			}
		}
	}
	size := int64(wantSize)
	if sz, present, err := intField(obj, "size", false); err != nil {
		return p, err
	} else if present {
		size = sz
	}
	p.Page = int(pageNum)
	p.Size = int(size)
	p.Total = int(total)
	p.Data = []inventory.Node{}

	rawData, hasData := obj["data"]
	if !hasData || rawData == nil {
		// An empty inventory may omit data entirely; a non-empty
		// total without data is a shape the rewrite never emits.
		if total > 0 {
			return p, &MappingError{Field: "data", Detail: "missing data array for a non-empty inventory"}
		}
		return p, nil
	}
	arr, ok := rawData.([]any)
	if !ok {
		return p, &MappingError{Field: "data", Detail: fmt.Sprintf("want array, got %s", jsonKind(rawData))}
	}
	for i, item := range arr {
		node, err := decodeNode(item, i)
		if err != nil {
			return p, err
		}
		p.Data = append(p.Data, node)
	}
	return p, nil
}

func decodeNode(item any, idx int) (inventory.Node, error) {
	var n inventory.Node
	m, ok := item.(map[string]any)
	if !ok {
		return n, &MappingError{Field: "data", Detail: fmt.Sprintf("data[%d] want object, got %s", idx, jsonKind(item))}
	}
	rawID, hasID := m["node-id"]
	if hasID && rawID != nil {
		s, ok := rawID.(string)
		if !ok {
			return n, &MappingError{Field: "node-id", Detail: fmt.Sprintf("want string, got %s", jsonKind(rawID))}
		}
		if strings.TrimSpace(s) == "" {
			return n, &MappingError{Field: "node-id", Detail: "empty node id"}
		}
		n.Key.NodeID = strings.TrimSpace(s)
	} else {
		for _, alt := range []string{"id", "nodeId"} {
			if v, present := m[alt]; present && v != nil {
				return n, &MappingError{Field: alt, Detail: fmt.Sprintf("identity under %q is not the rewrite shape; want \"node-id\"", alt)}
			}
		}
		return n, &MappingError{Field: "node-id", Detail: "missing required identity field"}
	}
	// Carried optional string fields. Missing or null stays missing.
	var err error
	if n.Name, err = stringField(m, "name"); err != nil {
		return n, err
	}
	if n.IP, err = stringField(m, "ip"); err != nil {
		return n, err
	}
	if n.Model, err = stringField(m, "model"); err != nil {
		return n, err
	}
	if n.Type, err = stringField(m, "type"); err != nil {
		return n, err
	}
	if n.Reachability, err = stringField(m, "reachability"); err != nil {
		return n, err
	}
	if n.Health, err = stringField(m, "health"); err != nil {
		return n, err
	}
	if n.SchemaVersion, err = stringField(m, "schemaVersion"); err != nil {
		return n, err
	}
	// lastSeen is validated as a rewrite-shaped time even though the
	// connector stamps the poll time as ObservedAt: a numeric or
	// otherwise unparseable value is a legacy shape difference the
	// operator must see named, not a silently dropped field.
	if v, present := m["lastSeen"]; present && v != nil {
		s, ok := v.(string)
		if !ok {
			return n, &MappingError{Field: "lastSeen", Detail: fmt.Sprintf("want RFC3339 string, got %s", jsonKind(v))}
		}
		t, perr := time.Parse(time.RFC3339Nano, s)
		if perr != nil {
			return n, &MappingError{Field: "lastSeen", Detail: "want RFC3339 time string"}
		}
		n.LastSeen = t
	}
	// Everything else on the record is deliberately not decoded:
	// instance/org (replaced by the caller mapping), labels, source,
	// version (known rewrite fields the observation does not carry),
	// and any unknown legacy extras.
	return n, nil
}

// --- one-shot poll with summary and digest ---

// Summary is the machine-checkable outcome of one poll. Digest is
// always present (over whatever observations were collected); only a
// complete=true summary makes the digest comparable evidence.
type Summary struct {
	Complete            bool   `json:"complete"`
	Pages               int    `json:"pages"`
	Nodes               int    `json:"nodes"`
	DuplicateIDsDropped int    `json:"duplicate_ids_dropped"`
	TookMs              int64  `json:"took_ms"`
	Digest              string `json:"digest"`
}

// RunResult is one dual-backend poll: normalized observations in poll
// order, the summary, and (for embedders) the partial/total state the
// summary JSON does not carry.
type RunResult struct {
	Observations []Observation
	Summary      Summary
	Partial      bool
	Total        int
}

// RunConfig configures one read-only dual-backend poll. BifrostOrgID
// defaults to OrgID when empty: for parity runs the operator passes
// the same instance/org labels to both backends so digests compare
// like-for-like.
type RunConfig struct {
	BaseURL           string
	OrgID             string
	InstanceID        string
	BifrostOrgID      string
	KeyID             string
	Secret            []byte
	Iss               string
	CID               string
	AppVer            string
	PageSize          int
	Timeout           time.Duration
	AllowInsecureHTTP bool
	HTTP              *http.Client
	Now               func() time.Time
}

func (c RunConfig) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c RunConfig) bifrostOrgID() string {
	if strings.TrimSpace(c.BifrostOrgID) != "" {
		return strings.TrimSpace(c.BifrostOrgID)
	}
	return strings.TrimSpace(c.OrgID)
}

func (c RunConfig) dualReader() *DualReader {
	return &DualReader{
		BaseURL: c.BaseURL, OrgID: c.OrgID, KeyID: c.KeyID, Secret: c.Secret,
		Iss: c.Iss, CID: c.CID, AppVer: c.AppVer,
		AllowInsecureHTTP: c.AllowInsecureHTTP,
		HTTP:              c.HTTP, Now: c.Now,
	}
}

// Validate checks the run configuration without network access,
// including the http:// refusal. No error echoes the secret or token.
func (c RunConfig) Validate() error {
	if err := c.dualReader().Validate(); err != nil {
		return err
	}
	if strings.TrimSpace(c.InstanceID) == "" {
		return errors.New("bifrost: instance-id is empty")
	}
	if c.PageSize < 0 {
		return errors.New("bifrost: page size is negative")
	}
	if c.PageSize > northbound.MaxPageSize {
		return fmt.Errorf("bifrost: page size exceeds %d", northbound.MaxPageSize)
	}
	return nil
}

// Poll runs one complete-or-partial dual-backend poll and reports its
// summary. On failure it returns the observations collected so far
// with Complete=false (and the poll error): a partial result must
// never be used to reconcile absence or compare digests.
func (c RunConfig) Poll(ctx context.Context) (RunResult, error) {
	start := c.now()
	if err := c.Validate(); err != nil {
		return RunResult{
			Observations: []Observation{},
			Summary: Summary{
				Complete: false,
				Digest:   Digest(nil),
			},
			Partial: true,
		}, err
	}
	conn := &Connector{
		Reader:       c.dualReader(),
		InstanceID:   c.InstanceID,
		BifrostOrgID: c.bifrostOrgID(),
		BeaconOrgID:  c.OrgID,
		PageSize:     c.PageSize,
		Timeout:      c.Timeout,
		Now:          c.Now,
	}
	res, err := conn.Poll(ctx)
	took := c.now().Sub(start)
	if took < 0 {
		took = 0
	}
	obs := res.Observations
	if obs == nil {
		obs = []Observation{}
	}
	return RunResult{
		Observations: obs,
		Summary: Summary{
			Complete:            res.Complete,
			Pages:               res.PagesFetched,
			Nodes:               len(obs),
			DuplicateIDsDropped: res.DuplicatesSkipped,
			TookMs:              took.Milliseconds(),
			Digest:              Digest(obs),
		},
		Partial: res.Partial,
		Total:   res.Total,
	}, err
}

// SortedObservations returns a copy sorted by stable inventory key, so
// printed output and digests are independent of page order.
func SortedObservations(obs []Observation) []Observation {
	out := append([]Observation(nil), obs...)
	sort.SliceStable(out, func(i, j int) bool {
		ci, cj := out[i].Key().Canonical(), out[j].Key().Canonical()
		if ci != cj {
			return ci < cj
		}
		return out[i].BifrostOrgID < out[j].BifrostOrgID
	})
	return out
}

// digestObservation is the comparable projection hashed by Digest: the
// inventory identity and carried content fields only. ObservedAt (the
// poll time) and Provenance (page number, source-system metadata such
// as the source schema version) are excluded: they describe when and
// how a backend was polled, not what inventory it reported, so
// including them would make legacy-vs-rewrite digests differ for
// equivalent inventory. They remain visible in printed observations
// for field-level diffs.
type digestObservation struct {
	InstanceID    string `json:"instanceId"`
	BeaconOrgID   string `json:"beaconOrgId"`
	BeaconNodeID  string `json:"beaconNodeId"`
	BifrostOrgID  string `json:"bifrostOrgId"`
	SourceType    string `json:"sourceType"`
	Type          string `json:"type,omitempty"`
	Name          string `json:"name,omitempty"`
	IP            string `json:"ip,omitempty"`
	Model         string `json:"model,omitempty"`
	Reachability  string `json:"reachability,omitempty"`
	Health        string `json:"health,omitempty"`
	SchemaVersion string `json:"schemaVersion"`
}

func project(o Observation) digestObservation {
	return digestObservation{
		InstanceID:    o.InstanceID,
		BeaconOrgID:   o.BeaconOrgID,
		BeaconNodeID:  o.BeaconNodeID,
		BifrostOrgID:  o.BifrostOrgID,
		SourceType:    o.SourceType,
		Type:          o.Type,
		Name:          o.Name,
		IP:            o.IP,
		Model:         o.Model,
		Reachability:  o.Reachability,
		Health:        o.Health,
		SchemaVersion: o.SchemaVersion,
	}
}

// Digest returns a stable sha256 digest ("sha256:<hex>") of the
// normalized observation set: observations sorted by inventory key,
// one canonical JSON projection per line. Page order, poll time, and
// page provenance do not affect it, so the same inventory from legacy
// Beacon and from the rewrite digests identically.
func Digest(obs []Observation) string {
	h := sha256.New()
	for _, o := range SortedObservations(obs) {
		b, err := json.Marshal(project(o))
		if err != nil {
			continue
		}
		_, _ = h.Write(b)
		_, _ = h.Write([]byte{'\n'})
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}
