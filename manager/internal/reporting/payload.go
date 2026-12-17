// Package reporting builds and delivers the scheduled inventory
// snapshot webhook to Bifrost.
//
// Beacon owns only the snapshot: it pages the org-scoped inventory
// through the same store.Lister port the northbound reports use,
// normalizes every node into the fixed CSV-export row shape, signs the
// JSON body with HMAC-SHA256 when a shared secret is configured, and
// POSTs it on a context-driven ticker. Delivery beyond that POST —
// email, report distribution, storage — belongs to Bifrost. There is
// deliberately no SMTP (or any other mail pipeline) in Beacon.
//
// The payload never carries secrets: Labels are omitted exactly as in
// the CSV/JSON download export, no credential material exists on
// inventory.Node, and the signing secret plus any secret embedded in
// the webhook URL never appear in payloads, errors, or logs.
package reporting

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
	"github.com/MTG-Thomas/beacon/manager/internal/store"
)

// SchemaVersion is the version of the webhook payload emitted by this
// package. Bump it on any breaking shape change; Bifrost keys its
// decoding off this value.
const SchemaVersion = "beacon.report.inventory/v1"

// SignatureHeader carries the HMAC-SHA256 of the exact payload bytes
// as "sha256=<lowercase hex>" when a signing secret is configured.
const SignatureHeader = "X-Beacon-Signature"

// Bounds for one snapshot. MaxRows caps the rows retained (and sent)
// in one payload: an inventory larger than the cap is still counted
// in full, but the payload then carries counts only with
// "truncated":true and no rows, so one snapshot stays bounded no
// matter how large the inventory grows. The cap matches the
// northbound export cap (northbound.DefaultExportMaxRows).
const (
	DefaultMaxRows  = 100000
	DefaultPageSize = 500
)

// listPageTimeout bounds one Lister page fetch, mirroring the
// northbound export pages.
const listPageTimeout = 5 * time.Second

// Counts is the aggregate shape of one snapshot. ByType and
// ByReachability keys are the nodes' verbatim type/reachability
// values (including "" when a node reports neither), counted over the
// whole org scope even when the payload is truncated.
type Counts struct {
	Nodes          int            `json:"nodes"`
	ByType         map[string]int `json:"by_type"`
	ByReachability map[string]int `json:"by_reachability"`
}

// Payload is one scheduled inventory snapshot POSTed to Bifrost.
// Field order is the wire order. Nodes is always present (an empty
// array, never null): empty when the scope holds no nodes and when
// the snapshot is truncated. Truncated is present only when true.
type Payload struct {
	SchemaVersion string `json:"schema_version"`
	GeneratedAt   string `json:"generated_at"`
	Instance      string `json:"instance"`
	OrgScope      string `json:"org_scope"`
	Counts        Counts `json:"counts"`
	Truncated     bool   `json:"truncated,omitempty"`
	Nodes         []Row  `json:"nodes"`
}

// Row is one normalized inventory row. The JSON field names and
// order are identical to the CSV export columns
// (instance, org_id, node_id, name, ip, model, type, reachability,
// health, last_seen, schema_version, source): the webhook rows and
// the download exports are the same contract and must not drift.
// Every field is always present (no omitempty); last_seen is RFC
// 3339 UTC or empty when the node has never been seen. Labels are
// deliberately omitted — free-form metadata, not a stable report
// contract, and omitting them keeps secrets-adjacent free text out of
// bulk snapshots.
type Row struct {
	Instance      string `json:"instance"`
	OrgID         string `json:"org_id"`
	NodeID        string `json:"node_id"`
	Name          string `json:"name"`
	IP            string `json:"ip"`
	Model         string `json:"model"`
	Type          string `json:"type"`
	Reachability  string `json:"reachability"`
	Health        string `json:"health"`
	LastSeen      string `json:"last_seen"`
	SchemaVersion string `json:"schema_version"`
	Source        string `json:"source"`
}

// RowFromNode normalizes one inventory node into the report row
// shape shared with the CSV/JSON exports.
func RowFromNode(n inventory.Node) Row {
	lastSeen := ""
	if !n.LastSeen.IsZero() {
		lastSeen = n.LastSeen.UTC().Format(time.RFC3339)
	}
	return Row{
		Instance:      n.Key.Instance,
		OrgID:         n.Key.Org,
		NodeID:        n.Key.NodeID,
		Name:          n.Name,
		IP:            n.IP,
		Model:         n.Model,
		Type:          n.Type,
		Reachability:  n.Reachability,
		Health:        n.Health,
		LastSeen:      lastSeen,
		SchemaVersion: n.SchemaVersion,
		Source:        n.Source,
	}
}

// BuildPayload snapshots the org-scoped inventory (empty org = all
// orgs) through lister in bounded pages. maxRows <= 0 selects
// DefaultMaxRows; pageSize is internal paging (the Reporter passes
// DefaultPageSize; tests pass small values to exercise paging).
//
// Counts always cover the full scope. Rows are retained only up to
// maxRows: the first row beyond the cap flips Truncated, drops the
// retained rows, and the scan continues in pages for counts only, so
// memory stays bounded by the cap regardless of inventory size.
//
// instance names the producing Manager instance: an explicit
// non-empty instance wins; otherwise the instance common to every
// scanned node is used, and a mixed-instance (or empty) scope reports
// "" — the rows themselves always carry their per-node instance.
func BuildPayload(ctx context.Context, lister store.Lister, org string, maxRows, pageSize int, instance string, now time.Time) (Payload, error) {
	if lister == nil {
		return Payload{}, errors.New("reporting: lister is required")
	}
	if maxRows <= 0 {
		maxRows = DefaultMaxRows
	}
	if pageSize <= 0 {
		pageSize = DefaultPageSize
	}
	if now.IsZero() {
		now = time.Now()
	}

	payload := Payload{
		SchemaVersion: SchemaVersion,
		GeneratedAt:   now.UTC().Format(time.RFC3339),
		Instance:      strings.TrimSpace(instance),
		OrgScope:      org,
		Counts: Counts{
			ByType:         make(map[string]int),
			ByReachability: make(map[string]int),
		},
		Nodes: []Row{},
	}

	commonInstance := ""
	seenInstance := false
	mixedInstance := false
	rows := make([]Row, 0, min(pageSize, maxRows))
	offset := 0
	for {
		pageCtx, cancel := context.WithTimeout(ctx, listPageTimeout)
		page, _, err := lister.List(pageCtx, org, offset, pageSize)
		cancel()
		if err != nil {
			// The store error may embed store internals (DSNs and
			// the like), so it is deliberately not wrapped: callers
			// log and return only this sanitized error.
			return Payload{}, errors.New("reporting: list inventory failed")
		}
		if len(page) == 0 {
			break
		}
		for _, n := range page {
			payload.Counts.Nodes++
			payload.Counts.ByType[n.Type]++
			payload.Counts.ByReachability[n.Reachability]++
			if !seenInstance {
				commonInstance = n.Key.Instance
				seenInstance = true
			} else if n.Key.Instance != commonInstance {
				mixedInstance = true
			}
			if payload.Truncated {
				continue
			}
			if len(rows) >= maxRows {
				payload.Truncated = true
				rows = nil
				continue
			}
			rows = append(rows, RowFromNode(n))
		}
		offset += len(page)
		// A short page is the last page for every Lister port in
		// this module; this also stops cleanly when a Lister's
		// reported total under-reports the rows it actually pages.
		if len(page) < pageSize {
			break
		}
	}

	if payload.Instance == "" && !mixedInstance {
		payload.Instance = commonInstance
	}
	if !payload.Truncated {
		sort.Slice(rows, func(i, j int) bool {
			if rows[i].Instance != rows[j].Instance {
				return rows[i].Instance < rows[j].Instance
			}
			if rows[i].OrgID != rows[j].OrgID {
				return rows[i].OrgID < rows[j].OrgID
			}
			return rows[i].NodeID < rows[j].NodeID
		})
		payload.Nodes = rows
	}
	return payload, nil
}

// Marshal renders the payload as the exact bytes POSTed (and signed).
func (p Payload) Marshal() ([]byte, error) {
	if p.Nodes == nil {
		p.Nodes = []Row{}
	}
	if p.Counts.ByType == nil {
		p.Counts.ByType = make(map[string]int)
	}
	if p.Counts.ByReachability == nil {
		p.Counts.ByReachability = make(map[string]int)
	}
	return json.Marshal(p)
}

// Sign returns the X-Beacon-Signature header value for body:
// "sha256=" + lowercase hex HMAC-SHA256(secret, body). An empty
// secret yields "" (no signature header is sent); the signature
// itself is never logged anywhere.
func Sign(secret, body []byte) string {
	if len(secret) == 0 {
		return ""
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// LoadSecretFile reads the HMAC signing secret from path. Surrounding
// whitespace (the trailing newline of a file-mounted secret) is
// trimmed. The secret bytes are returned to the caller only — never
// logged — and an empty file is an error so a mis-mounted secret
// cannot silently downgrade the webhook to unsigned.
func LoadSecretFile(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reporting: read webhook secret file: %w", err)
	}
	secret := strings.TrimSpace(string(b))
	if secret == "" {
		return nil, fmt.Errorf("reporting: webhook secret file %s is empty", path)
	}
	return []byte(secret), nil
}
