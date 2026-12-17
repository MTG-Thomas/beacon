// Package bifrost is the P1 evidence-prep connector mapping from Beacon
// northbound inventory to Bifrost observations (see
// the inventory API contract). It is read-only: it lists nodes through the
// existing northbound.Reader discipline (signed GETs, explicit org scope,
// bounded bodies/timeouts, cross-origin redirects rejected), normalizes
// each source record into an Observation, and reports whether a poll was
// complete. It adds no Bifrost dependency, provisions no credentials, and
// mutates nothing — no store writes, no device dial-out, no checkpoint
// store. Callers own persistence and must advance a poll checkpoint only
// on a complete poll: a partial poll never deletes nodes and never marks
// them offline.
package bifrost

import (
	"fmt"
	"strings"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/northbound"
)

// SchemaVersion is the version of the normalized Bifrost observation
// emitted by this package. Bump it on any breaking shape change.
const SchemaVersion = "bifrost.observation/v1"

// SourceBeaconNorthbound identifies the provenance system: Beacon-managed
// inventory read through the authenticated northbound REST reader.
const SourceBeaconNorthbound = "beacon-northbound"

// SourceTypeBeaconNode is the source type stamped on every observation:
// one Beacon inventory node.
const SourceTypeBeaconNode = "beacon-node"

// Bounds for one poll. Page bounds mirror the northbound reader/server
// caps; the node bound keeps a poll's in-memory result finite even when
// a misbehaving source keeps returning full pages.
const (
	DefaultMaxPages    = northbound.ClientMaxPages
	HardMaxPages       = northbound.MaxPages
	DefaultMaxNodes    = 10000
	DefaultPollTimeout = 30 * time.Second
)

// maxKeyPartLen mirrors inventory.MaxKeyPartLen for identity parts.
const maxKeyPartLen = 128

// InventoryKey is the stable inventory identity of an observation:
// (instanceID, beaconOrgID, beaconNodeID). IP addresses alone are never
// identity. The Bifrost organization is a Bifrost-side partition, not
// part of the Beacon inventory key.
type InventoryKey struct {
	InstanceID   string `json:"instanceId"`
	BeaconOrgID  string `json:"beaconOrgId"`
	BeaconNodeID string `json:"beaconNodeId"`
}

// String renders the key for logs and error messages.
func (k InventoryKey) String() string {
	return k.InstanceID + "/" + k.BeaconOrgID + "/" + k.BeaconNodeID
}

// Canonical renders the key with unit separators (0x1F), which validated
// parts cannot contain, so distinct keys never collide.
func (k InventoryKey) Canonical() string {
	return k.InstanceID + "\x1f" + k.BeaconOrgID + "\x1f" + k.BeaconNodeID
}

// Validate rejects empty, overlong, or separator-containing parts.
func (k InventoryKey) Validate() error {
	for _, part := range []struct {
		name, val string
	}{
		{"instance-id", k.InstanceID},
		{"beacon-org-id", k.BeaconOrgID},
		{"beacon-node-id", k.BeaconNodeID},
	} {
		if part.val == "" {
			return fmt.Errorf("bifrost: %s is empty", part.name)
		}
		if len(part.val) > maxKeyPartLen {
			return fmt.Errorf("bifrost: %s exceeds %d bytes", part.name, maxKeyPartLen)
		}
		if strings.ContainsRune(part.val, '\x1f') {
			return fmt.Errorf("bifrost: %s contains separator", part.name)
		}
	}
	return nil
}

// Provenance records where an observation came from, without any
// credential, token, or raw-config material.
type Provenance struct {
	// Source is the originating system (SourceBeaconNorthbound).
	Source string `json:"source"`
	// Page is the zero-based northbound page the source record arrived on.
	Page int `json:"page"`
	// SourceSchemaVersion is the source node's own schema version,
	// preserved when present and omitted when missing.
	SourceSchemaVersion string `json:"sourceSchemaVersion,omitempty"`
}

// Observation is one normalized, read-only Bifrost observation about one
// Beacon node. Optional source fields stay empty (and are omitted from
// JSON) when the source did not report them: missing stays missing,
// never fabricated. Labels, credentials, tokens, and raw config from the
// source record are deliberately not copied.
type Observation struct {
	InventoryKey
	// BifrostOrgID is the Bifrost-side organization this observation is
	// mapped into. It is supplied by the caller, never read from the
	// source record.
	BifrostOrgID string `json:"bifrostOrgId"`
	// SourceType is the kind of source record (SourceTypeBeaconNode).
	SourceType string `json:"sourceType"`
	// Type is the source node's own type (e.g. switch/router/host),
	// preserved verbatim when present.
	Type string `json:"type,omitempty"`
	// ObservedAt is the observation time: the source node's last-seen
	// for a bare Normalize, or the poll time for a Connector poll. Nil
	// (omitted from JSON) when neither is known, so a missing time
	// stays missing instead of serializing as the zero time.
	ObservedAt *time.Time `json:"observedAt,omitempty"`
	// Optional display/state fields, copied verbatim when present.
	Name         string `json:"name,omitempty"`
	IP           string `json:"ip,omitempty"`
	Model        string `json:"model,omitempty"`
	Reachability string `json:"reachability,omitempty"`
	Health       string `json:"health,omitempty"`
	// SchemaVersion is this package's observation schema version.
	SchemaVersion string     `json:"schemaVersion"`
	Provenance    Provenance `json:"provenance"`
}

// Key returns the observation's stable inventory key.
func (o Observation) Key() InventoryKey { return o.InventoryKey }

// Validate checks identity and mapping fields. Optional source fields
// may legitimately be empty (missing stays missing).
func (o Observation) Validate() error {
	if err := o.InventoryKey.Validate(); err != nil {
		return err
	}
	if strings.TrimSpace(o.BifrostOrgID) == "" {
		return fmt.Errorf("bifrost: bifrost-org-id is empty")
	}
	if len(o.BifrostOrgID) > maxKeyPartLen || strings.ContainsRune(o.BifrostOrgID, '\x1f') {
		return fmt.Errorf("bifrost: bifrost-org-id is invalid")
	}
	if o.SourceType == "" {
		return fmt.Errorf("bifrost: source type is empty")
	}
	if o.SchemaVersion == "" {
		return fmt.Errorf("bifrost: schema version is empty")
	}
	return nil
}

// Normalize maps one decoded northbound page into Bifrost observations.
// instanceID, bifrostOrgID, and beaconOrgID are the caller-supplied
// mapping: they stamp every observation and form (with the Beacon node
// id) the stable inventory key, replacing whatever instance/org the
// source record carries. The observation time is each node's last-seen.
//
// Nodes with an empty node id are skipped, and duplicate node ids within
// the page keep only their first occurrence. Missing optional fields
// stay missing. If any mapping id is empty the mapping is incomplete
// and Normalize returns no observations (fail closed, since the
// signature cannot report an error).
func Normalize(instanceID, bifrostOrgID, beaconOrgID string, page northbound.Page) []Observation {
	return normalize(instanceID, bifrostOrgID, beaconOrgID, time.Time{}, page)
}

// NormalizeAt is Normalize with an explicit observation time (the poll
// time) used for every observation on the page, overriding each node's
// last-seen. A zero observedAt behaves exactly like Normalize.
func NormalizeAt(instanceID, bifrostOrgID, beaconOrgID string, observedAt time.Time, page northbound.Page) []Observation {
	return normalize(instanceID, bifrostOrgID, beaconOrgID, observedAt, page)
}

func normalize(instanceID, bifrostOrgID, beaconOrgID string, observedAt time.Time, page northbound.Page) []Observation {
	instanceID = strings.TrimSpace(instanceID)
	bifrostOrgID = strings.TrimSpace(bifrostOrgID)
	beaconOrgID = strings.TrimSpace(beaconOrgID)
	out := make([]Observation, 0, len(page.Data))
	if instanceID == "" || bifrostOrgID == "" || beaconOrgID == "" {
		return out
	}
	seen := make(map[string]struct{}, len(page.Data))
	for _, n := range page.Data {
		nodeID := strings.TrimSpace(n.Key.NodeID)
		if nodeID == "" {
			continue
		}
		if _, dup := seen[nodeID]; dup {
			continue
		}
		seen[nodeID] = struct{}{}
		observed := n.LastSeen
		if !observedAt.IsZero() {
			observed = observedAt
		}
		var observedPtr *time.Time
		if !observed.IsZero() {
			observedCopy := observed
			observedPtr = &observedCopy
		}
		out = append(out, Observation{
			InventoryKey: InventoryKey{
				InstanceID:   instanceID,
				BeaconOrgID:  beaconOrgID,
				BeaconNodeID: nodeID,
			},
			BifrostOrgID:  bifrostOrgID,
			SourceType:    SourceTypeBeaconNode,
			Type:          n.Type,
			ObservedAt:    observedPtr,
			Name:          n.Name,
			IP:            n.IP,
			Model:         n.Model,
			Reachability:  n.Reachability,
			Health:        n.Health,
			SchemaVersion: SchemaVersion,
			Provenance: Provenance{
				Source:              SourceBeaconNorthbound,
				Page:                page.Page,
				SourceSchemaVersion: n.SchemaVersion,
			},
		})
	}
	return out
}
