// Package inventory holds the typed inventory model shared by the durable
// outbox slice (Slice 4) and the read-only northbound (Slice 3).
//
// One Node type serves both paths: the outbox persists it (pgstore/memstore)
// and the northbound serves it (Lister pages). Display fields (name, IP,
// model, type, ...) are optional metadata; identity, reachability, health,
// labels, last-seen and version are the durability core. No device writes:
// observations are read-model inputs, never dial-out commands.
package inventory

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Limits keep keys index-friendly and payloads bounded.
const (
	MaxKeyPartLen = 128
	MaxLabelLen   = 256
	MaxLabels     = 32
)

// Key is the stable identity of a node: (instance, org, node-id).
// It is the ordering scope for the outbox: events for one Key apply in
// sequence-number order, while different Keys proceed independently.
// IP addresses alone are never stable identity.
type Key struct {
	Instance string `json:"instance"`
	Org      string `json:"org"`
	NodeID   string `json:"node-id"`
}

// String renders the key for logs and error messages.
func (k Key) String() string {
	return k.Instance + "/" + k.Org + "/" + k.NodeID
}

// Canonical renders the key in a form safe to use as an outbox ordering key.
// Unit separator (0x1F) cannot appear in validated parts.
func (k Key) Canonical() string {
	return k.Instance + "\x1f" + k.Org + "\x1f" + k.NodeID
}

// Validate rejects empty, overlong, or separator-containing parts.
func (k Key) Validate() error {
	for _, part := range []struct {
		name, val string
	}{
		{"instance", k.Instance},
		{"org", k.Org},
		{"node-id", k.NodeID},
	} {
		if part.val == "" {
			return fmt.Errorf("inventory: %s is empty", part.name)
		}
		if len(part.val) > MaxKeyPartLen {
			return fmt.Errorf("inventory: %s exceeds %d bytes", part.name, MaxKeyPartLen)
		}
		if strings.ContainsRune(part.val, '\x1f') {
			return fmt.Errorf("inventory: %s contains separator", part.name)
		}
	}
	return nil
}

// Node is the read-model row for one inventoried device/probe. Optional
// discovery fields stay empty when unknown so missing data is preserved,
// never fabricated. No credentials, secrets, or raw config dumps are stored.
type Node struct {
	Key
	Name          string            `json:"name,omitempty"`
	IP            string            `json:"ip,omitempty"`
	Model         string            `json:"model,omitempty"`
	Type          string            `json:"type,omitempty"`
	Reachability  string            `json:"reachability,omitempty"`
	Health        string            `json:"health,omitempty"`
	Labels        map[string]string `json:"labels,omitempty"`
	SchemaVersion string            `json:"schemaVersion,omitempty"`
	Source        string            `json:"source,omitempty"`
	LastSeen      time.Time         `json:"lastSeen,omitempty"`
	Version       int64             `json:"version"`
}

// Reachability/health vocabulary for the read model. A Probe Node is
// online while its callhome Connection is established (agent-hello seen,
// connection not yet terminated) and offline once that Connection ends.
// A partial Poll never writes the offline pair: only the callhome
// accept side owns the Probe online/offline transitions.
const (
	ReachabilityReachable   = "reachable"
	ReachabilityUnreachable = "unreachable"
	HealthOK                = "ok"
	HealthOffline           = "offline"
)

// Validate rejects nodes without stable identity.
func (n Node) Validate() error {
	return n.Key.Validate()
}

// Observation is a single read-model input. Applying it must upsert the node
// row and append exactly one outbox event atomically (same transaction /
// same WAL record). It never dials a device.
type Observation struct {
	Key           Key
	Name          string
	IP            string
	Model         string
	Type          string
	Reachability  string
	Health        string
	Labels        map[string]string
	SchemaVersion string
	Source        string
	LastSeen      time.Time
}

// Validate checks key shape, required health fields, and label bounds.
// Display fields are optional metadata and need no validation.
func (o Observation) Validate() error {
	if err := o.Key.Validate(); err != nil {
		return err
	}
	if o.Reachability == "" {
		return errors.New("inventory: reachability is empty")
	}
	if o.Health == "" {
		return errors.New("inventory: health is empty")
	}
	if len(o.Labels) > MaxLabels {
		return fmt.Errorf("inventory: %d labels exceed max %d", len(o.Labels), MaxLabels)
	}
	for k, v := range o.Labels {
		if len(k) > MaxLabelLen || len(v) > MaxLabelLen {
			return fmt.Errorf("inventory: label %q exceeds %d bytes", k, MaxLabelLen)
		}
	}
	if o.LastSeen.IsZero() {
		return errors.New("inventory: last-seen is zero")
	}
	return nil
}

// Apply folds an observation into a node, bumping Version exactly once.
func (n Node) Apply(o Observation) Node {
	n.Key = o.Key
	n.Name = o.Name
	n.IP = o.IP
	n.Model = o.Model
	n.Type = o.Type
	n.Reachability = o.Reachability
	n.Health = o.Health
	n.Labels = cloneLabels(o.Labels)
	n.SchemaVersion = o.SchemaVersion
	n.Source = o.Source
	n.LastSeen = o.LastSeen
	n.Version++
	return n
}

func cloneLabels(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
