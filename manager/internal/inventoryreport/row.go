// Package inventoryreport defines the inventory rows shared by CSV and JSON
// downloads and scheduled snapshots.
package inventoryreport

import (
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
)

// Row lists the report fields in wire order. Keep empty fields present.
// Free-form labels and the store's version are never part of a report.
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

// FromNode selects the report fields and formats last_seen in UTC.
// A node that has never been seen has an empty last_seen.
func FromNode(n inventory.Node) Row {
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

// CSVHeader returns the column names in the order used by Row.CSVRecord.
func CSVHeader() []string {
	return []string{
		"instance", "org_id", "node_id", "name", "ip", "model", "type",
		"reachability", "health", "last_seen", "schema_version", "source",
	}
}

// CSVRecord returns the row's fields in CSV column order.
func (r Row) CSVRecord() []string {
	return []string{
		r.Instance, r.OrgID, r.NodeID, r.Name, r.IP, r.Model, r.Type,
		r.Reachability, r.Health, r.LastSeen, r.SchemaVersion, r.Source,
	}
}
