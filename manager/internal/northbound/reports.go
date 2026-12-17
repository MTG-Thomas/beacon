package northbound

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
)

// Minimal read-only inventory reports (P3).
//
// GET /api/v2/reports/inventory.csv and GET /api/v2/reports/inventory.json
// export the same org-scoped inventory rows the Lister serves to
// /api/v2/nodes, under exactly the same discipline: HS256 Bearer JWT only
// (aud pinned inside Verify, no query-string tokens), x-ctx-org-id tenant
// scoping, no redirects, bounded timeouts. This download path has no
// writes and no delivery of its own: scheduled snapshot delivery is
// delegated to Bifrost via the report webhook (internal/reporting), which owns email/distribution — there is
// no SMTP in Beacon.
//
// Columns are fixed and stable, in this order:
//
//	instance, org_id, node_id, name, ip, model, type, reachability,
//	health, last_seen, schema_version, source
//
// last_seen is RFC 3339 (UTC) or empty when the node has never been seen.
// Labels are deliberately omitted: they are free-form metadata, not a stable
// report contract, and omitting them keeps secrets-adjacent free text out of
// bulk exports. No credential material exists on inventory.Node at all.
//
// The CSV body is that header row followed by one row per node. The JSON
// body is {"total":N,"data":[row,...]} with the same snake_case field names
// as the CSV columns, mirroring the /api/v2/nodes envelope; total is the
// org-scoped inventory size reported by the Lister before paging, so an
// empty inventory is {"total":0,"data":[]} rather than an error.
//
// Exports stream in pages from the Lister (never one unbounded List) and
// are capped: a scoped inventory larger than the cap is rejected before any
// download bytes are written with 400 {"error":"export-too-large"}.
const (
	// DefaultExportMaxRows bounds one inventory export. Inventories above
	// it get export-too-large instead of an unbounded stream.
	DefaultExportMaxRows = 100000
	// DefaultExportPageSize is the Lister page size while streaming an
	// export. It is internal paging only — not a client parameter.
	DefaultExportPageSize = 500
)

// inventoryExportHeader is the fixed CSV column order.
var inventoryExportHeader = []string{
	"instance", "org_id", "node_id", "name", "ip", "model", "type",
	"reachability", "health", "last_seen", "schema_version", "source",
}

// inventoryExportRow is one exported node. Field names match the CSV columns
// exactly so CSV and JSON exports cannot drift apart. Every field is always
// present (no omitempty): the shape is fixed even when a value is unknown.
type inventoryExportRow struct {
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

func exportRowOf(n inventory.Node) inventoryExportRow {
	lastSeen := ""
	if !n.LastSeen.IsZero() {
		lastSeen = n.LastSeen.UTC().Format(time.RFC3339)
	}
	return inventoryExportRow{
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

func (r inventoryExportRow) csvRecord() []string {
	return []string{
		r.Instance, r.OrgID, r.NodeID, r.Name, r.IP, r.Model, r.Type,
		r.Reachability, r.Health, r.LastSeen, r.SchemaVersion, r.Source,
	}
}

func (s *Server) exportMaxRows() int {
	if s.ExportMaxRows > 0 {
		return s.ExportMaxRows
	}
	return DefaultExportMaxRows
}

func (s *Server) exportPageSize() int {
	if s.ExportPageSize > 0 {
		return s.ExportPageSize
	}
	return DefaultExportPageSize
}

// listExportPage reads one bounded export page with the same 5s store
// timeout discipline as handleNodes.
func (s *Server) listExportPage(ctx context.Context, org string, offset, size int) ([]inventory.Node, int, error) {
	pageCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	nodes, total, err := s.Store.List(pageCtx, org, offset, size)
	if err != nil {
		return nil, 0, err
	}
	return nodes, total, nil
}

// handleInventoryCSV serves GET /api/v2/reports/inventory.csv.
func (s *Server) handleInventoryCSV(w http.ResponseWriter, r *http.Request) {
	s.serveInventoryExport(w, r, true)
}

// handleInventoryJSON serves GET /api/v2/reports/inventory.json.
func (s *Server) handleInventoryJSON(w http.ResponseWriter, r *http.Request) {
	s.serveInventoryExport(w, r, false)
}

// serveInventoryExport streams one org-scoped inventory export. The first
// Lister page is fetched before any header is written so the row cap and
// store errors can still be answered with a clean JSON error; later pages
// stream in ExportPageSize chunks and are flushed per page. A mid-stream
// store failure or a Lister whose total under-reports therefore truncates
// the download rather than silently exceeding the cap or hanging.
func (s *Server) serveInventoryExport(w http.ResponseWriter, r *http.Request, asCSV bool) {
	// The mux registers the trailing-slash form as a subtree pattern
	// (like /api/v2/nodes/), so refuse deeper paths here instead of
	// exporting whatever suffix a caller invented.
	base := "/api/v2/reports/inventory.json"
	if asCSV {
		base = "/api/v2/reports/inventory.csv"
	}
	if r.URL.Path != base && r.URL.Path != base+"/" {
		writeError(w, http.StatusNotFound, "not-found")
		return
	}
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method-not-allowed")
		return
	}
	org, ok := s.authorize(w, r)
	if !ok {
		return
	}
	if s.Store == nil {
		writeError(w, http.StatusInternalServerError, "store-error")
		return
	}
	maxRows := s.exportMaxRows()
	pageSize := s.exportPageSize()

	first, total, err := s.listExportPage(r.Context(), org, 0, pageSize)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || r.Context().Err() != nil {
			writeError(w, http.StatusServiceUnavailable, "timeout")
			return
		}
		writeError(w, http.StatusInternalServerError, "store-error")
		return
	}
	// Cap check before headers: total is the Lister's scoped size, and the
	// first page check covers listers that under-report total.
	if total > maxRows || len(first) > maxRows {
		writeError(w, http.StatusBadRequest, "export-too-large")
		return
	}

	flusher, _ := w.(http.Flusher)
	var cw *csv.Writer
	if asCSV {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="inventory.csv"`)
		w.Header().Set("Cache-Control", "no-store")
		cw = csv.NewWriter(w)
		if err := cw.Write(inventoryExportHeader); err != nil {
			return
		}
	} else {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", `attachment; filename="inventory.json"`)
		w.Header().Set("Cache-Control", "no-store")
		// Stream the envelope open; rows follow one by one. total from the
		// first page is the paging metadata (scoped size before paging).
		if _, err := w.Write([]byte(`{"total":` + jsonNumber(total) + `,"data":[`)); err != nil {
			return
		}
	}

	count := 0
	writePage := func(page []inventory.Node) bool {
		for _, n := range page {
			row := exportRowOf(n)
			if asCSV {
				if err := cw.Write(row.csvRecord()); err != nil {
					return false
				}
			} else {
				if count > 0 {
					if _, err := w.Write([]byte(",")); err != nil {
						return false
					}
				}
				if err := json.NewEncoder(w).Encode(row); err != nil {
					return false
				}
			}
			count++
		}
		if asCSV {
			cw.Flush()
			if err := cw.Error(); err != nil {
				return false
			}
		}
		if flusher != nil {
			flusher.Flush()
		}
		return true
	}

	if !writePage(first) {
		return
	}
	offset := len(first)
	page := first
	for len(page) > 0 {
		if total > 0 && offset >= total {
			break
		}
		next, _, err := s.listExportPage(r.Context(), org, offset, pageSize)
		if err != nil {
			// Headers (and possibly rows) are already sent: the only
			// honest failure left is a truncated stream.
			return
		}
		if len(next) == 0 {
			break
		}
		// Defensive cap for listers whose total under-reported: stop
		// before writing a page that would exceed the cap.
		if count+len(next) > maxRows {
			return
		}
		if !writePage(next) {
			return
		}
		offset += len(next)
		page = next
	}

	if asCSV {
		cw.Flush()
		return
	}
	_, _ = w.Write([]byte("]}\n"))
	if flusher != nil {
		flusher.Flush()
	}
}

func jsonNumber(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
