package bifrost

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/northbound"
)

// PageReader is the narrow read port over northbound.Reader: one signed,
// org-scoped, bounded page fetch. *northbound.Reader satisfies it, and a
// fake can stand in for tests without any live Beacon or Bifrost.
type PageReader interface {
	ListNodes(ctx context.Context, page, size int) (northbound.Page, error)
}

var _ PageReader = (*northbound.Reader)(nil)

// Connector polls one Beacon organization through a PageReader and
// normalizes the complete inventory into Bifrost observations. It is
// strictly read-only: it never writes devices, stores, or checkpoints.
//
// Configure Reader with OrgID equal to BeaconOrgID and with an HTTP
// client built by northbound.NewHTTPClient so cross-origin redirects are
// rejected and the bearer never crosses a redirect. Zero PageSize,
// MaxPages, MaxNodes, and Timeout select the documented defaults.
type Connector struct {
	Reader       PageReader
	InstanceID   string
	BifrostOrgID string
	BeaconOrgID  string

	// PageSize is the requested northbound page size (default
	// northbound.DefaultPageSize, max northbound.MaxPageSize).
	PageSize int
	// MaxPages bounds pages per poll (default DefaultMaxPages, max
	// HardMaxPages). Exceeding it reports a partial poll.
	MaxPages int
	// MaxNodes bounds deduplicated observations per poll (default
	// DefaultMaxNodes). Exceeding it reports a partial poll.
	MaxNodes int
	// Timeout bounds the whole poll, all pages included (default
	// DefaultPollTimeout). The caller's context may be shorter.
	Timeout time.Duration
	// Now supplies the poll observation time; nil means time.Now.
	Now func() time.Time
}

// NewConnector returns a Connector with the documented defaults.
func NewConnector(r PageReader, instanceID, bifrostOrgID, beaconOrgID string) *Connector {
	return &Connector{
		Reader:       r,
		InstanceID:   instanceID,
		BifrostOrgID: bifrostOrgID,
		BeaconOrgID:  beaconOrgID,
	}
}

func (c *Connector) now() time.Time {
	if c != nil && c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

type resolvedConfig struct {
	reader       PageReader
	instanceID   string
	bifrostOrgID string
	beaconOrgID  string
	pageSize     int
	maxPages     int
	maxNodes     int
	timeout      time.Duration
}

func (c *Connector) config() (resolvedConfig, error) {
	var cfg resolvedConfig
	if c == nil || c.Reader == nil {
		return cfg, fmt.Errorf("bifrost: reader is nil")
	}
	cfg.reader = c.Reader
	cfg.instanceID = strings.TrimSpace(c.InstanceID)
	cfg.bifrostOrgID = strings.TrimSpace(c.BifrostOrgID)
	cfg.beaconOrgID = strings.TrimSpace(c.BeaconOrgID)
	for _, part := range []struct {
		name, val string
	}{
		{"instance-id", cfg.instanceID},
		{"bifrost-org-id", cfg.bifrostOrgID},
		{"beacon-org-id", cfg.beaconOrgID},
	} {
		if part.val == "" {
			return cfg, fmt.Errorf("bifrost: %s is empty", part.name)
		}
	}

	cfg.pageSize = c.PageSize
	if cfg.pageSize < 0 {
		return cfg, fmt.Errorf("bifrost: page size is negative")
	}
	if cfg.pageSize == 0 {
		cfg.pageSize = northbound.DefaultPageSize
	}
	if cfg.pageSize > northbound.MaxPageSize {
		return cfg, fmt.Errorf("bifrost: page size exceeds %d", northbound.MaxPageSize)
	}

	cfg.maxPages = c.MaxPages
	if cfg.maxPages < 0 {
		return cfg, fmt.Errorf("bifrost: max pages is negative")
	}
	if cfg.maxPages == 0 {
		cfg.maxPages = DefaultMaxPages
	}
	if cfg.maxPages > HardMaxPages {
		return cfg, fmt.Errorf("bifrost: max pages exceeds %d", HardMaxPages)
	}

	cfg.maxNodes = c.MaxNodes
	if cfg.maxNodes < 0 {
		return cfg, fmt.Errorf("bifrost: max nodes is negative")
	}
	if cfg.maxNodes == 0 {
		cfg.maxNodes = DefaultMaxNodes
	}

	cfg.timeout = c.Timeout
	if cfg.timeout < 0 {
		return cfg, fmt.Errorf("bifrost: timeout is negative")
	}
	if cfg.timeout == 0 {
		cfg.timeout = DefaultPollTimeout
	}
	return cfg, nil
}

// PollResult is the outcome of one inventory poll. Complete means the
// distinct observations cover the reported total. The API supplies no
// snapshot ID, so membership can change between the count and the
// rows or between pages.
// On any failure mid-pagination the result reports Partial=true (and
// Complete=false) alongside the observations collected from the pages
// that did arrive, and Poll returns the error. A partial result must
// never be used to delete nodes, mark them offline, or advance a
// checkpoint; see CheckpointAdvance.
type PollResult struct {
	Observations []Observation
	Complete     bool
	Partial      bool
	// PagesFetched counts pages successfully decoded during this poll.
	PagesFetched int
	// DuplicatesSkipped counts records dropped because their node id
	// already appeared earlier in this poll (within the same page or
	// on an earlier page); the first occurrence wins.
	DuplicatesSkipped int
	// Total is the most recently reported inventory total (0 before
	// any page arrives). A complete poll needs one consistent total
	// matching the number of distinct observations.
	Total int
	// ObservedAt is the poll time stamped on every observation.
	ObservedAt time.Time
}

// CheckpointAdvance reports whether the caller may advance its poll
// checkpoint: only a complete, non-partial poll may.
func (r PollResult) CheckpointAdvance() bool {
	return r.Complete && !r.Partial
}

// Poll fetches every page (deduplicating node ids across pages) before
// returning a complete result. The poll is bounded by page count, page
// size, node count, and a whole-poll timeout layered over the caller's
// context; the underlying reader additionally bounds each response body
// and rejects cross-origin redirects. On failure PollResult.Partial is
// true and the returned error describes the failed page or bound.
func (c *Connector) Poll(ctx context.Context) (PollResult, error) {
	result := PollResult{
		Observations: []Observation{},
		Partial:      true,
		ObservedAt:   c.now(),
	}
	cfg, err := c.config()
	if err != nil {
		return result, err
	}
	observedAt := result.ObservedAt

	pollCtx, cancel := context.WithTimeout(ctx, cfg.timeout)
	defer cancel()

	seen := make(map[string]struct{})
	seenIDs := make(map[string]struct{})
	for pageIdx := 0; ; pageIdx++ {
		if pageIdx >= cfg.maxPages {
			return result, fmt.Errorf("bifrost: page bound of %d exceeded", cfg.maxPages)
		}
		if err := pollCtx.Err(); err != nil {
			return result, err
		}
		page, err := cfg.reader.ListNodes(pollCtx, pageIdx, cfg.pageSize)
		if err != nil {
			return result, fmt.Errorf("bifrost: list nodes page %d: %w", pageIdx, err)
		}
		if page.Page != pageIdx {
			return result, fmt.Errorf("bifrost: page mismatch: requested %d, got %d", pageIdx, page.Page)
		}
		if page.Total < 0 {
			return result, fmt.Errorf("bifrost: page %d reported negative total %d", pageIdx, page.Total)
		}
		previousTotal := result.Total
		result.PagesFetched++
		result.Total = page.Total
		if len(page.Data) > page.Size || len(page.Data) > cfg.pageSize {
			return result, fmt.Errorf("bifrost: page %d exceeds the reported or requested page size", pageIdx)
		}

		// Count every dropped duplicate record, within-page and
		// across pages (first occurrence wins), because the API
		// does not promise a transactionally consistent paginated
		// snapshot. NormalizeAt deduplicates within the page and
		// the seen set deduplicates across pages; the raw-id count
		// here is the single counting point so no drop is counted
		// twice or missed.
		for _, n := range page.Data {
			nodeID := strings.TrimSpace(n.Key.NodeID)
			if nodeID == "" {
				return result, fmt.Errorf("bifrost: page %d contains an empty node id", pageIdx)
			}
			if _, dup := seenIDs[nodeID]; dup {
				result.DuplicatesSkipped++
				continue
			}
			seenIDs[nodeID] = struct{}{}
		}
		for _, obs := range NormalizeAt(cfg.instanceID, cfg.bifrostOrgID, cfg.beaconOrgID, observedAt, page) {
			if err := obs.Validate(); err != nil {
				return result, fmt.Errorf("bifrost: invalid observation on page %d: %w", pageIdx, err)
			}
			canonical := obs.Key().Canonical()
			if _, dup := seen[canonical]; dup {
				continue
			}
			if len(result.Observations) >= cfg.maxNodes {
				return result, fmt.Errorf("bifrost: node bound of %d exceeded", cfg.maxNodes)
			}
			seen[canonical] = struct{}{}
			result.Observations = append(result.Observations, obs)
		}

		// A short page ends pagination but cannot prove absence. Keep the
		// observations for diagnostics even when the inventory changed or
		// the reader returned its last page after cancellation.
		if err := pollCtx.Err(); err != nil {
			return result, err
		}
		if pageIdx > 0 && page.Total != previousTotal {
			return result, fmt.Errorf("bifrost: inventory total changed from %d to %d on page %d", previousTotal, page.Total, pageIdx)
		}
		count := len(result.Observations)
		if count == page.Total {
			result.Complete, result.Partial = true, false
			return result, nil
		}
		if count > page.Total || len(page.Data) < cfg.pageSize {
			return result, fmt.Errorf("bifrost: got %d distinct nodes for reported total %d at page %d", count, page.Total, pageIdx)
		}
	}
}

// ReconcileResult compares a poll with the keys known before it. Absent
// lists known keys missing from the observations of a complete poll.
// Check AbsenceNeedsConfirmation before acting on these candidates.
// A partial poll leaves Absent nil and CheckpointAdvance false.
type ReconcileResult struct {
	Observations      []Observation
	Present           []InventoryKey
	Absent            []InventoryKey
	Complete          bool
	Partial           bool
	CheckpointAdvance bool
	PagesFetched      int
	DuplicatesSkipped int
	Total             int
	ObservedAt        time.Time
}

// CanReconcileAbsence reports whether the poll completed and Absent was
// computed. It does not establish that all pages came from one snapshot.
func (r ReconcileResult) CanReconcileAbsence() bool {
	return r.Complete && !r.Partial && r.CheckpointAdvance
}

// AbsenceNeedsConfirmation flags missing keys from a nonempty inventory.
// A node can move into an already-read page or be displaced between the
// count and the first row query. Confirm these keys against a stable
// source before deleting or marking them offline. An explicit zero total
// describes an empty inventory at count time. Always check
// CanReconcileAbsence first. Neither check establishes freshness.
func (r ReconcileResult) AbsenceNeedsConfirmation() bool {
	return len(r.Absent) > 0 && r.Total > 0
}

// Reconcile polls the full inventory and compares it against known
// (keys recorded before this poll). known may contain duplicates and
// invalid keys; both are ignored. The returned error is the poll error
// when the poll was partial — the result still reports Partial and
// carries the observations that did arrive, with no absence computed.
func (c *Connector) Reconcile(ctx context.Context, known []InventoryKey) (ReconcileResult, error) {
	poll, err := c.Poll(ctx)
	result := ReconcileResult{
		Observations:      poll.Observations,
		Present:           make([]InventoryKey, 0, len(poll.Observations)),
		Complete:          poll.Complete,
		Partial:           poll.Partial,
		CheckpointAdvance: poll.CheckpointAdvance(),
		PagesFetched:      poll.PagesFetched,
		DuplicatesSkipped: poll.DuplicatesSkipped,
		Total:             poll.Total,
		ObservedAt:        poll.ObservedAt,
	}
	present := make(map[string]struct{}, len(poll.Observations))
	for _, obs := range poll.Observations {
		key := obs.Key()
		result.Present = append(result.Present, key)
		present[key.Canonical()] = struct{}{}
	}
	if !poll.Complete {
		// Partial poll: Absent stays nil so callers cannot mistake
		// "not seen yet" for "gone". Nothing is deleted, nothing is
		// marked offline, and no checkpoint advances.
		return result, err
	}

	result.Absent = []InventoryKey{}
	seenKnown := make(map[string]struct{}, len(known))
	for _, key := range known {
		if key.Validate() != nil {
			continue
		}
		canonical := key.Canonical()
		if _, dup := seenKnown[canonical]; dup {
			continue
		}
		seenKnown[canonical] = struct{}{}
		if _, ok := present[canonical]; !ok {
			result.Absent = append(result.Absent, key)
		}
	}
	sort.Slice(result.Absent, func(i, j int) bool {
		return result.Absent[i].Canonical() < result.Absent[j].Canonical()
	})
	return result, nil
}
