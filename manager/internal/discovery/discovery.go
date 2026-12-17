package discovery

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/c1200"
	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
	"github.com/MTG-Thomas/beacon/manager/internal/store"
	"github.com/MTG-Thomas/beacon/manager/internal/topology"
)

// Kind scopes one discovery target to its read-only driver.
type Kind string

// Supported target kinds. No other kind is accepted.
const (
	KindC1200 Kind = "c1200"
	KindSNMP  Kind = "snmp"
)

// Outcomes reported per target.
const (
	OutcomeNever   = "never"
	OutcomeSuccess = "success"
	OutcomePartial = "partial"
	OutcomeFailure = "failure"
)

// Target is one explicitly allowlisted discovery endpoint. There are no
// sweeps, ranges, or defaults: only listed targets are ever polled.
type Target struct {
	// ID is the stable caller-assigned target id. It must be unique across
	// the config and becomes part of inventory identity scoping.
	ID string
	// Kind selects the read-only driver (c1200 | snmp).
	Kind Kind
	// Address names the explicit endpoint. For c1200 it is the device
	// origin (e.g. https://192.0.2.79). For snmp it is host[:port].
	// CIDR, ranges, wildcards, and lists are rejected.
	Address string
	// Instance scopes inventory keys. Empty selects the kind name.
	Instance string
	// Org scopes inventory keys. Empty selects the kind name.
	Org string
	// Interval is the per-target poll period. Must be positive.
	Interval time.Duration
	// PinSHA256 pins the expected C1200 leaf cert (hex SHA-256). Empty
	// selects trust-bootstrap only when TrustBootstrap is set; exact-pin
	// mode otherwise requires it at client construction. Ignored for SNMP.
	// It is a public integrity pin, not a credential, and may live in the
	// JSON file. Credentials never live in the file.
	PinSHA256 string
	// TrustBootstrap accepts the presented C1200 leaf on first contact and
	// reports it. Temporary first-contact escape hatch only. Ignored for
	// SNMP.
	TrustBootstrap bool
}

// normalized returns the target with empty Instance/Org defaulted to the
// kind name.
func (t Target) normalized() Target {
	if strings.TrimSpace(t.Instance) == "" {
		t.Instance = string(t.Kind)
	}
	if strings.TrimSpace(t.Org) == "" {
		t.Org = string(t.Kind)
	}
	return t
}

// Validate rejects empty fields, unknown kinds, non-positive intervals, and
// anything that looks like a sweep, range, or default.
func (t Target) Validate() error {
	if strings.TrimSpace(t.ID) == "" {
		return errors.New("discovery: target id is required")
	}
	// Reserve room for derived node ids: drivers append suffixes such
	// as "/interface/<segment>" to the target id and every part must fit
	// inventory's 128-byte key part. Validating here fails fast at
	// config load instead of failing every poll (see
	// c1200.MaxTargetIDLen). Applies to all kinds: SNMP fetchers derive
	// nodes from the target id the same way.
	if len(t.ID) > c1200.MaxTargetIDLen {
		return fmt.Errorf("discovery: target id exceeds %d bytes (reserving room for derived suffixes within the %d-byte key part)", c1200.MaxTargetIDLen, inventory.MaxKeyPartLen)
	}
	if strings.ContainsRune(t.ID, '\x1f') {
		return errors.New("discovery: target id contains separator")
	}
	switch t.Kind {
	case KindC1200, KindSNMP:
	default:
		return fmt.Errorf("discovery: target %q: unknown kind %q (want c1200|snmp)", t.ID, string(t.Kind))
	}
	if strings.TrimSpace(t.Address) == "" {
		return fmt.Errorf("discovery: target %q: address is required", t.ID)
	}
	if err := validateAddress(t.Kind, t.Address); err != nil {
		return fmt.Errorf("discovery: target %q: %w", t.ID, err)
	}
	if t.Interval <= 0 {
		return fmt.Errorf("discovery: target %q: interval must be positive", t.ID)
	}
	return nil
}

// validateAddress rejects sweeps, ranges, and defaults per kind.
func validateAddress(kind Kind, address string) error {
	a := strings.TrimSpace(address)
	if a == "" {
		return errors.New("address is required")
	}
	// Sweep/range markers are never allowed in any kind.
	if strings.ContainsAny(a, ",;* \t\n\r") {
		return errors.New("address must name one explicit target (no sweeps, ranges, or lists)")
	}
	if strings.Contains(a, "/") && kind == KindSNMP {
		// CIDR or URL path: an SNMP address is host[:port] only.
		return errors.New("address must be one host[:port] (no CIDR, ranges, or sweeps)")
	}
	if kind == KindC1200 {
		u, err := url.Parse(a)
		if err != nil {
			return fmt.Errorf("invalid c1200 base-url: %v", err)
		}
		if !strings.EqualFold(u.Scheme, "https") {
			return errors.New("c1200 address must be https")
		}
		if u.Host == "" {
			return errors.New("c1200 address must name a host")
		}
		if u.User != nil {
			return errors.New("c1200 address must not embed credentials")
		}
		if u.RawQuery != "" || u.Fragment != "" {
			return errors.New("c1200 address must be a bare origin")
		}
		if u.Path != "" && u.Path != "/" {
			// A path here is almost certainly a sweep remnant or a
			// misplaced CIDR (https://host/24). Only bare origins name
			// one explicit target.
			return errors.New("c1200 address must be a bare https origin (no paths, ranges, or sweeps)")
		}
	}
	return nil
}

// Clock injects time so tests drive a virtual clock deterministically.
// Production uses SystemClock.
type Clock interface {
	Now() time.Time
	// Sleep blocks until d elapses or ctx is done. Non-positive d
	// returns immediately (still respecting ctx cancellation).
	Sleep(ctx context.Context, d time.Duration) error
}

// SystemClock is the production Clock.
type SystemClock struct{}

// Now returns the current time.
func (SystemClock) Now() time.Time { return time.Now() }

// Sleep waits d or until ctx is done.
func (SystemClock) Sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// ManualClock is a virtual Clock for deterministic tests. Advance moves time
// forward and wakes sleepers whose deadlines have passed. It is safe for
// concurrent use.
type ManualClock struct {
	mu      sync.Mutex
	now     time.Time
	waiters []manualWaiter
}

type manualWaiter struct {
	deadline time.Time
	ch       chan struct{}
}

// NewManualClock returns a clock fixed at start.
func NewManualClock(start time.Time) *ManualClock {
	return &ManualClock{now: start}
}

// Now reports virtual time.
func (c *ManualClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// Sleep blocks until the virtual deadline passes or ctx is done.
func (c *ManualClock) Sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	c.mu.Lock()
	deadline := c.now.Add(d)
	ch := make(chan struct{})
	c.waiters = append(c.waiters, manualWaiter{deadline: deadline, ch: ch})
	now := c.now
	c.mu.Unlock()
	if !deadline.After(now) {
		return ctx.Err()
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-ch:
		return nil
	}
}

// Advance moves virtual time forward by d and wakes due sleepers.
func (c *ManualClock) Advance(d time.Duration) {
	if d < 0 {
		d = 0
	}
	c.mu.Lock()
	c.now = c.now.Add(d)
	var keep []manualWaiter
	var wake []chan struct{}
	for _, w := range c.waiters {
		if !w.deadline.After(c.now) {
			wake = append(wake, w.ch)
		} else {
			keep = append(keep, w)
		}
	}
	c.waiters = keep
	c.mu.Unlock()
	for _, ch := range wake {
		close(ch)
	}
}

// Set jumps virtual time to t (forward or backward) and wakes due sleepers.
func (c *ManualClock) Set(t time.Time) {
	c.mu.Lock()
	c.now = t
	var keep []manualWaiter
	var wake []chan struct{}
	for _, w := range c.waiters {
		if !w.deadline.After(c.now) {
			wake = append(wake, w.ch)
		} else {
			keep = append(keep, w)
		}
	}
	c.waiters = keep
	c.mu.Unlock()
	for _, ch := range wake {
		close(ch)
	}
}

// FetchResult is one source poll. Complete reports whether every page of the
// poll completed: only a Complete result with a nil error advances the
// target checkpoint and may reconcile absence. Anything else leaves the
// checkpoint untouched and must never delete or mark nodes offline.
type FetchResult struct {
	Observations []inventory.Observation
	Complete     bool
}

// Source is one bound (single-target) read-only observation source. Tests
// supply fakes; production supplies the C1200/SNMP adapters below. It never
// deletes and never dials anything outside its own explicit target.
type Source interface {
	Fetch(ctx context.Context) (FetchResult, error)
}

// SourceFactory builds the bound Source for one allowlisted target. It is
// called lazily per poll so credential rotation and per-target wiring stay
// outside the scheduler core. A factory error marks that poll failed; it
// never stops the loop.
type SourceFactory func(Target) (Source, error)

// Applier is the narrow durable port discovery writes through. Both
// memstore.Handle, pgstore.Store, and the in-memory fakes satisfy it. It
// never dials a device.
type Applier interface {
	ApplyObservation(ctx context.Context, obs inventory.Observation) (store.Event, error)
}

// NeighborSource is the narrow optional port for neighbor evidence (LLDP/
// CDP-style records) for one allowlisted target. Implementations live with
// the driver that can produce such evidence (e.g. an SNMP LLDP walk in
// go-probe); the manager holds the interface only and adds no protocol of
// its own. Returned observations may leave Instance/Org empty (the poller
// stamps the target scope) but must never claim a different scope.
type NeighborSource interface {
	Neighbors(ctx context.Context, target Target) ([]topology.Observation, error)
}

// NeighborFetchFunc adapts a plain function to NeighborSource.
type NeighborFetchFunc func(ctx context.Context, target Target) ([]topology.Observation, error)

// Neighbors implements NeighborSource.
func (f NeighborFetchFunc) Neighbors(ctx context.Context, target Target) ([]topology.Observation, error) {
	if f == nil {
		return nil, errors.New("discovery: neighbor fetch func is nil")
	}
	return f(ctx, target)
}

// PollObserver is the narrow observability port notified exactly once
// per completed poll attempt (success, partial, or failure) from the
// same record point that updates the target status: a poll can neither
// complete uncounted nor be counted twice. outcome carries this
// package's vocabulary (OutcomeSuccess, OutcomePartial, OutcomeFailure);
// mapping to a metrics vocabulary is the observer's job. Implementations
// must be cheap and non-blocking (an atomic counter increment, say) and
// must not call back into the Manager. Nil disables observability.
type PollObserver interface {
	ObservePoll(kind Kind, outcome string)
}

// TopologySink is the narrow port neighbor evidence is applied to after a
// completed poll. topology.Store satisfies it. Ingest must be safe for
// concurrent use with Snapshot readers.
type TopologySink interface {
	Ingest(obs []topology.Observation) error
}

// Checkpoint records the last completed poll per target. Only completed
// polls advance it.
type Checkpoint struct {
	TargetID      string
	LastCompleted time.Time
	LastApplied   int
}

// TargetStatus is the per-target poll status exposed via Snapshot.
type TargetStatus struct {
	TargetID            string
	LastRun             time.Time
	Outcome             string
	Duration            time.Duration
	Applied             int
	ConsecutiveFailures int
	LastError           string
}

// ManagerConfig wires a Manager. Targets must carry unique IDs; use
// LoadFile or NewManager validation before serving.
type ManagerConfig struct {
	Targets        []Target
	MaxConcurrency int
	Clock          Clock
	Sources        SourceFactory
	Applier        Applier
	// NeighborSource is optional: nil skips neighbor ingestion cleanly.
	// When set it is consulted only after a completed poll.
	NeighborSource NeighborSource
	// TopologySink is optional: nil discards neighbor evidence (or skips
	// fetching it entirely when no source is configured).
	TopologySink TopologySink
	// Observer is optional: nil disables poll observability counters.
	Observer PollObserver
}

// Manager is the read-only discovery poller loop. It polls only allowlisted
// targets, applies observations as upserts, and never deletes. It is safe for
// concurrent Snapshot calls and is restartable: Stop preserves checkpoints,
// statuses, and next-due times.
type Manager struct {
	mu        sync.Mutex
	targets   []Target
	clock     Clock
	sources   SourceFactory
	applier   Applier
	neighbors NeighborSource
	topoSink  TopologySink
	observer  PollObserver
	maxConc   int
	statuses  map[string]*TargetStatus
	checkpts  map[string]*Checkpoint
	nextDue   map[string]time.Time

	runMu     sync.Mutex
	running   bool
	runCancel context.CancelFunc
	wg        sync.WaitGroup
}

// NewManager validates targets (unique IDs, explicit addresses, positive
// intervals) and returns a stopped Manager. Targets dispatch in sorted
// target-id order for jitter-free deterministic runs.
func NewManager(cfg ManagerConfig) (*Manager, error) {
	if len(cfg.Targets) == 0 {
		return nil, errors.New("discovery: at least one target is required")
	}
	if cfg.Sources == nil {
		return nil, errors.New("discovery: source factory is required")
	}
	if cfg.Applier == nil {
		return nil, errors.New("discovery: applier is required")
	}
	clk := cfg.Clock
	if clk == nil {
		clk = SystemClock{}
	}
	maxConc := cfg.MaxConcurrency
	if maxConc <= 0 {
		maxConc = 4
	}
	seen := map[string]struct{}{}
	normed := make([]Target, 0, len(cfg.Targets))
	for _, t := range cfg.Targets {
		t.ID = strings.TrimSpace(t.ID)
		t.Address = strings.TrimSpace(t.Address)
		t.Instance = strings.TrimSpace(t.Instance)
		t.Org = strings.TrimSpace(t.Org)
		if _, dup := seen[t.ID]; dup {
			return nil, fmt.Errorf("discovery: duplicate target id %q", t.ID)
		}
		seen[t.ID] = struct{}{}
		t = t.normalized()
		if err := t.Validate(); err != nil {
			return nil, err
		}
		normed = append(normed, t)
	}
	sort.Slice(normed, func(i, j int) bool { return normed[i].ID < normed[j].ID })
	m := &Manager{
		targets:   normed,
		clock:     clk,
		sources:   cfg.Sources,
		applier:   cfg.Applier,
		neighbors: cfg.NeighborSource,
		topoSink:  cfg.TopologySink,
		observer:  cfg.Observer,
		maxConc:   maxConc,
		statuses:  map[string]*TargetStatus{},
		checkpts:  map[string]*Checkpoint{},
		nextDue:   map[string]time.Time{},
	}
	for _, t := range normed {
		m.statuses[t.ID] = &TargetStatus{TargetID: t.ID, Outcome: OutcomeNever}
		m.checkpts[t.ID] = &Checkpoint{TargetID: t.ID}
	}
	return m, nil
}

// Targets returns the sorted allowlisted targets.
func (m *Manager) Targets() []Target {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Target, len(m.targets))
	copy(out, m.targets)
	return out
}

// Snapshot returns per-target status sorted by target id. It is the only
// status surface: no HTTP contract is added.
func (m *Manager) Snapshot() []TargetStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]TargetStatus, 0, len(m.targets))
	for _, t := range m.targets {
		out = append(out, *m.statuses[t.ID])
	}
	return out
}

// Checkpoints returns per-target checkpoints sorted by target id.
func (m *Manager) Checkpoints() []Checkpoint {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Checkpoint, 0, len(m.targets))
	for _, t := range m.targets {
		out = append(out, *m.checkpts[t.ID])
	}
	return out
}

// PollOnce polls every allowlisted target once in sorted id order with
// bounded concurrency, regardless of due times. It is the deterministic
// test entry point; the background loop uses pollDue.
func (m *Manager) PollOnce(ctx context.Context) {
	m.pollTargets(ctx, m.clock.Now(), m.targets)
}

// pollDue polls only targets whose next-due time has passed.
func (m *Manager) pollDue(ctx context.Context, now time.Time) {
	m.mu.Lock()
	due := make([]Target, 0, len(m.targets))
	for _, t := range m.targets {
		d, ok := m.nextDue[t.ID]
		if !ok || !d.After(now) {
			due = append(due, t)
		}
	}
	m.mu.Unlock()
	m.pollTargets(ctx, now, due)
}

// pollTargets polls the given targets (already in dispatch order) with at
// most maxConc concurrent Fetch calls.
func (m *Manager) pollTargets(ctx context.Context, now time.Time, targets []Target) {
	if len(targets) == 0 {
		return
	}
	if err := ctx.Err(); err != nil {
		return
	}
	sem := make(chan struct{}, m.maxConc)
	var wg sync.WaitGroup
	for _, t := range targets {
		t := t
		// Acquire before spawning so dispatch order stays deterministic
		// even under contention: targets start in sorted id order and
		// block on the semaphore in that order.
		select {
		case <-ctx.Done():
			return
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			m.pollOne(ctx, t, now)
		}()
	}
	wg.Wait()
}

// pollOne runs a single target poll. Only a completed poll (nil error,
// Complete=true, every ApplyObservation accepted) advances the checkpoint.
// Partial, failed, and apply-error polls leave the checkpoint untouched and
// never delete or mark nodes offline: they only upsert what was observed.
// Neighbor evidence is fetched and ingested only on the completed path, so
// partial and failed polls ingest nothing into topology.
func (m *Manager) pollOne(ctx context.Context, target Target, now time.Time) {
	start := m.clock.Now()
	src, err := m.sources(target)
	if err != nil {
		m.record(target, now, start, 0, OutcomeFailure, err.Error(), true)
		m.advanceDue(target, now)
		return
	}
	res, err := src.Fetch(ctx)
	if err != nil {
		// Failed poll: apply nothing, checkpoint untouched.
		msg := err.Error()
		if msg == "" {
			msg = "discovery: poll failed"
		}
		m.record(target, now, start, 0, OutcomeFailure, msg, true)
		m.advanceDue(target, now)
		return
	}
	if !res.Complete {
		// Partial poll: upsert what was observed, but the checkpoint
		// stays where it was and absence reconciles nothing. Nodes
		// missing from this page keep their last durable state.
		applied := m.applyAll(ctx, res.Observations)
		m.record(target, now, start, applied, OutcomePartial, "discovery: partial poll (incomplete page set)", true)
		m.advanceDue(target, now)
		return
	}
	applied := 0
	for _, o := range res.Observations {
		if err := ctx.Err(); err != nil {
			m.record(target, now, start, applied, OutcomeFailure, "discovery: context canceled during apply", true)
			m.advanceDue(target, now)
			return
		}
		if _, aerr := m.applier.ApplyObservation(ctx, o); aerr != nil {
			m.record(target, now, start, applied, OutcomeFailure, "discovery: apply: "+aerr.Error(), true)
			m.advanceDue(target, now)
			return
		}
		applied++
	}
	// Neighbor evidence is ingested only now that the poll has completed
	// (nil Fetch error, Complete=true, every inventory apply accepted):
	// partial and failed polls returned above without ever consulting the
	// neighbor source. A neighbor fetch/ingest failure fails the poll, so
	// the checkpoint does not advance; inventory rows already upserted stay
	// (upserts are idempotent), exactly as on an apply-error failure.
	if m.topoSink != nil && m.neighbors != nil {
		if err := m.ingestNeighbors(ctx, target); err != nil {
			m.record(target, now, start, applied, OutcomeFailure, "discovery: neighbors: "+err.Error(), true)
			m.advanceDue(target, now)
			return
		}
	}
	m.record(target, now, start, applied, OutcomeSuccess, "", false)
	m.mu.Lock()
	cp := m.checkpts[target.ID]
	cp.LastCompleted = now
	cp.LastApplied = applied
	m.nextDue[target.ID] = now.Add(target.Interval)
	m.mu.Unlock()
}

// ingestNeighbors fetches neighbor evidence for one completed poll and
// applies it to the topology sink. Observations are stamped with the
// target's (instance, org) scope when they leave it empty; an observation
// claiming a different scope is rejected before anything is ingested, so a
// target can never write into another tenant's topology. An empty evidence
// set is a clean no-op.
func (m *Manager) ingestNeighbors(ctx context.Context, target Target) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	fetched, err := m.neighbors.Neighbors(ctx, target)
	if err != nil {
		return err
	}
	if len(fetched) == 0 {
		return nil
	}
	scoped := make([]topology.Observation, len(fetched))
	for i, o := range fetched {
		o.Instance = strings.TrimSpace(o.Instance)
		o.Org = strings.TrimSpace(o.Org)
		if o.Instance == "" {
			o.Instance = target.Instance
		} else if o.Instance != target.Instance {
			return fmt.Errorf("discovery: neighbor observation from %q claims instance %q, target %q is scoped to %q", o.LocalNode, o.Instance, target.ID, target.Instance)
		}
		if o.Org == "" {
			o.Org = target.Org
		} else if o.Org != target.Org {
			return fmt.Errorf("discovery: neighbor observation from %q claims org %q, target %q is scoped to %q", o.LocalNode, o.Org, target.ID, target.Org)
		}
		scoped[i] = o
	}
	return m.topoSink.Ingest(scoped)
}

// applyAll upserts every observation, counting successes. A single bad row
// does not delete anything; the poll stays partial and the checkpoint stays
// untouched.
func (m *Manager) applyAll(ctx context.Context, obs []inventory.Observation) int {
	n := 0
	for _, o := range obs {
		if ctx.Err() != nil {
			return n
		}
		if _, err := m.applier.ApplyObservation(ctx, o); err != nil {
			continue
		}
		n++
	}
	return n
}

// record updates status for one poll and notifies the Observer exactly
// once, after the status update is visible and m.mu is released.
// failuresIncrement controls the consecutive-failure counter: success
// resets it, anything else increments.
func (m *Manager) record(target Target, now, start time.Time, applied int, outcome, lastErr string, failuresIncrement bool) {
	end := m.clock.Now()
	d := end.Sub(start)
	if d < 0 {
		d = 0
	}
	m.mu.Lock()
	st := m.statuses[target.ID]
	st.LastRun = now
	st.Outcome = outcome
	st.Duration = d
	st.Applied = applied
	st.LastError = lastErr
	if failuresIncrement {
		st.ConsecutiveFailures++
	} else {
		st.ConsecutiveFailures = 0
	}
	m.mu.Unlock()
	if m.observer != nil {
		m.observer.ObservePoll(target.Kind, outcome)
	}
}

func (m *Manager) advanceDue(target Target, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextDue[target.ID] = now.Add(target.Interval)
}

// Start begins the background poll loop. The first pass polls immediately;
// later passes sleep until the next due time. It returns an error if the
// Manager is already running. Stop preserves checkpoints and statuses so a
// later Start resumes.
func (m *Manager) Start(ctx context.Context) error {
	m.runMu.Lock()
	defer m.runMu.Unlock()
	if m.running {
		return errors.New("discovery: already running")
	}
	now := m.clock.Now()
	m.mu.Lock()
	for _, t := range m.targets {
		if _, ok := m.nextDue[t.ID]; !ok {
			m.nextDue[t.ID] = now
		}
	}
	m.mu.Unlock()
	runCtx, cancel := context.WithCancel(ctx)
	m.runCancel = cancel
	m.running = true
	m.wg.Add(1)
	go m.serve(runCtx)
	return nil
}

func (m *Manager) serve(ctx context.Context) {
	defer m.wg.Done()
	m.pollDue(ctx, m.clock.Now())
	for {
		if ctx.Err() != nil {
			return
		}
		m.mu.Lock()
		var next time.Time
		first := true
		for _, t := range m.targets {
			d := m.nextDue[t.ID]
			if first || d.Before(next) {
				next = d
				first = false
			}
		}
		m.mu.Unlock()
		d := next.Sub(m.clock.Now())
		if d < 0 {
			d = 0
		}
		if err := m.clock.Sleep(ctx, d); err != nil {
			return
		}
		if ctx.Err() != nil {
			return
		}
		m.pollDue(ctx, m.clock.Now())
	}
}

// Stop cancels the background loop and waits for in-flight polls to finish.
// It is idempotent and leaves checkpoints, statuses, and schedules intact
// for a later Start.
func (m *Manager) Stop() {
	m.runMu.Lock()
	if !m.running {
		m.runMu.Unlock()
		return
	}
	cancel := m.runCancel
	m.runMu.Unlock()
	cancel()
	m.wg.Wait()
	m.runMu.Lock()
	m.running = false
	m.runCancel = nil
	m.runMu.Unlock()
}

// Running reports whether the background loop is active.
func (m *Manager) Running() bool {
	m.runMu.Lock()
	defer m.runMu.Unlock()
	return m.running
}
