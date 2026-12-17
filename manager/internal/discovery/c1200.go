package discovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/c1200"
	"github.com/MTG-Thomas/beacon/manager/internal/topology"
)

// C1200AllClient is the narrow aggregate read port of the C1200 driver
// used by discovery: one login session fetching every view (system, full
// interfaces, IPv4, LLDP/CDP/ARP). *c1200.Client satisfies it. Credentials
// travel only to the device login query; they are never stored, logged,
// or returned.
type C1200AllClient interface {
	ReadAll(ctx context.Context, user, password string) (c1200.AllResult, error)
}

// Compile-time proof the concrete driver satisfies the port.
var _ C1200AllClient = (*c1200.Client)(nil)

// DefaultNeighborCacheTTL bounds how long cached neighbor evidence
// may be served without a fresh device read. The poller path
// (Fetch -> Neighbors within one poll) is far inside this window and
// still costs one session; a direct Neighbors call landing after the
// TTL re-reads the device instead of serving arbitrarily stale
// evidence as current.
const DefaultNeighborCacheTTL = time.Minute

// C1200Source is a bound single-target Source AND NeighborSource for one
// explicit C1200 target. Fetch performs ONE login/logout session via
// Client.ReadAll and returns the merged inventory observations (device
// identity from the system view, every full-list interface with IPv4
// addresses merged by name, plus IPv4-only interfaces). The neighbor
// observations from that same session are cached (for NeighborTTL,
// default DefaultNeighborCacheTTL), so the poller's follow-up Neighbors
// call (only after a completed poll) ingests them with no second
// session. Any ReadAll failure fails the poll closed: Fetch returns the
// error with no observations, the neighbor cache is cleared, and the
// checkpoint never advances.
//
// Discovery requires exact-pin mode: PinSHA256 must be a valid 64-hex
// leaf pin (trust-bootstrap is a first-contact mode for
// `beacon c1200 read`, never for a long-running poller). Credentials come
// from the environment (C1200_USER / C1200_PASSWORD, passed in by cmd
// wiring) and must both be set. Neither pin nor credentials are ever
// echoed in errors.
//
// A C1200Source is safe for sequential use per target (Fetch then
// Neighbors, as the poller drives it); concurrent polls of the same
// target through one instance are serialized on mu.
type C1200Source struct {
	Target   Target
	Client   C1200AllClient
	User     string
	Password string
	// Now stamps cache entries. Nil selects time.Now. Tests inject a
	// controllable clock to drive expiry deterministically.
	Now func() time.Time
	// NeighborTTL bounds cached neighbor-evidence freshness for direct
	// Neighbors calls. Non-positive selects DefaultNeighborCacheTTL.
	NeighborTTL time.Duration

	mu           sync.Mutex
	neighbors    []topology.Observation
	hasNeighbors bool
	neighborsAt  time.Time
}

// Compile-time proof one bound source serves both poller ports.
var (
	_ Source         = (*C1200Source)(nil)
	_ NeighborSource = (*C1200Source)(nil)
)

// Fetch reads the explicit target once (one C1200 login session) and
// reports the merged inventory observations as a completed poll.
func (s *C1200Source) Fetch(ctx context.Context) (FetchResult, error) {
	if s == nil {
		return FetchResult{Complete: false}, fmt.Errorf("discovery: c1200 client is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.validate(); err != nil {
		s.clearNeighborsLocked()
		return FetchResult{Complete: false}, err
	}
	res, err := s.Client.ReadAll(ctx, s.User, s.Password)
	if err != nil {
		s.clearNeighborsLocked()
		return FetchResult{Complete: false}, err
	}
	s.cacheNeighborsLocked(res.TopologyObservations)
	return FetchResult{Observations: res.Observations, Complete: true}, nil
}

// Neighbors implements NeighborSource for this source's bound target. On
// the poller path it returns the observations cached by the Fetch of the
// just-completed poll — no second device session. Cached evidence
// expires after NeighborTTL (default DefaultNeighborCacheTTL): a direct
// call landing after expiry performs its own single ReadAll session
// (and re-caches) rather than serving stale evidence as current.
// Called without a prior successful Fetch it likewise performs its own
// session. Targets of other kinds or ids are rejected; routing by
// target id across targets is C1200NeighborRouter's job.
func (s *C1200Source) Neighbors(ctx context.Context, target Target) ([]topology.Observation, error) {
	if s == nil {
		return nil, fmt.Errorf("discovery: c1200 client is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if target.Kind != KindC1200 || target.ID != s.Target.ID {
		return nil, fmt.Errorf("discovery: c1200 neighbor source is bound to target %q, got kind %q id %q", s.Target.ID, string(target.Kind), target.ID)
	}
	if s.hasNeighbors && s.cacheFreshLocked() {
		return cloneTopologyObservations(s.neighbors), nil
	}
	if s.hasNeighbors {
		// Expired: never serve stale evidence as current.
		s.clearNeighborsLocked()
	}
	if err := s.validate(); err != nil {
		return nil, err
	}
	res, err := s.Client.ReadAll(ctx, s.User, s.Password)
	if err != nil {
		s.clearNeighborsLocked()
		return nil, err
	}
	s.cacheNeighborsLocked(res.TopologyObservations)
	return cloneTopologyObservations(s.neighbors), nil
}

// validate enforces the discovery C1200 preconditions before any dial:
// bound c1200 target, exact leaf pin, environment credentials present.
// Error strings name the missing setting only — never values.
func (s *C1200Source) validate() error {
	if s.Client == nil {
		return fmt.Errorf("discovery: c1200 client is required")
	}
	if s.Target.Kind != KindC1200 {
		return fmt.Errorf("discovery: c1200 source requires a c1200 target, got kind %q", string(s.Target.Kind))
	}
	if !validLeafPin(s.Target.PinSHA256) {
		return fmt.Errorf("discovery: c1200 target %q: pin_sha256 is required (64 hex leaf SHA-256; discovery requires exact-pin mode)", s.Target.ID)
	}
	if strings.TrimSpace(s.User) == "" || s.Password == "" {
		return fmt.Errorf("discovery: c1200 target %q: C1200_USER and C1200_PASSWORD must be set", s.Target.ID)
	}
	return nil
}

func validLeafPin(pin string) bool {
	b, err := hex.DecodeString(strings.TrimSpace(pin))
	return err == nil && len(b) == sha256.Size
}

// ValidLeafPin reports whether pin is a well-formed C1200 leaf pin
// (64 hex chars). cmd wiring uses it to fail fast at startup.
func ValidLeafPin(pin string) bool { return validLeafPin(pin) }

func (s *C1200Source) neighborNow() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *C1200Source) neighborTTL() time.Duration {
	if s.NeighborTTL > 0 {
		return s.NeighborTTL
	}
	return DefaultNeighborCacheTTL
}

// cacheFreshLocked reports whether cached evidence is still inside its
// TTL. Caller holds mu and hasNeighbors is true.
func (s *C1200Source) cacheFreshLocked() bool {
	return s.neighborNow().Before(s.neighborsAt.Add(s.neighborTTL()))
}

func (s *C1200Source) cacheNeighborsLocked(obs []topology.Observation) {
	s.neighbors = cloneTopologyObservations(obs)
	s.hasNeighbors = true
	s.neighborsAt = s.neighborNow()
}

func (s *C1200Source) clearNeighborsLocked() {
	s.neighbors = nil
	s.hasNeighbors = false
	s.neighborsAt = time.Time{}
}

func cloneTopologyObservations(obs []topology.Observation) []topology.Observation {
	if obs == nil {
		return nil
	}
	return append([]topology.Observation(nil), obs...)
}

// C1200NeighborRouter is the discovery-level NeighborSource cmd wiring
// installs when any c1200 target is configured. The poller's
// NeighborSource port is global (one instance, target passed per call)
// while inventory sources are bound per target, so the router dispatches
// by target id to the bound C1200Source serving that target — the same
// per-target instance whose Fetch ran the poll, hence one session per
// poll. Non-c1200 targets yield no evidence (nil, nil) so other kinds
// keep their existing behavior untouched.
type C1200NeighborRouter struct {
	Sources map[string]*C1200Source
}

// Compile-time proof the router satisfies the poller port.
var _ NeighborSource = C1200NeighborRouter{}

// Neighbors returns the cached neighbor evidence for a c1200 target from
// its bound source's completed poll.
func (r C1200NeighborRouter) Neighbors(ctx context.Context, target Target) ([]topology.Observation, error) {
	if target.Kind != KindC1200 {
		return nil, nil
	}
	src, ok := r.Sources[target.ID]
	if !ok || src == nil {
		return nil, fmt.Errorf("discovery: no c1200 source for target %q", target.ID)
	}
	return src.Neighbors(ctx, target)
}
