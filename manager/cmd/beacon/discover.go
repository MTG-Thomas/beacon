package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/MTG-Thomas/beacon/manager/internal/c1200"
	"github.com/MTG-Thomas/beacon/manager/internal/discovery"
	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
	"github.com/MTG-Thomas/beacon/manager/internal/metrics"
)

// discoveryPollObserver adapts the metrics Registry to discovery's
// PollObserver port: one atomic increment per completed poll, at the
// Manager's record point. A nil Registry is a no-op (observability
// disabled), matching a nil observer.
type discoveryPollObserver struct {
	reg *metrics.Registry
}

func (o discoveryPollObserver) ObservePoll(kind discovery.Kind, outcome string) {
	o.reg.ObserveDiscoveryPoll(string(kind), outcome)
}

// startDiscoverManager builds and starts the opt-in read-only discovery
// poller loop. It polls only the explicitly allowlisted targets in the JSON
// file: no sweeps, no ranges, no defaults. Default disabled: the caller
// decides whether to invoke it based on --discover.
//
// C1200 targets read through internal/c1200 with credentials from
// C1200_USER/C1200_PASSWORD (never from the file): one bound
// discovery.C1200Source per target performs a single ReadAll login
// session per poll (system identity + full interfaces with IPv4 merged
// by name + LLDP/CDP/ARP neighbors) and serves as both the inventory
// source and, via discovery.C1200NeighborRouter, the NeighborSource
// whose cached evidence the poller ingests after completed polls.
// Discovery requires an exact leaf pin per c1200 target (no pin, or
// trust-bootstrap-only, is rejected at startup) and both env credentials
// whenever a c1200 target is configured. SNMP targets resolve through
// discovery.SNMPFetcher, whose implementation lives in go-probe; the
// manager holds the interface only, so an SNMP target without an
// injected fetcher reports failure status instead of dialing anything
// and yields no neighbor evidence, exactly as before.
//
// topoSink receives neighbor evidence after completed polls. observer
// (may be nil) receives exactly one event per completed poll attempt.
func startDiscoverManager(ctx context.Context, dst discovery.Applier, topoSink discovery.TopologySink, observer discovery.PollObserver, path string, maxConcOverride int, out io.Writer) (*discovery.Manager, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("--discover-config (or BEACON_DISCOVER_CONFIG) must name the JSON targets file")
	}
	targets, fileCfg, err := discovery.LoadFile(path)
	if err != nil {
		return nil, err
	}
	maxConc := fileCfg.MaxConcurrency
	if maxConcOverride > 0 {
		maxConc = maxConcOverride
	}
	user := strings.TrimSpace(os.Getenv("C1200_USER"))
	password := os.Getenv("C1200_PASSWORD")
	// Build one pinned C1200 client and bound source per C1200 target.
	// Fail fast on bad pin wiring so a typo cannot silently narrow the
	// allowlist: discovery pollers require exact-pin mode (first-contact
	// trust-bootstrap stays with `beacon c1200 read`).
	sources := make(map[string]*discovery.C1200Source, len(targets))
	for _, t := range targets {
		if t.Kind != discovery.KindC1200 {
			continue
		}
		if !discovery.ValidLeafPin(t.PinSHA256) {
			return nil, fmt.Errorf("discover: target %q: pin_sha256 is required for c1200 targets (64 hex leaf SHA-256; discovery requires exact-pin mode)", t.ID)
		}
		cl, err := c1200.New(c1200.Config{
			BaseURL:        t.Address,
			TargetID:       t.ID,
			Instance:       t.Instance,
			Org:            t.Org,
			PinSHA256:      t.PinSHA256,
			TrustBootstrap: t.TrustBootstrap,
		})
		if err != nil {
			return nil, fmt.Errorf("discover: target %q: %w", t.ID, err)
		}
		sources[t.ID] = &discovery.C1200Source{Target: t, Client: cl, User: user, Password: password}
	}
	if len(sources) > 0 && (user == "" || password == "") {
		return nil, errors.New("discover: C1200_USER and C1200_PASSWORD must be set when a c1200 target is configured")
	}
	factory := func(t discovery.Target) (discovery.Source, error) {
		switch t.Kind {
		case discovery.KindC1200:
			src := sources[t.ID]
			if src == nil {
				return nil, fmt.Errorf("discover: target %q: c1200 source missing", t.ID)
			}
			return src, nil
		case discovery.KindSNMP:
			// No SNMP implementation in the manager (go-probe owns it).
			// Return a source that fails closed with guidance; the loop
			// records failure status and never dials.
			return &discovery.SNMPSource{Target: t, Fetcher: discovery.SNMPFetchFunc(
				func(context.Context, discovery.Target) ([]inventory.Observation, bool, error) {
					return nil, false, errors.New("discover: snmp fetcher not configured (wire discovery.SNMPFetcher via go-probe; manager holds the interface only)")
				},
			)}, nil
		default:
			return nil, fmt.Errorf("discover: target %q: unknown kind %q", t.ID, string(t.Kind))
		}
	}
	// One router serves neighbor evidence for every c1200 target from
	// the same bound source instance whose Fetch ran the poll (single
	// session per poll); with no c1200 target it stays nil and completed
	// polls skip topology ingestion cleanly.
	var neighborSource discovery.NeighborSource
	if len(sources) > 0 {
		neighborSource = discovery.C1200NeighborRouter{Sources: sources}
	}
	m, err := discovery.NewManager(discovery.ManagerConfig{
		Targets:        targets,
		MaxConcurrency: maxConc,
		Clock:          discovery.SystemClock{},
		Sources:        factory,
		Applier:        dst,
		TopologySink:   topoSink,
		NeighborSource: neighborSource,
		Observer:       observer,
	})
	if err != nil {
		return nil, err
	}
	if err := m.Start(ctx); err != nil {
		return nil, err
	}
	fmt.Fprintf(out, "beacon-manager discover enabled targets=%d max_concurrency=%d config=%s\n", len(targets), maxConc, path)
	return m, nil
}
