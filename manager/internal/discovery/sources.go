package discovery

import (
	"context"
	"fmt"

	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
)

// The C1200 bound source (inventory + neighbor evidence over one
// ReadAll session) lives in c1200.go.

// SNMPFetcher is the narrow observation port for SNMP. The implementation
// lives in go-probe (which owns the SNMP dependency); the manager only ever
// calls it through this interface. Fetch returns the observed batch and
// whether every page completed. Implementations must never synthesize
// deletions: absence from a partial page is not absence.
type SNMPFetcher interface {
	Fetch(ctx context.Context, target Target) ([]inventory.Observation, bool, error)
}

// SNMPFetchFunc adapts a plain function to SNMPFetcher.
type SNMPFetchFunc func(ctx context.Context, target Target) ([]inventory.Observation, bool, error)

// Fetch implements SNMPFetcher.
func (f SNMPFetchFunc) Fetch(ctx context.Context, target Target) ([]inventory.Observation, bool, error) {
	return f(ctx, target)
}

// SNMPSource is a bound single-target Source that fetches one explicit SNMP
// target through SNMPFetcher and reports its inventory observations. No SNMP
// code lives in the manager: this type only adapts the interface.
type SNMPSource struct {
	Target  Target
	Fetcher SNMPFetcher
}

// Fetch reads the explicit target through the injected fetcher.
func (s *SNMPSource) Fetch(ctx context.Context) (FetchResult, error) {
	if s == nil || s.Fetcher == nil {
		return FetchResult{Complete: false}, fmt.Errorf("discovery: snmp fetcher is required")
	}
	obs, complete, err := s.Fetcher.Fetch(ctx, s.Target)
	if err != nil {
		return FetchResult{Observations: obs, Complete: false}, err
	}
	return FetchResult{Observations: obs, Complete: complete}, nil
}
