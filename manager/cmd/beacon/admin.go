package main

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/callhome"
	"github.com/MTG-Thomas/beacon/manager/internal/enroll"
	"github.com/MTG-Thomas/beacon/manager/internal/northbound"
	"github.com/MTG-Thomas/beacon/manager/internal/session"
)

// registryProbeCounter counts distinct known Probes enrolled into one
// Beacon Network (UDI sn; DeviceSN only when sn is unreported, matching
// the callhome snapshot's network resolution).
func registryProbeCounter(reg *session.Registry) func(networkID string) int {
	return func(networkID string) int {
		if reg == nil {
			return 0
		}
		n := 0
		for _, p := range reg.ListProbes() {
			if p.UDI.SN == networkID || (p.UDI.SN == "" && p.UDI.DeviceSN == networkID) {
				n++
			}
		}
		return n
	}
}

// Read-only admin adapters (P3). They join the enrollment store and the
// callhome active-Probe snapshot into the northbound read types served
// by /api/v2/networks, /api/v2/probes and the /networks + /probes UI
// pages. Neither adapter can reveal a secret: enroll.KeyRecord exposes
// only its hash (never read here) and callhome snapshots carry no
// credential material. A nil store/active source serves empty pages so
// nodes-only deployments keep working.

// networkAdminAdapter implements northbound.NetworkStore over the one
// enrollment store instance (the same instance issuance writes).
type networkAdminAdapter struct {
	store enroll.Store
	// countProbes reports known Probes enrolled into a network; nil
	// means zero (no session registry wired).
	countProbes func(networkID string) int
}

var _ northbound.NetworkStore = (*networkAdminAdapter)(nil)

func timePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}

func networkInfoOf(n enroll.Network, key enroll.KeyRecord, hasKey bool) northbound.NetworkInfo {
	info := northbound.NetworkInfo{
		ID:       n.ID,
		Name:     n.Name,
		Org:      n.OrgID,
		KeyState: northbound.KeyStateAbsent,
	}
	if hasKey {
		info.KeyID = key.KeyID
		info.KeyState = northbound.KeyStateActive
		info.KeyCreatedAt = timePtr(key.CreatedAt)
		info.KeyLastUsedAt = timePtr(key.LastUsedAt)
	}
	return info
}

func (a *networkAdminAdapter) keyFor(ctx context.Context, networkID string) (enroll.KeyRecord, bool, error) {
	key, err := a.store.GetKeyByNetwork(ctx, networkID)
	if err != nil {
		if errors.Is(err, enroll.ErrNotFound) {
			return enroll.KeyRecord{}, false, nil
		}
		return enroll.KeyRecord{}, false, err
	}
	return key, true, nil
}

func (a *networkAdminAdapter) ListNetworks(ctx context.Context, org string) ([]northbound.NetworkInfo, error) {
	if a == nil || a.store == nil {
		return []northbound.NetworkInfo{}, nil
	}
	nets, err := a.store.ListNetworks(ctx, org)
	if err != nil {
		return nil, err
	}
	out := make([]northbound.NetworkInfo, 0, len(nets))
	for _, n := range nets {
		key, hasKey, err := a.keyFor(ctx, n.ID)
		if err != nil {
			return nil, err
		}
		out = append(out, networkInfoOf(n, key, hasKey))
	}
	return out, nil
}

func (a *networkAdminAdapter) GetNetwork(ctx context.Context, id string) (northbound.NetworkDetail, bool, error) {
	if a == nil || a.store == nil {
		return northbound.NetworkDetail{}, false, nil
	}
	n, err := a.store.GetNetwork(ctx, id)
	if err != nil {
		if errors.Is(err, enroll.ErrNotFound) {
			return northbound.NetworkDetail{}, false, nil
		}
		return northbound.NetworkDetail{}, false, err
	}
	key, hasKey, err := a.keyFor(ctx, n.ID)
	if err != nil {
		return northbound.NetworkDetail{}, false, err
	}
	detail := northbound.NetworkDetail{NetworkInfo: networkInfoOf(n, key, hasKey)}
	if a.countProbes != nil {
		detail.ProbeCount = a.countProbes(n.ID)
	}
	return detail, true, nil
}

// probeAdminAdapter implements northbound.ProbeStore over the callhome
// active snapshots, resolving each Probe's organization through its
// Beacon Network in the enrollment store.
type probeAdminAdapter struct {
	active func() []callhome.ProbeSnapshot
	store  enroll.Store
}

var _ northbound.ProbeStore = (*probeAdminAdapter)(nil)

// redactIPOnly is defense in depth at the last mile before the wire:
// callhome snapshots already carry the peer IP only, but a host:port
// value must never survive into a response either.
func redactIPOnly(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		if ip := net.ParseIP(host); ip != nil {
			return ip.String()
		}
		return ""
	}
	if ip := net.ParseIP(strings.Trim(s, "[]")); ip != nil {
		return ip.String()
	}
	return ""
}

func (a *probeAdminAdapter) ActiveProbes(ctx context.Context) ([]northbound.ProbeInfo, error) {
	if a == nil || a.active == nil {
		return []northbound.ProbeInfo{}, nil
	}
	snaps := a.active()
	out := make([]northbound.ProbeInfo, 0, len(snaps))
	for _, snap := range snaps {
		info := northbound.ProbeInfo{
			ProbeID:     snap.MAC,
			NodeID:      snap.NodeID,
			NetworkID:   snap.NetworkID,
			ConnectedAt: snap.ConnectedAt,
			RemoteIP:    redactIPOnly(snap.RemoteIP),
			Services:    make([]northbound.ProbeService, 0, len(snap.Services)),
		}
		if a.store != nil && snap.NetworkID != "" {
			if n, err := a.store.GetNetwork(ctx, snap.NetworkID); err == nil {
				info.Org = n.OrgID
			}
		}
		for _, svc := range snap.Services {
			info.Services = append(info.Services, northbound.ProbeService{
				Type:       svc.Type,
				APIVersion: svc.APIVersion,
				Address:    svc.Address,
				Port:       svc.Port,
				Protocol:   svc.Protocol,
			})
		}
		out = append(out, info)
	}
	return out, nil
}
