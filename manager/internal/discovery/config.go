package discovery

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// FileTarget is one allowlisted target in the JSON discover config.
type FileTarget struct {
	ID             string `json:"id"`
	Kind           string `json:"kind"`
	Address        string `json:"address"`
	Instance       string `json:"instance,omitempty"`
	Org            string `json:"org,omitempty"`
	Interval       string `json:"interval"`
	PinSHA256      string `json:"pin_sha256,omitempty"`
	TrustBootstrap bool   `json:"trust_bootstrap,omitempty"`
}

// FileConfig is the JSON shape loaded by --discover. Unknown fields are
// rejected so typos fail closed instead of silently narrowing the allowlist.
type FileConfig struct {
	Targets        []FileTarget `json:"targets"`
	MaxConcurrency int          `json:"max_concurrency,omitempty"`
}

// LoadFile reads, parses, and validates a discover config. It rejects
// malformed JSON, unknown fields, unknown kinds, missing ids/addresses,
// bad intervals, duplicate ids, and sweep-like addresses. There are no
// defaults: an empty target list is an error.
func LoadFile(path string) ([]Target, ManagerConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, ManagerConfig{}, fmt.Errorf("discovery: read config: %w", err)
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	var fc FileConfig
	if err := dec.Decode(&fc); err != nil {
		return nil, ManagerConfig{}, fmt.Errorf("discovery: malformed config: %w", err)
	}
	if dec.More() {
		return nil, ManagerConfig{}, errors.New("discovery: malformed config: trailing data")
	}
	return fileConfigToTargets(fc)
}

func fileConfigToTargets(fc FileConfig) ([]Target, ManagerConfig, error) {
	if len(fc.Targets) == 0 {
		return nil, ManagerConfig{}, errors.New("discovery: config must list at least one target (no defaults, no sweeps)")
	}
	if fc.MaxConcurrency < 0 {
		return nil, ManagerConfig{}, errors.New("discovery: max_concurrency must not be negative")
	}
	seen := map[string]struct{}{}
	targets := make([]Target, 0, len(fc.Targets))
	for i, ft := range fc.Targets {
		id := strings.TrimSpace(ft.ID)
		kind := Kind(strings.TrimSpace(strings.ToLower(ft.Kind)))
		addr := strings.TrimSpace(ft.Address)
		if id == "" {
			return nil, ManagerConfig{}, fmt.Errorf("discovery: target[%d]: id is required", i)
		}
		if _, dup := seen[id]; dup {
			return nil, ManagerConfig{}, fmt.Errorf("discovery: duplicate target id %q", id)
		}
		seen[id] = struct{}{}
		if kind != KindC1200 && kind != KindSNMP {
			return nil, ManagerConfig{}, fmt.Errorf("discovery: target %q: unknown kind %q (want c1200|snmp)", id, ft.Kind)
		}
		if addr == "" {
			return nil, ManagerConfig{}, fmt.Errorf("discovery: target %q: address is required", id)
		}
		iv := strings.TrimSpace(ft.Interval)
		if iv == "" {
			return nil, ManagerConfig{}, fmt.Errorf("discovery: target %q: interval is required", id)
		}
		d, err := time.ParseDuration(iv)
		if err != nil || d <= 0 {
			return nil, ManagerConfig{}, fmt.Errorf("discovery: target %q: invalid interval %q", id, ft.Interval)
		}
		t := Target{
			ID:             id,
			Kind:           kind,
			Address:        addr,
			Instance:       strings.TrimSpace(ft.Instance),
			Org:            strings.TrimSpace(ft.Org),
			Interval:       d,
			PinSHA256:      strings.TrimSpace(ft.PinSHA256),
			TrustBootstrap: ft.TrustBootstrap,
		}.normalized()
		if t.Kind == KindSNMP && (t.PinSHA256 != "" || t.TrustBootstrap) {
			return nil, ManagerConfig{}, fmt.Errorf("discovery: target %q: pin_sha256/trust_bootstrap are c1200-only", id)
		}
		if t.Kind == KindC1200 && t.PinSHA256 != "" && t.TrustBootstrap {
			return nil, ManagerConfig{}, fmt.Errorf("discovery: target %q: pin_sha256 and trust_bootstrap are mutually exclusive", id)
		}
		if err := t.Validate(); err != nil {
			return nil, ManagerConfig{}, err
		}
		targets = append(targets, t)
	}
	cfg := ManagerConfig{Targets: targets, MaxConcurrency: fc.MaxConcurrency}
	return targets, cfg, nil
}
