// Package collection projects verified switch reads onto the Fleet wire contract.
package collection

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"

	"github.com/MTG-Thomas/beacon/manager/internal/c1200"
)

var (
	nameID     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	serialID   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,63}$`)
	pilotPID   = regexp.MustCompile(`^C1200-[1-9][0-9]?[A-Z]{1,3}(-[A-Z])?-([1-9][0-9]?[A-Z]{1,2}|D)$`)
	firmwareID = regexp.MustCompile(`^[0-9]{1,5}(\.[0-9]{1,5}){2,3}$`)
)

// ValidIdentity checks the expected base product ID and serial before a read.
func ValidIdentity(model, serial string) bool {
	return pilotPID.MatchString(model) && serialID.MatchString(serial)
}

// SnapshotModel validates the switch identity and extracts the base product ID.
func SnapshotModel(info c1200.SystemInfo) (string, error) {
	model := info.SystemDescription
	if i := strings.LastIndexByte(model, '('); i >= 0 && strings.HasSuffix(model, ")") {
		model = model[i+1 : len(model)-1]
	}
	if !nameID.MatchString(info.SystemName) || !ValidIdentity(model, info.SerialNumber) || !firmwareID.MatchString(info.FirmwareVersion) {
		return "", errors.New("invalid snapshot system identity or firmware")
	}
	return model, nil
}

// PortSnapshot returns the exact line of JSON to sign and submit, including LF.
func PortSnapshot(host, target string, res c1200.PortResult) ([]byte, error) {
	info := res.System
	model, err := SnapshotModel(info)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(map[string]any{
		"schema_version": res.Schema, "target_id": target, "target": host,
		"observed_at": res.ObservedAt.UTC(), "protocol": "c1200-xml",
		"fields": map[string]any{
			"name": info.SystemName, "serial": info.SerialNumber, "model": model,
			"firmware": info.FirmwareVersion, "ports": res.Ports,
		},
	})
	if err != nil || len(body) >= 65536 || res.ObservedAt.IsZero() || len(res.Ports) == 0 {
		return nil, errors.New("invalid or oversized port snapshot")
	}
	return append(body, '\n'), nil
}
