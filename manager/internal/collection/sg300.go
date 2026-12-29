package collection

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"

	"github.com/MTG-Thomas/beacon/manager/internal/sg300"
)

var (
	portID  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9./:_-]{0,63}$`)
	sgModel = regexp.MustCompile(`\b(?:SG300-28PP|SG300-28)\b`)
)

type statusPort struct {
	Name   string `json:"name"`
	Status string `json:"status"`
}

// SGSnapshot returns one line of JSON with only the bounded poll fields. The
// driver result also holds trust and session metadata, which stays behind.
func SGSnapshot(host, pin string, res sg300.SGSnapshotResult) ([]byte, error) {
	if !res.LoggedOut || res.ObservedPinSHA256 == "" || !strings.EqualFold(strings.TrimSpace(pin), res.ObservedPinSHA256) {
		return nil, errors.New("snapshot requires a pinned read with confirmed logout")
	}
	if res.ObservedAt.IsZero() {
		return nil, errors.New("missing snapshot observation time")
	}
	model, err := SGSnapshotModel(res.System)
	if err != nil {
		return nil, err
	}
	ports, err := sgPorts(res.Ports)
	if err != nil {
		return nil, err
	}
	info := res.System
	body, err := json.Marshal(map[string]any{
		"schema_version": 1, "target_id": res.TargetID, "target": host,
		"observed_at": res.ObservedAt.UTC(), "protocol": "sg-xml",
		"fields": map[string]any{
			"name": info.SystemName, "serial": info.SerialNumber, "model": model,
			"firmware": info.FirmwareVersion, "ports": ports,
		},
	})
	if err != nil {
		return nil, errors.New("invalid port snapshot")
	}
	return append(body, '\n'), nil
}

// SGSnapshotModel validates the switch identity and finds the one supported
// model that its description names.
func SGSnapshotModel(info sg300.SystemInfo) (string, error) {
	unique := map[string]bool{}
	model := ""
	for _, match := range sgModel.FindAllString(strings.ToUpper(info.SystemDescription), -1) {
		unique[match] = true
		model = match
	}
	if len(unique) != 1 || !nameID.MatchString(info.SystemName) ||
		!serialID.MatchString(info.SerialNumber) || !firmwareID.MatchString(info.FirmwareVersion) {
		return "", errors.New("invalid snapshot system identity or firmware")
	}
	return model, nil
}

func sgPorts(interfaces []sg300.SGSnapshotPort) ([]statusPort, error) {
	if len(interfaces) == 0 || len(interfaces) > 256 {
		return nil, errors.New("snapshot requires 1 to 256 interfaces")
	}
	ports := make([]statusPort, 0, len(interfaces))
	seen := make(map[string]bool, len(interfaces))
	for _, iface := range interfaces {
		key := strings.ToLower(iface.Name)
		if !portID.MatchString(iface.Name) || seen[key] {
			return nil, errors.New("invalid or duplicate snapshot interface name")
		}
		seen[key] = true
		status := map[string]string{
			"1": "up", "up": "up", "2": "down", "down": "down",
			"": "unknown", "6": "unknown", "unknown": "unknown",
		}[strings.ToLower(iface.Status)]
		if status == "" {
			return nil, errors.New("invalid snapshot interface status")
		}
		ports = append(ports, statusPort{Name: iface.Name, Status: status})
	}
	return ports, nil
}
