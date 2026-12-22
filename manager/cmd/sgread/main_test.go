package main

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/sg300"
)

func TestSnapshotModelSG(t *testing.T) {
	for _, tc := range []struct {
		description string
		want        string
		ok          bool
	}{
		{"SG300-28PP 28-Port Gigabit PoE+ Managed Switch", "SG300-28PP", true},
		{"SG300-28 28-Port Gigabit Managed Switch", "SG300-28", true},
		{"Cisco SG300-28 28-Port Gigabit Managed Switch", "SG300-28", true},
		{"SG300-28PP and SG300-28", "", false},
		{"SG300-52 52-Port Gigabit Managed Switch", "", false},
		{"SG300-28P 28-Port Gigabit PoE Managed Switch", "", false},
		{"Catalyst 1200 Series Smart Switch (C1200-48P-4G)", "", false},
		{"CBS250-24PP-4G 24-Port Gigabit PoE+ Smart Switch", "", false},
	} {
		info := sg300.SystemInfo{SystemName: "switch1", SystemDescription: tc.description, SerialNumber: "SER123", FirmwareVersion: "1.4.2.4"}
		got, err := snapshotModel(info)
		if tc.ok && (err != nil || got != tc.want) {
			t.Fatalf("description %q: got %q, %v; want %q", tc.description, got, err, tc.want)
		}
		if !tc.ok && err == nil {
			t.Fatalf("description %q: accepted model %q", tc.description, got)
		}
	}
}

func TestWriteSGSnapshot(t *testing.T) {
	now := time.Date(2026, 12, 22, 8, 0, 0, 0, time.UTC)
	pin := strings.Repeat("a", 64)
	res := sg300.SGSnapshotResult{
		TargetID:          "office-sg",
		System:            sg300.SystemInfo{SystemName: "sg300-lab", SystemDescription: "SG300-28PP 28-Port Gigabit PoE+ Managed Switch", SerialNumber: "SYNTH0001", FirmwareVersion: "1.4.2.4"},
		Ports:             []sg300.SGSnapshotPort{{Name: "gi1", Status: "up"}, {Name: "gi2", Status: "down"}, {Name: "Po1", Status: "unknown"}},
		ObservedAt:        now,
		ObservedPinSHA256: pin,
		LoggedOut:         true,
	}
	var out bytes.Buffer
	if err := writeSGSnapshot(json.NewEncoder(&out), "192.0.2.18", pin, res); err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["protocol"] != "sg-xml" || got["schema_version"] != float64(1) || got["target"] != "192.0.2.18" ||
		got["target_id"] != "office-sg" {
		t.Fatalf("envelope = %#v", got)
	}
	fields := got["fields"].(map[string]any)
	if fields["name"] != "sg300-lab" || fields["serial"] != "SYNTH0001" || fields["model"] != "SG300-28PP" ||
		fields["firmware"] != "1.4.2.4" {
		t.Fatalf("fields = %#v", fields)
	}
	ports := fields["ports"].([]any)
	if len(ports) != 3 || ports[0].(map[string]any)["status"] != "up" ||
		ports[1].(map[string]any)["status"] != "down" || ports[2].(map[string]any)["status"] != "unknown" {
		t.Fatalf("ports = %#v", ports)
	}
	if out.Len() >= 65536 || !regexp.MustCompile(`\n$`).Match(out.Bytes()) {
		t.Fatalf("unexpected snapshot framing (%d bytes): %q", out.Len(), out.String())
	}

	for name, mutate := range map[string]func(*sg300.SGSnapshotResult){
		"pin":         func(r *sg300.SGSnapshotResult) { r.ObservedPinSHA256 = strings.Repeat("b", 64) },
		"logged_out":  func(r *sg300.SGSnapshotResult) { r.LoggedOut = false },
		"observed_at": func(r *sg300.SGSnapshotResult) { r.ObservedAt = time.Time{} },
		"model":       func(r *sg300.SGSnapshotResult) { r.System.SystemDescription = "SG300-52 Switch" },
		"serial":      func(r *sg300.SGSnapshotResult) { r.System.SerialNumber = "bad serial" },
		"firmware":    func(r *sg300.SGSnapshotResult) { r.System.FirmwareVersion = "1.4" },
		"no_ports":    func(r *sg300.SGSnapshotResult) { r.Ports = nil },
		"duplicate": func(r *sg300.SGSnapshotResult) {
			r.Ports = append(r.Ports, sg300.SGSnapshotPort{Name: "GI1", Status: "up"})
		},
		"bad_name":     func(r *sg300.SGSnapshotResult) { r.Ports[0].Name = "gi 1" },
		"bad_status":   func(r *sg300.SGSnapshotResult) { r.Ports[0].Status = "weird" },
		"unknown_ok":   func(r *sg300.SGSnapshotResult) { r.Ports[0].Status = "unknown" },
		"name_too_big": func(r *sg300.SGSnapshotResult) { r.System.SystemName = strings.Repeat("x", 500) },
	} {
		changed := res
		if mutate != nil {
			changed.Ports = append([]sg300.SGSnapshotPort(nil), res.Ports...)
			mutate(&changed)
		}
		var discarded bytes.Buffer
		err := writeSGSnapshot(json.NewEncoder(&discarded), "192.0.2.18", pin, changed)
		if name == "unknown_ok" {
			if err != nil {
				t.Fatalf("%s: unexpected error %v", name, err)
			}
			continue
		}
		if err == nil {
			t.Fatalf("%s: accepted invalid snapshot", name)
		}
	}
}
