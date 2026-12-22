package main

import (
	"testing"

	"github.com/MTG-Thomas/beacon/manager/internal/cbs"
)

func TestSnapshotModelCBS(t *testing.T) {
	for _, tc := range []struct {
		description string
		want        string
		ok          bool
	}{
		{"CBS250-24PP-4G 24-Port Gigabit PoE+ Smart Switch", "CBS250-24PP-4G", true},
		{"CBS350-8FP-E-2G 8-Port Gigabit PoE+ Smart Switch", "CBS350-8FP-E-2G", true},
		{"Cisco CBS350-24XT 24-Port 10G Smart Switch", "CBS350-24XT", true},
		{"Catalyst 1200 Series Smart Switch (C1200-48P-4G)", "", false},
		{"CBS250-24PP-4G and CBS350-48P-4G", "", false},
		{"CBS220-24P-4G", "", false},
	} {
		info := cbs.SystemInfo{SystemName: "switch1", SystemDescription: tc.description, SerialNumber: "SER123", FirmwareVersion: "3.5.0.24"}
		got, err := snapshotModel(info)
		if tc.ok && (err != nil || got != tc.want) {
			t.Fatalf("description %q: got %q, %v; want %q", tc.description, got, err, tc.want)
		}
		if !tc.ok && err == nil {
			t.Fatalf("description %q: accepted model %q", tc.description, got)
		}
	}
}
