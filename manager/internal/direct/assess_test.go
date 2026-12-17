package direct

import (
	"strings"
	"testing"
)

func TestCiscoFeatures(t *testing.T) {
	for _, tc := range []struct {
		pids, versions           string
		direct, embedded, legacy bool
	}{
		{"CBS220-8FP-E-2G CBS220-48FP-4X", "2.0.0.1 2.0.1.2", true, false, true},
		{"CBS220-24P-4G", "2.0.2.8 2.0.2.12", true, false, false},
		{"CBS250-8PP-D CBS350-24S-4G", "3.0.0.1 3.1.0.2 3.1.1.3", false, true, true},
		{"CBS250-24PP-4G CBS350-16P-E-2G", "3.2.0.1", false, true, false},
		{"CBS250-48P-4X CBS350-8MP-2X CBS350-24XTS", "3.3.0.1 3.4.0.2 3.5.0.3", true, true, false},
		{"C1200-48P-4G C1300-12XT-2X", "4.1.0.1 4.1.3.36 4.1.6.2 4.1.7.3 4.1.9.4", true, true, false},
	} {
		for _, pid := range strings.Fields(tc.pids) {
			for _, version := range strings.Fields(tc.versions) {
				got := Assess(pid, version)
				if got.Direct != tc.direct || got.Embedded != tc.embedded ||
					strings.Contains(got.Reason, "incompatible") != tc.legacy ||
					!strings.Contains(got.Reason, "unverified") {
					t.Errorf("Assess(%q, %q) = %+v", pid, version, got)
				}
			}
		}
	}
}

func TestUnknownProduct(t *testing.T) {
	for _, pid := range []string{
		"", "L-CBD-PRB=", "CBS350", "CBS350-", "CBS350-24", "CBS350-24P-4G-NA",
		"CBS350-24P-4G ", " CBS350-24P-4G", "cbs350-24p-4g", "CBS350-24P-4G\n",
		"CBS350-24P-4GG", "CBS350-24PP-4G", "CBS250-24S-4G", "CBS350X-24P-4G",
		"CBS220-48FP-4G", "C1200-24S-4G", "C1300X-24P-4X", "C1300-12XT",
	} {
		for _, version := range []string{"2.0.2.8", "3.4.0.1", "4.1.3.36"} {
			requireUnlisted(t, pid, version)
		}
	}
}

func TestUnlistedFirmware(t *testing.T) {
	for pid, versions := range map[string]string{
		"CBS220-24P-4G": "2.0.2.7 2.0.2.9 2.0.2.11 2.0.2.13 2.0.3.1 3.3.0.1",
		"CBS250-24P-4G": "3.0.1.1 3.1.2.1 3.2.1.1 3.3.1.1 3.4.1.1 3.5.1.1 3.6.0.1",
		"CBS350-24P-4G": "2.0.2.12 3.10.0.1 4.1.3.36",
		"C1200-48P-4G":  "4.1.1.1 4.1.2.1 4.1.4.1 4.1.5.1 4.1.8.1 4.1.10.1 4.2.0.1",
		"C1300-24XTS":   "3.5.0.1 4.1.8.1 5.0.0.1",
	} {
		for _, version := range strings.Fields(versions) {
			requireUnlisted(t, pid, version)
		}
	}
	for _, version := range []string{
		"", "1", "3.4.0", "3.4.0.", "3.4.0.x", "v3.4.0.1", "03.4.0.1",
		"3.04.0.1", "3.4.00.1", "3.4.0.01", "3.4.0.1.1", "3.4.0.1-rc1",
		"3.4.0.+1", "3.4.0.-1", "3.4.0.１", "3.4.0.65536", "3.4.0.1\n", " 3.4.0.1",
	} {
		requireUnlisted(t, "CBS350-24P-4G", version)
	}
}

func requireUnlisted(t *testing.T, pid, version string) {
	t.Helper()
	got := Assess(pid, version)
	if got.Direct || got.Embedded || got.Reason == "" {
		t.Errorf("Assess(%q, %q) = %+v, want both flags false with a reason", pid, version, got)
	}
}
