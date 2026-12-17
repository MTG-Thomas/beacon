// Package direct reports Cisco Business Dashboard capabilities for inventory.
// It never enrolls devices or authorizes a change in management mode.
package direct

import (
	"slices"
	"strconv"
	"strings"
)

// Assessment describes features listed by Cisco for a switch firmware train.
// Neither flag establishes interoperability with the Go manager.
type Assessment struct {
	Direct   bool   `json:"direct"`
	Embedded bool   `json:"embedded"`
	Reason   string `json:"reason"`
}

// Assess accepts an exact base product ID and a four-part firmware version.
func Assess(pid, firmware string) Assessment {
	family, model, ok := strings.Cut(pid, "-")
	if !ok || !slices.Contains(models[family], model) {
		return Assessment{Reason: "Unrecognized switch product ID."}
	}

	// Match the entire train literally. Only the final component can be
	// a wildcard in Cisco's tables, and even that must be a decimal build.
	i := strings.LastIndexByte(firmware, '.')
	train, build := firmware[:i+1], firmware[i+1:]
	if _, err := strconv.ParseUint(build, 10, 16); err != nil || (len(build) > 1 && build[0] == '0') {
		return Assessment{Reason: "Invalid firmware build."}
	}

	const unverified = " Beacon native support is unverified."
	const legacy = " Cisco lists this agent or probe as incompatible with Dashboard 2.12.0."
	switch family {
	case "CBS220":
		switch {
		case train == "2.0.0." || train == "2.0.1.":
			return Assessment{Direct: true, Reason: "Cisco lists direct management." + legacy + unverified}
		case firmware == "2.0.2.8" || firmware == "2.0.2.12":
			return Assessment{Direct: true, Reason: "Cisco lists direct management." + unverified}
		}
	case "CBS250", "CBS350":
		switch train {
		case "3.0.0.", "3.1.0.", "3.1.1.":
			return Assessment{Embedded: true, Reason: "Cisco lists an embedded probe." + legacy + unverified}
		case "3.2.0.":
			return Assessment{Embedded: true, Reason: "Cisco lists an embedded probe." + unverified}
		case "3.3.0.", "3.4.0.", "3.5.0.":
			return Assessment{Direct: true, Embedded: true, Reason: "Cisco lists direct management and an embedded probe." + unverified}
		}
	case "C1200", "C1300":
		switch train {
		case "4.1.0.", "4.1.3.", "4.1.6.", "4.1.7.", "4.1.9.":
			return Assessment{Direct: true, Embedded: true, Reason: "Cisco lists direct management and an embedded probe." + unverified}
		}
	}
	return Assessment{Reason: "Firmware outside the reviewed Cisco list for this product."}
}

// Exact suffixes from the series data sheets. A family prefix alone would
// silently admit new hardware, regional order codes, and mistyped models.
var models = map[string][]string{
	"CBS220": {
		"8T-E-2G", "8P-E-2G", "8FP-E-2G", "16T-2G", "16P-2G",
		"24T-4G", "24P-4G", "24FP-4G", "24T-4X", "24P-4X", "24FP-4X",
		"48T-4G", "48P-4G", "48T-4X", "48P-4X", "48FP-4X",
	},
	"CBS250": {
		"8T-D", "8PP-D", "8T-E-2G", "8P-E-2G", "8PP-E-2G", "8FP-E-2G",
		"16T-2G", "16P-2G",
		"24T-4G", "24P-4G", "24PP-4G", "24FP-4G", "24T-4X", "24P-4X", "24FP-4X",
		"48T-4G", "48P-4G", "48PP-4G", "48T-4X", "48P-4X",
	},
	"CBS350": {
		"8T-E-2G", "8P-E-2G", "8FP-E-2G", "8S-E-2G", "8P-2G", "8FP-2G",
		"16T-2G", "16T-E-2G", "16P-2G", "16P-E-2G", "16FP-2G",
		"24T-4G", "24P-4G", "24FP-4G", "24S-4G", "24T-4X", "24P-4X", "24FP-4X",
		"48T-4G", "48P-4G", "48FP-4G", "48T-4X", "48P-4X", "48FP-4X",
		"8MGP-2X", "8MP-2X", "12NP-4X", "24MGP-4X", "24NGP-4X", "48NGP-4X",
		"8XT", "12XS", "12XT", "16XTS", "24XS", "24XT", "24XTS", "48XT-4X",
	},
	"C1200": {
		"8T-D", "8T-E-2G", "8P-E-2G", "8FP-2G", "16T-2G", "16P-2G",
		"24T-4G", "24P-4G", "24FP-4G", "24T-4X", "24P-4X", "24FP-4X",
		"48T-4G", "48P-4G", "48T-4X", "48P-4X",
	},
	"C1300": {
		"8T-E-2G", "8P-E-2G", "8FP-2G", "16T-2G", "16P-2G", "16FP-2G", "16P-4X",
		"24T-4G", "24P-4G", "24FP-4G", "24T-4X", "24P-4X", "24FP-4X",
		"48T-4G", "48P-4G", "48FP-4G", "48T-4X", "48P-4X", "48FP-4X",
		"8MGP-2X", "24MGP-4X", "48MGP-4X", "12XS", "12XT-2X", "16XTS", "24XS", "24XT", "24XTS",
	},
}
