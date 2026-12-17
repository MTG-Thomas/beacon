package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/c1200"
	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
)

// Exercise the same pinned TLS client and sanitized switch captures as ReadAll.
func pilot(t *testing.T, failLogout bool) (string, string) {
	t.Helper()
	t.Setenv("C1200_USER", t.Name())
	t.Setenv("C1200_PASSWORD", t.Name())
	docs := make(map[string][]byte)
	for key, name := range map[string]string{
		"login": "login.xml", "logout": "live-logout-shape.xml",
		"{SystemResources}{SystemGlobalSetting}": "live-system-shape.xml",
		"{FullInterfaceList}":                    "live-interfaces-shape.xml",
		"{Standard802_3List}{StatisticsList}{Ports}{Units}{PoEPSEInterfaceList}{FullInterfaceList}": "ports.xml",
		"{VLANInterfaceISList}": "port-vlans.xml",
		"{IPv4InterfaceList}":   "live-wcd-shape.xml",
		"{LLDPMEDNeighborList}": "live-lldp-shape.xml",
		"{CDPNeighborList}":     "live-cdp-shape.xml",
		"{ARPList}":             "live-arp-shape.xml",
	} {
		data, err := os.ReadFile(filepath.Join("..", "..", "internal", "c1200", "testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		docs[key] = data
	}
	if failLogout {
		docs["logout"] = []byte(`<ActionStatus><statusCode>1</statusCode><statusMessage>private device text</statusMessage></ActionStatus>`)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.URL.RawQuery
		if r.URL.Path == "/System.xml" {
			key = r.URL.Query().Get("action")
		}
		doc, ok := docs[key]
		if !ok || r.Method != http.MethodGet {
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		_, _ = w.Write(doc)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, fmt.Sprintf("%X", sha256.Sum256(srv.Certificate().Raw))
}

func TestSnapshotPilot(t *testing.T) {
	testSnapshot(t, "snapshot.json")
}

func TestPortDetailsPilot(t *testing.T) {
	testSnapshot(t, "snapshot-v2.json", "--port-details")
}

func TestInterfaceDetailsPilot(t *testing.T) {
	testSnapshot(t, "snapshot-v3.json", "--interface-details")
}

func testSnapshot(t *testing.T, fixtureName string, flags ...string) {
	t.Helper()
	base, pin := pilot(t, false)
	var out bytes.Buffer
	start := time.Now()
	if err := run(append([]string{"--snapshot", "--base-url", base, "--pin-sha256", pin, "--target-id", "lab-edge"}, flags...), &out); err != nil {
		t.Fatal(err)
	}
	var got, want map[string]any
	decoder := json.NewDecoder(bytes.NewReader(out.Bytes()))
	decoder.UseNumber()
	if err := decoder.Decode(&got); err != nil {
		t.Fatal(err)
	}
	stamp, _ := got["observed_at"].(string)
	observed, err := time.Parse(time.RFC3339Nano, stamp)
	if err != nil || !strings.HasSuffix(stamp, "Z") || observed.Before(start) || observed.After(time.Now()) {
		t.Fatalf("unexpected observation time %q", stamp)
	}
	delete(got, "observed_at")
	// The kind smoke test replays the same projection with a documentation IP.
	fixture, err := os.ReadFile(filepath.Join("testdata", fixtureName))
	if err != nil {
		t.Fatal(err)
	}
	decoder = json.NewDecoder(bytes.NewReader(fixture))
	decoder.UseNumber()
	if err := decoder.Decode(&want); err != nil {
		t.Fatal(err)
	}
	want["target"] = "127.0.0.1"
	if !reflect.DeepEqual(got, want) || bytes.Count(out.Bytes(), []byte("\n")) != 1 {
		t.Fatalf("unexpected snapshot: %s", out.String())
	}
}

func TestSnapshotFailClosed(t *testing.T) {
	base, pin := pilot(t, false)
	badLogout, logoutPin := pilot(t, true)
	for name, args := range map[string][]string{
		"implicit id":       {"--base-url", base, "--pin-sha256", pin},
		"invalid id":        {"--base-url", base, "--pin-sha256", pin, "--target-id", "lab\nedge"},
		"conflicting modes": {"--base-url", base, "--pin-sha256", pin, "--target-id", "lab", "--full"},
		"hostname":          {"--base-url", strings.Replace(base, "127.0.0.1", "localhost", 1), "--pin-sha256", pin, "--target-id", "lab"},
		"path":              {"--base-url", base + "/other", "--pin-sha256", pin, "--target-id", "lab"},
		"missing pin":       {"--base-url", base, "--target-id", "lab"},
		"wrong pin":         {"--base-url", base, "--pin-sha256", strings.Repeat("0", 64), "--target-id", "lab"},
		"failed logout":     {"--base-url", badLogout, "--pin-sha256", logoutPin, "--target-id", "lab"},
		"details logout":    {"--base-url", badLogout, "--pin-sha256", logoutPin, "--target-id", "lab", "--port-details"},
		"interface logout":  {"--base-url", badLogout, "--pin-sha256", logoutPin, "--target-id", "lab", "--interface-details"},
		"both schemas":      {"--base-url", base, "--pin-sha256", pin, "--target-id", "lab", "--port-details", "--interface-details"},
	} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			err := run(append([]string{"--snapshot"}, args...), &out)
			if err == nil || out.Len() != 0 || strings.Contains(err.Error(), "private device text") {
				t.Fatalf("error %v, output length %d", err, out.Len())
			}
		})
	}
}

func TestSnapshotProjection(t *testing.T) {
	pin := strings.Repeat("a", 64)
	valid := func() c1200.AllResult {
		return c1200.AllResult{
			LoggedOut: true, ObservedPinSHA256: pin, TargetID: "lab",
			Observations: []inventory.Observation{{LastSeen: time.Now()}},
			System:       c1200.SystemInfo{SystemName: "edge", SerialNumber: "PVN000000000", SystemDescription: "C1200-48P-4G", FirmwareVersion: "4.1.3.36"},
			Interfaces:   []c1200.Interface{{Name: "gi1", Status: "1"}, {Name: "gi2", Status: "2"}},
		}
	}
	var out bytes.Buffer
	all := valid()
	for len(all.Interfaces) < 256 {
		all.Interfaces = append(all.Interfaces, c1200.Interface{Name: fmt.Sprintf("gi%062d", len(all.Interfaces))})
	}
	if err := writeSnapshot(json.NewEncoder(&out), "192.0.2.79", pin, all); err != nil {
		t.Fatal(err)
	}
	if out.Len() > 32<<10 || !strings.Contains(out.String(), `"status":"up"`) || !strings.Contains(out.String(), `"status":"down"`) {
		t.Fatalf("expected bounded output with both port states, got %d bytes", out.Len())
	}
	for name, breakResult := range map[string]func(*c1200.AllResult){
		"unconfirmed logout": func(a *c1200.AllResult) { a.LoggedOut = false },
		"pin mismatch":       func(a *c1200.AllResult) { a.ObservedPinSHA256 = strings.Repeat("b", 64) },
		"missing timestamp":  func(a *c1200.AllResult) { a.Observations = nil },
		"missing serial":     func(a *c1200.AllResult) { a.System.SerialNumber = "" },
		"missing name":       func(a *c1200.AllResult) { a.System.SystemName = "" },
		"missing PID":        func(a *c1200.AllResult) { a.System.SystemDescription = "Catalyst 1200 Series" },
		"malformed PID":      func(a *c1200.AllResult) { a.System.SystemDescription = "Pilot (C1200-fake)" },
		"invalid firmware":   func(a *c1200.AllResult) { a.System.FirmwareVersion = "4.1.3.36\nprivate" },
		"empty port list":    func(a *c1200.AllResult) { a.Interfaces = nil },
		"too many ports":     func(a *c1200.AllResult) { a.Interfaces = append(all.Interfaces, c1200.Interface{Name: "extra"}) },
		"unnamed":            func(a *c1200.AllResult) { a.Interfaces[1].Name = "" },
		"duplicate":          func(a *c1200.AllResult) { a.Interfaces[1].Name = "GI1" },
		"bad status":         func(a *c1200.AllResult) { a.Interfaces[1].Status = "arbitrary text" },
	} {
		t.Run(name, func(t *testing.T) {
			bad := valid()
			breakResult(&bad)
			var out bytes.Buffer
			if err := writeSnapshot(json.NewEncoder(&out), "192.0.2.79", pin, bad); err == nil || out.Len() != 0 {
				t.Fatalf("error %v, output length %d", err, out.Len())
			}
		})
	}
}

func TestOriginalReadModes(t *testing.T) {
	base, pin := pilot(t, false)
	for _, full := range []bool{false, true} {
		var out bytes.Buffer
		if err := run([]string{"--base-url", base, "--pin-sha256", pin, fmt.Sprintf("--full=%t", full)}, &out); err != nil {
			t.Fatal(err)
		}
		var got map[string]any
		if err := json.Unmarshal(out.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got["target_id"] != "c1200" || got["logged_out"] != true || got["schema_version"] != nil ||
			(full && got["interface_count"] != float64(3)) || (!full && got["interfaces"] == nil) {
			t.Errorf("unexpected original mode output for --full=%t", full)
		}
	}
}
