package web

import (
	"html"
	"net/http"
	"regexp"
	"strings"
	"testing"
)

func TestConsoleSetupAndSampleIsolation(t *testing.T) {
	h := fleetMux(nil)
	code, body, _ := get(t, h, "/fleet", nil)
	if code != 200 || !strings.Contains(body, "Fleet is not configured") ||
		!strings.Contains(body, `href="/fleet?sample=1"`) || strings.Contains(body, "<table") ||
		strings.Contains(body, ">CLINIC-SW01<") || strings.Contains(body, "192.0.2.14") {
		t.Fatalf("setup page = %d %s", code, body)
	}
	shortcut := regexp.MustCompile(`href="(/fleet/device\?[^"]+)">Open port map`).FindStringSubmatch(body)
	if shortcut == nil {
		t.Fatal("missing sample port map link")
	}
	code, preview, _ := get(t, h, html.UnescapeString(shortcut[1]), nil)
	if code != 200 || !strings.Contains(preview, "Sample data") || !strings.Contains(preview, "fp-paired") {
		t.Fatal("port map shortcut must open the labeled sample")
	}
	_, locked, _ := get(t, h, "/fleet", map[string]string{"X-Ctx-Org-Id": "org-sim"})
	if strings.Contains(locked, "sample=1") {
		t.Fatal("scoped setup offered a sample link")
	}
	code, body, headers := get(t, h, "/fleet?sample=1", nil)
	if code != 200 || headers.Get("Cache-Control") != "no-store" ||
		!strings.Contains(body, "Sample data") || !strings.Contains(body, "CLINIC-SW01") ||
		!strings.Contains(body, "Exit sample") || !strings.Contains(body, "Needs attention") {
		t.Fatalf("sample list = %d %s", code, body)
	}
	row := regexp.MustCompile(`href="(/fleet/device\?[^"]+)"[^>]*>CLINIC-SW01<`).FindStringSubmatch(body)
	if row == nil || !strings.Contains(row[1], "sample=1") {
		t.Fatal("missing sample inspection link")
	}
	code, body, _ = get(t, h, html.UnescapeString(row[1]), nil)
	if code != 200 || !strings.Contains(body, "Sample data") || !strings.Contains(body, "Firmware drift") ||
		!strings.Contains(body, "gi52") || !strings.Contains(body, "8400 mW") ||
		!strings.Contains(body, `href="/fleet?sample=1">← Back to fleet`) {
		t.Errorf("missing isolated sample detail, status %d", code)
	}
	live := sampleFleet()
	for _, tc := range []struct {
		h       http.Handler
		headers map[string]string
		path    string
	}{
		{fleetMux(live), nil, "/fleet?sample=1"},
		{fleetMux(live), nil, html.UnescapeString(row[1])},
		{h, map[string]string{"X-Ctx-Org-Id": "org-sim"}, "/fleet?sample=1"},
		{h, nil, "/fleet?sample=1&sample=1"},
		{h, nil, "/fleet?sample=yes"},
	} {
		code, body, _ := get(t, tc.h, tc.path, tc.headers)
		if code != 400 || strings.Contains(body, "CLINIC-SW01") || strings.Contains(body, "TEST-001") {
			t.Errorf("expected sample isolation on %s, got %d", tc.path, code)
		}
	}
}

func TestConsoleEmbeddedStyles(t *testing.T) {
	code, body, _ := get(t, Handler(nil), "/static/beacon.css", nil)
	if code != 200 || !strings.Contains(body, ".fleet-header") || !strings.Contains(body, ".fp-board") {
		t.Fatal("both console and faceplate styles must use the existing public stylesheet")
	}
}

func TestConsoleAttentionFilter(t *testing.T) {
	s := sampleFleet()
	stale := s.devices[0]
	stale.Name, stale.TargetID, stale.Serial, stale.Status, stale.Drift = "Stale device", "another", "TEST-003", "stale", "unknown"
	s.devices = append(s.devices, stale)
	h := fleetMux(s)
	code, body, _ := get(t, h, "/fleet?org=acme&attention=1&size=1", nil)
	body = html.UnescapeString(body)
	if code != 200 || !strings.Contains(body, "TEST-003") || strings.Contains(body, "TEST-002") ||
		strings.Contains(body, "HIDDEN") || !strings.Contains(body, `href="/fleet?attention=1&org=acme&page=1&size=1"`) ||
		!strings.Contains(body, `href="/fleet?org=acme&size=1"`) {
		t.Fatalf("scoped attention view = %d %s", code, body)
	}
	for _, path := range []string{"/fleet?attention=1&org=acme&status=pending", "/fleet?attention=1&org=acme&site=west"} {
		code, body, _ := get(t, h, path, nil)
		if code != 200 || !strings.Contains(body, "No matching switches") || strings.Contains(body, "TEST-002") {
			t.Errorf("filter intersection failed on %s", path)
		}
	}
	for _, path := range []string{"/fleet?attention=0", "/fleet?attention=1&attention=1"} {
		if code, _, _ := get(t, h, path, nil); code != 400 {
			t.Errorf("accepted %s", path)
		}
	}
}
