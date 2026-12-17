package main

import (
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func TestWalkthrough(t *testing.T) {
	h, err := demo()
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(h)
	defer s.Close()
	get := func(path string) string {
		t.Helper()
		res, err := s.Client().Get(s.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode != http.StatusOK || len(body) == 0 {
			t.Fatalf("%s: %s, read error %v", path, res.Status, err)
		}
		return string(body)
	}
	list := get("/")
	row := regexp.MustCompile(`href="(/fleet/device\?[^"]+)"[^>]*>CLINIC-SW01<`).FindStringSubmatch(list)
	if row == nil || !strings.Contains(list, "Sample data") {
		t.Fatal("expected the labeled sample fleet")
	}
	detail := get(html.UnescapeString(row[1]))
	if !strings.Contains(detail, "Sample data") || strings.Count(detail, `name="physical-port"`) != 52 {
		t.Fatal("expected a synthetic 52-port switch")
	}
	for _, path := range []string{"/fleet", "/nodes", "/networks", "/probes", "/healthz", "/static/beacon.css"} {
		get(path)
	}
}

func TestDemoIsReadOnly(t *testing.T) {
	h, err := demo()
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/v2/nodes", "/beacon/v1/observations", "/callhome/ws/v2", "/pnp/ca/pem"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != http.StatusNotFound {
			t.Errorf("GET %s: got %d", path, w.Code)
		}
	}
	for _, path := range []string{"/", "/fleet", "/static/beacon.css", "/beacon/v1/observations"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", path, nil))
		if w.Code != http.StatusMethodNotAllowed {
			t.Errorf("POST %s: got %d", path, w.Code)
		}
	}
}
