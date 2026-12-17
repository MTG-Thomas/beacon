package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSourceOffer(t *testing.T) {
	h := Handler(seedLister(t))
	for _, path := range []string{"/fleet?sample=1", "/nodes"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Errorf("%s status %d", path, rec.Code)
		}
		for _, want := range []string{"AGPL-3.0-only", "href=\"/fleet/source\"", "Source code"} {
			if !strings.Contains(rec.Body.String(), want) {
				t.Errorf("%s missing %q", path, want)
			}
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/fleet/source", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "href=\""+sourceURL+"\"") {
		t.Fatal("missing link to the source for this build")
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/fleet/source", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST status %d", rec.Code)
	}
}
