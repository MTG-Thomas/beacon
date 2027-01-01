package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/bifrost"
	"github.com/MTG-Thomas/beacon/manager/internal/northbound"
)

var testCmdSecret = strings.Repeat("x", 33)

const testCmdKID = "parity-key-1"

type fakeCapture struct {
	mu     sync.Mutex
	hits   int
	tokens []string
}

func (c *fakeCapture) snapshot() (int, []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits, append([]string(nil), c.tokens...)
}

// fakeNodes serves raw legacy-shaped paging bodies and verifies the
// bearer with northbound.Verify, standing in for either backend.
func fakeNodes(t *testing.T, pages []string, failPage int, capRec *fakeCapture) *httptest.Server {
	t.Helper()
	keys := map[string][]byte{testCmdKID: []byte(testCmdSecret)}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capRec.mu.Lock()
		capRec.hits++
		capRec.tokens = append(capRec.tokens, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		capRec.mu.Unlock()
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if _, err := northbound.Verify(token, keys, time.Now()); err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		page, err := strconv.Atoi(r.URL.Query().Get("page"))
		if err != nil || page < 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if page == failPage {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if page < len(pages) {
			_, _ = w.Write([]byte(pages[page]))
			return
		}
		_, _ = w.Write([]byte(`{"page":` + strconv.Itoa(page) + `,"size":2,"total":0,"data":[]}`))
	}))
	t.Cleanup(ts.Close)
	return ts
}

func nodeJSON(id, name string) string {
	return `{"node-id":"` + id + `","name":"` + name + `","type":"switch","reachability":"reachable","health":"ok","firmware":"extra-legacy-field"}`
}

func twoPageInventory() []string {
	return []string{
		`{"page":0,"size":2,"total":3,"data":[` + nodeJSON("node-001", "a") + `,` + nodeJSON("node-002", "b") + `]}`,
		`{"page":1,"size":2,"total":3,"data":[` + nodeJSON("node-003", "c") + `]}`,
	}
}

func writeSecretFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(p, []byte(testCmdSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func baseArgs(ts *httptest.Server, extra ...string) []string {
	args := []string{
		"--base-url", ts.URL,
		"--org", "org-parity",
		"--instance", "parity-lab",
		"--key-id", testCmdKID,
		"--page-size", "2",
		"--allow-insecure-http",
	}
	return append(args, extra...)
}

func assertNoLeak(t *testing.T, capRec *fakeCapture, surfaces ...string) {
	t.Helper()
	_, tokens := capRec.snapshot()
	for _, s := range surfaces {
		if strings.Contains(s, testCmdSecret) {
			t.Fatalf("output leaks the secret: %s", s)
		}
		for _, tok := range tokens {
			if tok != "" && strings.Contains(s, tok) {
				t.Fatalf("output leaks the signed token: %s", s)
			}
		}
	}
}

type jsonOutput struct {
	Observations []bifrost.Observation `json:"observations"`
	Summary      bifrost.Summary       `json:"summary"`
}

func TestRunJSONCompleteSummaryAndNoSecretLeak(t *testing.T) {
	capRec := &fakeCapture{}
	ts := fakeNodes(t, twoPageInventory(), -1, capRec)
	var stdout, stderr bytes.Buffer
	args := append(baseArgs(ts, "--json"), "--secret-file", writeSecretFile(t))
	if err := run(args, &stdout, &stderr); err != nil {
		t.Fatalf("run: %v (stderr=%s)", err, stderr.String())
	}
	var out jsonOutput
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		t.Fatalf("stdout is not the JSON output: %v\n%s", err, stdout.String())
	}
	if !out.Summary.Complete || out.Summary.Pages != 2 || out.Summary.Nodes != 3 || out.Summary.DuplicateIDsDropped != 0 {
		t.Fatalf("summary = %+v, want complete pages=2 nodes=3 duplicates=0", out.Summary)
	}
	if !strings.HasPrefix(out.Summary.Digest, "sha256:") {
		t.Fatalf("summary digest = %q", out.Summary.Digest)
	}
	if len(out.Observations) != 3 || out.Observations[0].BeaconNodeID != "node-001" {
		t.Fatalf("observations not sorted/complete: %+v", out.Observations)
	}
	assertNoLeak(t, capRec, stdout.String(), stderr.String())
}

func TestRunDigestFlagBareAndStableAcrossPageOrder(t *testing.T) {
	secretFile := writeSecretFile(t)

	capA := &fakeCapture{}
	tsA := fakeNodes(t, twoPageInventory(), -1, capA)
	var outA, errA bytes.Buffer
	argsA := append(baseArgs(tsA, "--digest"), "--secret-file", secretFile)
	if err := run(argsA, &outA, &errA); err != nil {
		t.Fatalf("run A: %v (%s)", err, errA.String())
	}
	digestA := strings.TrimSpace(outA.String())
	if !strings.HasPrefix(digestA, "sha256:") || strings.Count(outA.String(), "\n") != 1 {
		t.Fatalf("--digest output = %q, want one bare digest line", outA.String())
	}

	// Same inventory, different page grouping/order.
	capB := &fakeCapture{}
	tsB := fakeNodes(t, []string{
		`{"page":0,"size":2,"total":3,"data":[` + nodeJSON("node-003", "c") + `,` + nodeJSON("node-001", "a") + `]}`,
		`{"page":1,"size":2,"total":3,"data":[` + nodeJSON("node-002", "b") + `]}`,
	}, -1, capB)
	var outB, errB bytes.Buffer
	argsB := append(baseArgs(tsB, "--digest"), "--secret-file", secretFile)
	if err := run(argsB, &outB, &errB); err != nil {
		t.Fatalf("run B: %v (%s)", err, errB.String())
	}
	if got := strings.TrimSpace(outB.String()); got != digestA {
		t.Fatalf("digest differs across page order: A=%s B=%s", digestA, got)
	}
	assertNoLeak(t, capA, outA.String(), errA.String())
	assertNoLeak(t, capB, outB.String(), errB.String())
}

func TestRunHTTPRefusalAndLabWarning(t *testing.T) {
	capRec := &fakeCapture{}
	ts := fakeNodes(t, twoPageInventory(), -1, capRec)
	secretFile := writeSecretFile(t)

	// Without --allow-insecure-http: refuse before any request.
	var stdout, stderr bytes.Buffer
	args := []string{
		"--base-url", ts.URL,
		"--org", "org-parity", "--instance", "parity-lab",
		"--key-id", testCmdKID, "--secret-file", secretFile,
	}
	err := run(args, &stdout, &stderr)
	if err == nil || !strings.Contains(err.Error(), "allow-insecure-http") {
		t.Fatalf("http without flag: err=%v, want refusal naming --allow-insecure-http", err)
	}
	if hits, _ := capRec.snapshot(); hits != 0 {
		t.Fatalf("refused poll reached the server %d times, want 0", hits)
	}
	if stdout.Len() != 0 {
		t.Fatalf("refused poll printed stdout: %s", stdout.String())
	}

	// With the lab flag: warning on stderr, poll succeeds.
	var out2, err2 bytes.Buffer
	if err := run(baseArgs(ts, "--json", "--secret-file", secretFile), &out2, &err2); err != nil {
		t.Fatalf("http with lab flag: %v", err)
	}
	if !strings.Contains(err2.String(), "warning") || !strings.Contains(err2.String(), "--allow-insecure-http") {
		t.Fatalf("stderr = %q, want lab http warning", err2.String())
	}
	assertNoLeak(t, capRec, out2.String(), err2.String())
}

func TestRunSecretFromEnvOnly(t *testing.T) {
	capRec := &fakeCapture{}
	ts := fakeNodes(t, twoPageInventory(), -1, capRec)

	t.Setenv("BEACON_ACCESS_KEY_SECRET", testCmdSecret)
	var stdout, stderr bytes.Buffer
	if err := run(baseArgs(ts, "--json"), &stdout, &stderr); err != nil {
		t.Fatalf("env secret run: %v (stderr=%s)", err, stderr.String())
	}
	var out jsonOutput
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil || !out.Summary.Complete {
		t.Fatalf("env secret output = %v %+v", err, out.Summary)
	}
	assertNoLeak(t, capRec, stdout.String(), stderr.String())

	// Neither file nor env: clear error, no request.
	t.Setenv("BEACON_ACCESS_KEY_SECRET", "")
	capRec2 := &fakeCapture{}
	ts2 := fakeNodes(t, twoPageInventory(), -1, capRec2)
	var out3, err3 bytes.Buffer
	err := run(baseArgs(ts2), &out3, &err3)
	if err == nil || !strings.Contains(err.Error(), "BEACON_ACCESS_KEY_SECRET") {
		t.Fatalf("missing secret: err=%v, want BEACON_ACCESS_KEY_SECRET guidance", err)
	}
	if hits, _ := capRec2.snapshot(); hits != 0 {
		t.Fatalf("secret-less run reached the server %d times, want 0", hits)
	}
}

func TestRunPartialPrintsSummaryButFails(t *testing.T) {
	capRec := &fakeCapture{}
	ts := fakeNodes(t, twoPageInventory(), 1, capRec) // page 1 fails
	var stdout, stderr bytes.Buffer
	args := append(baseArgs(ts, "--json"), "--secret-file", writeSecretFile(t))
	err := run(args, &stdout, &stderr)
	if err == nil {
		t.Fatal("partial poll: expected error (non-zero exit path), got nil")
	}
	var out jsonOutput
	if jerr := json.Unmarshal(stdout.Bytes(), &out); jerr != nil {
		t.Fatalf("partial stdout not JSON: %v\n%s", jerr, stdout.String())
	}
	if out.Summary.Complete || out.Summary.Pages != 1 || out.Summary.Nodes != 2 {
		t.Fatalf("partial summary = %+v, want complete=false pages=1 nodes=2", out.Summary)
	}
	assertNoLeak(t, capRec, stdout.String(), stderr.String(), err.Error())
}

func TestRunDuplicateHidesMissingNode(t *testing.T) {
	pages := twoPageInventory()
	// Both requests succeed and the raw row count matches total, but the
	// second page repeats node-002 instead of delivering node-003.
	pages[1] = `{"page":1,"size":2,"total":3,"data":[{"node-id":"node-002"}]}`
	ts := fakeNodes(t, pages, -1, &fakeCapture{})
	var stdout, stderr bytes.Buffer
	err := run(baseArgs(ts, "--json", "--secret-file", writeSecretFile(t)), &stdout, &stderr)
	var out jsonOutput
	if jerr := json.Unmarshal(stdout.Bytes(), &out); jerr != nil {
		t.Fatal(jerr)
	}
	if err == nil || out.Summary.Complete || out.Summary.Pages != 2 || out.Summary.Nodes != 2 ||
		out.Summary.DuplicateIDsDropped != 1 || len(out.Observations) != 2 {
		t.Fatalf("summary=%+v err=%v, want partial output and a failing exit", out.Summary, err)
	}
}
