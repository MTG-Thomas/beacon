package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/c1200"
	"github.com/MTG-Thomas/beacon/manager/internal/fleet"
)

const manifest = `{"sites":[{"id":"lab","name":"Lab","org":"demo","devices":[{"target_id":"lab-edge","serial":"PVN000000000","model":"C1200-48P-4G","ip":"192.0.2.79","protocol":"c1200-xml"}]}]}`

type record struct {
	fleet.Store
	id     string
	digest [32]byte
	sample fleet.Sample
}

func (s *record) RegisterFleet(context.Context, []fleet.Device) error { return nil }
func (s *record) Record(_ context.Context, _ fleet.Device, id string, digest [32]byte, sample fleet.Sample) (fleet.Receipt, error) {
	s.id, s.digest, s.sample = id, digest, sample
	return fleet.Receipt{EventID: "evt-0000000001"}, nil
}

func secret(t *testing.T, value string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "input")
	if err := os.WriteFile(path, []byte(value+"\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

var siteKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{77}, 32))

func setup(t *testing.T, handler http.Handler) (config, *c1200.Client) {
	t.Helper()
	mgr := httptest.NewTLSServer(handler)
	t.Cleanup(mgr.Close)
	roots := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: mgr.Certificate().Raw})
	fixtures := map[string]string{
		"login": "login.xml", "logout": "live-logout-shape.xml",
		"{SystemResources}{SystemGlobalSetting}":                                                    "live-system-shape.xml",
		"{Standard802_3List}{StatisticsList}{Ports}{Units}{PoEPSEInterfaceList}{FullInterfaceList}": "ports.xml",
		"{VLANInterfaceISList}": "port-vlans.xml", "{IPv4InterfaceList}": "live-wcd-shape.xml",
	}
	sw := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.RawQuery
		if r.URL.Path == "/System.xml" {
			q = r.URL.Query().Get("action")
		}
		name, ok := fixtures[q]
		if r.Method != "GET" || !ok {
			t.Error("unexpected switch request")
			w.WriteHeader(400)
			return
		}
		data, err := os.ReadFile(filepath.Join("..", "..", "internal", "c1200", "testdata", name))
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = w.Write(data)
	}))
	t.Cleanup(sw.Close)
	pin := fmt.Sprintf("%x", sha256.Sum256(sw.Certificate().Raw))
	cfg, err := parse([]string{"--site", "lab", "--target-id", "lab-edge", "--ip", "192.0.2.79", "--pin-sha256", pin,
		"--serial", "PVN000000000", "--model", "C1200-48P-4G", "--manager", mgr.URL, "--manager-ca-file", secret(t, string(roots)),
		"--site-key-file", secret(t, siteKey), "--user-file", secret(t, "fixture-user"), "--password-file", secret(t, "fixture-pass")}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	// The manifest rejects loopback. Dial the fake using the real pinned client,
	// while projecting the same documentation address as the v3 golden vector.
	client, err := c1200.New(c1200.Config{BaseURL: sw.URL, PinSHA256: pin, TargetID: cfg.target})
	if err != nil {
		t.Fatal(err)
	}
	return cfg, client
}

func TestSignedV3(t *testing.T) {
	db := new(record)
	service, err := fleet.Open(t.Context(), db, strings.NewReader(manifest), "lab:"+siteKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	bodies := make(chan []byte, 2)
	cfg, client := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		service.ServeHTTP(w, r)
		bodies <- body
	}))
	var oldID string
	for range 2 {
		var out bytes.Buffer
		if err := cfg.collect(t.Context(), client, &out); err != nil {
			t.Fatal(err)
		}
		raw := <-bodies
		var receipt map[string]any
		if json.Unmarshal(out.Bytes(), &receipt) != nil || len(receipt) != 3 || receipt["event_id"] != "evt-0000000001" || receipt["duplicate"] != false || receipt["run_id"] != db.id || oldID == db.id {
			t.Fatal("wrong receipt or reused run")
		}
		oldID = db.id
		if sha256.Sum256(raw) != db.digest || !bytes.HasSuffix(raw, []byte("\n")) || !bytes.Contains(raw, []byte(`"schema_version":3`)) || len(db.sample.Ports) != 4 || db.sample.Ports[3].Name != "VLAN1" {
			t.Fatal("intake did not persist the exact v3 report")
		}
		for _, value := range []string{"fixture-user", "fixture-pass", siteKey, "systemLocation", "192.0.2.1\""} {
			if bytes.Contains(raw, []byte(value)) {
				t.Fatal("unexpected field in observation")
			}
		}
	}
}

func TestMismatchedClaimNeverPosts(t *testing.T) {
	var calls atomic.Int32
	cfg, client := setup(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	bad := cfg
	bad.serial = "SERIAL2"
	if err := bad.collect(t.Context(), client, io.Discard); err == nil {
		t.Fatal("accepted a different serial")
	}
	bad = cfg
	bad.model = "C1200-24P-4G"
	if err := bad.collect(t.Context(), client, io.Discard); err == nil {
		t.Fatal("accepted a different model")
	}
	if calls.Load() != 0 {
		t.Fatal("sent unassigned device")
	}
}

func TestAmbiguousReceiptHaltsTimer(t *testing.T) {
	var calls atomic.Int32
	cfg, client := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"error":"sensitive-response"}`)
	}))
	var out bytes.Buffer
	err := schedule(t.Context(), time.Minute, func() error { return cfg.collect(t.Context(), client, &out) })
	if err == nil || !strings.Contains(err.Error(), "run ") || strings.Contains(err.Error(), "sensitive-response") || calls.Load() != 1 || out.Len() != 0 {
		t.Fatal("ambiguous delivery was not safely reported")
	}
}

func TestBadFlagsAndSecrets(t *testing.T) {
	base := []string{"--ip", "192.0.2.79", "--target-id", "lab-edge", "--site", "lab", "--model", "C1200-48P-4G", "--serial", "PVN000000000"}
	for _, arg := range []string{"--site=.", "--serial=bad_serial", "--model=wrong", "--interval=45s", "--interval=-1m", "--ip=127.0.0.1", "--ip=224.0.0.1", "--ip=192.0.2.79/24", "--ip=localhost", "--ip=2001:0db8::1", "--ip=::ffff:192.0.2.79", "--password=fixture-pass", "fixture-pass"} {
		var out bytes.Buffer
		_, err := parse(append(base, arg), &out)
		if err == nil || strings.Contains(err.Error()+out.String(), "fixture-pass") {
			t.Errorf("unexpected result for %s", strings.Split(arg, "=")[0])
		}
	}
	if line(secret(t, " spaces ")) != " spaces " || line(secret(t, "two\nlines")) != "" || line(secret(t, strings.Repeat("x", 4097))) != "" {
		t.Fatal("secret file boundaries")
	}
}

func TestConfigurationBeforeNetwork(t *testing.T) {
	var calls atomic.Int32
	cfg, _ := setup(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	for _, change := range []func(*config){
		func(c *config) { c.manager = "http://example.org" },
		func(c *config) { c.manager = "https://user:fixture-pass@example.org" },
		func(c *config) { c.manager += "/path" },
		func(c *config) { c.caFile = secret(t, "invalid") },
		func(c *config) { c.keyFile = secret(t, "lab:"+siteKey) },
		func(c *config) { c.passFile = secret(t, "") },
	} {
		bad := cfg
		change(&bad)
		// Any attempt to use the switch before validation would panic here.
		err := bad.collect(t.Context(), nil, io.Discard)
		if err == nil || strings.Contains(err.Error(), "fixture-pass") {
			t.Fatal("unexpected error")
		}
	}
	if calls.Load() != 0 {
		t.Fatal("sent invalid configuration")
	}
}

func TestStopDuringWait(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	calls := 0
	err := schedule(ctx, time.Hour, func() error {
		calls++
		if calls != 1 {
			t.Fatal("unexpected replay")
		}
		cancel()
		return nil
	})
	if err != nil || calls != 1 {
		t.Fatal("timer ignored cancellation")
	}
}
