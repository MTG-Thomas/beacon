package discovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/c1200"
	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
	"github.com/MTG-Thomas/beacon/manager/internal/topology"
)

const (
	c1200TestUser     = "synthetic-user"
	c1200TestPassword = "synthetic-password-0123456789"
	c1200TestTargetID = "c1200-pilot-01"
)

// c1200Fixture loads a live-shape golden document from the driver suite.
func c1200Fixture(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile("../c1200/testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func c1200ServerPin(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	if srv.Certificate() == nil {
		t.Fatal("test server has no certificate")
	}
	sum := sha256.Sum256(srv.Certificate().Raw)
	return hex.EncodeToString(sum[:])
}

// fullInterface56Body renders the 56-interface live shape (gi1..gi52 +
// LAG1..LAG4) as one FullInterfaceList document, generated in-test.
func fullInterface56Body() string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><ResponseData><DeviceConfiguration><version>1.0</version><FullInterfaceList type="section"><data><interfaceNameList>`)
	for i := 1; i <= 52; i++ {
		fmt.Fprintf(&b, `<entry><ifIndex>%d</ifIndex><ifName>gi%d</ifName></entry>`, i, i)
	}
	for i := 1; i <= 4; i++ {
		fmt.Fprintf(&b, `<entry><ifIndex>%d</ifIndex><ifName>LAG%d</ifName></entry>`, 52+i, i)
	}
	b.WriteString(`</interfaceNameList></data></FullInterfaceList></DeviceConfiguration><ActionStatus><requestURL>FullInterfaceList</requestURL><statusCode></statusCode></ActionStatus></ResponseData>`)
	return b.String()
}

// ipv4MergeTestBody: gi1 matches the full list (merge proof); VLAN1 is
// IPv4-only and must survive as its own observation.
func ipv4MergeTestBody() string {
	return `<?xml version="1.0" encoding="UTF-8"?><ResponseData><DeviceConfiguration><version>1.0</version>` +
		`<IPv4InterfaceList type="section">` +
		`<ifEntry><interfaceName>gi1</interfaceName><interfaceType>0</interfaceType><IPAddr>192.0.2.11</IPAddr><subnetMask>255.255.255.0</subnetMask><operStatus>1</operStatus></ifEntry>` +
		`<ifEntry><interfaceName>VLAN1</interfaceName><interfaceType>3</interfaceType><IPAddr>192.0.2.79</IPAddr><subnetMask>255.255.255.0</subnetMask><operStatus>1</operStatus></ifEntry>` +
		`</IPv4InterfaceList></DeviceConfiguration><ActionStatus><requestURL>IPv4InterfaceList</requestURL><statusCode></statusCode></ActionStatus></ResponseData>`
}

type c1200DeviceHits struct {
	mu     sync.Mutex
	login  int
	logout int
	wcd    int
}

func (h *c1200DeviceHits) snapshot() (login, logout, wcd int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.login, h.logout, h.wcd
}

// newC1200TestDevice is a synthetic loopback TLS C1200 serving the
// live-shape fixtures behind the login session cookie. arpBody overrides
// the ARP view (failure injection); empty selects the live ARP fixture.
func newC1200TestDevice(t *testing.T, hits *c1200DeviceHits, arpBody string) *httptest.Server {
	t.Helper()
	if arpBody == "" {
		arpBody = c1200Fixture(t, "live-arp-shape.xml")
	}
	bodies := []struct{ key, body string }{
		{"SystemGlobalSetting", c1200Fixture(t, "live-system-shape.xml")},
		{"FullInterfaceList", fullInterface56Body()},
		{"IPv4InterfaceList", ipv4MergeTestBody()},
		{"LLDPMEDNeighborList", c1200Fixture(t, "live-lldp-shape.xml")},
		{"CDPNeighborList", c1200Fixture(t, "live-cdp-shape.xml")},
		{"ARPList", arpBody},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/System.xml", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch q.Get("action") {
		case "login":
			hits.mu.Lock()
			hits.login++
			hits.mu.Unlock()
			if q.Get("user") != c1200TestUser || q.Get("password") != c1200TestPassword {
				w.Header().Set("Content-Type", "application/xml")
				_, _ = w.Write([]byte(c1200Fixture(t, "status-fail.xml")))
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "c1200sess", Value: "synthetic-session", Path: "/"})
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(c1200Fixture(t, "login.xml")))
		case "logout":
			hits.mu.Lock()
			hits.logout++
			hits.mu.Unlock()
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(c1200Fixture(t, "logout.xml")))
		default:
			http.Error(w, "unknown action", http.StatusBadRequest)
		}
	})
	mux.HandleFunc("/wcd", func(w http.ResponseWriter, r *http.Request) {
		hits.mu.Lock()
		hits.wcd++
		hits.mu.Unlock()
		if _, err := r.Cookie("c1200sess"); err != nil {
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(c1200Fixture(t, "status-fail.xml")))
			return
		}
		for _, b := range bodies {
			if strings.Contains(r.URL.RawQuery, b.key) {
				w.Header().Set("Content-Type", "application/xml")
				_, _ = w.Write([]byte(b.body))
				return
			}
		}
		http.Error(w, "unknown wcd query", http.StatusBadRequest)
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func newC1200SourceForTest(t *testing.T, srv *httptest.Server, mutate func(*Target)) *C1200Source {
	t.Helper()
	pin := c1200ServerPin(t, srv)
	target := Target{
		ID: c1200TestTargetID, Kind: KindC1200, Address: srv.URL,
		Instance: "lab", Org: "org1", Interval: time.Minute, PinSHA256: pin,
	}
	if mutate != nil {
		mutate(&target)
	}
	cl, err := c1200.New(c1200.Config{
		BaseURL: srv.URL, TargetID: target.ID, Instance: target.Instance, Org: target.Org,
		PinSHA256: pin, Timeout: 5 * time.Second,
		Now: func() time.Time { return neighborTime },
	})
	if err != nil {
		t.Fatal(err)
	}
	return &C1200Source{Target: target, Client: cl, User: c1200TestUser, Password: c1200TestPassword}
}

func newC1200ManagerForTest(t *testing.T, src *C1200Source, target Target, sink TopologySink) (*Manager, *memApplier) {
	t.Helper()
	ap := newMemApplier()
	m, err := NewManager(ManagerConfig{
		Targets:        []Target{target},
		Clock:          NewManualClock(neighborTime),
		Sources:        func(Target) (Source, error) { return src, nil },
		Applier:        ap,
		NeighborSource: C1200NeighborRouter{Sources: map[string]*C1200Source{target.ID: src}},
		TopologySink:   sink,
	})
	if err != nil {
		t.Fatal(err)
	}
	return m, ap
}

func assertNoC1200Credentials(t *testing.T, where string, vals ...string) {
	t.Helper()
	for _, v := range vals {
		if v == "" {
			continue
		}
		if strings.Contains(v, c1200TestUser) || strings.Contains(v, c1200TestPassword) {
			t.Fatalf("%s leaks credentials: %q", where, v)
		}
	}
}

func TestC1200CompletedPollAppliesAndIngests(t *testing.T) {
	hits := &c1200DeviceHits{}
	srv := newC1200TestDevice(t, hits, "")
	src := newC1200SourceForTest(t, srv, nil)
	topoSink := topology.NewStore()
	m, ap := newC1200ManagerForTest(t, src, src.Target, topoSink)

	m.PollOnce(context.Background())

	st := m.Snapshot()[0]
	if st.Outcome != OutcomeSuccess {
		t.Fatalf("outcome = %q, want success (%+v)", st.Outcome, st)
	}
	// device + 56 full interfaces + IPv4-only VLAN1 (gi1 merged, not doubled).
	if st.Applied != 58 || ap.count() != 58 {
		t.Fatalf("applied = %d stored = %d, want 58", st.Applied, ap.count())
	}
	if cps := m.Checkpoints(); cps[0].LastCompleted.IsZero() || cps[0].LastApplied != 58 {
		t.Fatalf("checkpoint = %+v, want advanced at 58", cps[0])
	}
	key := func(nodeID string) inventory.Key {
		return inventory.Key{Instance: "lab", Org: "org1", NodeID: nodeID}
	}
	dev, ok := ap.get(key(c1200TestTargetID))
	if !ok || dev.Name != "switch-lab" || !strings.Contains(dev.Model, "C1200-48P-4G") ||
		dev.Labels["serial"] != "PVN000000000" || dev.Labels["mac"] != "02:aa:bb:cc:dd:79" ||
		dev.IP != "192.0.2.11" || dev.Labels["ipv4-count"] != "2" {
		t.Fatalf("device node = %+v ok=%v", dev, ok)
	}
	gi1, ok := ap.get(key(c1200TestTargetID + "/interface/gi1"))
	if !ok || gi1.IP != "192.0.2.11" || gi1.Labels["address"] != "192.0.2.11" ||
		gi1.Labels["netmask"] != "255.255.255.0" || gi1.Labels["if-index"] != "1" {
		t.Fatalf("gi1 node = %+v ok=%v, want IPv4 merged by name", gi1, ok)
	}
	for _, id := range []string{"/interface/gi52", "/interface/LAG1", "/interface/LAG4"} {
		if _, ok := ap.get(key(c1200TestTargetID + id)); !ok {
			t.Fatalf("missing interface node %s", id)
		}
	}
	vlan, ok := ap.get(key(c1200TestTargetID + "/ipv4/VLAN1"))
	if !ok || vlan.IP != "192.0.2.79" {
		t.Fatalf("VLAN1 node = %+v ok=%v, want IPv4-only entry kept", vlan, ok)
	}
	// Neighbor links ingested from the same session's LLDP/CDP views:
	// 2 complete (LLDP+CDP on gi2 to the same canonical remote). SVI ARP
	// rows (VLAN1) are excluded from links by decision (M4): retained
	// as neighbor facts, they must not flood dangling counts.
	snap := topoSink.Snapshot("org1")
	if len(snap.Links) != 2 {
		t.Fatalf("links = %d, want 2 (%+v)", len(snap.Links), snap.Links)
	}
	dangling := 0
	for _, l := range snap.Links {
		if l.SrcNode != c1200TestTargetID && l.DstNode != c1200TestTargetID {
			t.Fatalf("link does not name the local target: %+v", l)
		}
		if l.Dangling {
			dangling++
		}
	}
	if dangling != 0 {
		t.Fatalf("dangling links = %d, want 0 (SVI ARP excluded)", dangling)
	}
	// Exactly one login session for inventory + neighbors.
	login, logout, wcd := hits.snapshot()
	if login != 1 || logout != 1 || wcd != 6 {
		t.Fatalf("hits login=%d wcd=%d logout=%d, want 1/6/1", login, wcd, logout)
	}
	assertNoC1200Credentials(t, "poll outcome", fmt.Sprintf("%+v", st))
	assertNoC1200Credentials(t, "device node", fmt.Sprintf("%+v", dev))
}

func TestC1200PartialFailureAppliesAndIngestsNothing(t *testing.T) {
	hits := &c1200DeviceHits{}
	// ARP view answered without its section: the aggregate read fails.
	srv := newC1200TestDevice(t, hits, c1200Fixture(t, "live-wcd-shape.xml"))
	src := newC1200SourceForTest(t, srv, nil)
	topoSink := topology.NewStore()
	m, ap := newC1200ManagerForTest(t, src, src.Target, topoSink)

	m.PollOnce(context.Background())

	st := m.Snapshot()[0]
	if st.Outcome != OutcomeFailure {
		t.Fatalf("outcome = %q, want failure (%+v)", st.Outcome, st)
	}
	if ap.count() != 0 {
		t.Fatalf("failed poll applied %d observations, want 0", ap.count())
	}
	if snap := topoSink.Snapshot("org1"); len(snap.Links) != 0 || len(snap.Nodes) != 0 {
		t.Fatalf("failed poll ingested topology=%+v, want empty", snap)
	}
	if !m.Checkpoints()[0].LastCompleted.IsZero() {
		t.Fatal("failed poll advanced checkpoint")
	}
	login, logout, _ := hits.snapshot()
	if login != 1 || logout != 1 {
		t.Fatalf("hits login=%d logout=%d, want 1/1 (session released on failure)", login, logout)
	}
	assertNoC1200Credentials(t, "failure status", fmt.Sprintf("%+v", st))
}

func TestC1200MissingPinRejected(t *testing.T) {
	cases := map[string]func(*Target){
		"no pin":         func(tg *Target) { tg.PinSHA256 = "" },
		"malformed pin":  func(tg *Target) { tg.PinSHA256 = "abcd" },
		"bootstrap only": func(tg *Target) { tg.PinSHA256 = ""; tg.TrustBootstrap = true },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			hits := &c1200DeviceHits{}
			srv := newC1200TestDevice(t, hits, "")
			src := newC1200SourceForTest(t, srv, mutate)
			res, err := src.Fetch(context.Background())
			if err == nil || !strings.Contains(err.Error(), "pin_sha256") {
				t.Fatalf("Fetch err = %v, want pin_sha256 rejection", err)
			}
			if res.Complete || len(res.Observations) != 0 {
				t.Fatalf("Fetch result = %+v, want incomplete empty", res)
			}
			login, logout, wcd := hits.snapshot()
			if login != 0 || logout != 0 || wcd != 0 {
				t.Fatalf("hits = %d/%d/%d, want no device contact without a pin", login, wcd, logout)
			}
			assertNoC1200Credentials(t, "missing-pin error", err.Error())
		})
	}
}

func TestC1200MissingCredentialsRejected(t *testing.T) {
	cases := map[string]func(*C1200Source){
		"no user":     func(s *C1200Source) { s.User = "" },
		"blank user":  func(s *C1200Source) { s.User = "  " },
		"no password": func(s *C1200Source) { s.Password = "" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			hits := &c1200DeviceHits{}
			srv := newC1200TestDevice(t, hits, "")
			src := newC1200SourceForTest(t, srv, nil)
			mutate(src)
			_, err := src.Fetch(context.Background())
			if err == nil || !strings.Contains(err.Error(), "C1200_USER") {
				t.Fatalf("Fetch err = %v, want env-credential rejection", err)
			}
			login, logout, wcd := hits.snapshot()
			if login != 0 || logout != 0 || wcd != 0 {
				t.Fatalf("hits = %d/%d/%d, want no device contact without credentials", login, wcd, logout)
			}
			assertNoC1200Credentials(t, "missing-credentials error", err.Error())
		})
	}
}

func TestC1200NeighborsServedFromFetchSession(t *testing.T) {
	hits := &c1200DeviceHits{}
	srv := newC1200TestDevice(t, hits, "")
	src := newC1200SourceForTest(t, srv, nil)

	res, err := src.Fetch(context.Background())
	if err != nil || !res.Complete {
		t.Fatalf("Fetch = %+v err=%v, want completed", res, err)
	}
	obs, err := src.Neighbors(context.Background(), src.Target)
	if err != nil {
		t.Fatal(err)
	}
	if len(obs) != 2 {
		t.Fatalf("neighbors = %d, want 2 (SVI ARP excluded from links)", len(obs))
	}
	for i, o := range obs {
		if o.LocalNode != c1200TestTargetID || o.Instance != "lab" || o.Org != "org1" {
			t.Fatalf("neighbors[%d] = %+v, want local target in lab/org1", i, o)
		}
	}
	// Cached: no second session, and caller mutation cannot poison it.
	obs[0].LocalIface = "mutated"
	again, err := src.Neighbors(context.Background(), src.Target)
	if err != nil {
		t.Fatal(err)
	}
	if again[0].LocalIface == "mutated" {
		t.Fatal("neighbor cache aliased the caller's slice")
	}
	login, logout, wcd := hits.snapshot()
	if login != 1 || logout != 1 || wcd != 6 {
		t.Fatalf("hits login=%d wcd=%d logout=%d, want 1/6/1 (one session total)", login, wcd, logout)
	}
}

func TestC1200NeighborRouting(t *testing.T) {
	hits := &c1200DeviceHits{}
	srv := newC1200TestDevice(t, hits, "")
	src := newC1200SourceForTest(t, srv, nil)
	router := C1200NeighborRouter{Sources: map[string]*C1200Source{src.Target.ID: src}}

	// Other kinds yield no evidence and never dial.
	obs, err := router.Neighbors(context.Background(), Target{ID: "snmp-1", Kind: KindSNMP})
	if err != nil || obs != nil {
		t.Fatalf("snmp routing = %v %v, want nil,nil", obs, err)
	}
	// Unknown c1200 target fails closed.
	if _, err := router.Neighbors(context.Background(), Target{ID: "nope", Kind: KindC1200}); err == nil {
		t.Fatal("unknown c1200 target accepted, want error")
	}
	// Bound source rejects a mismatched target directly.
	if _, err := src.Neighbors(context.Background(), Target{ID: "other", Kind: KindC1200}); err == nil {
		t.Fatal("mismatched bound target accepted, want error")
	}
	login, _, _ := hits.snapshot()
	if login != 0 {
		t.Fatalf("login hits = %d, want 0 (routing failures never dial)", login)
	}
}
