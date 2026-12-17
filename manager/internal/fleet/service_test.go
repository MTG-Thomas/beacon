package fleet

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const config = `{"sites":[{"id":"lab","name":"Lab","org":"demo","devices":[
{"target_id":"one","serial":"SN1","model":"C1200-48P-4G","ip":"192.0.2.1","protocol":"c1200-xml","template":"access","expected_name":"east"},
{"target_id":"two","serial":"SN2","model":"CBS350-24P-4G","ip":"192.0.2.2","protocol":"snmpv2c","template":"access"}]},
{"id":"other","name":"Other","org":"tenant","devices":[{"target_id":"one","serial":"SN3","model":"CBS220-24P-4G","protocol":"direct"}]}],
"templates":[{"id":"access","firmware":"4.1.3.36"}]}`
const poll = `{"schema_version":1,"target_id":"one","target":"192.0.2.1","protocol":"c1200-xml","observed_at":"2026-12-14T12:00:00Z","fields":{"name":"east","serial":"SN1","model":"C1200-48P-4G","firmware":"4.1.3.36","ports":[{"name":"gi1","status":"unknown"}]}}`
const snmpPoll = `{"schema_version":1,"target_id":"two","target":"192.0.2.2","protocol":"snmpv2c","observed_at":"2026-12-14T12:00:00Z","fields":{"name":"closet","object_id":"1.3.6.1","description":"synthetic","uptime_ticks":0}}`

const portPoll = `{"schema_version":2,"target_id":"one","target":"192.0.2.1","protocol":"c1200-xml","observed_at":"2026-12-14T12:00:00Z","fields":{
 "name":"east","serial":"SN1","model":"C1200-48P-4G","firmware":"4.1.3.36","ports":[
  {"name":"gi1","status":"up","details":{"kind":"physical","if_index":1,"admin":"up","speed_mbps":1000,"duplex":"full","auto_negotiate":false,"configured_speed_mbps":1000,"configured_duplex":"full","lag":"LAG1","mode":"trunk","pvid":1,"tagged":[2,42,4094],"untagged":[1],"poe":{"admin":"enabled","state":"delivering","power_mw":6100,"limit_mw":30000,"class":0,"priority":"high"},"counters":{"rx_bytes":18446744073709551615,"tx_bytes":0}}},
  {"name":"LAG1","status":"unknown","details":{"kind":"lag","if_index":49,"admin":"up"}}
 ]}}`

const interfacePoll = `{"schema_version":3,"target_id":"one","target":"192.0.2.1","protocol":"c1200-xml","observed_at":"2026-12-14T12:00:00Z","fields":{
 "name":"east","serial":"SN1","model":"C1200-48P-4G","firmware":"4.1.3.36","ports":[
  {"name":"gi1","status":"up","details":{"kind":"physical","if_index":1,"lag":"LAG1","poe":{"power_mw":0,"allocated_mw":15400,"negotiation_owner":"cdp","limit_mw":30000}}},
  {"name":"LAG1","status":"unknown","details":{"kind":"lag","if_index":49,"lag_id":1}},
  {"name":"VLAN1","status":"down","details":{"kind":"vlan","vlan_id":1,"admin":"up"}},
  {"name":"VLAN4094","status":"unknown","details":{"kind":"vlan","vlan_id":4094}}
 ]}}`

var testKey = []byte(strings.Repeat("a", 32))
var keys = "lab:" + base64.StdEncoding.EncodeToString(testKey)

type fake struct {
	data  map[Key]Sample
	calls int
	err   error
}

func (f *fake) RegisterFleet(context.Context, []Device) error { f.data = map[Key]Sample{}; return nil }
func (f *fake) Record(_ context.Context, d Device, _ string, _ [32]byte, v Sample) (Receipt, error) {
	f.calls++
	if f.err != nil {
		return Receipt{}, f.err
	}
	f.data[Key{d.Site, d.TargetID}] = v
	return Receipt{EventID: "evt-1"}, nil
}
func (f *fake) Samples(context.Context, string, Key) (map[Key]Sample, error) { return f.data, f.err }

func service(t *testing.T) (*Service, *fake) {
	t.Helper()
	f := new(fake)
	s, err := Open(t.Context(), f, strings.NewReader(config), keys, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return time.Date(2026, 12, 14, 12, 0, 1, 0, time.UTC) }
	return s, f
}
func request(body string) *http.Request {
	r := httptest.NewRequest("POST", "https://beacon"+Path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Beacon-Site", "lab")
	r.Header.Set("X-Beacon-Run", "round-1")
	mac := hmac.New(sha256.New, testKey)
	mac.Write([]byte("beacon.observation/v1\nlab\nround-1\n" + body))
	r.Header.Set("X-Beacon-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	return r
}
func check(t *testing.T, s *Service, r *http.Request, status int) {
	t.Helper()
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != status {
		t.Fatalf("got %d %s, want %d", w.Code, w.Body.String(), status)
	}
	if status == 200 && strings.TrimSpace(w.Body.String()) != `{"event_id":"evt-1","duplicate":false}` {
		t.Fatal(w.Body.String())
	}
}

func TestInterfacePoll(t *testing.T) {
	s, f := service(t)
	check(t, s, request(interfacePoll), 200)
	rows, err := s.Fleet(t.Context(), "demo", Key{"lab", "one"})
	if err != nil || len(rows) != 1 || rows[0].Status != "fresh" || len(rows[0].Ports) != 4 || f.calls != 1 {
		t.Fatal(rows, err)
	}
	p := rows[0].Ports
	draw := p[0].Details.PoE
	if draw == nil || draw.PowerMW == nil || *draw.PowerMW != 0 || draw.AllocatedMW == nil ||
		*draw.AllocatedMW != 15400 || draw.LimitMW == nil || *draw.LimitMW != 30000 || draw.NegotiationOwner != "cdp" {
		t.Fatal("observed, allocated and configured power lost or conflated")
	}
	if lag := p[1].Details; p[0].Details.LAG != p[1].Name || lag.LAGID != 1 || lag.IfIndex != 49 {
		t.Fatal("lost aggregate identity")
	}
	if v := p[2].Details; v.VLANID != 1 || v.IfIndex != 0 || v.Admin != "up" || p[2].Status != "down" ||
		p[3].Details.VLANID != 4094 || p[3].Details.Admin != "" || p[3].Status != "unknown" {
		t.Fatal("routed VLAN identity or status changed")
	}
}

func TestRejectedInterfacePollPreservesLastSample(t *testing.T) {
	s, f := service(t)
	check(t, s, request(interfacePoll), 200)
	check(t, s, request(strings.Replace(snmpPoll, `"schema_version":1`, `"schema_version":3`, 1)), 400)
	check(t, s, request(strings.Replace(poll, `"schema_version":1`, `"schema_version":3`, 1)), 422)
	for _, tc := range []struct {
		old, new string
		code     int
	}{
		{`"schema_version":3`, `"schema_version":2`, 422},
		{`"schema_version":3`, `"schema_version":1`, 422},
		{`"allocated_mw":15400`, `"allocated_mw":null`, 400},
		{`"allocated_mw":15400`, `"allocated_mw":"15400"`, 422},
		{`"allocated_mw":15400`, `"allocated_mw":1000001`, 422},
		{`"negotiation_owner":"cdp"`, `"negotiation_owner":""`, 400},
		{`"negotiation_owner":"cdp"`, `"negotiation_owner":"CDP"`, 422},
		{`"lag_id":1`, `"lag_id":0`, 400},
		{`"lag_id":1`, `"lag_id":4294967296`, 422},
		{`"lag_id":1`, `"lag_id":1,"poe":{"power_mw":0}`, 422},
		{`"lag_id":1`, `"lag_id":1,"lag_id":2`, 400},
		{`"if_index":49,"lag_id":1`, `"if_index":49`, 422},
		{`"if_index":49`, `"if_index":1`, 422},
		{`"vlan_id":1`, `"vlan_id":0`, 400},
		{`"vlan_id":1`, `"vlan_id":1,"if_index":0`, 400},
		{`"vlan_id":1`, `"vlan_id":1,"if_index":20`, 422},
		{`"vlan_id":1`, `"vlan_id":1,"lag_id":0`, 400},
		{`"vlan_id":1`, `"vlan_id":1,"tagged":[]`, 422},
		{`"vlan_id":1`, `"vlan_id":1,"auto_negotiate":false`, 422},
		{`"vlan_id":1`, `"vlan_id":1,"state":"up"`, 422},
		{`"admin":"up"`, `"admin":""`, 400},
		{`"VLAN1"`, `"VLAN01"`, 422},
	} {
		t.Run(tc.new, func(t *testing.T) {
			check(t, s, request(strings.Replace(interfacePoll, tc.old, tc.new, 1)), tc.code)
		})
	}
	if f.calls != 1 || len(f.data[Key{"lab", "one"}].Ports) != 4 {
		t.Fatal("invalid poll replaced existing interfaces")
	}
}

func TestPortPoll(t *testing.T) {
	s, f := service(t)
	check(t, s, request(portPoll), 200)
	target := Key{"lab", "one"}
	rows, err := s.Fleet(t.Context(), "demo", target)
	if err != nil || len(rows) != 1 || rows[0].Status != "fresh" || len(rows[0].Ports) != 2 || f.calls != 1 {
		t.Fatal(rows, err)
	}
	p, lag := rows[0].Ports[0], rows[0].Ports[1]
	d := p.Details
	if p.Status != "up" || d == nil || d.IfIndex != 1 || d.LAG != lag.Name || d.AutoNegotiate == nil || *d.AutoNegotiate ||
		d.PoE == nil || d.PoE.Class == nil || *d.PoE.Class != 0 || d.Counters == nil ||
		d.Counters.RxBytes == nil || *d.Counters.RxBytes != 18446744073709551615 ||
		d.Counters.TxBytes == nil || *d.Counters.TxBytes != 0 || d.Counters.TxErrors != nil {
		t.Fatal("missing, zero or large values changed during ingest")
	}
	if lag.Status != "unknown" || lag.Details == nil || lag.Details.Admin != "up" ||
		lag.Details.SpeedMbps != nil || lag.Details.PoE != nil || lag.Details.Counters != nil {
		t.Fatal("inferred operational state or invented evidence for LAG")
	}
	if rows, err := s.Fleet(t.Context(), "tenant", target); err != nil || len(rows) != 0 {
		t.Fatal("foreign sample visible", rows, err)
	}
	then := s.now()
	s.now = func() time.Time { return then.Add(freshness) }
	check(t, s, request(portPoll), 400)
	if rows, err := s.Fleet(t.Context(), "demo", target); err != nil || len(rows) != 1 ||
		rows[0].Status != "stale" || len(rows[0].Ports) != 2 || f.calls != 1 {
		t.Fatal("stale sample refreshed or lost", rows, err)
	}
}

func TestRejectedPortPollPreservesLastSample(t *testing.T) {
	s, f := service(t)
	check(t, s, request(portPoll), 200)
	check(t, s, request(strings.Replace(snmpPoll, `"schema_version":1`, `"schema_version":2`, 1)), 400)
	check(t, s, request(strings.Replace(poll, `"schema_version":1`, `"schema_version":2`, 1)), 422)
	altered := request(strings.Replace(portPoll, `"tx_bytes":0`, `"tx_bytes":1`, 1))
	altered.Header.Set("X-Beacon-Signature", request(portPoll).Header.Get("X-Beacon-Signature"))
	check(t, s, altered, 401)
	for _, tc := range []struct {
		old, new string
		code     int
	}{
		{`"schema_version":2`, `"schema_version":1`, 422},
		{`"power_mw":6100`, `"allocated_mw":0`, 422},
		{`"power_mw":6100`, `"negotiation_owner":"none"`, 422},
		{`"if_index":49`, `"if_index":49,"lag_id":1`, 422},
		{`"if_index":1`, `"if_index":1,"vlan_id":7`, 422},
		{`"serial":"SN1"`, `"serial":"SN2"`, 422},
		{`"if_index":49`, `"if_index":1`, 422},
		{`"if_index":49`, `"if_index":"49"`, 422},
		{`"if_index":49`, `"if_index":4294967296`, 422},
		{`"admin":"up"`, `"admin":""`, 400},
		{`"admin":"up"`, `"admin":"up","admin":"down"`, 400},
		{`"priority":"high"`, `"priority":""`, 400},
		{`"state":`, `"ſtate":`, 400},
		{`"lag":"LAG1"`, `"lag":"lag1"`, 422},
		{`"auto_negotiate":false`, `"auto_negotiate":null`, 400},
		{`"auto_negotiate":false`, `"auto_negotiate":0`, 422},
		{`"pvid":1`, `"pvid":0`, 400},
		{`"pvid":1`, `"pvid":true`, 422},
		{`"untagged":[1]`, `"untagged":[42]`, 422},
		{`"untagged":[1]`, `"untagged":[null]`, 400},
		{`"class":0`, `"class":-1`, 422},
		{`"class":0`, `"class":false`, 422},
		{`"counters":{`, `"counters":{"raw":1,`, 422},
		{`"tx_bytes":0`, `"tx_bytes":18446744073709551616`, 422},
		{`"tx_bytes":0`, `"tx_bytes":"0"`, 422},
		{`"tx_bytes":0`, `"tx_bytes":0.5`, 422},
		{`"tx_bytes":0`, `"tx_bytes":null`, 400},
	} {
		t.Run(tc.new, func(t *testing.T) {
			check(t, s, request(strings.Replace(portPoll, tc.old, tc.new, 1)), tc.code)
		})
	}
	if f.calls != 1 || len(f.data[Key{"lab", "one"}].Ports) != 2 {
		t.Fatal("partial sample replaced previously stored evidence")
	}
}

func TestProjection(t *testing.T) {
	s, f := service(t)
	read := func() []Device {
		v, err := s.Fleet(t.Context(), "demo", Key{})
		if err != nil || len(v) != 2 {
			t.Fatalf("scope: %+v %v", v, err)
		}
		return v
	}
	if d := read()[0]; d.Status != "pending" || d.Drift != "unknown" || d.Verified {
		t.Fatal(d)
	}
	check(t, s, request(poll), 200)
	check(t, s, request(snmpPoll), 200)
	v := read()
	if d := v[0]; d.Status != "fresh" || !d.Verified || d.Drift != "match" || !d.Capability.Direct || len(d.Ports) != 1 || d.Ports[0].Status != "unknown" {
		t.Fatal(d)
	}
	if d := v[1]; d.Verified || d.Drift != "unknown" || d.Status != "fresh" || d.Name != "closet" {
		t.Fatal(d)
	}
	if o := f.data[Key{"lab", "two"}].Inventory(v[1]); o.Model != "" || o.Labels["serial"] != "" || o.Labels["identity"] != "unverified" {
		t.Fatal(o)
	}
	check(t, s, request(strings.Replace(poll, "east", "west", 1)), 200)
	if read()[0].Drift != "drift" {
		t.Fatal("missed name drift")
	}
	check(t, s, request(strings.Replace(poll, "4.1.3.36", "4.1.7.3", 1)), 200)
	if read()[0].Drift != "drift" {
		t.Fatal("missed firmware drift")
	}
	then := s.now()
	s.now = func() time.Time { return then.Add(freshness) }
	if d := read()[0]; d.Status != "stale" || d.Drift != "unknown" || d.Name != "east" {
		t.Fatal(d)
	}
	other, err := s.Fleet(t.Context(), "tenant", Key{})
	if err != nil || len(other) != 1 || other[0].Status != "pending" || other[0].Drift != "unmanaged" {
		t.Fatal(other, err)
	}
	if rows, err := s.Fleet(t.Context(), "demo", Key{"other", "one"}); err != nil || len(rows) != 0 {
		t.Fatal(rows, err)
	}
}

func TestRejectedPollNeverReachesStore(t *testing.T) {
	s, f := service(t)
	for _, tc := range []struct {
		old, new string
		code     int
	}{
		{`"one"`, `"two"`, 403}, {"192.0.2.1", "192.0.2.3", 403}, {"c1200-xml", "direct", 403},
		{"SN1", "SN3", 422}, {"C1200-48P", "C1200-24P", 422}, {"east", "east/extra", 422}, {"4.1.3.36", "4.garbage", 422},
		{`"unknown"`, `"invalid"`, 422}, {`"gi1"`, `"gi 1"`, 422}, {`"ports":[`, `"ports":[{"name":"GI1","status":"up"},`, 422},
		{`"ports":[{"name":"gi1","status":"unknown"}]`, `"ports":[]`, 422},
		{`"name":`, `"name":"west","name":`, 400}, {`"fields":`, `"org":"tenant","fields":`, 400}, {`"schema_version":1`, `"schema_version":4`, 400},
		{`"fields":`, `"Fields":`, 400}, {`"serial":"SN1"`, `"serial":null`, 400}, {"12:00:00", "11:45:00", 400}, {"12:00:00", "12:00:32", 400},
	} {
		t.Run(tc.new, func(t *testing.T) { check(t, s, request(strings.Replace(poll, tc.old, tc.new, 1)), tc.code) })
	}
	check(t, s, request(poll+"{}"), 400)
	check(t, s, request(strings.Repeat("x", maxBody+1)), 413)
	check(t, s, request(strings.Replace(snmpPoll, `,"uptime_ticks":0`, "", 1)), 422)
	check(t, s, request(strings.Replace(snmpPoll, "1.3.6.1", "oops", 1)), 422)
	for _, tc := range []struct{ header, value string }{{"X-Beacon-Site", "other"}, {"X-Beacon-Run", "round-2"}, {"X-Beacon-Signature", "sha256=" + strings.Repeat("0", 64)}} {
		r := request(poll)
		r.Header.Set(tc.header, tc.value)
		check(t, s, r, 401)
	}
	r := request(poll)
	r.Header.Add("X-Beacon-Site", "lab")
	check(t, s, r, 401)
	r = request(poll)
	r.TLS = nil
	check(t, s, r, 404)
	r = request(poll)
	r.URL.RawQuery = "org=tenant"
	check(t, s, r, 404)
	r = request(poll)
	r.Method = "GET"
	check(t, s, r, 405)
	r = request(poll)
	r.Header.Set("Content-Type", "text/plain")
	check(t, s, r, 415)
	if f.calls != 0 {
		t.Fatalf("%d rejected writes", f.calls)
	}
	f.err = ErrConflict
	check(t, s, request(poll), 409)
	f.err = errors.New("database details")
	check(t, s, request(poll), 503)
}

func TestBadConfigNeverReachesStore(t *testing.T) {
	bad := func(raw, k string, jwt map[string][]byte) {
		t.Helper()
		f := new(fake)
		_, err := Open(t.Context(), f, strings.NewReader(raw), k, jwt)
		if err == nil || f.data != nil || strings.Contains(err.Error(), keys[4:]) {
			t.Fatal("bad configuration accepted or disclosed")
		}
	}
	for _, p := range [][2]string{
		{"SN1", "sn2"}, {"192.0.2.1", "192.0.2.2"}, {"192.0.2.1", "127.0.0.1"},
		{"192.0.2.1", "host"}, {"c1200-xml", "raw"}, {"C1200", "CBS350"},
		{"other", "lab"}, {"demo", "bad/org"}, {"access", "absent"},
		{`"two"`, `"one"`}, {`"sites"`, `"unexpected"`},
	} {
		bad(strings.Replace(config, p[0], p[1], 1), keys, nil)
	}
	for _, k := range []string{"", "lab:abc", keys + "," + keys, keys + ",other:" + keys[4:]} {
		bad(config, k, nil)
	}
	bad(config, keys, map[string][]byte{"api": testKey})
	bad(config+strings.Repeat(" ", maxManifest), keys, nil)
}

func TestTwoSitesCanReuseLocalIPsButNotKeys(t *testing.T) {
	raw := strings.Replace(config, `"protocol":"direct"`, `"ip":"192.0.2.1","protocol":"snmpv2c"`, 1)
	f := new(fake)
	open := func(key []byte) (*Service, error) {
		return Open(t.Context(), f, strings.NewReader(raw), keys+",other:"+base64.StdEncoding.EncodeToString(key), nil)
	}
	if _, err := open(testKey); err == nil {
		t.Fatal("shared site key allowed")
	}
	s, err := open([]byte(strings.Repeat("b", 32)))
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return time.Date(2026, 12, 14, 12, 0, 1, 0, time.UTC) }
	r := request(poll)
	r.Header.Set("X-Beacon-Site", "other")
	check(t, s, r, 401)
	check(t, s, request(poll), 200)
	rows, err := s.Fleet(t.Context(), "tenant", Key{})
	if err != nil || len(rows) != 1 || rows[0].Status != "pending" {
		t.Fatal(rows, err)
	}
}
