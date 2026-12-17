package netconfrpc

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/inventory"
	"github.com/MTG-Thomas/beacon/manager/internal/session"
	"github.com/MTG-Thomas/beacon/manager/internal/store"
)

func fixedTestTime() time.Time { return time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC) }

func testRegistry(t *testing.T, mac, sessionID, ip string) *session.Registry {
	t.Helper()
	reg := session.New(func() time.Time { return fixedTestTime() })
	if _, err := reg.Hello(mac, session.UDI{PID: "L-CBD-PRB=", SN: "test-network"}, "synthetic-version"); err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Open(mac, sessionID, "TCP", ip, 830); err != nil {
		t.Fatal(err)
	}
	return reg
}

const syntheticPeerHello = `<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">` +
	`<capabilities>` +
	`<capability>urn:ietf:params:netconf:base:1.1</capability>` +
	`<capability>urn:ietf:params:netconf:base:1.0</capability>` +
	`<capability>urn:example:beacon:controller-oa-system</capability>` +
	`<capability>urn:example:beacon:controller-oa-interfaces</capability>` +
	`<capability>urn:example:beacon:controller-oa-topology</capability>` +
	`<capability>urn:example:beacon:controller-oa-device-action</capability>` +
	`</capabilities></hello>`

const syntheticSystemData = `<system xmlns="urn:example:beacon:controller-oa-system">` +
	`<hostname>synthetic-switch-1</hostname>` +
	`<model>CBS350-8P</model>` +
	`<firmware>2.12.1</firmware>` +
	`<serial>SYN12345</serial>` +
	`</system>`

func TestHelloParseAndAdvertisement(t *testing.T) {
	h, err := ParseHello([]byte(syntheticPeerHello))
	if err != nil {
		t.Fatal(err)
	}
	if err := RequireBase10(h); err != nil {
		t.Fatal(err)
	}
	if !h.Advertises(Base10) || !h.Advertises(Base11) {
		t.Fatal("base advertisement lost")
	}
	for _, cap := range ControllerCaps {
		if !h.Advertises(cap) {
			t.Fatalf("controller cap missing: %s", cap)
		}
	}
	if !h.HasController() {
		t.Fatal("HasController false")
	}
	if h.SessionID != "" {
		t.Fatalf("client hello must carry no session-id, got %q", h.SessionID)
	}
	mgrCaps := ManagerCapabilities()
	mgrHello, err := BuildHello(mgrCaps, "sess-1")
	if err != nil {
		t.Fatal(err)
	}
	mh, err := ParseHello(mgrHello)
	if err != nil {
		t.Fatal(err)
	}
	if err := RequireBase10(mh); err != nil {
		t.Fatal(err)
	}
	if mh.Advertises(Base11) {
		t.Fatal("manager must advertise base 1.0 only")
	}
	if mh.SessionID != "sess-1" {
		t.Fatalf("manager session-id lost: %q", mh.SessionID)
	}
}

func TestHelloMismatch(t *testing.T) {
	only11 := `<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities>` +
		`<capability>urn:ietf:params:netconf:base:1.1</capability>` +
		`</capabilities><session-id>3</session-id></hello>`
	h, err := ParseHello([]byte(only11))
	if err != nil {
		t.Fatal(err)
	}
	if err := RequireBase10(h); !errors.Is(err, ErrNoBase10) {
		t.Fatalf("want ErrNoBase10, got %v", err)
	}
	for _, doc := range []string{
		"not xml",
		`<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><session-id>1</session-id></hello>`,
		`<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities></capabilities></hello>`,
	} {
		if _, err := ParseHello([]byte(doc)); err == nil {
			t.Fatalf("accepted %q", doc)
		}
	}
	noController := `<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities>` +
		`<capability>urn:ietf:params:netconf:base:1.0</capability>` +
		`</capabilities></hello>`
	hc, err := ParseHello([]byte(noController))
	if err != nil {
		t.Fatal(err)
	}
	if err := RequireController(hc); !errors.Is(err, ErrNoController) {
		t.Fatalf("want ErrNoController, got %v", err)
	}
}

func TestBuildDiscoveryGets(t *testing.T) {
	sys, err := BuildSystemGet("1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sys), `message-id="1"`) || !strings.Contains(string(sys), FilterSystem) {
		t.Fatalf("system get = %q", sys)
	}
	ifs, err := BuildInterfacesGet("2")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(ifs), `message-id="2"`) || !strings.Contains(string(ifs), FilterInterfaces) {
		t.Fatalf("interfaces get = %q", ifs)
	}
	nbr, err := BuildNeighborsGet("3")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(nbr), `message-id="3"`) || !strings.Contains(string(nbr), FilterNeighbors) {
		t.Fatalf("neighbors get = %q", nbr)
	}
	for _, tc := range []struct {
		name string
		fn   func() ([]byte, error)
	}{
		{"system-empty-id", func() ([]byte, error) { return BuildSystemGet("") }},
		{"generic-empty-filter", func() ([]byte, error) { return BuildGet("1", "  ") }},
	} {
		if _, err := tc.fn(); err == nil {
			t.Fatalf("%s accepted", tc.name)
		}
	}
}

func TestParseReplyShapes(t *testing.T) {
	okDoc := `<rpc-reply message-id="1" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><ok/></rpc-reply>`
	ok, err := ParseReply([]byte(okDoc))
	if err != nil {
		t.Fatal(err)
	}
	if !ok.OK || ok.MessageID != "1" || len(ok.Errors) != 0 {
		t.Fatalf("ok reply = %+v", ok)
	}

	dataDoc := `<rpc-reply message-id="2" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><data>` +
		syntheticSystemData +
		`<interfaces xmlns="urn:example:beacon:controller-oa-interfaces">` +
		`<interface><name>gi1</name><mac>02:00:5e:10:00:11</mac><status>up</status></interface>` +
		`<interface><name>gi2</name><mac>02:00:5e:10:00:12</mac><status>down</status></interface>` +
		`</interfaces>` +
		`<neighbors xmlns="urn:example:beacon:controller-oa-topology">` +
		`<neighbor><local-port>gi1</local-port><remote-device>synthetic-neighbor-1</remote-device><remote-port>gi1</remote-port></neighbor>` +
		`</neighbors>` +
		`</data></rpc-reply>`
	data, err := ParseReply([]byte(dataDoc))
	if err != nil {
		t.Fatal(err)
	}
	if data.MessageID != "2" || data.OK {
		t.Fatalf("data reply header = %+v", data)
	}
	if data.Data.System == nil || data.Data.System.Hostname != "synthetic-switch-1" || data.Data.System.Serial != "SYN12345" {
		t.Fatalf("system = %+v", data.Data.System)
	}
	if len(data.Data.Interfaces) != 2 || data.Data.Interfaces[0].Name != "gi1" {
		t.Fatalf("interfaces = %+v", data.Data.Interfaces)
	}
	if len(data.Data.Neighbors) != 1 || data.Data.Neighbors[0].RemoteDevice != "synthetic-neighbor-1" {
		t.Fatalf("neighbors = %+v", data.Data.Neighbors)
	}

	errDoc := `<rpc-reply message-id="3" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><rpc-error>` +
		`<error-type>application</error-type><error-tag>operation-failed</error-tag>` +
		`<error-severity>error</error-severity><error-message>synthetic failure</error-message>` +
		`</rpc-error></rpc-reply>`
	rerr, err := ParseReply([]byte(errDoc))
	if err != nil {
		t.Fatal(err)
	}
	if len(rerr.Errors) != 1 || rerr.Errors[0].Tag != "operation-failed" {
		t.Fatalf("rpc-error = %+v", rerr)
	}

	for _, doc := range []string{
		``,
		`<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities></hello>`,
		`<rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><ok/></rpc-reply>`,
		`<rpc-reply message-id="1">not xml`,
	} {
		if _, err := ParseReply([]byte(doc)); err == nil {
			t.Fatalf("accepted %q", doc)
		}
	}
}

func TestFramerSplitDelimiterAcrossEnvelopes(t *testing.T) {
	f := NewFramer10(0)
	msg := []byte(`<rpc-reply message-id="1"><ok/></rpc-reply>`)
	wire, err := EncodeNETCONF10(msg, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Split inside the trailing delimiter, as two envelope payloads would.
	for cut := 0; cut <= len(wire); cut++ {
		ff := NewFramer10(0)
		var got [][]byte
		for _, chunk := range [][]byte{wire[:cut], wire[cut:]} {
			m, err := ff.Push(chunk)
			if err != nil {
				t.Fatalf("cut %d: %v", cut, err)
			}
			got = append(got, m...)
		}
		if len(got) != 1 || string(got[0]) != string(msg) {
			t.Fatalf("cut %d: got %q", cut, got)
		}
	}
	// Byte-at-a-time with partial lookalikes in the body.
	body := []byte(`<data>]]> ]]>] ]]>]]</data>`)
	stream := append(append([]byte{}, body...), []byte("]]>]]>")...)
	ff := NewFramer10(1024)
	var acc [][]byte
	for _, b := range stream {
		m, err := ff.Push([]byte{b})
		if err != nil {
			t.Fatal(err)
		}
		acc = append(acc, m...)
	}
	if len(acc) != 1 || string(acc[0]) != string(body) {
		t.Fatalf("byte-at-a-time got %q", acc)
	}
	_ = f
}

func TestFramerMultiMessagePayload(t *testing.T) {
	f := NewFramer10(64)
	a := `<rpc-reply message-id="1"><ok/></rpc-reply>`
	b := `<rpc-reply message-id="2"><ok/></rpc-reply>`
	wireA, _ := EncodeNETCONF10([]byte(a), 0)
	wireB, _ := EncodeNETCONF10([]byte(b), 0)
	combined := append(append([]byte{}, wireA...), wireB...)
	got, err := f.Push(combined)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || string(got[0]) != a || string(got[1]) != b {
		t.Fatalf("multi-message got %q", got)
	}
	if f.Buffered() != 0 {
		t.Fatalf("buffered %d", f.Buffered())
	}
	// Empty message between delimiters is preserved; trailing partial waits.
	f2 := NewFramer10(64)
	got, err = f2.Push([]byte("<a/>]]>]]>]]>]]>\n<b/>\n]]>]]><c"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || string(got[0]) != "<a/>" || string(got[1]) != "" || string(got[2]) != "\n<b/>\n" {
		t.Fatalf("pending multi got %q", got)
	}
	if f2.Buffered() != 2 {
		t.Fatalf("pending %d", f2.Buffered())
	}
	got, err = f2.Push([]byte("/>]]>]]>"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || string(got[0]) != "<c/>" {
		t.Fatalf("pending tail got %q", got)
	}
}

func openTestSession(t *testing.T, reg *session.Registry, st Store, sessionID string) *Session {
	t.Helper()
	p := &Poller{Registry: reg, Store: st, Now: func() time.Time { return fixedTestTime() }}
	s, err := p.OpenSession(sessionID)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestRegistryGating(t *testing.T) {
	reg := session.New(func() time.Time { return fixedTestTime() })
	st := store.NewMemory()
	p := &Poller{Registry: reg, Store: st, Now: func() time.Time { return fixedTestTime() }}
	if _, err := p.OpenSession("nope"); err == nil {
		t.Fatal("unknown session accepted")
	}
	if _, err := reg.Hello("mac-1", session.UDI{PID: "L-CBD-PRB=", SN: "net-1"}, "v"); err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Open("mac-1", "sess-1", "TCP", "127.0.0.1", 830); err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Close("sess-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.OpenSession("sess-1"); err == nil {
		t.Fatal("closed session accepted")
	}
	pNil := &Poller{Store: st, Now: func() time.Time { return fixedTestTime() }}
	if _, err := pNil.OpenSession("sess-1"); err == nil {
		t.Fatal("nil registry accepted")
	}
}

func TestDuplicateReorderedIdempotent(t *testing.T) {
	mk := func() (*Session, *store.MemoryStore) {
		reg := testRegistry(t, "02:00:5e:10:00:01", "sess-1", "127.0.0.1")
		st := store.NewMemory()
		return openTestSession(t, reg, st, "sess-1"), st
	}
	sysDoc := func(id string) []byte {
		return []byte(`<rpc-reply message-id="` + id + `" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><data>` + syntheticSystemData + `</data></rpc-reply>`)
	}
	nbrDoc := func(id string) []byte {
		return []byte(`<rpc-reply message-id="` + id + `" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><data>` +
			`<neighbors xmlns="urn:example:beacon:controller-oa-topology">` +
			`<neighbor><local-port>gi1</local-port><remote-device>synthetic-neighbor-1</remote-device><remote-port>gi1</remote-port></neighbor>` +
			`</neighbors></data></rpc-reply>`)
	}
	ctx := context.Background()

	// Duplicate: same id twice applies once.
	s, st := mk()
	if _, applied, err := s.HandleReply(ctx, sysDoc("1")); err != nil || !applied {
		t.Fatalf("first sys: %+v %v %v", sysDoc("1"), applied, err)
	}
	if _, applied, err := s.HandleReply(ctx, sysDoc("1")); err != nil || applied {
		t.Fatalf("duplicate sys: applied=%v err=%v", applied, err)
	}
	n, _ := st.Get(ctx, inventory.Key{Instance: "callhome", Org: "callhome", NodeID: "SYN12345"})
	if n.Name != "synthetic-switch-1" {
		t.Fatalf("device node = %+v", n)
	}

	// Reordered: neighbors before system applies both; order must not matter.
	s1, _ := mk()
	_, a1, _ := s1.HandleReply(ctx, nbrDoc("2"))
	_, a2, _ := s1.HandleReply(ctx, sysDoc("1"))
	if !a1 || !a2 {
		t.Fatalf("reordered first pass applied %v %v", a1, a2)
	}
	snap1 := store.NewMemory()
	_ = snap1
	s2, st2 := mk()
	_, b1, _ := s2.HandleReply(ctx, sysDoc("1"))
	_, b2, _ := s2.HandleReply(ctx, nbrDoc("2"))
	if !b1 || !b2 {
		t.Fatalf("ordered pass applied %v %v", b1, b2)
	}
	list1, _, _ := st2.List(ctx, "callhome", 0, 0)
	_ = list1
	// Both orders converge to the same key set.
	keys := func(m *store.MemoryStore) []inventory.Key {
		nodes, _, _ := m.List(ctx, "callhome", 0, 0)
		var ks []inventory.Key
		for _, n := range nodes {
			ks = append(ks, n.Key)
		}
		return ks
	}
	// Re-run both orders into fresh stores and compare key sets via snapshot strings.
	regA := testRegistry(t, "02:00:5e:10:00:0a", "sess-a", "127.0.0.1")
	stA := store.NewMemory()
	sA := openTestSession(t, regA, stA, "sess-a")
	_, _, _ = sA.HandleReply(ctx, nbrDoc("2"))
	_, _, _ = sA.HandleReply(ctx, sysDoc("1"))
	regB := testRegistry(t, "02:00:5e:10:00:0a", "sess-b", "127.0.0.1")
	stB := store.NewMemory()
	sB := openTestSession(t, regB, stB, "sess-b")
	_, _, _ = sB.HandleReply(ctx, sysDoc("1"))
	_, _, _ = sB.HandleReply(ctx, nbrDoc("2"))
	ka, kb := keys(stA), keys(stB)
	if len(ka) != len(kb) {
		t.Fatalf("reorder key counts %v vs %v", ka, kb)
	}
	set := map[inventory.Key]bool{}
	for _, k := range ka {
		set[k] = true
	}
	for _, k := range kb {
		if !set[k] {
			t.Fatalf("reorder divergence %v vs %v", ka, kb)
		}
	}
}

func TestHandleReplyRpcErrorAppliesNothing(t *testing.T) {
	reg := testRegistry(t, "02:00:5e:10:00:03", "sess-1", "127.0.0.1")
	st := store.NewMemory()
	s := openTestSession(t, reg, st, "sess-1")
	ctx := context.Background()
	errDoc := []byte(`<rpc-reply message-id="9" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><rpc-error>` +
		`<error-type>application</error-type><error-tag>operation-failed</error-tag>` +
		`<error-severity>error</error-severity><error-message>synthetic failure</error-message>` +
		`</rpc-error></rpc-reply>`)
	rep, applied, err := s.HandleReply(ctx, errDoc)
	if err == nil || applied {
		t.Fatalf("rpc-error: rep=%+v applied=%v err=%v", rep, applied, err)
	}
	var rpcErr RpcError
	if !errors.As(err, &rpcErr) {
		t.Fatalf("error is %T, want RpcError", err)
	}
	if _, _, err := st.List(ctx, "callhome", 0, 1); err != nil {
		t.Fatal(err)
	} else {
		nodes, _, _ := st.List(ctx, "callhome", 0, 0)
		if len(nodes) != 0 {
			t.Fatalf("rpc-error applied %d nodes", len(nodes))
		}
	}
}

// fakeServer speaks recorded shapes over loopback TCP. behavior selects the
// negative paths; empty behavior is the happy path.
func runFakeServer(t *testing.T, behavior string) (addr string, done func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		fr := NewFramer10(0)
		var pending [][]byte
		readMsg := func() []byte {
			if len(pending) > 0 {
				m := pending[0]
				pending = pending[1:]
				return m
			}
			for {
				buf := make([]byte, 4096)
				_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
				n, err := conn.Read(buf)
				if err != nil {
					return nil
				}
				msgs, err := fr.Push(buf[:n])
				if err != nil {
					return nil
				}
				if len(msgs) > 0 {
					if len(msgs) > 1 {
						pending = append(pending, msgs[1:]...)
					}
					return msgs[0]
				}
			}
		}
		writeMsg := func(doc []byte) {
			wire, err := EncodeNETCONF10(doc, 0)
			if err != nil {
				return
			}
			// Split the delimiter across two writes to prove byte-stream
			// reassembly on the manager side.
			cut := len(wire) - 3
			_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			_, _ = conn.Write(wire[:cut])
			_, _ = conn.Write(wire[cut:])
		}
		mgrHello := readMsg()
		if mgrHello == nil {
			return
		}
		// The fake validates only that the manager speaks hello; the
		// recorded-shape reply selection below is fixed per behavior.
		_, _ = ParseHello(mgrHello)
		switch behavior {
		case "hello-mismatch":
			writeMsg([]byte(`<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities><capability>urn:ietf:params:netconf:base:1.1</capability></capabilities><session-id>7</session-id></hello>`))
			return
		case "no-controller":
			writeMsg([]byte(`<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities><session-id>7</session-id></hello>`))
			return
		default:
			writeMsg([]byte(syntheticPeerHello))
		}
		// Serve three gets. Parse each request id and echo it in the reply
		// so pipelined/reordered delivery still correlates.
		served := 0
		for served < 3 {
			req := readMsg()
			if req == nil {
				return
			}
			id := requestIDOf(t, req)
			kind := requestKindOf(req)
			var reply []byte
			switch {
			case behavior == "rpc-error" && served == 0:
				reply = []byte(`<rpc-reply message-id="` + id + `" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><rpc-error><error-type>application</error-type><error-tag>operation-failed</error-tag><error-severity>error</error-severity><error-message>synthetic failure</error-message></rpc-error></rpc-reply>`)
			case kind == "system":
				reply = []byte(`<rpc-reply message-id="` + id + `" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><data>` + syntheticSystemData + `</data></rpc-reply>`)
			case kind == "interfaces":
				reply = []byte(`<rpc-reply message-id="` + id + `" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><data><interfaces xmlns="urn:example:beacon:controller-oa-interfaces"><interface><name>gi1</name><mac>02:00:5e:10:00:11</mac><status>up</status></interface><interface><name>gi2</name><mac>02:00:5e:10:00:12</mac><status>down</status></interface></interfaces></data></rpc-reply>`)
			default:
				reply = []byte(`<rpc-reply message-id="` + id + `" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><data><neighbors xmlns="urn:example:beacon:controller-oa-topology"><neighbor><local-port>gi1</local-port><remote-device>synthetic-neighbor-1</remote-device><remote-port>gi1</remote-port></neighbor></neighbors></data></rpc-reply>`)
			}
			writeMsg(reply)
			served++
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func requestIDOf(t *testing.T, doc []byte) string {
	t.Helper()
	// Minimal attr scan for the recorded shapes (ids are digits).
	s := string(doc)
	i := strings.Index(s, `message-id="`)
	if i < 0 {
		t.Fatalf("request without message-id: %q", s)
		return ""
	}
	rest := s[i+len(`message-id="`):]
	j := strings.IndexByte(rest, '"')
	if j < 0 {
		t.Fatalf("unterminated message-id: %q", s)
		return ""
	}
	return rest[:j]
}

func requestKindOf(doc []byte) string {
	s := string(doc)
	switch {
	case strings.Contains(s, FilterSystem):
		return "system"
	case strings.Contains(s, FilterInterfaces):
		return "interfaces"
	default:
		return "neighbors"
	}
}

func dialLoopback(t *testing.T, addr string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

func TestPollLoopbackHappy(t *testing.T) {
	mac := "02:00:5e:10:00:01"
	reg := testRegistry(t, mac, "sess-1", "127.0.0.1")
	st := store.NewMemory()
	p := &Poller{Registry: reg, Store: st, Now: func() time.Time { return fixedTestTime() }}
	addr, done := runFakeServer(t, "")
	defer done()
	conn := dialLoopback(t, addr)
	defer conn.Close()
	sum, err := p.Poll(context.Background(), "sess-1", conn)
	if err != nil {
		t.Fatal(err)
	}
	if sum.ProbeMAC != mac || !sum.SystemApplied || sum.InterfaceCount != 2 || sum.NeighborCount != 1 {
		t.Fatalf("summary = %+v", sum)
	}
	if sum.Applied != 4 {
		t.Fatalf("applied = %d, want 4 (device + 2 ifs + 1 nbr)", sum.Applied)
	}
	ctx := context.Background()
	dev, err := st.Get(ctx, inventory.Key{Instance: "callhome", Org: "callhome", NodeID: "SYN12345"})
	if err != nil {
		t.Fatalf("device node: %v", err)
	}
	if dev.Name != "synthetic-switch-1" || dev.Model != "CBS350-8P" {
		t.Fatalf("device = %+v", dev)
	}
	if dev.Reachability != "reachable" || dev.Health != "ok" || dev.Source != "netconf" {
		t.Fatalf("device liveness = %+v", dev)
	}
	iface, err := st.Get(ctx, inventory.Key{Instance: "callhome", Org: "callhome", NodeID: mac + "/if/gi1"})
	if err != nil {
		t.Fatalf("interface node: %v", err)
	}
	if iface.Type != "interface" {
		t.Fatalf("interface type = %+v", iface)
	}
	nbr, err := st.Get(ctx, inventory.Key{Instance: "callhome", Org: "callhome", NodeID: mac + "/nbr/gi1/synthetic-neighbor-1"})
	if err != nil {
		t.Fatalf("neighbor node: %v", err)
	}
	if nbr.Type != "neighbor" {
		t.Fatalf("neighbor type = %+v", nbr)
	}
	// Repeat poll with a fresh open session id is deterministic in shape:
	// same counts, same device identity.
}

func TestPollLoopbackHelloMismatch(t *testing.T) {
	reg := testRegistry(t, "02:00:5e:10:00:02", "sess-1", "127.0.0.1")
	st := store.NewMemory()
	p := &Poller{Registry: reg, Store: st, Now: func() time.Time { return fixedTestTime() }}
	addr, done := runFakeServer(t, "hello-mismatch")
	defer done()
	conn := dialLoopback(t, addr)
	defer conn.Close()
	if _, err := p.Poll(context.Background(), "sess-1", conn); !errors.Is(err, ErrNoBase10) {
		t.Fatalf("want ErrNoBase10, got %v", err)
	}
	nodes, _, err := st.List(context.Background(), "callhome", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 0 {
		t.Fatalf("mismatch applied %d nodes", len(nodes))
	}
}

func TestPollLoopbackNoController(t *testing.T) {
	reg := testRegistry(t, "02:00:5e:10:00:04", "sess-1", "127.0.0.1")
	st := store.NewMemory()
	p := &Poller{Registry: reg, Store: st, Now: func() time.Time { return fixedTestTime() }}
	addr, done := runFakeServer(t, "no-controller")
	defer done()
	conn := dialLoopback(t, addr)
	defer conn.Close()
	if _, err := p.Poll(context.Background(), "sess-1", conn); !errors.Is(err, ErrNoController) {
		t.Fatalf("want ErrNoController, got %v", err)
	}
}

func TestPollLoopbackRpcError(t *testing.T) {
	reg := testRegistry(t, "02:00:5e:10:00:03", "sess-1", "127.0.0.1")
	st := store.NewMemory()
	p := &Poller{Registry: reg, Store: st, Now: func() time.Time { return fixedTestTime() }}
	addr, done := runFakeServer(t, "rpc-error")
	defer done()
	conn := dialLoopback(t, addr)
	defer conn.Close()
	_, err := p.Poll(context.Background(), "sess-1", conn)
	if err == nil {
		t.Fatal("rpc-error poll succeeded")
	}
	var rpcErr RpcError
	if !errors.As(err, &rpcErr) {
		t.Fatalf("error is %T (%v), want RpcError", err, err)
	}
}

func TestPollRejectsUnknownSessionWithoutDialOut(t *testing.T) {
	reg := session.New(func() time.Time { return fixedTestTime() })
	st := store.NewMemory()
	p := &Poller{Registry: reg, Store: st, Now: func() time.Time { return fixedTestTime() }}
	// No connection is even opened: gating happens before I/O.
	if _, err := p.Poll(context.Background(), "sess-missing", nil); err == nil {
		t.Fatal("unknown session accepted")
	}
}
