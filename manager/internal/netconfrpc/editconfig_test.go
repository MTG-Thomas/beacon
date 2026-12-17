package netconfrpc

import (
	"errors"
	"strings"
	"testing"
)

const testDescTarget = "/ietf-interfaces:interfaces/interface[name='eth0']/description"

func TestBuildEditConfigGoldenInterfacesDescription(t *testing.T) {
	got, err := BuildEditConfig("1", EditMerge, testDescTarget, "beacon-p4-proof-1")
	if err != nil {
		t.Fatal(err)
	}
	want := `<rpc message-id="1" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">` +
		`<edit-config><target><running/></target><config>` +
		`<interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces" xmlns:nc="urn:ietf:params:xml:ns:netconf:base:1.0" nc:operation="merge">` +
		`<interface><name>eth0</name><description>beacon-p4-proof-1</description></interface>` +
		`</interfaces></config></edit-config></rpc>`
	if string(got) != want {
		t.Fatalf("edit-config:\n got %s\nwant %s", got, want)
	}
}

func TestBuildEditConfigGoldenSystemHostname(t *testing.T) {
	// Pure builder golden for ietf-system: the module is not shipped in
	// the netopeer2 image used for the device proof (see docs), but the
	// framework grammar covers it for devices that carry it.
	got, err := BuildEditConfig("7", EditMerge, "/ietf-system:system/hostname", "beacon-p4-proof-host")
	if err != nil {
		t.Fatal(err)
	}
	want := `<rpc message-id="7" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">` +
		`<edit-config><target><running/></target><config>` +
		`<system xmlns="urn:ietf:params:xml:ns:yang:ietf-system" xmlns:nc="urn:ietf:params:xml:ns:netconf:base:1.0" nc:operation="merge">` +
		`<hostname>beacon-p4-proof-host</hostname>` +
		`</system></config></edit-config></rpc>`
	if string(got) != want {
		t.Fatalf("hostname edit-config:\n got %s\nwant %s", got, want)
	}
}

func TestBuildEditConfigDeleteLeaf(t *testing.T) {
	got, err := BuildEditConfig("2", EditDelete, testDescTarget, "")
	if err != nil {
		t.Fatal(err)
	}
	want := `<rpc message-id="2" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">` +
		`<edit-config><target><running/></target><config>` +
		`<interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces" xmlns:nc="urn:ietf:params:xml:ns:netconf:base:1.0" nc:operation="delete">` +
		`<interface><name>eth0</name><description/></interface>` +
		`</interfaces></config></edit-config></rpc>`
	if string(got) != want {
		t.Fatalf("delete edit-config:\n got %s\nwant %s", got, want)
	}
	if _, err := BuildEditConfig("2", EditDelete, testDescTarget, "nonempty"); err == nil {
		t.Fatal("delete with a value accepted")
	}
}

func TestBuildTargetGetGolden(t *testing.T) {
	got, err := BuildTargetGet("3", testDescTarget)
	if err != nil {
		t.Fatal(err)
	}
	want := `<rpc message-id="3" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">` +
		`<get><filter type="subtree">` +
		`<interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces">` +
		`<interface><name>eth0</name><description/></interface>` +
		`</interfaces></filter></get></rpc>`
	if string(got) != want {
		t.Fatalf("target get:\n got %s\nwant %s", got, want)
	}
}

func TestBuildEditConfigEscapesValue(t *testing.T) {
	got, err := BuildEditConfig("1", EditMerge, testDescTarget, `a<b>&"c"`)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), `a&lt;b&gt;&amp;&#34;c&#34;`) {
		t.Fatalf("value not escaped: %s", got)
	}
}

func TestBuildEditConfigRejects(t *testing.T) {
	cases := []struct {
		name, id, op, target, value string
	}{
		{"empty-id", "", EditMerge, testDescTarget, "x"},
		{"bad-op", "1", "frobnicate", testDescTarget, "x"},
		{"empty-op", "1", "", testDescTarget, "x"},
		{"relative-target", "1", EditMerge, "ietf-interfaces:interfaces/interface/description", "x"},
		{"no-prefix", "1", EditMerge, "/interfaces/interface/description", "x"},
		{"unknown-module", "1", EditMerge, "/ietf-frobnicate:things/widget", "x"},
		{"prefix-not-first", "1", EditMerge, "/ietf-interfaces:interfaces/ietf-ip:ipv4/description", "x"},
		{"trailing-slash", "1", EditMerge, testDescTarget + "/", "x"},
		{"empty-segment", "1", EditMerge, "/ietf-interfaces:interfaces//description", "x"},
		{"bad-elem-name", "1", EditMerge, "/ietf-interfaces:interfaces/interface/9description", "x"},
		{"unclosed-quote", "1", EditMerge, "/ietf-interfaces:interfaces/interface[name='eth0]/description", "x"},
		{"unclosed-bracket", "1", EditMerge, "/ietf-interfaces:interfaces/interface[name='eth0'/description", "x"},
		{"predicate-no-quotes", "1", EditMerge, "/ietf-interfaces:interfaces/interface[name=eth0]/description", "x"},
		{"predicate-no-eq", "1", EditMerge, "/ietf-interfaces:interfaces/interface[name]/description", "x"},
		{"delimiter-in-value", "1", EditMerge, testDescTarget, "x]]>]]>y"},
		{"control-in-value", "1", EditMerge, testDescTarget, "x\x01y"},
		{"empty-target", "1", EditMerge, "", "x"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := BuildEditConfig(tc.id, tc.op, tc.target, tc.value); err == nil {
				t.Fatalf("accepted id=%q op=%q target=%q value=%q", tc.id, tc.op, tc.target, tc.value)
			}
		})
	}
	if _, err := BuildEditConfig("1", EditMerge, testDescTarget, "x]]>]]>y"); !errors.Is(err, ErrDelimiterInBody) {
		t.Fatalf("delimiter error = %v, want ErrDelimiterInBody", err)
	}
}

func TestParseEditTargetValid(t *testing.T) {
	p, err := ParseEditTarget(testDescTarget)
	if err != nil {
		t.Fatal(err)
	}
	if p.Module != "ietf-interfaces" || p.Namespace != NamespaceIetfInterfaces {
		t.Fatalf("module/ns = %q %q", p.Module, p.Namespace)
	}
	if len(p.Segments) != 3 || p.Leaf() != "description" {
		t.Fatalf("segments = %+v", p.Segments)
	}
	if !p.Segments[1].HasKey || p.Segments[1].KeyName != "name" || p.Segments[1].KeyValue != "eth0" {
		t.Fatalf("key segment = %+v", p.Segments[1])
	}
	// Double-quoted predicate values parse the same way.
	p2, err := ParseEditTarget(`/ietf-interfaces:interfaces/interface[name="eth0"]/description`)
	if err != nil {
		t.Fatal(err)
	}
	if p2.Segments[1].KeyValue != "eth0" {
		t.Fatalf("double-quoted key = %+v", p2.Segments[1])
	}
}

func TestExtractTargetValue(t *testing.T) {
	reply := func(inner string) []byte {
		return []byte(`<rpc-reply message-id="1" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><data>` + inner + `</data></rpc-reply>`)
	}
	iface := func(desc string) string {
		return `<interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces"><interface><name>eth0</name>` + desc + `</interface></interfaces>`
	}
	cases := []struct {
		name    string
		doc     []byte
		want    string
		present bool
	}{
		{"present", reply(iface(`<description>lab-initial</description>`)), "lab-initial", true},
		{"empty-leaf-present", reply(iface(`<description/>`)), "", true},
		{"leaf-absent", reply(iface("")), "", false},
		{"entry-absent", reply(`<interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces"></interfaces>`), "", false},
		{"other-key", reply(`<interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces"><interface><name>eth1</name><description>nope</description></interface></interfaces>`), "", false},
		{"no-data", []byte(`<rpc-reply message-id="1" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><ok/></rpc-reply>`), "", false},
		{"bare-fragment", []byte(iface(`<description>bare</description>`)), "bare", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, present, err := ExtractTargetValue(tc.doc, testDescTarget)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want || present != tc.present {
				t.Fatalf("got (%q,%v), want (%q,%v)", got, present, tc.want, tc.present)
			}
		})
	}
	if _, _, err := ExtractTargetValue([]byte("not xml"), testDescTarget); err == nil {
		t.Fatal("invalid XML accepted")
	}
	if _, _, err := ExtractTargetValue(nil, testDescTarget); err == nil {
		t.Fatal("empty document accepted")
	}
}

func TestParseReplyRPCErrorAndDescription(t *testing.T) {
	errDoc := `<rpc-reply message-id="5" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><rpc-error>` +
		`<error-type>protocol</error-type><error-tag>malformed-message</error-tag>` +
		`<error-severity>error</error-severity><error-message>bad edit</error-message>` +
		`</rpc-error></rpc-reply>`
	rep, err := ParseReply([]byte(errDoc))
	if err != nil {
		t.Fatal(err)
	}
	if rep.OK || rep.Err() == nil {
		t.Fatalf("rpc-error reply = %+v err=%v", rep, rep.Err())
	}
	var rpcErr RpcError
	if !errors.As(rep.Err(), &rpcErr) || rpcErr.Tag != "malformed-message" {
		t.Fatalf("Err() = %v", rep.Err())
	}

	dataDoc := `<rpc-reply message-id="6" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><data>` +
		`<interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces">` +
		`<interface><name>eth0</name><description>uplink to core</description></interface>` +
		`</interfaces></data></rpc-reply>`
	data, err := ParseReply([]byte(dataDoc))
	if err != nil {
		t.Fatal(err)
	}
	if data.Err() != nil {
		t.Fatalf("data reply Err() = %v", data.Err())
	}
	if len(data.Data.Interfaces) != 1 || data.Data.Interfaces[0].Description != "uplink to core" {
		t.Fatalf("interfaces = %+v", data.Data.Interfaces)
	}
}
