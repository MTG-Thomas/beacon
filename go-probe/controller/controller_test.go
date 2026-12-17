package controller

import (
	"strings"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/go-probe/snmp"
)

func fixedObs() snmp.Observation {
	return snmp.Observation{
		SchemaVersion: 1,
		TargetID:      "lab-switch-01",
		Target:        "beacon-proving-switch",
		ObservedAt:    time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC),
		Protocol:      "snmpv2c",
		Fields: snmp.Fields{
			Description: "Beacon Proving-Ground (simulated Cisco Business CBS350-class switch)",
			ObjectID:    "1.3.6.1.4.1.9.1.9999",
			UptimeTicks: 12345678,
			Name:        "beacon-proving-switch",
		},
	}
}

const wantGolden = `<rpc-reply message-id="7" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">` +
	`<data><system xmlns="urn:example:beacon:controller-oa-system">` +
	`<target-id>lab-switch-01</target-id>` +
	`<target>beacon-proving-switch</target>` +
	`<description>Beacon Proving-Ground (simulated Cisco Business CBS350-class switch)</description>` +
	`<object-id>1.3.6.1.4.1.9.1.9999</object-id>` +
	`<uptime-ticks>12345678</uptime-ticks>` +
	`<name>beacon-proving-switch</name>` +
	`<observed-at>2026-11-15T12:00:00Z</observed-at>` +
	`</system></data></rpc-reply>`

func TestProbeHelloAdvertisesBaseAndControllerModels(t *testing.T) {
	h, err := ParseHello([]byte(ProbeHelloDoc))
	if err != nil {
		t.Fatal(err)
	}
	if err := RequireBase10(h); err != nil {
		t.Fatal(err)
	}
	if !h.Advertises(Base11) || !h.Advertises(Base10) {
		t.Fatal("probe hello must offer base 1.0 and 1.1")
	}
	if h.SessionID != "" {
		t.Fatalf("client hello carries no session-id, got %q", h.SessionID)
	}
	for _, uri := range []string{ControllerSystem, ControllerDeviceAction, ControllerTopology} {
		if !h.Advertises(uri) {
			t.Fatalf("controller capability missing: %s", uri)
		}
	}
}

func TestDataReplyGoldenOutput(t *testing.T) {
	got, err := BuildDataReply("7", fixedObs())
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != wantGolden {
		t.Fatalf("golden differs:\n got: %s\nwant: %s", got, wantGolden)
	}
}

func TestDiscoveryGetAndGetConfigBothServe(t *testing.T) {
	s := &Server{}
	s.SetObservation(fixedObs())
	managerHello := `<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities><session-id>7</session-id></hello>`
	if reply, err := s.HandleMessage([]byte(managerHello)); err != nil || reply != nil {
		t.Fatalf("manager hello: %v %q", err, reply)
	}
	for _, rpc := range []string{
		`<rpc message-id="7" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><get><filter type="subtree"><system xmlns="urn:example:beacon:controller-oa-system"/></filter></get></rpc>`,
		`<rpc message-id="8" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><get-config><source><running/></source></get-config></rpc>`,
	} {
		reply, err := s.HandleMessage([]byte(rpc))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(reply), "lab-switch-01") || !strings.Contains(string(reply), "12345678") {
			t.Fatalf("reply missing polled data: %s", reply)
		}
	}
}

func TestUnsupportedRPCFailsClosed(t *testing.T) {
	s := &Server{}
	s.SetObservation(fixedObs())
	_, _ = s.HandleMessage([]byte(`<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities><session-id>1</session-id></hello>`))
	reply, err := s.HandleMessage([]byte(`<rpc message-id="9" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><edit-config><target><running/></target></edit-config></rpc>`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(reply), "operation-not-supported") {
		t.Fatalf("expected rpc-error, got %s", reply)
	}
}

func TestRPCBeforeHelloAndNoObservationRejected(t *testing.T) {
	s := &Server{}
	s.SetObservation(fixedObs())
	if _, err := s.HandleMessage([]byte(`<rpc message-id="1" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><get/></rpc>`)); err == nil {
		t.Fatal("rpc before hello accepted")
	}
	s2 := &Server{}
	_, _ = s2.HandleMessage([]byte(`<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities><session-id>1</session-id></hello>`))
	if _, err := s2.HandleMessage([]byte(`<rpc message-id="1" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><get/></rpc>`)); err == nil {
		t.Fatal("rpc without observation accepted")
	}
}

func TestHelloRequiresBase10(t *testing.T) {
	only11 := `<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities><capability>urn:ietf:params:netconf:base:1.1</capability></capabilities><session-id>3</session-id></hello>`
	h, err := ParseHello([]byte(only11))
	if err != nil {
		t.Fatal(err)
	}
	if err := RequireBase10(h); err == nil {
		t.Fatal("base 1.1-only hello accepted")
	}
	for _, doc := range []string{"hello", `<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><session-id>1</session-id></hello>`} {
		if _, err := ParseHello([]byte(doc)); err == nil {
			t.Fatalf("accepted %q", doc)
		}
	}
}

func TestIncompleteObservationRejected(t *testing.T) {
	bad := fixedObs()
	bad.TargetID = ""
	if _, err := BuildDataReply("1", bad); err == nil {
		t.Fatal("incomplete observation served")
	}
	bad = fixedObs()
	bad.Fields.Name = ""
	if _, err := BuildDataReply("1", bad); err == nil {
		t.Fatal("empty field served")
	}
}
