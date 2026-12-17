package main

import (
	"strings"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/go-probe/snmp"
)

func testGoldenPacket() []byte {
	return buildSNMPResponse(42, "lab-secret")
}

func testObservation(t *testing.T) snmp.Observation {
	t.Helper()
	fields, err := snmp.ParseResponse(testGoldenPacket(), "lab-secret", 42)
	if err != nil {
		t.Fatal(err)
	}
	return snmp.Observation{
		SchemaVersion: 1,
		TargetID:      "lab-switch-01",
		Target:        "beacon-proving-switch",
		ObservedAt:    time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC),
		Protocol:      "snmpv2c",
		Fields:        fields,
	}
}

func TestServeHandlesSplitGet(t *testing.T) {
	s := NewControllerServe()
	s.SetObservation(testObservation(t))
	managerHello := `<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities><session-id>7</session-id></hello>`
	getRPC := `<rpc message-id="7" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><get/></rpc>`
	helloWire, _ := EncodeNETCONF10([]byte(managerHello), 0)
	getWire, _ := EncodeNETCONF10([]byte(getRPC), 0)
	if out, err := s.Handle(1, helloWire); err != nil || len(out) != 0 {
		t.Fatalf("hello: %v %d", err, len(out))
	}
	// Split the get across two payloads mid-delimiter.
	cut := len(getWire) - 3
	first, err := s.Handle(1, getWire[:cut])
	if err != nil || len(first) != 0 {
		t.Fatalf("partial get: %v %d", err, len(first))
	}
	second, err := s.Handle(1, getWire[cut:])
	if err != nil || len(second) != 1 {
		t.Fatalf("get completion: %v %d", err, len(second))
	}
	fr := NewFramer10(0)
	msgs, err := fr.Push(second[0])
	if err != nil || len(msgs) != 1 {
		t.Fatalf("reply framing: %v %d", err, len(msgs))
	}
	body := string(msgs[0])
	for _, want := range []string{"lab-switch-01", "beacon-proving-switch", `message-id="7"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("reply missing %q: %s", want, body)
		}
	}
}

func TestServeRejectsRPCBeforeHello(t *testing.T) {
	s := NewControllerServe()
	s.SetObservation(testObservation(t))
	getWire, _ := EncodeNETCONF10([]byte(`<rpc message-id="1" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><get/></rpc>`), 0)
	if _, err := s.Handle(3, getWire); err == nil {
		t.Fatal("rpc before hello accepted")
	}
}

func TestProbeHelloWireFramed(t *testing.T) {
	wire, err := ProbeHelloWire()
	if err != nil {
		t.Fatal(err)
	}
	fr := NewFramer10(0)
	msgs, err := fr.Push(wire)
	if err != nil || len(msgs) != 1 || !strings.Contains(string(msgs[0]), "controller-oa-system") {
		t.Fatalf("hello wire: %v %q", err, msgs)
	}
}
