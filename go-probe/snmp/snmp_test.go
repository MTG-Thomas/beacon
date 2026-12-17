package snmp

import (
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"
)

// response builds one synthetic GET response for requestID.
func response(requestID uint32, community string, errorStatus byte, missing bool) []byte {
	descr, _ := EncodeOID(OIDDescr)
	objID, _ := EncodeOID(OIDObjectID)
	uptime, _ := EncodeOID(OIDUptime)
	name, _ := EncodeOID(OIDName)
	simOID, _ := EncodeOID("1.3.6.1.4.1.9.1.9999")
	values := []struct {
		oid string
		enc []byte
		tag byte
		val []byte
	}{
		{OIDDescr, descr, tagOctetString, []byte("Simulated switch")},
		{OIDObjectID, objID, tagOID, simOID},
		{OIDUptime, uptime, tagTimeTicks, []byte{0x00, 0xbc, 0x61, 0x4e}},
		{OIDName, name, tagOctetString, []byte("lab-switch")},
	}
	var bindings []byte
	for i, v := range values {
		if missing && i == len(values)-1 {
			continue
		}
		bindings = append(bindings, tlv(tagSequence, append(tlv(tagOID, v.enc), tlv(v.tag, v.val)...))...)
	}
	var idBytes [4]byte
	idBytes[0] = byte(requestID >> 24)
	idBytes[1] = byte(requestID >> 16)
	idBytes[2] = byte(requestID >> 8)
	idBytes[3] = byte(requestID)
	pdu := append(tlv(tagInteger, idBytes[:]), tlv(tagInteger, []byte{errorStatus})...)
	pdu = append(pdu, tlv(tagInteger, []byte{0})...)
	pdu = append(pdu, tlv(tagSequence, bindings)...)
	msg := append(tlv(tagInteger, []byte{1}), tlv(tagOctetString, []byte(community))...)
	msg = append(msg, tlv(tagGetResponse, pdu)...)
	return tlv(tagSequence, msg)
}

func TestActualUDPExchangeAndNoCredentialInObservation(t *testing.T) {
	agent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer agent.Close()
	addrs := agent.LocalAddr().String()
	host, portStr, _ := net.SplitHostPort(addrs)
	port := 0
	for _, c := range portStr {
		port = port*10 + int(c-'0')
	}
	requests := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 65535)
		_ = agent.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, addr, err := agent.ReadFrom(buf)
		if err != nil {
			return
		}
		pkt := append([]byte(nil), buf[:n]...)
		requests <- pkt
		// Decode request ID from the GET PDU to echo it back.
		top, _, err := readTLV(pkt, 0)
		if err != nil {
			return
		}
		env, _ := items(top.Value)
		pduItems, _ := items(env[2].Value)
		id, _ := parseInteger(pduItems[0])
		_, _ = agent.WriteTo(response(uint32(id), "lab-secret", 0, false), addr)
	}()
	obs, err := Collect(host, port, "asset-from-controller", "lab-secret", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if obs.Fields.UptimeTicks != 12345678 {
		t.Fatalf("uptime = %d", obs.Fields.UptimeTicks)
	}
	if obs.TargetID != "asset-from-controller" {
		t.Fatalf("target-id = %q", obs.TargetID)
	}
	raw, _ := json.Marshal(obs)
	if strings.Contains(string(raw), "lab-secret") {
		t.Fatal("community leaked into observation")
	}
	var req []byte
	select {
	case req = <-requests:
	default:
		t.Fatal("no request captured")
	}
	top, _, err := readTLV(req, 0)
	if err != nil {
		t.Fatal(err)
	}
	env, _ := items(top.Value)
	if env[2].Tag != tagGetRequest {
		t.Fatal("request is not a GET (SET forbidden)")
	}
}

func TestStaleRequestIDRejected(t *testing.T) {
	if _, err := ParseResponse(response(41, "lab-secret", 0, false), "lab-secret", 42); err == nil || !strings.Contains(err.Error(), "request ID") {
		t.Fatalf("err = %v", err)
	}
}

func TestWrongCommunityRejected(t *testing.T) {
	if _, err := ParseResponse(response(42, "other", 0, false), "lab-secret", 42); err == nil {
		t.Fatal("wrong community accepted")
	}
}

func TestAgentErrorNotEmptySuccess(t *testing.T) {
	if _, err := ParseResponse(response(42, "lab-secret", 2, false), "lab-secret", 42); err == nil || !strings.Contains(err.Error(), "agent returned an error") {
		t.Fatalf("err = %v", err)
	}
}

func TestMissingFieldNotEmptySuccess(t *testing.T) {
	if _, err := ParseResponse(response(42, "lab-secret", 0, true), "lab-secret", 42); err == nil || !strings.Contains(err.Error(), "Incomplete") {
		t.Fatalf("err = %v", err)
	}
}

func TestTruncatedAndTrailingPacketsRejected(t *testing.T) {
	pkt := response(42, "lab-secret", 0, false)
	invalid := [][]byte{append([]byte(nil), pkt[:len(pkt)-1]...), append(append([]byte(nil), pkt...), 0), {0x30, 0x80}, {0x30, 0x84, 0xff}}
	for _, b := range invalid {
		if _, err := ParseResponse(b, "lab-secret", 42); err == nil {
			t.Fatalf("invalid packet accepted: %x", b[:4])
		} else if strings.Contains(err.Error(), "lab-secret") {
			t.Fatal("community leaked into error")
		}
	}
}

func TestSilentAgentTimesOut(t *testing.T) {
	agent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer agent.Close()
	addr := agent.LocalAddr().String()
	host, portStr, _ := net.SplitHostPort(addr)
	port := 0
	for _, c := range portStr {
		port = port*10 + int(c-'0')
	}
	start := time.Now()
	_, err = Collect(host, port, "silent-agent", "lab-secret", 50*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("err = %v", err)
	}
	if time.Since(start) > 10*time.Second {
		t.Fatal("timeout not bounded")
	}
	if strings.Contains(err.Error(), "lab-secret") {
		t.Fatal("community leaked into timeout error")
	}
}

func TestValidationRejectsBadInputsWithoutSecrets(t *testing.T) {
	for _, tc := range []struct {
		host, targetID, community string
		port                      int
	}{
		{"", "id", "c", 161},
		{"h", "", "c", 161},
		{"h", "id", "", 161},
		{"h", "id", "c", 0},
		{"h", "id", "c", 99999},
	} {
		if _, err := Collect(tc.host, tc.port, tc.targetID, tc.community, time.Second); err == nil {
			t.Fatalf("accepted %+v", tc)
		} else if strings.Contains(err.Error(), "lab-secret") {
			t.Fatal("secret in error")
		}
	}
	if _, err := Collect("h", 161, "id", "c", 0); err == nil {
		t.Fatal("bad timeout accepted")
	}
	if _, err := Collect("h", 161, "id", "c", 31*time.Second); err == nil {
		t.Fatal("oversize timeout accepted")
	}
}

func TestBuildRequestRejectsBadInputs(t *testing.T) {
	if _, err := BuildRequest("", 1); err == nil {
		t.Fatal("empty community accepted")
	}
	if _, err := BuildRequest("c", 0); err == nil {
		t.Fatal("zero request ID accepted")
	}
	pkt, err := BuildRequest("c", 1)
	if err != nil || len(pkt) == 0 {
		t.Fatal(err)
	}
}
