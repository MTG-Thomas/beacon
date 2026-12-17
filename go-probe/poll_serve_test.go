package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/MTG-Thomas/beacon/go-probe/controller"
	"github.com/MTG-Thomas/beacon/go-probe/snmp"
)

// fakeSNMPResponder runs one synthetic UDP agent on loopback answering the
// four system OIDs. It validates the community without ever echoing it in
// errors, echoes the request ID, and rejects anything but a GET.
func fakeSNMPResponder(t *testing.T, community string) (addr string, stop func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 65535)
		for {
			_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
			n, raddr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pkt := append([]byte(nil), buf[:n]...)
			reqID, reqCommunity, isGet, err := parseSNMPRequest(pkt)
			if err != nil || !isGet || reqCommunity != community {
				// Wrong community, malformed, or non-GET: stay silent so
				// the poller times out instead of learning anything.
				continue
			}
			resp := buildSNMPResponse(reqID, community)
			_, _ = pc.WriteTo(resp, raddr)
		}
	}()
	return pc.LocalAddr().String(), func() {
		_ = pc.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	}
}

// parseSNMPRequest extracts request ID, community, and GET-ness from one
// packet using minimal BER parsing (test-local duplicate, no secrets in
// errors).
func parseSNMPRequest(pkt []byte) (uint32, string, bool, error) {
	top, off, err := testReadTLV(pkt, 0)
	if err != nil || top.Tag != 0x30 || off != len(pkt) {
		return 0, "", false, errors.New("bad envelope")
	}
	env, err := testItems(top.Value)
	if err != nil || len(env) != 3 {
		return 0, "", false, errors.New("bad envelope")
	}
	if env[1].Tag != 0x04 {
		return 0, "", false, errors.New("bad envelope")
	}
	community := string(env[1].Value)
	isGet := env[2].Tag == 0xA0
	pdu, err := testItems(env[2].Value)
	if err != nil || len(pdu) != 4 || pdu[0].Tag != 0x02 || len(pdu[0].Value) != 4 {
		return 0, "", false, errors.New("bad pdu")
	}
	id := binary.BigEndian.Uint32(pdu[0].Value)
	return id, community, isGet, nil
}

func testReadTLV(data []byte, off int) (struct {
	Tag   byte
	Value []byte
}, int, error) {
	var out struct {
		Tag   byte
		Value []byte
	}
	if off+2 > len(data) {
		return out, 0, errors.New("truncated")
	}
	out.Tag = data[off]
	ln := int(data[off+1])
	off += 2
	if ln&0x80 != 0 {
		count := ln & 0x7f
		if count < 1 || count > 4 || off+count > len(data) {
			return out, 0, errors.New("bad length")
		}
		ln = 0
		for _, c := range data[off : off+count] {
			ln = (ln << 8) | int(c)
		}
		off += count
	}
	if off+ln > len(data) {
		return out, 0, errors.New("truncated")
	}
	out.Value = data[off : off+ln]
	return out, off + ln, nil
}

func testItems(data []byte) ([]struct {
	Tag   byte
	Value []byte
}, error) {
	var out []struct {
		Tag   byte
		Value []byte
	}
	off := 0
	for off < len(data) {
		it, next, err := testReadTLV(data, off)
		if err != nil {
			return nil, err
		}
		out = append(out, it)
		off = next
	}
	return out, nil
}

func mustEncodeOID(oid string) []byte {
	// Minimal OID encoder for the fixed test OIDs (all small arcs).
	parts := strings.Split(oid, ".")
	var nums []uint64
	for _, p := range parts {
		var v uint64
		for _, c := range p {
			v = v*10 + uint64(c-'0')
		}
		nums = append(nums, v)
	}
	out := []byte{byte(40*nums[0] + nums[1])}
	for _, a := range nums[2:] {
		if a < 128 {
			out = append(out, byte(a))
		} else {
			// All test arcs fit in two bytes at most.
			out = append(out, byte(a>>7)|0x80, byte(a&0x7f))
		}
	}
	return out
}

func testTLV(tag byte, v []byte) []byte {
	out := []byte{tag}
	if len(v) < 128 {
		out = append(out, byte(len(v)))
	} else {
		out = append(out, 0x81, byte(len(v)))
	}
	return append(out, v...)
}

func buildSNMPResponse(requestID uint32, community string) []byte {
	// Build with fixed synthetic values.
	oidDescr := append(testTLV(0x06, mustEncodeOID("1.3.6.1.2.1.1.1.0")), testTLV(0x04, []byte("Beacon Proving-Ground (simulated Cisco Business CBS350-class switch)"))...)
	oidObj := append(testTLV(0x06, mustEncodeOID("1.3.6.1.2.1.1.2.0")), testTLV(0x06, mustEncodeOID("1.3.6.1.4.1.9.1.9999"))...)
	oidUp := append(testTLV(0x06, mustEncodeOID("1.3.6.1.2.1.1.3.0")), testTLV(0x43, []byte{0x00, 0xbc, 0x61, 0x4e})...)
	oidName := append(testTLV(0x06, mustEncodeOID("1.3.6.1.2.1.1.5.0")), testTLV(0x04, []byte("beacon-proving-switch"))...)
	b := append([]byte{}, testTLV(0x30, oidDescr)...)
	b = append(b, testTLV(0x30, oidObj)...)
	b = append(b, testTLV(0x30, oidUp)...)
	b = append(b, testTLV(0x30, oidName)...)
	var idBytes [4]byte
	binary.BigEndian.PutUint32(idBytes[:], requestID)
	pdu := append(testTLV(0x02, idBytes[:]), testTLV(0x02, []byte{0})...)
	pdu = append(pdu, testTLV(0x02, []byte{0})...)
	pdu = append(pdu, testTLV(0x30, b)...)
	msg := append(testTLV(0x02, []byte{1}), testTLV(0x04, []byte(community))...)
	msg = append(msg, testTLV(0xA2, pdu)...)
	return testTLV(0x30, msg)
}

// TestPollThenServeEndToEnd polls the synthetic SNMP agent on loopback, then
// serves the observation over the existing control client against a loopback
// harness that speaks the discovery get-RPC.
func TestPollThenServeEndToEnd(t *testing.T) {
	const community = "synthetic-lab-community"
	snmpAddr, stopAgent := fakeSNMPResponder(t, community)
	defer stopAgent()
	host, portStr, err := net.SplitHostPort(snmpAddr)
	if err != nil {
		t.Fatal(err)
	}
	port := 0
	for _, c := range portStr {
		port = port*10 + int(c-'0')
	}
	obs, err := snmp.Collect(host, port, "lab-switch-01", community, 2*time.Second)
	if err != nil {
		t.Fatalf("poll: %v", err)
	}
	if obs.Fields.Name != "beacon-proving-switch" || obs.Fields.UptimeTicks != 12345678 {
		t.Fatalf("poll fields: %+v", obs.Fields)
	}
	rawObs, _ := json.Marshal(obs)
	if strings.Contains(string(rawObs), community) {
		t.Fatal("community leaked into observation")
	}

	caPEM, cert := testPKI(t)
	const bearer = "synthetic-bearer-poll-serve"
	manager := startFakeCallhome(t, cert, bearer, "", func(conn net.Conn, br *bufio.Reader, bw *bufio.Writer) {
		var discard rawLog
		hello := ctrlServerRead(t, br, &discard)
		ctrlServerReply(t, bw, hello.ID, map[string]string{"version": "synthetic-manager-9"})
		notify := ctrlServerRead(t, br, &discard)
		ctrlServerReply(t, bw, notify.ID, map[string]string{})

		// Expect the probe NETCONF hello on channel 1 first.
		opcode, fin, payload := srvReadFrame(t, br)
		if opcode != 0x2 || !fin {
			t.Errorf("expected binary frame for probe hello")
		}
		stream := &EnvelopeStream{}
		envs, err := stream.Feed(payload)
		if err != nil || len(envs) != 1 || envs[0].Kind != KindNETCONF || envs[0].Channel != 1 {
			t.Errorf("probe hello envelope: %v %+v", err, envs)
		} else {
			fr := NewFramer10(0)
			msgs, err := fr.Push(envs[0].Payload)
			// The probe hello is one framed message; the payload may carry
			// the whole hello plus delimiter in one envelope.
			if err != nil {
				t.Errorf("probe hello framer: %v", err)
			} else {
				combined := append([]byte(nil), envs[0].Payload...)
				_ = combined
				_ = msgs
				// Reassemble: payload already includes delimiter; strip via framer.
				// If Push returned no complete message, the hello was split
				// (not in this test); fail instead of guessing.
				if len(msgs) != 1 {
					t.Errorf("probe hello messages = %d", len(msgs))
				} else if h, err := controller.ParseHello(msgs[0]); err != nil || controller.RequireBase10(h) != nil {
					t.Errorf("probe hello invalid: %v", err)
				} else if !h.Advertises(controller.ControllerSystem) {
					t.Errorf("probe hello missing controller model")
				}
			}
		}

		// Manager hello (base 1.0 only) then a discovery get split across
		// two envelopes to prove the channel is a byte stream.
		managerHello := `<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities><session-id>7</session-id></hello>`
		getRPC := `<rpc message-id="7" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><get><filter type="subtree"><system xmlns="urn:example:beacon:controller-oa-system"/></filter></get></rpc>`
		helloWire, _ := EncodeNETCONF10([]byte(managerHello), 0)
		getWire, _ := EncodeNETCONF10([]byte(getRPC), 0)
		srvWriteBinary(t, bw, mustEnvelopeBytes(t, KindNETCONF, 1, helloWire))
		// Split the get across two envelopes mid-message.
		cut := len(getWire) / 2
		srvWriteBinary(t, bw, mustEnvelopeBytes(t, KindNETCONF, 1, getWire[:cut]))
		srvWriteBinary(t, bw, mustEnvelopeBytes(t, KindNETCONF, 1, getWire[cut:]))

		// Read the data reply (single envelope in this surface).
		opcode, fin, payload = srvReadFrame(t, br)
		if opcode != 0x2 || !fin {
			t.Errorf("expected binary reply frame")
		}
		envs, err = stream.Feed(payload)
		if err != nil || len(envs) == 0 || envs[0].Kind != KindNETCONF {
			t.Errorf("data reply envelope: %v", err)
		} else {
			fr := NewFramer10(0)
			var got []string
			for _, e := range envs {
				msgs, err := fr.Push(e.Payload)
				if err != nil {
					t.Errorf("reply framer: %v", err)
				}
				for _, m := range msgs {
					got = append(got, string(m))
				}
			}
			if len(got) != 1 {
				t.Errorf("replies = %d", len(got))
			} else {
				body := got[0]
				for _, want := range []string{"lab-switch-01", "beacon-proving-switch", "12345678", "1.3.6.1.4.1.9.1.9999", `message-id="7"`} {
					if !strings.Contains(body, want) {
						t.Errorf("reply missing %q: %s", want, body)
					}
				}
				if strings.Contains(body, community) {
					t.Errorf("community leaked into NETCONF reply")
				}
			}
		}
		_, _ = bw.Write([]byte{0x88, 0x00})
		_ = bw.Flush()
	})

	ctx, cancel := dialCtx(t, 15*time.Second)
	defer cancel()
	client, _, err := Establish(ctx, EstablishConfig{
		Manager: manager, CAPEM: caPEM, Token: bearer, MAC: "02:00:00:00:00:0b",
		UDI:     UDI{PID: "L-CBD-PRB=", SN: "test-network", VID: "synthetic-version"},
		Version: "synthetic-version",
		Services: []Service{{
			Transport: Transport{FQDNOrIP: "127.0.0.1", Port: 8443, Protocol: "TCP"},
			Type:      "netconf",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	serve := NewControllerServe()
	serve.SetObservation(obs)
	serve.Attach(client)
	helloWire, err := ProbeHelloWire()
	if err != nil {
		t.Fatal(err)
	}
	if err := client.SendNETCONF(1, helloWire); err != nil {
		t.Fatal(err)
	}
	if err := client.Wait(); !errors.Is(err, ErrClosed) {
		t.Fatalf("wait = %v", err)
	}
	_ = client.Close()
	if got := client.NetconfSkipped(); got != 0 {
		t.Fatalf("served envelopes counted as skipped: %d", got)
	}
}
