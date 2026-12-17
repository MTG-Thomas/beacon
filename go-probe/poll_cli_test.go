package main

import (
	"bytes"
	"net"
	"strings"
	"testing"
	"time"
)

func TestPollCommandEndToEndAgainstFakeAgent(t *testing.T) {
	const community = "synthetic-poll-cli"
	addr, stop := fakeSNMPResponder(t, community)
	defer stop()
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	port := 0
	for _, c := range portStr {
		port = port*10 + int(c-'0')
	}
	t.Setenv("BEACON_SNMP_COMMUNITY", community)
	var out bytes.Buffer
	if err := run([]string{"poll", "--host", host, "--port", portStr, "--target-id", "cli-01", "--timeout", "2"}, &out); err != nil {
		t.Fatalf("poll: %v (port %d)", err, port)
	}
	body := out.String()
	for _, want := range []string{`"target_id":"cli-01"`, "beacon-proving-switch", "12345678"} {
		if !strings.Contains(body, want) {
			t.Fatalf("poll output missing %q: %s", want, body)
		}
	}
	if strings.Contains(body, community) {
		t.Fatal("community leaked into poll output")
	}
	_ = port
	_ = time.Second
}

func TestPollCommandRejectsBadInputWithoutSecrets(t *testing.T) {
	t.Setenv("BEACON_SNMP_COMMUNITY", "synthetic-secret")
	var out bytes.Buffer
	for _, args := range [][]string{
		{"poll"},
		{"poll", "--host", "h"},
		{"poll", "--host", "h", "--target-id", "id", "--port", "0"},
		{"poll", "--host", "h", "--target-id", "id", "--timeout", "0"},
	} {
		if err := run(args, &out); err == nil {
			t.Fatalf("accepted %q", args)
		} else if strings.Contains(err.Error(), "synthetic-secret") || strings.Contains(out.String(), "synthetic-secret") {
			t.Fatal("secret leaked")
		}
	}
}
