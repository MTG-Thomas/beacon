package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

// TestNetconfSetIntegrationVirtualDevice is the gated end-to-end proof
// against a virtual NETCONF device (netopeer2). It runs ONLY when
// BEACON_NETCONF_TEST_HOST is set; in CI and unit runs it skips.
//
// Required environment when the gate is set:
//
//	BEACON_NETCONF_TEST_HOST        device host (e.g. 127.0.0.1 on the lab VM)
//	BEACON_NETCONF_TEST_PASSWORD_FILE or BEACON_NETCONF_TEST_PASSWORD
//	BEACON_NETCONF_TEST_HOST_KEY_SHA256
//	    (or BEACON_NETCONF_TEST_INSECURE_HOST_KEY=1, lab only)
//
// Optional: BEACON_NETCONF_TEST_PORT (default 830),
// BEACON_NETCONF_TEST_USER (default root),
// BEACON_NETCONF_TEST_TARGET (default eth0 description),
// BEACON_NETCONF_TEST_VALUE (default beacon-p4-itest).
//
// The test reads the old value, writes the test value, verifies, then
// rolls back to the old value (or deletes the leaf when it was absent)
// and verifies again. It must only ever be pointed at a virtual device.
func TestNetconfSetIntegrationVirtualDevice(t *testing.T) {
	host := strings.TrimSpace(os.Getenv("BEACON_NETCONF_TEST_HOST"))
	if host == "" {
		t.Skip("BEACON_NETCONF_TEST_HOST not set; skipping virtual-device NETCONF write integration test")
	}
	port := envOr("BEACON_NETCONF_TEST_PORT", "830")
	user := envOr("BEACON_NETCONF_TEST_USER", "root")
	target := envOr("BEACON_NETCONF_TEST_TARGET", "/ietf-interfaces:interfaces/interface[name='eth0']/description")
	value := envOr("BEACON_NETCONF_TEST_VALUE", "beacon-p4-itest")
	pin := strings.TrimSpace(os.Getenv("BEACON_NETCONF_TEST_HOST_KEY_SHA256"))
	insecure := os.Getenv("BEACON_NETCONF_TEST_INSECURE_HOST_KEY") == "1"

	var pwForLeakCheck string
	pwArgs := []string{}
	if f := strings.TrimSpace(os.Getenv("BEACON_NETCONF_TEST_PASSWORD_FILE")); f != "" {
		pwArgs = []string{"--password-file", f}
		if b, err := os.ReadFile(f); err == nil {
			pwForLeakCheck = strings.TrimSpace(string(b))
		}
	} else if pw := os.Getenv("BEACON_NETCONF_TEST_PASSWORD"); pw != "" {
		t.Setenv("BEACON_NETCONF_PASSWORD", pw)
		pwForLeakCheck = pw
	} else {
		t.Skip("BEACON_NETCONF_TEST_HOST set but no BEACON_NETCONF_TEST_PASSWORD_FILE / BEACON_NETCONF_TEST_PASSWORD")
	}
	if pin == "" && !insecure {
		t.Skip("BEACON_NETCONF_TEST_HOST set but no BEACON_NETCONF_TEST_HOST_KEY_SHA256 (and BEACON_NETCONF_TEST_INSECURE_HOST_KEY != 1)")
	}

	common := []string{"--host", host, "--port", port, "--user", user, "--target", target, "--timeout", "60s"}
	common = append(common, pwArgs...)
	if insecure {
		common = append(common, "--insecure-ignore-host-key")
	} else {
		common = append(common, "--host-key-sha256", pin)
	}

	assertClean := func(out, errOut *bytes.Buffer) {
		t.Helper()
		if pwForLeakCheck != "" && len(pwForLeakCheck) > 4 {
			if strings.Contains(out.String(), pwForLeakCheck) || strings.Contains(errOut.String(), pwForLeakCheck) {
				t.Fatal("password leaked into integration output")
			}
		}
	}

	// Read the current (old) value.
	var getOut, getErrOut bytes.Buffer
	if err := runNetconfSet(append(append([]string{}, common...), "--get-only"), &getOut, &getErrOut); err != nil {
		t.Fatalf("get-only read failed: %v\n%s", err, getOut.String())
	}
	assertClean(&getOut, &getErrOut)
	old, oldAbsent := parseGetOnlyValue(t, &getOut)

	// Apply the test value (this also prints old + readback + audit).
	var setOut, setErrOut bytes.Buffer
	setArgs := append(append([]string{}, common...), "--value", value, "--confirm", "WRITE")
	if err := runNetconfSet(setArgs, &setOut, &setErrOut); err != nil {
		t.Fatalf("set failed: %v\n%s", err, setOut.String())
	}
	assertClean(&setOut, &setErrOut)
	if !strings.Contains(setOut.String(), "\"ok\":true") {
		t.Fatalf("set audit not ok:\n%s", setOut.String())
	}

	// Roll back to the old value (or delete when it was absent) and
	// verify the device is back where it started.
	var rbOut, rbErrOut bytes.Buffer
	var rbArgs []string
	if oldAbsent {
		rbArgs = append(append([]string{}, common...), "--operation", "delete", "--confirm", "WRITE")
	} else {
		rbArgs = append(append([]string{}, common...), "--value", old, "--confirm", "WRITE")
	}
	if err := runNetconfSet(rbArgs, &rbOut, &rbErrOut); err != nil {
		t.Fatalf("rollback failed: %v\n%s", err, rbOut.String())
	}
	assertClean(&rbOut, &rbErrOut)

	var checkOut, checkErrOut bytes.Buffer
	if err := runNetconfSet(append(append([]string{}, common...), "--get-only"), &checkOut, &checkErrOut); err != nil {
		t.Fatalf("final read failed: %v", err)
	}
	assertClean(&checkOut, &checkErrOut)
	final, finalAbsent := parseGetOnlyValue(t, &checkOut)
	if final != old || finalAbsent != oldAbsent {
		t.Fatalf("rollback readback = %q absent=%v, want old %q absent=%v", final, finalAbsent, old, oldAbsent)
	}
}

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func parseGetOnlyValue(t *testing.T, out *bytes.Buffer) (string, bool) {
	t.Helper()
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(line, "value: ") {
			v := strings.TrimSpace(strings.TrimPrefix(line, "value: "))
			if v == "(absent)" {
				return "", true
			}
			return v, false
		}
	}
	t.Fatalf("no value line in get-only output:\n%s", out.String())
	return "", false
}
