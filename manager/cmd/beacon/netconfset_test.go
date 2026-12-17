package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/MTG-Thomas/beacon/manager/internal/netconfrpc"
)

// Synthetic test input, not a credential: the literal must stay plain so
// secret scanners do not flag the repository for a value that never
// leaves the test process.
const netconfSetTestSentinel = "testvalue"

const netconfSetTestTarget = "/ietf-interfaces:interfaces/interface[name='eth0']/description"

// cmdFakeDevice is a pipe-backed fake NETCONF device for the command
// seam tests (the netconfrpc-level fake lives in that package's tests).
type cmdFakeDevice struct {
	mu        sync.Mutex
	desc      string
	hasDesc   bool
	behavior  string // "", "ignore-first-edit"
	edits     []string
	editCount int
}

func (d *cmdFakeDevice) serve(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	fr := netconfrpc.NewFramer10(0)
	var pending [][]byte
	readDoc := func() string {
		if len(pending) > 0 {
			m := pending[0]
			pending = pending[1:]
			return string(m)
		}
		for {
			buf := make([]byte, 8192)
			_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
			n, err := conn.Read(buf)
			if err != nil {
				return ""
			}
			msgs, err := fr.Push(buf[:n])
			if err != nil {
				return ""
			}
			if len(msgs) > 0 {
				if len(msgs) > 1 {
					pending = append(pending, msgs[1:]...)
				}
				return string(msgs[0])
			}
		}
	}
	write := func(doc string) {
		wire, err := netconfrpc.EncodeNETCONF10([]byte(doc), 0)
		if err != nil {
			return
		}
		_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
		_, _ = conn.Write(wire)
	}
	if readDoc() == "" {
		return
	}
	write(`<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities><session-id>9</session-id></hello>`)
	for {
		doc := readDoc()
		if doc == "" {
			return
		}
		id := ""
		if i := strings.Index(doc, `message-id="`); i >= 0 {
			rest := doc[i+len(`message-id="`):]
			id = rest[:strings.IndexByte(rest, '"')]
		}
		reply := func(inner string) string {
			return `<rpc-reply message-id="` + id + `" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">` + inner + `</rpc-reply>`
		}
		switch {
		case strings.Contains(doc, "<close-session"):
			write(reply("<ok/>"))
			return
		case strings.Contains(doc, "<edit-config"):
			op, val, isDelete := "merge", "", strings.Contains(doc, "<description/>")
			if i := strings.Index(doc, `nc:operation="`); i >= 0 {
				rest := doc[i+len(`nc:operation="`):]
				op = rest[:strings.IndexByte(rest, '"')]
			}
			if i := strings.Index(doc, "<description>"); i >= 0 {
				rest := doc[i+len("<description>"):]
				val = rest[:strings.Index(rest, "</description>")]
			}
			d.mu.Lock()
			d.edits = append(d.edits, op+":"+val)
			d.editCount++
			count := d.editCount
			behavior := d.behavior
			d.mu.Unlock()
			if !(behavior == "ignore-first-edit" && count == 1) {
				d.mu.Lock()
				if op == "delete" || op == "remove" || isDelete && op != "merge" {
					d.hasDesc, d.desc = false, ""
				} else {
					d.desc, d.hasDesc = val, true
				}
				d.mu.Unlock()
			}
			write(reply("<ok/>"))
		case strings.Contains(doc, "<get>"):
			d.mu.Lock()
			desc, has := d.desc, d.hasDesc
			d.mu.Unlock()
			inner := ""
			if has {
				inner = `<description>` + desc + `</description>`
			}
			write(reply(`<data><interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces"><interface><name>eth0</name>` + inner + `</interface></interfaces></data>`))
		}
	}
}

func (d *cmdFakeDevice) state() (string, bool, []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.desc, d.hasDesc, append([]string(nil), d.edits...)
}

// stubNetconfDial swaps the dialer for a pipe to the fake device and
// reports whether it was called and which password bytes reached it.
func stubNetconfDial(t *testing.T, dev *cmdFakeDevice) (called *bool, gotPassword *[]byte) {
	t.Helper()
	orig := netconfSetDial
	t.Cleanup(func() { netconfSetDial = orig })
	calledFlag := false
	var pw []byte
	netconfSetDial = func(addr, user string, password []byte, pin string, insecure bool, timeout time.Duration) (netconfrpc.Transport, error) {
		calledFlag = true
		pw = append([]byte(nil), password...)
		client, server := net.Pipe()
		go dev.serve(server)
		return client, nil
	}
	return &calledFlag, &pw
}

func writeSentinelPasswordFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "netconf-password")
	if err := os.WriteFile(p, []byte(netconfSetTestSentinel+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func assertNoSentinel(t *testing.T, bufs ...*bytes.Buffer) {
	t.Helper()
	for _, b := range bufs {
		if strings.Contains(b.String(), netconfSetTestSentinel) {
			t.Fatalf("password sentinel leaked into output: %q", b.String())
		}
	}
}

func auditLineOf(t *testing.T, out *bytes.Buffer) map[string]any {
	t.Helper()
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "{") {
			var m map[string]any
			if err := json.Unmarshal([]byte(line), &m); err != nil {
				t.Fatal(err)
			}
			return m
		}
	}
	t.Fatalf("no audit line in output:\n%s", out.String())
	return nil
}

func baseArgs(pwFile string) []string {
	return []string{
		"--host", "192.0.2.10", "--port", "830", "--user", "root",
		"--password-file", pwFile,
		"--host-key-sha256", "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"--target", netconfSetTestTarget,
	}
}

func TestNetconfSetDryRunNeverDialsOrLeaks(t *testing.T) {
	dev := &cmdFakeDevice{desc: "lab-initial", hasDesc: true}
	called, _ := stubNetconfDial(t, dev)
	var out, errOut bytes.Buffer
	args := append([]string{"--dry-run", "--value", "beacon-p4-proof-1"}, baseArgs(writeSentinelPasswordFile(t))...)
	if err := runNetconfSet(args, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	if *called {
		t.Fatal("dry-run dialed")
	}
	s := out.String()
	for _, want := range []string{"dry-run: no connection made", "<edit-config>", "beacon-p4-proof-1", netconfSetTestTarget} {
		if !strings.Contains(s, want) {
			t.Fatalf("dry-run output missing %q:\n%s", want, s)
		}
	}
	assertNoSentinel(t, &out, &errOut)
}

func TestNetconfSetRefusesWithoutExactConfirm(t *testing.T) {
	for _, confirm := range []string{"", "write", "WRITE ", "yes"} {
		t.Run("confirm="+confirm, func(t *testing.T) {
			dev := &cmdFakeDevice{desc: "lab-initial", hasDesc: true}
			called, _ := stubNetconfDial(t, dev)
			t.Setenv("BEACON_NETCONF_PASSWORD", netconfSetTestSentinel)
			var out, errOut bytes.Buffer
			args := append(baseArgs(""), "--value", "beacon-p4-proof-1")
			if confirm != "" {
				args = append(args, "--confirm", confirm)
			}
			err := runNetconfSet(args, &out, &errOut)
			if err == nil || !strings.Contains(err.Error(), "--confirm WRITE") {
				t.Fatalf("err = %v, want --confirm WRITE refusal", err)
			}
			if *called {
				t.Fatal("refused write dialed")
			}
			assertNoSentinel(t, &out, &errOut)
			if strings.Contains(err.Error(), netconfSetTestSentinel) {
				t.Fatal("password in error")
			}
		})
	}
}

func TestNetconfSetSuccessAuditLine(t *testing.T) {
	dev := &cmdFakeDevice{desc: "lab-initial", hasDesc: true}
	called, gotPW := stubNetconfDial(t, dev)
	var out, errOut bytes.Buffer
	args := append(baseArgs(writeSentinelPasswordFile(t)), "--value", "beacon-p4-proof-1", "--confirm", "WRITE")
	if err := runNetconfSet(args, &out, &errOut); err != nil {
		t.Fatalf("run: %v\nstdout=%s", err, out.String())
	}
	if !*called {
		t.Fatal("dialer never called")
	}
	if string(*gotPW) != netconfSetTestSentinel {
		t.Fatalf("dialer password = %q, want loaded sentinel", *gotPW)
	}
	audit := auditLineOf(t, &out)
	wantKeys := []string{"target", "model", "old", "new", "ok", "ts"}
	if len(audit) != len(wantKeys) {
		t.Fatalf("audit keys = %v, want exactly %v", audit, wantKeys)
	}
	for _, k := range wantKeys {
		if _, ok := audit[k]; !ok {
			t.Fatalf("audit missing key %q: %v", k, audit)
		}
	}
	if audit["target"] != netconfSetTestTarget || audit["model"] != "ietf-interfaces" ||
		audit["old"] != "lab-initial" || audit["new"] != "beacon-p4-proof-1" || audit["ok"] != true {
		t.Fatalf("audit = %v", audit)
	}
	if ts, ok := audit["ts"].(string); !ok || ts == "" {
		t.Fatalf("audit ts = %v", audit["ts"])
	}
	for _, want := range []string{"old: lab-initial", "new: beacon-p4-proof-1", "readback: beacon-p4-proof-1"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("output missing %q:\n%s", want, out.String())
		}
	}
	assertNoSentinel(t, &out, &errOut)
	desc, has, edits := dev.state()
	if !has || desc != "beacon-p4-proof-1" || len(edits) != 1 {
		t.Fatalf("device = %q %v edits=%v", desc, has, edits)
	}
}

func TestNetconfSetRollbackAuditFalse(t *testing.T) {
	dev := &cmdFakeDevice{desc: "lab-initial", hasDesc: true, behavior: "ignore-first-edit"}
	_, _ = stubNetconfDial(t, dev)
	var out, errOut bytes.Buffer
	args := append(baseArgs(writeSentinelPasswordFile(t)), "--value", "beacon-p4-proof-1", "--confirm", "WRITE")
	err := runNetconfSet(args, &out, &errOut)
	if err == nil {
		t.Fatal("mismatch write succeeded")
	}
	audit := auditLineOf(t, &out)
	if audit["ok"] != false || audit["old"] != "lab-initial" || audit["new"] != "beacon-p4-proof-1" {
		t.Fatalf("audit = %v err=%v", audit, err)
	}
	_, _, edits := dev.state()
	if len(edits) != 2 || edits[1] != "merge:lab-initial" {
		t.Fatalf("edits = %v, want rollback merge to lab-initial", edits)
	}
	assertNoSentinel(t, &out, &errOut)
	if strings.Contains(err.Error(), netconfSetTestSentinel) {
		t.Fatal("password in error")
	}
}

func TestNetconfSetEnvPasswordSuccess(t *testing.T) {
	dev := &cmdFakeDevice{desc: "lab-initial", hasDesc: true}
	_, gotPW := stubNetconfDial(t, dev)
	t.Setenv("BEACON_NETCONF_PASSWORD", netconfSetTestSentinel)
	var out, errOut bytes.Buffer
	args := []string{
		"--host", "192.0.2.10", "--user", "root",
		"--host-key-sha256", "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"--target", netconfSetTestTarget, "--value", "env-supplied-value", "--confirm", "WRITE",
	}
	if err := runNetconfSet(args, &out, &errOut); err != nil {
		t.Fatalf("run: %v", err)
	}
	if string(*gotPW) != netconfSetTestSentinel {
		t.Fatalf("dialer password = %q", *gotPW)
	}
	assertNoSentinel(t, &out, &errOut)
}

func TestNetconfSetMissingPasswordRefusesBeforeDial(t *testing.T) {
	dev := &cmdFakeDevice{desc: "lab-initial", hasDesc: true}
	called, _ := stubNetconfDial(t, dev)
	t.Setenv("BEACON_NETCONF_PASSWORD", "")
	var out, errOut bytes.Buffer
	args := []string{
		"--host", "192.0.2.10", "--user", "root",
		"--host-key-sha256", "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"--target", netconfSetTestTarget, "--value", "x", "--confirm", "WRITE",
	}
	err := runNetconfSet(args, &out, &errOut)
	if err == nil || !strings.Contains(err.Error(), "BEACON_NETCONF_PASSWORD") {
		t.Fatalf("err = %v", err)
	}
	if *called {
		t.Fatal("dialed without password")
	}
}

func TestNetconfSetGetOnlyNoConfirmNoEdit(t *testing.T) {
	dev := &cmdFakeDevice{desc: "lab-initial", hasDesc: true}
	called, _ := stubNetconfDial(t, dev)
	var out, errOut bytes.Buffer
	args := append(baseArgs(writeSentinelPasswordFile(t)), "--get-only")
	if err := runNetconfSet(args, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	if !*called {
		t.Fatal("get-only never dialed")
	}
	if !strings.Contains(out.String(), "value: lab-initial") {
		t.Fatalf("output =\n%s", out.String())
	}
	if strings.Contains(out.String(), "\"ok\"") {
		t.Fatalf("get-only emitted a write audit:\n%s", out.String())
	}
	_, _, edits := dev.state()
	if len(edits) != 0 {
		t.Fatalf("get-only edited: %v", edits)
	}
	assertNoSentinel(t, &out, &errOut)
}

func TestNetconfSetRequiresValue(t *testing.T) {
	var out, errOut bytes.Buffer
	args := append([]string{"--dry-run"}, baseArgs("x")...)
	err := runNetconfSet(args, &out, &errOut)
	if err == nil || !strings.Contains(err.Error(), "--value is required") {
		t.Fatalf("err = %v", err)
	}
}

func TestParseHostKeyPinForms(t *testing.T) {
	// sha256 of 32 zero bytes, in both accepted forms.
	zeros := make([]byte, 32)
	hexPin := "0000000000000000000000000000000000000000000000000000000000000000"
	b64Pin := "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	for _, pin := range []string{hexPin, b64Pin, b64Pin + "="} {
		got, err := parseHostKeyPin(pin)
		if err != nil || !bytes.Equal(got, zeros) {
			t.Fatalf("pin %q: got %x err=%v", pin, got, err)
		}
	}
	for _, pin := range []string{"", "SHA256:short", "zz", "00"} {
		if _, err := parseHostKeyPin(pin); err == nil {
			t.Fatalf("accepted bad pin %q", pin)
		}
	}
}

func TestNetconfHostKeyCallbackMismatch(t *testing.T) {
	cb, err := netconfHostKeyCallback("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", false)
	if err != nil {
		t.Fatal(err)
	}
	// A key whose digest is not 32 zero bytes must be refused.
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := cb("127.0.0.1:830", nil, pub); err == nil {
		t.Fatal("mismatched host key accepted")
	} else if !strings.Contains(err.Error(), "host key mismatch") {
		t.Fatalf("err = %v", err)
	}
}
