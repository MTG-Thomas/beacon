package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/MTG-Thomas/beacon/manager/internal/netconfrpc"
)

// beacon netconf-set is the guarded NETCONF write command (P4 write
// framework). It writes one leaf on one explicitly addressed device
// over SSH (RFC 6242 "netconf" subsystem), reading the old value first,
// verifying by reading back, and rolling back on a readback mismatch.
//
// Guards: --dry-run builds the edit-config and prints the diff without
// connecting; any executed write requires the exact flag
// `--confirm WRITE` and is refused before dialing otherwise. The
// password comes only from --password-file or BEACON_NETCONF_PASSWORD
// (never a flag) and is never printed. The SSH host key must be pinned
// with --host-key-sha256 unless --insecure-ignore-host-key (lab only)
// is given. Every executed attempt ends with one JSON audit line
// {target, model, old, new, ok, ts} on stdout.
//
// Scope: proven only against a virtual netopeer2 device. The C1200 /
// Cisco write wire remains unobserved and out of scope; this command
// must not be pointed at customer hardware on the strength of this
// proof alone.

const netconfSetConfirmWord = "WRITE"

// netconfSetDial opens the device connection and returns the NETCONF
// byte-stream transport. It is a variable so tests can substitute a
// pipe to a fake server; production uses dialNetconfSSH.
var netconfSetDial = dialNetconfSSH

type netconfSetAudit struct {
	Target string `json:"target"`
	Model  string `json:"model"`
	Old    string `json:"old"`
	New    string `json:"new"`
	OK     bool   `json:"ok"`
	TS     string `json:"ts"`
}

func printNetconfSetAudit(out io.Writer, target, model, oldVal, newVal string, ok bool) {
	line, err := json.Marshal(netconfSetAudit{
		Target: target,
		Model:  model,
		Old:    oldVal,
		New:    newVal,
		OK:     ok,
		TS:     time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		return // Marshal of this fixed shape cannot fail.
	}
	fmt.Fprintln(out, string(line))
}

func runNetconfSet(args []string, out, _ io.Writer) error {
	fs := flag.NewFlagSet("beacon netconf-set", flag.ContinueOnError)
	host := fs.String("host", "", "explicit device host (required unless --dry-run)")
	port := fs.Int("port", 830, "NETCONF-over-SSH port")
	user := fs.String("user", strings.TrimSpace(os.Getenv("BEACON_NETCONF_USER")), "SSH user (or BEACON_NETCONF_USER)")
	passwordFile := fs.String("password-file", "", "path to file holding the device password (or env BEACON_NETCONF_PASSWORD; never a flag, never printed)")
	target := fs.String("target", "", "xpath-ish leaf target, e.g. /ietf-interfaces:interfaces/interface[name='eth0']/description (required)")
	value := fs.String("value", "", "new leaf value (required unless --operation delete)")
	operation := fs.String("operation", netconfrpc.EditMerge, "edit operation: merge, replace, create, delete or remove")
	rollbackValue := fs.String("rollback-value", "", "explicit auto-rollback value (default: captured old value; empty with the flag set deletes the leaf)")
	dryRun := fs.Bool("dry-run", false, "build the edit-config and print the diff without connecting")
	getOnly := fs.Bool("get-only", false, "read-only: connect and print the current target value (no edit, no --confirm needed)")
	confirm := fs.String("confirm", "", "must be exactly WRITE to execute a write (ignored with --dry-run)")
	hostKeySHA := fs.String("host-key-sha256", strings.TrimSpace(os.Getenv("BEACON_NETCONF_HOST_KEY_SHA256")), "pinned SSH host key SHA256 fingerprint (SHA256:... or hex) (or BEACON_NETCONF_HOST_KEY_SHA256)")
	insecureHostKey := fs.Bool("insecure-ignore-host-key", false, "LAB ONLY: do not verify the SSH host key")
	timeout := fs.Duration("timeout", 30*time.Second, "bounded timeout for dial, handshake and each RPC")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments")
	}
	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	if err := netconfrpc.ValidateEditOperation(*operation); err != nil {
		return err
	}
	parsed, err := netconfrpc.ParseEditTarget(strings.TrimSpace(*target))
	if err != nil {
		return err
	}
	if *dryRun && *getOnly {
		return errors.New("netconf-set: --dry-run and --get-only are mutually exclusive")
	}
	newValue := *value
	if !*getOnly && !setFlags["value"] && *operation != netconfrpc.EditDelete && *operation != netconfrpc.EditRemove {
		return errors.New("netconf-set: --value is required (new leaf value)")
	}
	if *operation == netconfrpc.EditDelete || *operation == netconfrpc.EditRemove {
		newValue = ""
	}
	if *timeout <= 0 || *timeout > 5*time.Minute {
		return fmt.Errorf("netconf-set: --timeout must be > 0 and <= 5m (got %s)", *timeout)
	}
	if *port < 1 || *port > 65535 {
		return fmt.Errorf("netconf-set: --port must be 1..65535 (got %d)", *port)
	}

	// Build first: proves the edit-config XML is constructible before
	// any credential is loaded or any connection is contemplated.
	editXML, err := netconfrpc.BuildEditConfig("1", *operation, *target, newValue)
	if err != nil {
		return err
	}

	if *dryRun {
		fmt.Fprintln(out, "dry-run: no connection made")
		fmt.Fprintf(out, "target: %s\n", *target)
		fmt.Fprintf(out, "operation: %s\n", *operation)
		if *operation == netconfrpc.EditDelete || *operation == netconfrpc.EditRemove {
			fmt.Fprintln(out, "diff: (unknown before connect) -> (absent)")
		} else {
			fmt.Fprintf(out, "diff: (unknown before connect) -> %s\n", newValue)
		}
		fmt.Fprintln(out, "edit-config:")
		fmt.Fprintln(out, string(editXML))
		return nil
	}

	// Executed-write guards, all before dialing or loading secrets.
	if strings.TrimSpace(*host) == "" {
		return errors.New("netconf-set: --host is required")
	}
	if strings.TrimSpace(*user) == "" {
		return errors.New("netconf-set: --user is required (or BEACON_NETCONF_USER)")
	}
	if !*getOnly && *confirm != netconfSetConfirmWord {
		return fmt.Errorf("netconf-set: refusing to write without exact --confirm WRITE (got %q)", *confirm)
	}
	if *insecureHostKey && strings.TrimSpace(*hostKeySHA) != "" {
		return errors.New("netconf-set: --host-key-sha256 and --insecure-ignore-host-key are mutually exclusive")
	}
	if !*insecureHostKey && strings.TrimSpace(*hostKeySHA) == "" {
		return errors.New("netconf-set: --host-key-sha256 is required (or --insecure-ignore-host-key for lab only)")
	}

	password, err := loadNetconfPassword(*passwordFile)
	if err != nil {
		return err
	}
	defer clearBytes(password)

	var rollbackPtr *string
	if setFlags["rollback-value"] {
		v := *rollbackValue
		rollbackPtr = &v
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	addr := net.JoinHostPort(strings.TrimSpace(*host), fmt.Sprint(*port))
	transport, err := netconfSetDial(addr, strings.TrimSpace(*user), password, strings.TrimSpace(*hostKeySHA), *insecureHostKey, *timeout)
	if err != nil {
		if !*getOnly {
			printNetconfSetAudit(out, *target, parsed.Module, "", newValue, false)
		}
		return err
	}
	defer func() { _ = transport.Close() }()

	sess := netconfrpc.NewDirectSession(transport, *timeout)
	if _, err := sess.Handshake(ctx); err != nil {
		if !*getOnly {
			printNetconfSetAudit(out, *target, parsed.Module, "", newValue, false)
		}
		return err
	}
	defer func() {
		closeCtx, closeCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer closeCancel()
		_ = sess.CloseSession(closeCtx)
	}()

	if *getOnly {
		val, present, err := sess.GetTarget(ctx, *target)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "target: %s\n", *target)
		fmt.Fprintf(out, "value: %s\n", auditValue(val, present))
		return nil
	}

	res, err := sess.SetLeaf(ctx, netconfrpc.SetRequest{
		Target:        *target,
		Value:         newValue,
		Operation:     *operation,
		RollbackValue: rollbackPtr,
	})
	if err != nil {
		printNetconfSetAudit(out, *target, res.Module, res.Old, res.New, false)
		return err
	}
	fmt.Fprintf(out, "old: %s\n", auditValue(res.Old, res.OldPresent))
	fmt.Fprintf(out, "new: %s\n", res.New)
	fmt.Fprintf(out, "readback: %s\n", auditValue(res.Readback, res.ReadbackPresent))
	printNetconfSetAudit(out, *target, res.Module, res.Old, res.New, true)
	return nil
}

func auditValue(v string, present bool) string {
	if !present {
		return "(absent)"
	}
	return v
}

func loadNetconfPassword(path string) ([]byte, error) {
	if strings.TrimSpace(path) != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read --password-file: %w", err)
		}
		pw := bytes.TrimSpace(b)
		if len(pw) == 0 {
			return nil, fmt.Errorf("--password-file %s is empty", path)
		}
		out := make([]byte, len(pw))
		copy(out, pw)
		return out, nil
	}
	if pw := strings.TrimSpace(os.Getenv("BEACON_NETCONF_PASSWORD")); pw != "" {
		return []byte(pw), nil
	}
	return nil, errors.New("--password-file or BEACON_NETCONF_PASSWORD is required")
}

func clearBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// sshChannelTransport adapts an SSH subsystem channel to
// netconfrpc.Transport. Deadlines delegate to the underlying TCP
// connection, which is what bounds channel reads and writes.
type sshChannelTransport struct {
	ch     ssh.Channel
	conn   ssh.Conn
	tcp    net.Conn
	closed bool
}

func (t *sshChannelTransport) Read(p []byte) (int, error)  { return t.ch.Read(p) }
func (t *sshChannelTransport) Write(p []byte) (int, error) { return t.ch.Write(p) }
func (t *sshChannelTransport) SetDeadline(deadline time.Time) error {
	return t.tcp.SetDeadline(deadline)
}
func (t *sshChannelTransport) Close() error {
	if t.closed {
		return nil
	}
	t.closed = true
	_ = t.ch.Close()
	return t.conn.Close()
}

// dialNetconfSSH dials hostPort over TCP, authenticates over SSH
// (password and keyboard-interactive; the netopeer2 server config uses
// keyboard-interactive system auth), verifies the host key against the
// pin, and opens the RFC 6242 "netconf" subsystem. All phases are
// bounded by timeout. The password never appears in errors.
func dialNetconfSSH(addr, user string, password []byte, pin string, insecure bool, timeout time.Duration) (netconfrpc.Transport, error) {
	tcpConn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, fmt.Errorf("netconf-set: dial %s failed", addr)
	}
	hostKeyCb, err := netconfHostKeyCallback(pin, insecure)
	if err != nil {
		_ = tcpConn.Close()
		return nil, err
	}
	cfg := &ssh.ClientConfig{
		User: user,
		Auth: []ssh.AuthMethod{
			ssh.Password(string(password)),
			ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i := range questions {
					answers[i] = string(password)
				}
				return answers, nil
			}),
		},
		HostKeyCallback: hostKeyCb,
	}
	_ = tcpConn.SetDeadline(time.Now().Add(timeout))
	sshConn, chans, reqs, err := ssh.NewClientConn(tcpConn, addr, cfg)
	_ = tcpConn.SetDeadline(time.Time{})
	if err != nil {
		_ = tcpConn.Close()
		return nil, fmt.Errorf("netconf-set: ssh handshake with %s failed", addr)
	}
	go ssh.DiscardRequests(reqs)
	go func() {
		for ch := range chans {
			_ = ch.Reject(ssh.UnknownChannelType, "netconf-set opens only the netconf subsystem channel")
		}
	}()
	ch, _, err := sshConn.OpenChannel("session", nil)
	if err != nil {
		_ = sshConn.Close()
		return nil, fmt.Errorf("netconf-set: open ssh session channel to %s failed", addr)
	}
	payload := ssh.Marshal(struct{ Subsystem string }{Subsystem: "netconf"})
	ok, err := ch.SendRequest("subsystem", true, payload)
	if err != nil || !ok {
		_ = ch.Close()
		_ = sshConn.Close()
		return nil, fmt.Errorf("netconf-set: open netconf subsystem on %s failed", addr)
	}
	return &sshChannelTransport{ch: ch, conn: sshConn, tcp: tcpConn}, nil
}

func netconfHostKeyCallback(pin string, insecure bool) (ssh.HostKeyCallback, error) {
	if insecure {
		return ssh.InsecureIgnoreHostKey(), nil
	}
	want, err := parseHostKeyPin(pin)
	if err != nil {
		return nil, err
	}
	return func(hostPort string, _ net.Addr, key ssh.PublicKey) error {
		sum := sha256.Sum256(key.Marshal())
		if !bytes.Equal(sum[:], want) {
			return fmt.Errorf("netconf-set: host key mismatch for %s: want SHA256:%s, got %s",
				hostPort,
				base64.RawStdEncoding.EncodeToString(want),
				ssh.FingerprintSHA256(key))
		}
		return nil
	}, nil
}

// parseHostKeyPin accepts an x/crypto/ssh fingerprint ("SHA256:<base64>",
// padding optional) or a 64-character hex SHA-256 of the marshaled key.
func parseHostKeyPin(pin string) ([]byte, error) {
	s := strings.TrimSpace(pin)
	s = strings.TrimPrefix(s, "SHA256:")
	s = strings.TrimPrefix(s, "sha256:")
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == sha256.Size {
			return b, nil
		}
	}
	if b, err := hex.DecodeString(s); err == nil && len(b) == sha256.Size {
		return b, nil
	}
	return nil, errors.New("netconf-set: --host-key-sha256 must be a SHA256: fingerprint or 64-char hex sha256")
}
