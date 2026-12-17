// Full P2 loop proof with the real binaries: enroll (real
// `beacon-probe enroll`) -> `beacon-probe run` WITHOUT --token-file
// (bootstrap extension exchange) -> manager stopped cleanly (probe
// backs off, never exits, never logs the secret) -> manager restarted
// on the SAME callhome/TLS ports with the same keys/certs (probe
// re-authenticates through a fresh bootstrap exchange and the same
// Node is online again) -> clean probe exit (Node offline). Finally
// the network is deleted (manager restarted without the lab network):
// the initial-access exchange is refused, the probe keeps retrying
// without leaking secrets, and the Node is absent.
//
// The lab access-key secret is fixed across boots via
// BEACON_LAB_NETWORK_SECRET (lab-only manager lane) so the enrolled
// probe identity survives the restart exactly as a persisted
// enrollment would. Every wait is a bounded poll, never a fixed sleep
// a poll could replace. Windows: children cannot be SIGTERMed via
// os.Process.Signal, so processes are terminated and only the
// manager-side transitions are asserted (clean SIGTERM exit codes are
// proven on Unix and by the in-process tests everywhere).
package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

const restartMAC = "02:00:00:00:00:52"
const restartNetwork = "restart-network"

// restartLabSecretRaw is the fixed synthetic lab key material (32 bytes,
// never a real credential): enrolled once, exchanged at every boot.
var restartLabSecretRaw = []byte("synthetic-restart-lab-secret-32b")

// restartManager is one built-manager process with its parsed startup
// addresses (plain HTTP is ephemeral per boot; TLS/callhome are the
// fixed ports the probe was launched against).
type restartManager struct {
	proc         *e2eProcess
	buf          *runLogBuffer
	httpAddr     string
	tlsAddr      string
	callhomeAddr string
}

func freeRestartPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return addr
}

// startRestartManager starts the manager binary on the fixed TLS and
// callhome ports in args, retrying the SAME ports when an early boot
// loses the bind race (e.g. the previous process's sockets are still
// draining). Each attempt is bounded; the startup line's addresses are
// parsed, never guessed.
func startRestartManager(t *testing.T, managerBin string, env []string, args ...string) *restartManager {
	t.Helper()
	var lastBuf *runLogBuffer
	for attempt := 0; attempt < 8; attempt++ {
		cmd := exec.Command(managerBin, args...)
		cmd.Env = env
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		buf := &runLogBuffer{}
		cmd.Stderr = buf
		proc := startE2EProcess(t, cmd)
		lastBuf = buf
		lines := make(chan string, 64)
		go func() {
			sc := bufio.NewScanner(stdout)
			sc.Buffer(make([]byte, 64*1024), 1<<20)
			for sc.Scan() {
				line := sc.Text()
				_, _ = buf.Write([]byte(line + "\n"))
				lines <- line
			}
		}()
		m := &restartManager{proc: proc, buf: buf}
		deadline := time.After(20 * time.Second)
		for m.httpAddr == "" || m.tlsAddr == "" || m.callhomeAddr == "" {
			select {
			case <-proc.done:
				// Early exit (bind lost or config error): retry
				// the same fixed ports after a short drain pause.
				t.Logf("manager attempt %d exited early: %v", attempt, proc.err)
				goto nextAttempt
			case <-deadline:
				_ = proc.terminate()
				t.Logf("manager attempt %d produced no startup line in 20s", attempt)
				goto nextAttempt
			case line := <-lines:
				if !strings.HasPrefix(line, "beacon-manager startup ") {
					continue
				}
				for _, field := range strings.Fields(line) {
					k, v, ok := strings.Cut(field, "=")
					if !ok {
						continue
					}
					switch k {
					case "addr":
						m.httpAddr = v
					case "tls_addr":
						if v != "-" && v != "" {
							m.tlsAddr = v
						}
					case "callhome_addr":
						if v != "-" && v != "" {
							m.callhomeAddr = v
						}
					}
				}
			}
		}
		return m
	nextAttempt:
		select {
		case <-proc.done:
		case <-time.After(200 * time.Millisecond):
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("manager never came up on the fixed ports\n%s", lastBufString(lastBuf))
	return nil
}

func lastBufString(b *runLogBuffer) string {
	if b == nil {
		return ""
	}
	return b.String()
}

// signalCleanExitRestart asks a child to exit the operator way: SIGTERM
// on Unix (asserting the wait-for-exit happens inside a bound), kill on
// Windows where Go cannot signal children. It returns the Wait result.
func signalCleanExitRestart(t *testing.T, p *e2eProcess, what string) error {
	t.Helper()
	if p.exited() {
		return p.err
	}
	if runtime.GOOS == "windows" {
		t.Logf("windows: terminating %s child (os.Process.Signal unsupported for children); clean-exit code proven on unix", what)
		return p.terminate()
	}
	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("could not SIGTERM %s: %v", what, err)
	}
	select {
	case <-p.done:
		return p.err
	case <-time.After(15 * time.Second):
		t.Fatalf("%s ignored SIGTERM", what)
		return nil
	}
}

func waitRestartLogCount(t *testing.T, buf *runLogBuffer, substr string, want int, debug func() string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Count(buf.String(), substr) >= want {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	extra := ""
	if debug != nil {
		extra = "\n" + debug()
	}
	t.Fatalf("log never reached %d x %q in 30s (got %d)%s", want, substr, strings.Count(buf.String(), substr), extra)
}

func assertRestartNoSecrets(t *testing.T, secrets []string, bufs ...*runLogBuffer) {
	t.Helper()
	for _, b := range bufs {
		if b == nil {
			continue
		}
		out := b.String()
		for _, s := range secrets {
			if s != "" && strings.Contains(out, s) {
				t.Fatalf("secret leaked into output:\n%s", out)
			}
		}
		if strings.Contains(out, "PRIVATE KEY") {
			t.Fatalf("key material leaked into output:\n%s", out)
		}
	}
}

func waitRestartNodeAbsent(t *testing.T, httpAddr, token, mac string, debug func() string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		_, found, hint := fetchE2ENode(httpAddr, token, mac)
		if !found && strings.HasPrefix(hint, "200") {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	extra := ""
	if debug != nil {
		extra = "\n" + debug()
	}
	t.Fatalf("probe node never became absent%s", extra)
}

func TestRunProbeEndToEndManagerRestartReconnectAndRevocation(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain not on PATH; skipping binary end-to-end")
	}
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Dir(cwd)
	managerDir := filepath.Join(root, "manager")
	if _, err := os.Stat(filepath.Join(managerDir, "cmd", "beacon", "main.go")); err != nil {
		t.Skip("manager tree not beside go-probe; skipping binary end-to-end")
	}
	tmp := t.TempDir()
	managerBin := e2eBinaryPath(tmp, "beacon")
	probeBin := e2eBinaryPath(tmp, "beacon-probe")
	buildE2EBinary(t, goBin, managerDir, managerBin, "./cmd/beacon")
	buildE2EBinary(t, goBin, cwd, probeBin, ".")

	// Lab CA via the manager's own gen-cert helper path (real binary).
	certDir := filepath.Join(tmp, "certs")
	genOut := &runLogBuffer{}
	genCtx, genCancel := context.WithTimeout(context.Background(), time.Minute)
	genCmd := exec.CommandContext(genCtx, managerBin, "gen-cert", "--dir", certDir, "--host", "localhost", "--ip", "127.0.0.1")
	genCmd.Env = e2eEnv()
	genCmd.Stdout = genOut
	genCmd.Stderr = genOut
	if err := genCmd.Run(); err != nil {
		genCancel()
		t.Fatalf("gen-cert: %v: %s", err, genOut.String())
	}
	genCancel()
	caPEM, err := os.ReadFile(filepath.Join(certDir, "ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	pinSum := sha256.Sum256(caPEM)
	pin := hex.EncodeToString(pinSum[:])

	signingSecret := []byte("synthetic-restart-signing-secret!")
	adminToken := signE2EJWT(t, e2eKid, signingSecret, "e2e-admin")
	labSecret := base64.RawURLEncoding.EncodeToString(restartLabSecretRaw)
	secrets := []string{labSecret, string(restartLabSecretRaw), adminToken, string(signingSecret)}

	// Fixed TLS (initial-access + PnP) and callhome ports: the probe is
	// launched once against them and every manager boot must reuse
	// them. Selection probes a free port, then closes; start retries
	// absorb the reuse race.
	tlsFixed := freeRestartPort(t)
	callhomeFixed := freeRestartPort(t)

	managerArgs := func(withLab bool) []string {
		args := []string{
			"--addr", "127.0.0.1:0",
			"--tls-addr", tlsFixed,
			"--tls-cert", filepath.Join(certDir, "server.pem"),
			"--tls-key", filepath.Join(certDir, "server.key"),
			"--callhome-addr", callhomeFixed,
			"--callhome-cert", filepath.Join(certDir, "server.pem"),
			"--callhome-key", filepath.Join(certDir, "server.key"),
		}
		if withLab {
			args = append(args,
				"--pnp-ca-pem", filepath.Join(certDir, "ca.pem"),
				"--lab-network", restartNetwork,
				"--lab-network-name", "restart",
			)
		}
		return args
	}
	managerEnv := func(withLab bool) []string {
		extra := []string{"BEACON_JWT_KEYS=" + e2eKid + ":" + base64.StdEncoding.EncodeToString(signingSecret)}
		if withLab {
			extra = append(extra, "BEACON_LAB_NETWORK_SECRET="+labSecret)
		}
		return e2eEnv(extra...)
	}

	var managerBufs []*runLogBuffer
	startManager := func(withLab bool) *restartManager {
		m := startRestartManager(t, managerBin, managerEnv(withLab), managerArgs(withLab)...)
		if m.tlsAddr != tlsFixed || m.callhomeAddr != callhomeFixed {
			t.Fatalf("manager bound %s/%s, want fixed %s/%s", m.tlsAddr, m.callhomeAddr, tlsFixed, callhomeFixed)
		}
		managerBufs = append(managerBufs, m.buf)
		t.Cleanup(func() { _ = m.proc.terminate() })
		return m
	}

	// Boot 1: manager with callhome + PnP CA + lab network.
	boot1 := startManager(true)
	outputs1 := func() string {
		return "manager output:\n" + boot1.buf.String()
	}

	// Wizard parameters from the real lab lane over pinned TLS. The
	// body carries the (fixed) access-key secret once; it is written
	// straight to the private parameters file without printing.
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("lab CA unusable as roots")
	}
	tlsClient := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{
			RootCAs: pool, MinVersion: tls.VersionTLS12,
		}},
	}
	labReq, err := http.NewRequest(http.MethodPost,
		"https://"+tlsFixed+"/api/v2/enrollment/parameters?network-id="+restartNetwork, nil)
	if err != nil {
		t.Fatal(err)
	}
	labReq.Header.Set("Authorization", "Bearer "+adminToken)
	labResp, err := tlsClient.Do(labReq)
	if err != nil {
		t.Fatalf("lab parameters request failed: %v\n%s", err, outputs1())
	}
	labBody, _ := io.ReadAll(io.LimitReader(labResp.Body, 1<<20))
	_ = labResp.Body.Close()
	if labResp.StatusCode != http.StatusOK {
		t.Fatalf("lab parameters = %d, want 200\n%s", labResp.StatusCode, outputs1())
	}
	var labWrapper struct {
		Parameters string `json:"parameters"`
	}
	if err := json.Unmarshal(labBody, &labWrapper); err != nil {
		t.Fatal("lab parameters response is not the expected JSON shape")
	}
	params, err := url.ParseQuery(labWrapper.Parameters)
	if err != nil {
		t.Fatal("lab parameters are not a valid query string")
	}
	if params.Get("access-key-secret") != labSecret || params.Get("network-id") != restartNetwork ||
		params.Get("ca-sha256") != pin {
		t.Fatal("lab parameters do not match the seeded network/pin/fixed secret")
	}
	paramsFile := filepath.Join(tmp, "probe-parameters.json")
	paramsJSON, err := json.Marshal(labWrapper)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paramsFile, paramsJSON, 0o600); err != nil {
		t.Fatal(err)
	}

	// Enroll through the real probe binary: pinned CA download from
	// /pnp/ca/pem, manager TLS verify, private state save.
	stateDir := filepath.Join(tmp, "probe-state")
	enrollOut := &runLogBuffer{}
	enrollCtx, enrollCancel := context.WithTimeout(context.Background(), time.Minute)
	enrollCmd := exec.CommandContext(enrollCtx, probeBin, "enroll",
		"--manager", tlsFixed,
		"--parameters-file", paramsFile,
		"--state", stateDir,
		"--version", "synthetic-version",
	)
	enrollCmd.Env = e2eEnv()
	enrollCmd.Stdout = enrollOut
	enrollCmd.Stderr = enrollOut
	if err := enrollCmd.Run(); err != nil {
		enrollCancel()
		t.Fatalf("probe enroll: %v\n%s", err, enrollOut.String())
	}
	enrollCancel()
	enrolled, err := loadState(stateDir)
	if err != nil {
		t.Fatalf("load enrolled state: %v", err)
	}
	if enrolled.Secret != labSecret || enrolled.NetworkID != restartNetwork || enrolled.CASHA256 != pin {
		t.Fatal("enrolled state does not carry the seeded lab identity")
	}

	// Run WITHOUT --token-file: the initial Bearer JWT comes from the
	// bootstrap extension exchange (--initial-access-manager = the TLS
	// mux listener; callhome dials the fixed callhome port).
	startProbe := func(out *runLogBuffer) *e2eProcess {
		cmd := exec.Command(probeBin, "run",
			"--state", stateDir,
			"--manager", callhomeFixed,
			"--initial-access-manager", tlsFixed,
			"--mac", restartMAC,
			"--token-refresh-interval", "250ms",
			"--backoff-base", "50ms",
			"--backoff-cap", "500ms",
		)
		cmd.Env = e2eEnv() // strips BEACON_PROBE_TOKEN; no token file either
		cmd.Stdout = out
		cmd.Stderr = out
		p := startE2EProcess(t, cmd)
		t.Cleanup(func() { _ = p.terminate() })
		return p
	}

	probeOut := &runLogBuffer{}
	probe := startProbe(probeOut)
	probeDebug := func() string {
		return "probe output:\n" + probeOut.String() + "\nmanager output:\n" + boot1.buf.String()
	}

	// 1. Online as the enrolled identity.
	waitRestartLogCount(t, probeOut, "initial token acquired", 1, probeDebug)
	waitE2ENode(t, boot1.httpAddr, adminToken, restartMAC, "reachable", "ok", probeDebug)
	nodeBefore, found, _ := fetchE2ENode(boot1.httpAddr, adminToken, restartMAC)
	if !found || nodeBefore.NodeID != restartMAC || nodeBefore.Type != "probe" {
		t.Fatalf("unexpected online node %+v found=%v", nodeBefore, found)
	}

	// 2. Manager stopped cleanly: the probe drops, re-bootstraps into
	// the void, backs off repeatedly, and never exits.
	if err := signalCleanExitRestart(t, boot1.proc, "manager"); err != nil && runtime.GOOS != "windows" {
		t.Fatalf("manager clean stop = %v, want 0", err)
	}
	waitRestartLogCount(t, probeOut, "connection ended; reconnecting", 1, probeDebug)
	waitRestartLogCount(t, probeOut, "initial token fetch failed", 3, probeDebug)
	if probe.exited() {
		t.Fatalf("probe exited while the manager was down; output:\n%s", probeOut.String())
	}
	assertRestartNoSecrets(t, secrets, probeOut, boot1.buf)

	// 3. Manager restarted on the SAME ports with the same keys/certs
	// and the same fixed lab secret: a fresh bootstrap exchange must
	// precede the reconnect, and the same Node comes back online.
	boot2 := startManager(true)
	probeDebug2 := func() string {
		return "probe output:\n" + probeOut.String() + "\nmanager2 output:\n" + boot2.buf.String()
	}
	waitRestartLogCount(t, probeOut, "initial token acquired", 2, probeDebug2)
	waitE2ENode(t, boot2.httpAddr, adminToken, restartMAC, "reachable", "ok", probeDebug2)
	nodeAfter, found, _ := fetchE2ENode(boot2.httpAddr, adminToken, restartMAC)
	if !found || nodeAfter.NodeID != nodeBefore.NodeID {
		t.Fatalf("reconnected node = %+v found=%v, want same node-id %s", nodeAfter, found, nodeBefore.NodeID)
	}

	// 4. Clean probe exit: the Node flips offline on the restarted
	// manager.
	if err := signalCleanExitRestart(t, probe, "probe"); err != nil && runtime.GOOS != "windows" {
		t.Fatalf("probe clean exit = %v, want 0; output:\n%s", err, probeOut.String())
	}
	waitE2ENode(t, boot2.httpAddr, adminToken, restartMAC, "unreachable", "offline", probeDebug2)

	// Revocation: the network is deleted — the manager restarts on the
	// same ports/keys/certs but without the lab network, so the
	// bootstrap exchange is refused (unmounted: HTTP 404). The probe
	// keeps retrying without exiting or leaking, and no Node appears.
	if err := signalCleanExitRestart(t, boot2.proc, "manager"); err != nil && runtime.GOOS != "windows" {
		t.Fatalf("manager2 clean stop = %v, want 0", err)
	}
	boot3 := startManager(false)
	probeOut2 := &runLogBuffer{}
	probe2 := startProbe(probeOut2)
	revokeDebug := func() string {
		return "probe output:\n" + probeOut2.String() + "\nmanager3 output:\n" + boot3.buf.String()
	}
	waitRestartLogCount(t, probeOut2, "initial token fetch failed (initial access token request returned HTTP 404)", 2, revokeDebug)
	if probe2.exited() {
		t.Fatalf("probe exited after revocation instead of retrying; output:\n%s", probeOut2.String())
	}
	waitRestartNodeAbsent(t, boot3.httpAddr, adminToken, restartMAC, revokeDebug)
	assertRestartNoSecrets(t, secrets, probeOut2, boot3.buf)
	if err := signalCleanExitRestart(t, probe2, "probe"); err != nil && runtime.GOOS != "windows" {
		t.Fatalf("revoked probe clean exit = %v, want 0; output:\n%s", err, probeOut2.String())
	}
	// Still absent and still retrying-shaped output after exit.
	waitRestartNodeAbsent(t, boot3.httpAddr, adminToken, restartMAC, revokeDebug)
	if strings.Contains(probeOut2.String(), "initial token acquired") {
		t.Fatalf("revoked probe acquired a token:\n%s", probeOut2.String())
	}

	assertRestartNoSecrets(t, secrets, append([]*runLogBuffer{probeOut, probeOut2, genOut, enrollOut}, managerBufs...)...)
}
