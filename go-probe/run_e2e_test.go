// End-to-end runtime proof: a built `beacon-probe` binary runs against a
// built manager binary's real callhome listener (gen-cert lab CA, synthetic
// JWT keys, loopback only) WITHOUT --token-file: the probe enrolls through
// the manager's real lab parameters lane and exchanges its enrolled key at
// the real manager's Go Probe bootstrap extension
// (POST /controller/chagent/initial-access/access-tokens) for the initial
// Bearer JWT. The manager must show the Probe Node online in
// GET /api/v2/nodes while connected and offline after the probe exits
// cleanly on SIGTERM. No hardware, no real
// credentials: every secret here is a synthetic test value minted in-test.
//
// The test builds both binaries with the local Go toolchain, so it skips
// (rather than fails) when `go` is not on PATH or the manager tree is not
// beside this module.
package main

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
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

const e2eEnrollmentSecret = "synthetic-enrollment-secret-e2e"
const e2eMAC = "02:00:00:00:00:51"
const e2eKid = "e2e-key"

// e2eEnv returns the process environment minus beacon/probe configuration,
// plus the test's own overrides, so a developer's shell cannot leak a real
// DSN or key into the synthetic manager.
func e2eEnv(extra ...string) []string {
	deny := []string{"BEACON_PG_DSN", "BEACON_TLS_", "BEACON_PNP_", "BEACON_LAB_", "BEACON_JWT_KEYS", "BEACON_PROBE_TOKEN", "BEACON_DISCOVER_CONFIG", "C1200_"}
	var env []string
	for _, kv := range os.Environ() {
		key, _, _ := strings.Cut(kv, "=")
		skip := false
		for _, p := range deny {
			if strings.HasPrefix(key, p) {
				skip = true
				break
			}
		}
		if !skip {
			env = append(env, kv)
		}
	}
	return append(env, extra...)
}

func e2eBinaryPath(dir, name string) string {
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return filepath.Join(dir, name)
}

// buildE2EBinary runs `go build -trimpath` for dir into out with a bounded
// context. Nested builds are the price of crossing the module boundary:
// manager internals cannot be imported from go-probe, so the real-manager
// proof drives the real binaries.
func buildE2EBinary(t *testing.T, goBin, dir, out string, pkgs ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	args := append([]string{"build", "-trimpath", "-o", out}, pkgs...)
	cmd := exec.CommandContext(ctx, goBin, args...)
	cmd.Dir = dir
	cmd.Env = e2eEnv("CGO_ENABLED=0")
	outBuf := &runLogBuffer{}
	cmd.Stdout = outBuf
	cmd.Stderr = outBuf
	if err := cmd.Run(); err != nil {
		t.Fatalf("build %s in %s: %v\n%s", pkgs, dir, err, outBuf.String())
	}
}

type e2eClaims struct {
	Iss    string `json:"iss"`
	CID    string `json:"cid"`
	AppVer string `json:"appver"`
	Aud    string `json:"aud"`
	IAT    int64  `json:"iat"`
	Exp    int64  `json:"exp"`
}

// signE2EJWT mints the HS256 shape the manager verifies (northbound.Sign
// mirror; the signing key is a synthetic in-test secret). Values are never
// logged.
func signE2EJWT(t *testing.T, kid string, secret []byte, cid string) string {
	t.Helper()
	now := time.Now()
	hdr, err := json.Marshal(map[string]string{"alg": "HS256", "kid": kid, "typ": "JWT"})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(e2eClaims{
		Iss: "beacon-manager", CID: cid, AppVer: "synthetic-e2e",
		Aud: "business-dashboard.cisco.com",
		IAT: now.Add(-time.Minute).Unix(), Exp: now.Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(enc))
	return enc + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

type e2eNode struct {
	NodeID       string `json:"node-id"`
	Type         string `json:"type"`
	Reachability string `json:"reachability"`
	Health       string `json:"health"`
}

func fetchE2ENode(httpAddr, token, mac string) (e2eNode, bool, string) {
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}}
	req, err := http.NewRequest(http.MethodGet, "http://"+httpAddr+"/api/v2/nodes?size=100", nil)
	if err != nil {
		return e2eNode{}, false, err.Error()
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		return e2eNode{}, false, err.Error()
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20+1))
	if err != nil {
		return e2eNode{}, false, err.Error()
	}
	if resp.StatusCode != http.StatusOK {
		return e2eNode{}, false, resp.Status + " " + string(body)
	}
	var page struct {
		Data []e2eNode `json:"data"`
	}
	if err := json.Unmarshal(body, &page); err != nil {
		return e2eNode{}, false, err.Error()
	}
	for _, n := range page.Data {
		if n.NodeID == mac {
			return n, true, resp.Status
		}
	}
	return e2eNode{}, false, resp.Status + " " + string(body)
}

func waitE2ENode(t *testing.T, httpAddr, token, mac, wantReach, wantHealth string, debug func() string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	var last e2eNode
	var (
		ok   bool
		hint string
	)
	for time.Now().Before(deadline) {
		last, ok, hint = fetchE2ENode(httpAddr, token, mac)
		if ok && last.Type == "probe" && last.Reachability == wantReach && last.Health == wantHealth {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	extra := ""
	if debug != nil {
		extra = "\n" + debug()
	}
	t.Fatalf("probe node never reached %s/%s in 30s (found=%v last=%+v hint=%s)%s", wantReach, wantHealth, ok, last, hint, extra)
}

// e2eProcess is a started child whose Wait runs exactly once in its own
// goroutine; done closes when it exits and err is then safe to read from
// any number of waiters. Multiple selects on done cannot deadlock.
type e2eProcess struct {
	cmd  *exec.Cmd
	done chan struct{}
	err  error
}

func startE2EProcess(t *testing.T, cmd *exec.Cmd) *e2eProcess {
	t.Helper()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	p := &e2eProcess{cmd: cmd, done: make(chan struct{})}
	go func() {
		p.err = cmd.Wait()
		close(p.done)
	}()
	return p
}

func (p *e2eProcess) exited() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

// terminate asks the child to exit (SIGTERM on Unix; terminate on Windows,
// where Go's os.Process.Signal cannot deliver SIGINT/SIGTERM to a child),
// waits briefly, then kills. It returns the Wait result.
func (p *e2eProcess) terminate() error {
	if p.exited() {
		return p.err
	}
	if runtime.GOOS == "windows" {
		_ = p.cmd.Process.Kill()
	} else {
		if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
			_ = p.cmd.Process.Kill()
		}
	}
	select {
	case <-p.done:
	case <-time.After(10 * time.Second):
		_ = p.cmd.Process.Kill()
		<-p.done
	}
	return p.err
}

func TestRunProbeEndToEndRealManagerOnlineOffline(t *testing.T) {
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

	secret := []byte("synthetic-e2e-signing-secret-32b!")
	adminToken := signE2EJWT(t, e2eKid, secret, "e2e-admin")

	// Real manager: plain-HTTP northbound plus the real callhome TLS
	// listener on ephemeral loopback ports (bound addresses are read from
	// its stdout lines, never guessed).
	mgrCmd := exec.Command(managerBin,
		"--addr", "127.0.0.1:0",
		"--tls-addr", "127.0.0.1:0",
		"--tls-cert", filepath.Join(certDir, "server.pem"),
		"--tls-key", filepath.Join(certDir, "server.key"),
		"--pnp-ca-pem", filepath.Join(certDir, "ca.pem"),
		"--lab-network", "e2e-network",
		"--lab-network-name", "e2e",
		"--callhome-addr", "127.0.0.1:0",
		"--callhome-cert", filepath.Join(certDir, "server.pem"),
		"--callhome-key", filepath.Join(certDir, "server.key"),
	)
	mgrCmd.Env = e2eEnv("BEACON_JWT_KEYS=" + e2eKid + ":" + base64.StdEncoding.EncodeToString(secret))
	mgrStdout, err := mgrCmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	mgrBuf := &runLogBuffer{}
	mgrCmd.Stderr = mgrBuf
	manager := startE2EProcess(t, mgrCmd)
	t.Cleanup(func() { _ = manager.terminate() })
	lines := make(chan string, 64)
	go func() {
		sc := bufio.NewScanner(mgrStdout)
		sc.Buffer(make([]byte, 64*1024), 1<<20)
		for sc.Scan() {
			line := sc.Text()
			_, _ = mgrBuf.Write([]byte(line + "\n"))
			lines <- line
		}
	}()
	var httpAddr, callhomeAddr, tlsAddr string
	deadline := time.After(30 * time.Second)
	for httpAddr == "" || callhomeAddr == "" || tlsAddr == "" {
		select {
		case <-manager.done:
			t.Fatalf("manager exited early: %v\n%s", manager.err, mgrBuf.String())
		case <-deadline:
			t.Fatalf("manager listeners never came up\n%s", mgrBuf.String())
		case line := <-lines:
			switch {
			case strings.HasPrefix(line, "beacon-manager callhome listening on "):
				callhomeAddr = strings.TrimSpace(strings.TrimPrefix(line, "beacon-manager callhome listening on "))
			case strings.HasPrefix(line, "beacon-manager listening on ") && !strings.Contains(line, "(backend="):
				httpAddr = strings.TrimSpace(strings.TrimPrefix(line, "beacon-manager listening on "))
			case strings.HasPrefix(line, "beacon-manager startup "):
				// Current manager emits one structured startup line
				// (backend, addr, tls_addr, callhome_addr, counts). Parse
				// addresses from it so this test does not depend on the
				// older ad-hoc listening lines.
				for _, field := range strings.Fields(line) {
					k, v, ok := strings.Cut(field, "=")
					if !ok {
						continue
					}
					switch k {
					case "addr":
						httpAddr = v
					case "tls_addr":
						if v != "-" && v != "" {
							tlsAddr = v
						}
					case "callhome_addr":
						if v != "-" && v != "" {
							callhomeAddr = v
						}
					}
				}
			}
		}
	}

	// Real lab enrollment: fetch the parameter set (access key id +
	// secret for e2e-network) from the manager's lab lane over its TLS
	// listener, pinned by the gen-cert CA. The response body carries the
	// secret once; it is never printed or included in failures/output.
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
		"https://"+tlsAddr+"/api/v2/enrollment/parameters?network-id=e2e-network", nil)
	if err != nil {
		t.Fatal(err)
	}
	labReq.Header.Set("Authorization", "Bearer "+adminToken)
	labResp, err := tlsClient.Do(labReq)
	if err != nil {
		t.Fatalf("lab parameters request failed: %v", err)
	}
	labBody, _ := io.ReadAll(io.LimitReader(labResp.Body, 1<<20))
	_ = labResp.Body.Close()
	if labResp.StatusCode != http.StatusOK {
		t.Fatalf("lab parameters = %d, want 200", labResp.StatusCode)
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
	labKeyID, labSecret := params.Get("access-key-id"), params.Get("access-key-secret")
	if labKeyID == "" || labSecret == "" || params.Get("network-id") != "e2e-network" ||
		params.Get("ca-sha256") != pin {
		t.Fatal("lab parameters do not match the seeded network/pin")
	}

	// Enrolled probe identity for this manager/callhome endpoint, saved
	// through the real saveState path (0600 file, exclusive create). The
	// enrolled key pair is the lab-issued one, so the initial-access
	// extension on the same manager can exchange it for the first JWT.
	stateDir := filepath.Join(tmp, "probe-state")
	enrollment := Enrollment{
		Manager: callhomeAddr, NetworkID: "e2e-network", NetworkName: "e2e",
		KeyID: labKeyID, Secret: labSecret,
		CASHA256: pin, CAPEM: string(caPEM),
		ProductID: "L-CBD-PRB=", Version: "synthetic-version",
	}
	if err := saveState(stateDir, enrollment); err != nil {
		t.Fatal(err)
	}

	// The probe binary, run as an operator would in the split-port lab
	// topology: enrollment state only, NO --token-file. The initial
	// Bearer JWT is fetched from the manager's initial-access extension
	// (--initial-access-manager = the TLS mux listener; callhome dials
	// the enrolled callhome address), then token-request refreshes it
	// against the real manager repeatedly.
	probeOut := &runLogBuffer{}
	probeCmd := exec.Command(probeBin, "run",
		"--state", stateDir,
		"--initial-access-manager", tlsAddr,
		"--mac", e2eMAC,
		"--token-refresh-interval", "250ms",
		"--backoff-base", "50ms",
		"--backoff-cap", "500ms",
	)
	probeCmd.Env = e2eEnv()
	probeCmd.Stdout = probeOut
	probeCmd.Stderr = probeOut
	probe := startE2EProcess(t, probeCmd)
	t.Cleanup(func() { _ = probe.terminate() })

	outputs := func() string {
		return "probe output:\n" + probeOut.String() + "\nmanager output:\n" + mgrBuf.String()
	}

	// Online: GET /api/v2/nodes shows the Probe Node reachable/ok.
	waitE2ENode(t, httpAddr, adminToken, e2eMAC, "reachable", "ok", outputs)

	// Shutdown. On Unix this is the real operator path: SIGTERM must exit
	// the probe cleanly (code 0). Go's os.Process.Signal cannot deliver
	// interrupts to a child on Windows, so there the probe is terminated
	// and only the manager-side offline transition is asserted; the
	// clean-exit code path itself is covered above on Unix and by the
	// in-process context-cancel tests on every platform.
	if runtime.GOOS == "windows" {
		t.Log("windows: terminating probe child (os.Process.Signal unsupported for children); clean SIGTERM exit proven on unix")
		_ = probe.terminate()
	} else {
		if err := probe.cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatalf("could not SIGTERM probe: %v", err)
		}
		select {
		case <-probe.done:
			if probe.err != nil {
				t.Fatalf("probe exit after SIGTERM = %v, want clean 0; output:\n%s", probe.err, probeOut.String())
			}
		case <-time.After(15 * time.Second):
			t.Fatalf("probe ignored SIGTERM; output:\n%s", probeOut.String())
		}
	}

	// Offline: the same Node flips unreachable/offline on disconnect.
	waitE2ENode(t, httpAddr, adminToken, e2eMAC, "unreachable", "offline", outputs)

	combined := probeOut.String() + mgrBuf.String() + genOut.String()
	for _, secretVal := range []string{labSecret, adminToken, e2eEnrollmentSecret} {
		if strings.Contains(combined, secretVal) {
			t.Fatal("secret leaked into probe/manager output")
		}
	}
	if strings.Contains(combined, "PRIVATE KEY") {
		t.Fatal("key material leaked into output")
	}
}
