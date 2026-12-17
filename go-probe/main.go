// beacon-probe bootstraps a vendor-independent Probe identity and, via
// `run`, keeps a read-only callhome Connection to the manager open.
package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/MTG-Thomas/beacon/go-probe/snmp"
)

const maxInput = 1 << 20

type Enrollment struct {
	Manager     string `json:"manager"`
	NetworkID   string `json:"networkId"`
	NetworkName string `json:"networkName"`
	KeyID       string `json:"keyId"`
	Secret      string `json:"secret"`
	CASHA256    string `json:"caSHA256"`
	CAPEM       string `json:"caPEM"`
	ProductID   string `json:"productId"`
	Version     string `json:"version"`
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "beacon-probe:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: beacon-probe enroll|verify|status|poll|run [flags]")
	}
	if args[0] == "poll" {
		return runPoll(args[1:], out)
	}
	if args[0] == "run" {
		return runRun(args[1:], out)
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(out)
	state := fs.String("state", "state", "private state directory (Linux: mode 0700)")
	manager := fs.String("manager", "", "manager hostname or host:port")
	params := fs.String("parameters-file", "", "private file containing wizard parameters or JSON {parameters:...}")
	version := fs.String("version", "2.12.1.20260729", "Probe UDI version")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	switch args[0] {
	case "enroll":
		if *params == "" {
			return errors.New("--parameters-file is required")
		}
		data, err := readPrivate(*params)
		if err != nil {
			return err
		}
		e, uri, err := parseParameters(*manager, *version, data)
		if err != nil {
			return err
		}
		ca, err := downloadCA(ctx, e.Manager, uri, e.CASHA256)
		if err != nil {
			return err
		}
		e.CAPEM = string(ca)
		if err = verifyManager(ctx, e); err != nil {
			return err
		}
		if err = saveState(*state, e); err != nil {
			return err
		}
		fmt.Fprintln(out, "Enrollment identity saved; manager TLS verified. Start the Probe with 'beacon-probe run'.")
	case "verify", "status":
		e, err := loadState(*state)
		if err != nil {
			return err
		}
		if args[0] == "verify" {
			if err = verifyManager(ctx, e); err != nil {
				return err
			}
		}
		// Never serialize Enrollment to output: it contains a long-lived secret.
		return json.NewEncoder(out).Encode(struct {
			Manager, NetworkID, ProductID, Version string
			TLSVerified, CallhomeImplemented       bool
		}{e.Manager, e.NetworkID, e.ProductID, e.Version, args[0] == "verify", true})
	default:
		return errors.New("unknown command (expected enroll, verify, status, poll, or run)")
	}
	return nil
}

// runPoll implements the short-lived SNMP worker: one explicit unicast
// target plus caller-assigned stable target-id in, one JSON observation
// out. Community comes from the environment and never appears in output
// or errors. No state, no scan, no SET.
func runPoll(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("poll", flag.ContinueOnError)
	fs.SetOutput(out)
	host := fs.String("host", "", "explicit SNMP target host (single unicast target, no scan)")
	port := fs.Int("port", 161, "SNMP target UDP port")
	targetID := fs.String("target-id", "", "stable target identity assigned by the caller")
	communityEnv := fs.String("community-env", snmp.DefaultEnvKey, "environment variable holding the SNMPv2c community")
	timeoutSec := fs.Float64("timeout", 3, "SNMP timeout in seconds, (0,30]")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if strings.TrimSpace(*host) == "" || strings.TrimSpace(*targetID) == "" {
		return errors.New("poll requires --host and --target-id")
	}
	if *port < 1 || *port > 65535 {
		return errors.New("poll requires a valid --port")
	}
	if *timeoutSec <= 0 || *timeoutSec > 30 {
		return errors.New("poll requires --timeout in (0,30]")
	}
	community, err := snmp.CommunityFromEnv(*communityEnv)
	if err != nil {
		return err
	}
	obs, err := snmp.Collect(*host, *port, *targetID, community, time.Duration(*timeoutSec*float64(time.Second)))
	if err != nil {
		// Never print community values, packets, or credentials on failure.
		return errors.New("poll: observation failed")
	}
	return json.NewEncoder(out).Encode(obs)
}

func parseParameters(manager, version string, data []byte) (Enrollment, string, error) {
	e := Enrollment{Manager: manager, ProductID: "L-CBD-PRB=", Version: version}
	if _, err := managerURL(manager); err != nil {
		return e, "", err
	}
	raw := strings.TrimSpace(string(data))
	if strings.HasPrefix(raw, "{") {
		var wrapper struct {
			Parameters string `json:"parameters"`
		}
		if json.Unmarshal(data, &wrapper) != nil {
			return e, "", errors.New("invalid parameters JSON")
		}
		raw = wrapper.Parameters
	}
	q, err := url.ParseQuery(raw)
	if err != nil {
		return e, "", errors.New("invalid parameters query encoding")
	}
	for _, k := range []string{"ca-uri", "ca-sha256", "access-key-id", "access-key-secret", "network-id", "network-name"} {
		if len(q[k]) != 1 || q.Get(k) == "" {
			return e, "", fmt.Errorf("missing or duplicate parameter %s", k)
		}
	}
	hash, err := hex.DecodeString(q.Get("ca-sha256"))
	if err != nil || len(hash) != sha256.Size {
		return e, "", errors.New("ca-sha256 must be 64 hexadecimal characters")
	}
	uri, err := url.Parse(q.Get("ca-uri"))
	if err != nil || uri.IsAbs() || uri.Host != "" || uri.User != nil || uri.Path != "/pnp/ca/pem" || uri.RawQuery != "" || uri.Fragment != "" {
		return e, "", errors.New("ca-uri must be /pnp/ca/pem")
	}
	e.CASHA256 = hex.EncodeToString(hash)
	e.KeyID = q.Get("access-key-id")
	e.Secret = q.Get("access-key-secret")
	e.NetworkID = q.Get("network-id")
	e.NetworkName = q.Get("network-name")
	return e, uri.Path, nil
}

func managerURL(manager string) (*url.URL, error) {
	u, err := url.Parse("https://" + manager)
	if err != nil || u.Host == "" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("manager must be a hostname or host:port")
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return nil, errors.New("invalid manager port")
		}
	}
	return u, nil
}

func downloadCA(ctx context.Context, manager, uri, pin string) ([]byte, error) {
	u, err := managerURL(manager)
	if err != nil {
		return nil, err
	}
	u.Path = uri
	// This unauthenticated bootstrap fetch carries no credentials. Trust comes
	// exclusively from the out-of-band SHA256 pin, checked before any use.
	tr := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}}
	defer tr.CloseIdleConnections()
	c := &http.Client{Transport: tr, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("CA redirects are forbidden") }}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	resp, err := c.Do(req)
	if err != nil {
		return nil, errors.New("CA download failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("CA download returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxInput+1))
	if err != nil || len(data) > maxInput {
		return nil, errors.New("CA response unreadable or too large")
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != pin {
		return nil, errors.New("CA SHA256 mismatch")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, errors.New("CA response contains no certificates")
	}
	return data, nil
}

func verifyManager(ctx context.Context, e Enrollment) error {
	u, err := managerURL(e.Manager)
	if err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(e.CAPEM))
	if hex.EncodeToString(sum[:]) != e.CASHA256 {
		return errors.New("stored CA SHA256 mismatch")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(e.CAPEM)) {
		return errors.New("invalid stored CA")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second}, Config: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: u.Hostname()}}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return fmt.Errorf("manager TLS verification failed: %w", err)
	}
	return conn.Close()
}

func readPrivate(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot open private input file")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, errors.New("private input must be a regular file")
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0077 != 0 {
		return nil, errors.New("private file must not grant group or other access")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxInput+1))
	if err != nil || len(data) > maxInput {
		return nil, errors.New("private input unreadable or too large")
	}
	return data, nil
}

func saveState(dir string, e Enrollment) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() {
		return errors.New("state path must be a directory")
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0077 != 0 {
		return errors.New("state directory must not grant group or other access")
	}
	path := filepath.Join(dir, "enrollment.json")
	if _, err = os.Lstat(path); err == nil {
		return errors.New("state already exists; refusing to overwrite identity")
	} else if !os.IsNotExist(err) {
		return err
	}
	data, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		return err
	}
	// O_EXCL prevents concurrent enrollments from replacing an existing identity.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		f.Close()
		if !ok {
			os.Remove(path)
		}
	}()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	ok = true
	return nil
}

func loadState(dir string) (Enrollment, error) {
	var e Enrollment
	data, err := readPrivate(filepath.Join(dir, "enrollment.json"))
	if err != nil {
		return e, err
	}
	if json.Unmarshal(data, &e) != nil || e.KeyID == "" || e.Secret == "" || e.NetworkID == "" || e.ProductID != "L-CBD-PRB=" {
		return e, errors.New("invalid enrollment state")
	}
	return e, nil
}
