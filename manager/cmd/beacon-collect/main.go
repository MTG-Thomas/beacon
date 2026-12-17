// Command beacon-collect reads one assigned C1200 over pinned HTTPS and
// delivers its signed v3 observation directly to a Beacon Fleet manager.
package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/c1200"
	"github.com/MTG-Thomas/beacon/manager/internal/collection"
	"github.com/MTG-Thomas/beacon/manager/internal/fleet"
	"github.com/MTG-Thomas/beacon/manager/internal/observationpull"
)

type config struct {
	site, target, ip, model, serial, pin         string
	manager, caFile, keyFile, userFile, passFile string
	interval                                     time.Duration
}

var id = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,84}$`)

func parse(args []string, help io.Writer) (config, error) {
	var c config
	fs := flag.NewFlagSet("beacon-collect", flag.ContinueOnError)
	// Don't echo an unexpected argument (which may contain a secret).
	fs.SetOutput(io.Discard)
	fs.StringVar(&c.site, "site", "", "assigned Fleet site ID")
	fs.StringVar(&c.target, "target-id", "", "assigned switch ID")
	fs.StringVar(&c.ip, "ip", "", "single canonical switch IP (HTTPS port 443)")
	fs.StringVar(&c.model, "model", "", "expected C1200 base product ID")
	fs.StringVar(&c.serial, "serial", "", "expected serial number")
	fs.StringVar(&c.pin, "pin-sha256", "", "switch leaf certificate SHA-256 in hex")
	fs.StringVar(&c.manager, "manager", "", "Beacon HTTPS origin")
	fs.StringVar(&c.caFile, "manager-ca-file", "", "PEM manager CA bundle")
	fs.StringVar(&c.keyFile, "site-key-file", "", "file with a single base64 site key")
	fs.StringVar(&c.userFile, "user-file", "", "switch username file")
	fs.StringVar(&c.passFile, "password-file", "", "switch password file")
	fs.DurationVar(&c.interval, "interval", 0, "optional start interval, e.g. 10m (default one read)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fs.SetOutput(help)
			fmt.Fprintln(help, "Usage: beacon-collect [flags] (all except --interval required)")
			fs.PrintDefaults()
			return c, err
		}
		return c, errors.New("invalid option, see --help")
	}
	addr, err := netip.ParseAddr(c.ip)
	if err != nil || !addr.IsGlobalUnicast() || addr.Is4In6() || addr.Zone() != "" || addr.String() != c.ip {
		return c, errors.New("expected one canonical unicast IP")
	}
	if fs.NArg() != 0 || !id.MatchString(c.site) || !id.MatchString(c.target) || !collection.ValidIdentity(c.model, c.serial) {
		return c, errors.New("expected site, target ID, model and serial with no positional arguments")
	}
	if c.interval != 0 && c.interval < time.Minute {
		return c, errors.New("interval must be zero or at least one minute")
	}
	return c, nil
}

// Read a single bounded line without trimming significant password spaces.
func line(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(b) > 4096 {
		return ""
	}
	s := strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
	if strings.ContainsAny(s, "\x00\r\n") {
		return ""
	}
	return s
}

func (c config) collect(ctx context.Context, client *c1200.Client, out io.Writer) error {
	intake, err := observationpull.NewIntake(c.manager, c.caFile)
	if err != nil {
		return err
	}
	key, err := base64.StdEncoding.Strict().DecodeString(line(c.keyFile))
	if err != nil || len(key) != 32 {
		return errors.New("expected one base64-encoded 32-byte site key")
	}
	user, pass := line(c.userFile), line(c.passFile)
	if user == "" || pass == "" {
		return errors.New("missing or invalid switch credential file")
	}

	readCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	res, err := client.ReadInterfaceDetails(readCtx, user, pass)
	cancel()
	if err != nil {
		return errors.New("pinned read or logout failed")
	}
	model, err := collection.SnapshotModel(res.System)
	if err != nil || model != c.model || res.System.SerialNumber != c.serial {
		return errors.New("unexpected switch identity")
	}
	body, err := collection.PortSnapshot(c.ip, c.target, res)
	if err != nil {
		return err
	}

	// Allocate one ID per successful read. The same ID covers the MAC, request
	// and receipt. No timeout or ambiguous response ever triggers a replay.
	var b [16]byte
	rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	run := fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("beacon.observation/v1\n" + c.site + "\n" + run + "\n"))
	mac.Write(body)
	receipt, err := intake.Submit(ctx, c.site, run, "sha256="+hex.EncodeToString(mac.Sum(nil)), body)
	if err != nil {
		return fmt.Errorf("run %s has no verified receipt: %w", run, err)
	}
	if err := json.NewEncoder(out).Encode(struct {
		Run string `json:"run_id"`
		*fleet.Receipt
	}{run, receipt}); err != nil {
		return fmt.Errorf("run %s accepted but receipt output failed", run)
	}
	return nil
}

// A synchronous timer skips missed ticks. An error stops collection even
// in interval mode so operators can reconcile an uncertain delivery.
func schedule(ctx context.Context, interval time.Duration, once func() error) error {
	for ctx.Err() == nil {
		started := time.Now()
		if err := once(); err != nil || interval == 0 {
			return err
		}
		delay := interval - time.Since(started)%interval
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(delay):
		}
	}
	return nil
}

func run(ctx context.Context, args []string, out io.Writer) error {
	c, err := parse(args, out)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	if err != nil {
		return err
	}
	origin := "https://" + netip.AddrPortFrom(netip.MustParseAddr(c.ip), 443).String()
	return schedule(ctx, c.interval, func() error {
		// Each session has its own TLS transport and cookie jar.
		client, err := c1200.New(c1200.Config{BaseURL: origin, TargetID: c.target, PinSHA256: c.pin})
		if err != nil {
			return errors.New("expected a 64-digit hexadecimal SHA-256 leaf pin")
		}
		return c.collect(ctx, client, out)
	})
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
