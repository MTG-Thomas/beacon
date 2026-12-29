// Command sgread is a minimal, read-only Cisco SG300 pilot reader used for
// hardware qualification through the bounded runner. It prints one JSON result
// and performs no writes.
//
// It wraps the shared manager XML driver with the SG300 dialect (two-hop
// session prefix discovery, encrypted login without a login token and config/wcd
// data views).
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"regexp"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/collection"
	"github.com/MTG-Thomas/beacon/manager/internal/sg300"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "sgread:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("sgread", flag.ContinueOnError)
	base := fs.String("base-url", "", "explicit device origin, e.g. https://192.0.2.79")
	target := fs.String("target-id", "sg300", "caller-assigned stable identity")
	pin := fs.String("pin-sha256", "", "hex leaf-cert SHA-256 pin (required)")
	snapshot := fs.Bool("snapshot", false, "emit one sg-xml poll for Bifrost (requires --target-id and HTTPS IP origin)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments")
	}
	var host string
	if *snapshot {
		var explicitID bool
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "target-id" {
				explicitID = true
			}
		})
		if !explicitID || !snapshotID.MatchString(*target) {
			return fmt.Errorf("--snapshot requires an explicit valid --target-id")
		}
		u, err := url.Parse(*base)
		if err != nil || u.Scheme != "https" || u.User != nil || net.ParseIP(u.Hostname()) == nil ||
			(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
			return fmt.Errorf("--snapshot requires --base-url to be an HTTPS IP origin")
		}
		host = u.Hostname()
	}
	user := os.Getenv("SG_USER")
	pass := os.Getenv("SG_PASSWORD")
	if user == "" || pass == "" {
		return fmt.Errorf("SG_USER and SG_PASSWORD are required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	c, err := sg300.New(sg300.Config{
		BaseURL:   *base,
		TargetID:  *target,
		PinSHA256: *pin,
		Timeout:   6 * time.Second,
	})
	if err != nil {
		return err
	}
	res, err := c.ReadSGSnapshot(ctx, user, pass)
	if err != nil {
		if *snapshot {
			// A device-supplied status message may contain sensitive data.
			return fmt.Errorf("snapshot read or logout failed")
		}
		return err
	}
	if !*snapshot {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}
	body, err := collection.SGSnapshot(host, *pin, res)
	if err != nil {
		return err
	}
	_, err = out.Write(body)
	return err
}

var snapshotID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
