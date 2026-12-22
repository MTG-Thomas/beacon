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
	"strings"
	"time"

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
	enc := json.NewEncoder(out)
	if !*snapshot {
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}
	return writeSGSnapshot(enc, host, *pin, res)
}

var (
	snapshotID           = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	serialID             = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,63}$`)
	sgModelID            = regexp.MustCompile(`^(?:SG300-28PP|SG300-28)$`)
	firmwareID           = regexp.MustCompile(`^[0-9]{1,5}(\.[0-9]{1,5}){2,3}$`)
	portID               = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9./:_-]{0,63}$`)
	sgModelInDescription = regexp.MustCompile(`\b(?:SG300-28PP|SG300-28)\b`)
)

type snapshotPort struct {
	Name   string `json:"name"`
	Status string `json:"status"`
}

// writeSGSnapshot projects only the bounded poll fields. Do not forward the
// driver result, which includes trust and session metadata.
func writeSGSnapshot(enc *json.Encoder, host, pin string, res sg300.SGSnapshotResult) error {
	if !res.LoggedOut || res.ObservedPinSHA256 == "" || !strings.EqualFold(strings.TrimSpace(pin), res.ObservedPinSHA256) {
		return fmt.Errorf("snapshot requires a pinned read with confirmed logout")
	}
	if res.ObservedAt.IsZero() {
		return fmt.Errorf("missing snapshot observation time")
	}
	model, err := snapshotModel(res.System)
	if err != nil {
		return err
	}
	info := res.System
	ports, err := reportedPorts(res.Ports)
	if err != nil {
		return err
	}
	return enc.Encode(map[string]any{
		"schema_version": 1, "target_id": res.TargetID, "target": host,
		"observed_at": res.ObservedAt.UTC(), "protocol": "sg-xml",
		"fields": map[string]any{
			"name": info.SystemName, "serial": info.SerialNumber, "model": model,
			"firmware": info.FirmwareVersion, "ports": ports,
		},
	})
}

func snapshotModel(info sg300.SystemInfo) (string, error) {
	description := strings.ToUpper(strings.TrimSpace(info.SystemDescription))
	matches := sgModelInDescription.FindAllString(description, -1)
	unique := make(map[string]bool, len(matches))
	for _, match := range matches {
		unique[match] = true
	}
	if len(unique) != 1 {
		return "", fmt.Errorf("invalid snapshot system identity or firmware")
	}
	var model string
	for match := range unique {
		model = match
	}
	if len(info.SystemName) > 128 || !snapshotID.MatchString(info.SystemName) || !serialID.MatchString(info.SerialNumber) ||
		!sgModelID.MatchString(model) || !firmwareID.MatchString(info.FirmwareVersion) {
		return "", fmt.Errorf("invalid snapshot system identity or firmware")
	}
	return model, nil
}

func reportedPorts(interfaces []sg300.SGSnapshotPort) ([]snapshotPort, error) {
	if len(interfaces) == 0 || len(interfaces) > 256 {
		return nil, fmt.Errorf("snapshot requires 1 to 256 interfaces")
	}
	ports := make([]snapshotPort, 0, len(interfaces))
	seen := make(map[string]bool, len(interfaces))
	for _, iface := range interfaces {
		key := strings.ToLower(iface.Name)
		if !portID.MatchString(iface.Name) || seen[key] {
			return nil, fmt.Errorf("invalid or duplicate snapshot interface name")
		}
		seen[key] = true
		var status string
		switch strings.ToLower(iface.Status) {
		case "1", "up":
			status = "up"
		case "2", "down":
			status = "down"
		case "", "6", "unknown":
			status = "unknown"
		default:
			return nil, fmt.Errorf("invalid snapshot interface status")
		}
		ports = append(ports, snapshotPort{Name: iface.Name, Status: status})
	}
	return ports, nil
}
