// Command cbsread is a minimal, read-only Cisco Business CBS250/CBS350 pilot
// reader used for hardware qualification through the bounded runner. It prints
// one JSON result and performs no writes.
//
// It wraps the shared manager XML driver with the CBS dialect (session prefix
// discovery and encrypted login handshake).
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

	"github.com/MTG-Thomas/beacon/manager/internal/cbs"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "cbsread:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("cbsread", flag.ContinueOnError)
	base := fs.String("base-url", "", "explicit device origin, e.g. https://192.0.2.79")
	target := fs.String("target-id", "cbs", "caller-assigned stable identity")
	pin := fs.String("pin-sha256", "", "hex leaf-cert SHA-256 pin (required)")
	full := fs.Bool("full", false, "also read system identity, all interfaces, and LLDP/CDP/ARP neighbors")
	snapshot := fs.Bool("snapshot", false, "emit one cbs-xml poll for Bifrost (requires --target-id and HTTPS IP origin, excludes --full)")
	details := fs.Bool("port-details", false, "use Ethernet link and configuration evidence (requires --snapshot, schema v2)")
	interfaces := fs.Bool("interface-details", false, "include routed VLANs, LAG IDs and PoE negotiation (requires --snapshot, schema v3)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments")
	}
	var host string
	if *details && *interfaces {
		return fmt.Errorf("--port-details and --interface-details are mutually exclusive")
	}
	if (*details || *interfaces) && !*snapshot {
		return fmt.Errorf("interface and port details require --snapshot")
	}
	if *snapshot {
		if *full {
			return fmt.Errorf("--snapshot and --full are mutually exclusive")
		}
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
	user := os.Getenv("CBS_USER")
	pass := os.Getenv("CBS_PASSWORD")
	if user == "" || pass == "" {
		return fmt.Errorf("CBS_USER and CBS_PASSWORD are required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	c, err := cbs.New(cbs.Config{
		BaseURL:   *base,
		TargetID:  *target,
		PinSHA256: *pin,
		Timeout:   6 * time.Second,
	})
	if err != nil {
		return err
	}
	enc := json.NewEncoder(out)
	if !*snapshot {
		enc.SetIndent("", "  ")
	}
	if !*full && !*snapshot {
		res, err := c.Read(ctx, user, pass)
		if err != nil {
			return err
		}
		return enc.Encode(res)
	}

	if *details || *interfaces {
		read := c.ReadPorts
		if *interfaces {
			read = c.ReadInterfaceDetails
		}
		res, err := read(ctx, user, pass)
		if err != nil {
			return fmt.Errorf("port snapshot read or logout failed")
		}
		return writePortSnapshot(out, host, *target, res)
	}
	all, err := c.ReadAll(ctx, user, pass)
	if err != nil {
		if *snapshot {
			// A device-supplied status message may contain sensitive data.
			return fmt.Errorf("snapshot read or logout failed")
		}
		return err
	}
	if *snapshot {
		return writeSnapshot(enc, host, *pin, all)
	}
	type summary struct {
		Target         string `json:"target_id"`
		System         any    `json:"system"`
		Interfaces     int    `json:"interface_count"`
		IPv4           int    `json:"ipv4_count"`
		Neighbors      int    `json:"neighbor_count"`
		InventoryNodes int    `json:"inventory_observations"`
		TopologyLinks  int    `json:"topology_observations"`
		Pin            string `json:"observed_pin_sha256"`
		LoggedOut      bool   `json:"logged_out"`
		SampleIfaces   []any  `json:"sample_interfaces"`
		SampleLinks    []any  `json:"sample_topology"`
	}
	s := summary{
		Target:         all.TargetID,
		System:         all.System,
		Interfaces:     len(all.Interfaces),
		IPv4:           len(all.IPv4Interfaces),
		Neighbors:      len(all.Neighbors),
		InventoryNodes: len(all.Observations),
		TopologyLinks:  len(all.TopologyObservations),
		Pin:            all.ObservedPinSHA256,
		LoggedOut:      all.LoggedOut,
	}
	for i, iface := range all.Interfaces {
		if i == 3 {
			break
		}
		s.SampleIfaces = append(s.SampleIfaces, iface)
	}
	for i, link := range all.TopologyObservations {
		if i == 3 {
			break
		}
		s.SampleLinks = append(s.SampleLinks, link)
	}
	return enc.Encode(s)
}

var (
	snapshotID            = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	serialID              = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,63}$`)
	cbsModelID            = regexp.MustCompile(`^(?:CBS(?:250|350)-[1-9][0-9]?[A-Z]{1,3}(?:-[A-Z])?-(?:[1-9][0-9]?[A-Z]{1,2}|D)|CBS350-(?:8XT|12XS|12XT|16XTS|24XS|24XT|24XTS))$`)
	firmwareID            = regexp.MustCompile(`^[0-9]{1,5}(\.[0-9]{1,5}){2,3}$`)
	portID                = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9./:_-]{0,63}$`)
	cbsModelInDescription = regexp.MustCompile(`\b(?:CBS(?:250|350)-[1-9][0-9]?[A-Z]{1,3}(?:-[A-Z])?-(?:[1-9][0-9]?[A-Z]{1,2}|D)|CBS350-(?:8XT|12XS|12XT|16XTS|24XS|24XT|24XTS))\b`)
)

type snapshotPort struct {
	Name   string `json:"name"`
	Status string `json:"status"`
}

// writeSnapshot projects only the bounded poll fields. Do not forward the
// driver result, which includes neighboring devices, addresses and trust data.
func writeSnapshot(enc *json.Encoder, host, pin string, all cbs.AllResult) error {
	if !all.LoggedOut || all.ObservedPinSHA256 == "" || !strings.EqualFold(strings.TrimSpace(pin), all.ObservedPinSHA256) {
		return fmt.Errorf("snapshot requires a pinned read with confirmed logout")
	}
	if len(all.Observations) == 0 || all.Observations[0].LastSeen.IsZero() {
		return fmt.Errorf("missing snapshot observation time")
	}
	model, err := snapshotModel(all.System)
	if err != nil {
		return err
	}
	info := all.System
	ports, err := reportedPorts(all.Interfaces)
	if err != nil {
		return err
	}
	return enc.Encode(map[string]any{
		"schema_version": 1, "target_id": all.TargetID, "target": host,
		"observed_at": all.Observations[0].LastSeen.UTC(), "protocol": "cbs-xml",
		"fields": map[string]any{
			"name": info.SystemName, "serial": info.SerialNumber, "model": model,
			"firmware": info.FirmwareVersion, "ports": ports,
		},
	})
}

func snapshotModel(info cbs.SystemInfo) (string, error) {
	description := strings.ToUpper(strings.TrimSpace(info.SystemDescription))
	matches := cbsModelInDescription.FindAllString(description, -1)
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
		!cbsModelID.MatchString(model) || !firmwareID.MatchString(info.FirmwareVersion) {
		return "", fmt.Errorf("invalid snapshot system identity or firmware")
	}
	return model, nil
}

func reportedPorts(interfaces []cbs.Interface) ([]snapshotPort, error) {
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
		case "", "unknown":
			status = "unknown"
		default:
			return nil, fmt.Errorf("invalid snapshot interface status")
		}
		ports = append(ports, snapshotPort{Name: iface.Name, Status: status})
	}
	return ports, nil
}

func writePortSnapshot(out io.Writer, host, target string, res cbs.PortResult) error {
	info := res.System
	model, err := snapshotModel(info)
	if err != nil {
		return err
	}
	body, err := json.Marshal(map[string]any{
		"schema_version": res.Schema, "target_id": target, "target": host,
		"observed_at": res.ObservedAt.UTC(), "protocol": "cbs-xml",
		"fields": map[string]any{
			"name": info.SystemName, "serial": info.SerialNumber, "model": model,
			"firmware": info.FirmwareVersion, "ports": res.Ports,
		},
	})
	if err != nil || len(body) >= 65536 || res.ObservedAt.IsZero() || len(res.Ports) == 0 {
		return fmt.Errorf("invalid or oversized port snapshot")
	}
	_, err = out.Write(append(body, '\n'))
	return err
}
