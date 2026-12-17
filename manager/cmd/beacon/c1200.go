package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/c1200"
)

// c1200 read is the operator entry point for the read-only C1200 driver:
// one explicit target, caller-assigned id, pinned TLS. It never writes to
// the device (login/wcd/logout are session reads) and never touches the
// network unless --base-url names a target: there is no default address,
// no sweep, and no hardware contact by default.
//
// Credentials come from C1200_USER / C1200_PASSWORD (flags override) and
// are never printed, logged, or echoed in errors: the driver sanitizes
// transport failures to redacted labels.
func runC1200(args []string, out, errOut io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: beacon c1200 read --base-url https://host --target-id ID [--pin-sha256 HEX | --trust-bootstrap]")
	}
	switch args[0] {
	case "read":
		return runC1200Read(args[1:], out, errOut)
	default:
		return fmt.Errorf("unknown c1200 subcommand %q (try \"read\")", args[0])
	}
}

func runC1200Read(args []string, out, _ io.Writer) error {
	fs := flag.NewFlagSet("c1200 read", flag.ContinueOnError)
	baseURL := fs.String("base-url", "", "explicit device origin, e.g. https://192.0.2.79 (required; no default, no sweeps)")
	targetID := fs.String("target-id", "", "caller-assigned stable inventory node id (required)")
	pin := fs.String("pin-sha256", "", "hex leaf-cert SHA-256 pin (required unless --trust-bootstrap)")
	bootstrap := fs.Bool("trust-bootstrap", false, "temporary first-contact mode: report the leaf pin, then re-run pinned")
	instance := fs.String("instance", "", "inventory instance scope (default c1200)")
	org := fs.String("org", "", "inventory org scope (default c1200)")
	user := fs.String("user", strings.TrimSpace(os.Getenv("C1200_USER")), "login user (or C1200_USER)")
	password := fs.String("password", os.Getenv("C1200_PASSWORD"), "login password (or C1200_PASSWORD; never printed)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments")
	}
	client, err := c1200.New(c1200.Config{
		BaseURL:        strings.TrimSpace(*baseURL),
		TargetID:       strings.TrimSpace(*targetID),
		Instance:       strings.TrimSpace(*instance),
		Org:            strings.TrimSpace(*org),
		PinSHA256:      strings.TrimSpace(*pin),
		TrustBootstrap: *bootstrap,
	})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, err := client.Read(ctx, strings.TrimSpace(*user), *password)
	if err != nil {
		return err
	}
	summary := struct {
		TargetID          string            `json:"target_id"`
		BaseURL           string            `json:"base_url"`
		ObservedPinSHA256 string            `json:"observed_pin_sha256"`
		LoggedOut         bool              `json:"logged_out"`
		Interfaces        []c1200.Interface `json:"interfaces"`
	}{
		TargetID:          res.TargetID,
		BaseURL:           res.BaseURL,
		ObservedPinSHA256: res.ObservedPinSHA256,
		LoggedOut:         res.LoggedOut,
		Interfaces:        res.Interfaces,
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(summary)
}

// c1200PollOptions wires the optional serve-path poll. The store is the
// same durable applier the callhome accept side writes through.
type c1200PollOptions struct {
	BaseURL        string
	TargetID       string
	PinSHA256      string
	TrustBootstrap bool
	Instance       string
	Org            string
	User           string
	Password       string
}

// runC1200Poll performs the opt-in one-shot read-only poll behind
// --c1200-enable and applies its observations to the durable store. It is
// the only serve-path code that dials a device, and it stays inert unless
// the flag selects it with an explicit target.
func runC1200Poll(dst c1200.Applier, opts c1200PollOptions, out io.Writer) error {
	client, err := c1200.New(c1200.Config{
		BaseURL:        opts.BaseURL,
		TargetID:       opts.TargetID,
		Instance:       opts.Instance,
		Org:            opts.Org,
		PinSHA256:      opts.PinSHA256,
		TrustBootstrap: opts.TrustBootstrap,
	})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	sum, err := (&c1200.Poller{Client: client, Store: dst}).Poll(ctx, opts.User, opts.Password)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "beacon-manager c1200 poll target=%s interfaces=%d applied=%d logged-out=%v\n",
		sum.TargetID, sum.Interfaces, sum.Applied, sum.LoggedOut)
	return nil
}
