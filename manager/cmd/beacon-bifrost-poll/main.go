// Command beacon-bifrost-poll is a thin, read-only dual-backend
// inventory poller: it signs HS256 JWTs exactly as the northbound
// reader does and polls GET /api/v2/nodes to completion against either
// legacy Beacon or the rewrite, printing normalized Bifrost
// observations plus a machine-checkable summary. All behavior lives in
// manager/internal/bifrost. The access key secret is
// read from --secret-file or BEACON_ACCESS_KEY_SECRET and is never
// printed, logged, or accepted on the command line.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"

	"github.com/MTG-Thomas/beacon/manager/internal/bifrost"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "beacon-bifrost-poll:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("beacon-bifrost-poll", flag.ContinueOnError)
	fs.SetOutput(stderr)
	baseURL := fs.String("base-url", "", "manager base URL, e.g. https://<manager> (required)")
	org := fs.String("org", "", "Beacon organization id sent as x-ctx-org-id (required)")
	instance := fs.String("instance", "", "caller-assigned inventory instance label (required)")
	bifrostOrg := fs.String("bifrost-org", "", "Bifrost-side organization label (default: --org)")
	keyID := fs.String("key-id", "", "access key id (kid) (required)")
	secretFile := fs.String("secret-file", "", "path to file holding the access key secret (or env BEACON_ACCESS_KEY_SECRET)")
	pageSize := fs.Int("page-size", 0, "northbound page size (0 = default 50, max 100)")
	jsonOut := fs.Bool("json", false, "print one JSON object {observations, summary}")
	digestOnly := fs.Bool("digest", false, "print only the stable sha256 digest of the normalized observation set")
	allowInsecure := fs.Bool("allow-insecure-http", false, "LAB ONLY: allow http:// base URLs (bearer sent in plaintext)")
	iss := fs.String("iss", bifrost.DefaultIss, "JWT iss claim")
	cid := fs.String("cid", bifrost.DefaultCID, "JWT cid claim (stable)")
	appver := fs.String("appver", bifrost.DefaultAppVer, "JWT appver claim")
	timeout := fs.Duration("timeout", bifrost.DefaultPollTimeout, "whole-poll timeout (all pages)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments")
	}

	secret, err := loadSecret(*secretFile)
	if err != nil {
		return err
	}

	cfg := bifrost.RunConfig{
		BaseURL:           *baseURL,
		OrgID:             *org,
		InstanceID:        *instance,
		BifrostOrgID:      *bifrostOrg,
		KeyID:             *keyID,
		Secret:            secret,
		Iss:               *iss,
		CID:               *cid,
		AppVer:            *appver,
		PageSize:          *pageSize,
		Timeout:           *timeout,
		AllowInsecureHTTP: *allowInsecure,
	}
	// Fail closed on configuration (including the http:// refusal)
	// before printing anything.
	if err := cfg.Validate(); err != nil {
		return err
	}
	if *allowInsecure {
		if u, perr := url.Parse(*baseURL); perr == nil && u.Scheme == "http" {
			fmt.Fprintf(stderr, "warning: --allow-insecure-http: bearer token will be sent over plaintext http to %s (lab only)\n", u.Host)
		}
	}

	result, err := cfg.Poll(context.Background())
	obs := bifrost.SortedObservations(result.Observations)
	if obs == nil {
		obs = []bifrost.Observation{}
	}
	switch {
	case *digestOnly:
		fmt.Fprintln(stdout, result.Summary.Digest)
	case *jsonOut:
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		out := struct {
			Observations []bifrost.Observation `json:"observations"`
			Summary      bifrost.Summary       `json:"summary"`
		}{Observations: obs, Summary: result.Summary}
		if encErr := enc.Encode(out); encErr != nil {
			return encErr
		}
	default:
		for _, o := range obs {
			b, mErr := json.Marshal(o)
			if mErr != nil {
				return mErr
			}
			fmt.Fprintln(stdout, string(b))
		}
		s := result.Summary
		fmt.Fprintf(stdout, "summary complete=%v pages=%d nodes=%d duplicate_ids_dropped=%d took_ms=%d digest=%s\n",
			s.Complete, s.Pages, s.Nodes, s.DuplicateIDsDropped, s.TookMs, s.Digest)
	}
	// A partial poll still printed its collected observations and
	// summary above; returning the error makes the exit status fail
	// closed so a partial digest is never mistaken for evidence.
	return err
}

func loadSecret(path string) ([]byte, error) {
	if strings.TrimSpace(path) != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read --secret-file: %w", err)
		}
		secret := strings.TrimSpace(string(b))
		if secret == "" {
			return nil, fmt.Errorf("--secret-file %s is empty", path)
		}
		return []byte(secret), nil
	}
	secret := strings.TrimSpace(os.Getenv("BEACON_ACCESS_KEY_SECRET"))
	if secret == "" {
		return nil, fmt.Errorf("--secret-file or BEACON_ACCESS_KEY_SECRET is required")
	}
	return []byte(secret), nil
}
