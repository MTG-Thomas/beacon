package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/observationpull"
)

func runPullObservation(args []string, out, errOut io.Writer) error {
	var c observationpull.Config
	fs := flag.NewFlagSet("beacon pull-observation", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // Parser diagnostics can echo an accidentally supplied credential.
	fs.StringVar(&c.Site, "site", "", "assigned site ID")
	fs.StringVar(&c.Endpoint, "endpoint", "", "Bifrost HTTPS workflow endpoint")
	fs.StringVar(&c.EndpointKeyFile, "endpoint-key-file", "", "file containing the Bifrost endpoint key")
	fs.StringVar(&c.DeliveryKeyFile, "delivery-key-file", "", "file containing the base64 transport key")
	fs.Func("request-signing-key-file", "optional file containing an independent base64 Ed25519 reader seed", func(path string) error {
		if path == "" || c.RequestSigningKeyFile != "" {
			return errors.New("invalid request signing key file")
		}
		c.RequestSigningKeyFile = path
		return nil
	})
	fs.StringVar(&c.Manager, "manager", "", "Beacon HTTPS origin")
	fs.StringVar(&c.ManagerCAFile, "manager-ca-file", "", "file containing the manager CA in PEM format")
	err := fs.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		fs.SetOutput(errOut)
		fs.PrintDefaults()
		return nil
	}
	if err != nil || fs.NArg() != 0 {
		return errors.New("pull-observation: invalid arguments")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	receipt, err := observationpull.Run(ctx, c)
	if err != nil {
		return fmt.Errorf("pull-observation: %w", err)
	}
	if receipt == nil {
		_, err = fmt.Fprintln(out, `{"empty":true}`)
		return err
	}
	return json.NewEncoder(out).Encode(receipt)
}
