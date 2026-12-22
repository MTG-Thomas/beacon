// Package sg300 is the read-only Cisco SG300 XML driver entry point.
//
// SG300 switches use a legacy GoAhead web UI dialect: a two-hop root redirect
// discovers the session prefix, login encrypts credentials with the switch's
// RSA key and has no CMS login token, and data views live under config/wcd.
// The pinned-TLS, redacting transport and strict XML parsers live in the
// shared internal/c1200 implementation.
package sg300

import (
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/c1200"
)

type Config struct {
	BaseURL        string
	TargetID       string
	Instance       string
	Org            string
	PinSHA256      string
	TrustBootstrap bool
	Timeout        time.Duration
	Now            func() time.Time
}

type Client = c1200.Client
type SystemInfo = c1200.SystemInfo
type SystemResult = c1200.SystemResult
type SGSnapshotPort = c1200.SGSnapshotPort
type SGSnapshotResult = c1200.SGSnapshotResult

// New validates cfg and builds the pinned SG300 client. It performs no I/O;
// the first read discovers the SG300 session path prefix over pinned TLS.
func New(cfg Config) (*Client, error) {
	return c1200.New(c1200.Config{
		BaseURL:        cfg.BaseURL,
		TargetID:       cfg.TargetID,
		Instance:       cfg.Instance,
		Org:            cfg.Org,
		PinSHA256:      cfg.PinSHA256,
		TrustBootstrap: cfg.TrustBootstrap,
		Timeout:        cfg.Timeout,
		Now:            cfg.Now,
		SG:             true,
	})
}
