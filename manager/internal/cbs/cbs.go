// Package cbs is the read-only Cisco Business 250/350 XML driver entry point.
//
// CBS switches share the XML view grammar with the C1200 family, but use the
// legacy GoAhead session paths (/cs<8 hex>/cbs/config/system.xml and
// device/wcd) discovered from the root redirect and the encrypted
// EncryptionSetting login handshake. The pinned-TLS, redacting transport and
// XML parsers live in the shared internal/c1200 implementation.
package cbs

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
type Interface = c1200.Interface
type Result = c1200.Result
type SystemInfo = c1200.SystemInfo
type SystemResult = c1200.SystemResult
type InterfaceResult = c1200.InterfaceResult
type NeighborProtocol = c1200.NeighborProtocol
type Neighbor = c1200.Neighbor
type NeighborResult = c1200.NeighborResult
type AllResult = c1200.AllResult
type PortResult = c1200.PortResult
type Poller = c1200.Poller
type Summary = c1200.Summary
type Applier = c1200.Applier

// New validates cfg and builds the pinned CBS client. It performs no I/O;
// the first read discovers the CBS session path prefix over pinned TLS.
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
		CBS:            true,
	})
}
