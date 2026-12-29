package main

import (
	"context"
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/agentwire"
	"github.com/MTG-Thomas/beacon/manager/internal/c1200"
	"github.com/MTG-Thomas/beacon/manager/internal/collection"
	"github.com/MTG-Thomas/beacon/manager/internal/sg300"
)

// The manager waits 30 seconds for an answer. Leave time to deliver it.
const switchTimeout = 20 * time.Second

type reader func(context.Context, target, agentwire.Login) ([]byte, error)

// readers are the switch families an agent can read. Each one logs in over
// pinned HTTPS, reads, logs out and returns only the bounded observation.
var readers = map[string]reader{"c1200-xml": readC1200, "sg-xml": readSG300}

func readC1200(ctx context.Context, t target, login agentwire.Login) ([]byte, error) {
	c, err := c1200.New(c1200.Config{
		BaseURL: "https://" + host(t.IP), TargetID: t.TargetID, PinSHA256: t.PinSHA256, Timeout: switchTimeout,
	})
	if err != nil {
		return nil, err
	}
	res, err := c.ReadInterfaceDetails(ctx, login.Username, login.Password)
	if err != nil {
		return nil, err
	}
	return collection.PortSnapshot(t.IP, t.TargetID, res)
}

func readSG300(ctx context.Context, t target, login agentwire.Login) ([]byte, error) {
	c, err := sg300.New(sg300.Config{
		BaseURL: "https://" + host(t.IP), TargetID: t.TargetID, PinSHA256: t.PinSHA256, Timeout: switchTimeout,
	})
	if err != nil {
		return nil, err
	}
	res, err := c.ReadSGSnapshot(ctx, login.Username, login.Password)
	if err != nil {
		return nil, err
	}
	return collection.SGSnapshot(t.IP, t.PinSHA256, res)
}
