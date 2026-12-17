// Package fleet binds declared site assets to signed, read-only observations.
package fleet

import (
	"time"

	"github.com/MTG-Thomas/beacon/manager/internal/direct"
	"github.com/MTG-Thomas/beacon/manager/internal/portstate"
)

type Device struct {
	Site, SiteName, Org, TargetID            string
	Name, IP, Model, Serial, Firmware        string
	ExpectedFirmware, ExpectedName, Template string
	Status, Drift, Protocol                  string
	ObservedAt                               time.Time
	Ports                                    []Port
	Capability                               direct.Assessment
	Verified                                 bool
}

type Port = portstate.Port
