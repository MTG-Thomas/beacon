// NETCONF serving surface over the callhome channel.
//
// The probe is the NETCONF server: it advertises base 1.0/1.1 plus the
// vendor controller models, then serves the latest SNMP observation to the
// discovery <get>/<get-config> RPCs the manager sends. Each callhome
// NETCONF channel is an independent byte stream (RFC 6242 section 4.3), so
// each channel owns one Framer10 plus one controller.Server. The serve
// loop in callhome.go feeds envelope payloads here and writes the returned
// payloads back on the same channel.
//
// Standard library only. Replies never carry secrets.
package main

import (
	"errors"
	"sync"

	"github.com/MTG-Thomas/beacon/go-probe/controller"
	"github.com/MTG-Thomas/beacon/go-probe/snmp"
)

type netconfChannel struct {
	framer *Framer10
	server *controller.Server
}

// ControllerServe attaches polled observations to a Client's NETCONF
// channels. It is safe for concurrent SetObservation; channel handling
// itself runs on the Client serve loop goroutine.
type ControllerServe struct {
	mu       sync.Mutex
	channels map[uint32]*netconfChannel
	obs      snmp.Observation
	hasObs   bool
}

// NewControllerServe returns a serve surface with no observation yet.
// RPCs before SetObservation fail closed with no data.
func NewControllerServe() *ControllerServe {
	return &ControllerServe{channels: map[uint32]*netconfChannel{}}
}

// SetObservation installs the latest poll result for future discovery gets.
func (s *ControllerServe) SetObservation(obs snmp.Observation) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.obs = obs
	s.hasObs = true
	for _, ch := range s.channels {
		ch.server.SetObservation(obs)
	}
}

// channelFor returns the per-channel framer/server, creating it on first
// use with the current observation (if any).
func (s *ControllerServe) channelFor(channel uint32) *netconfChannel {
	s.mu.Lock()
	defer s.mu.Unlock()
	ch, ok := s.channels[channel]
	if !ok {
		ch = &netconfChannel{framer: NewFramer10(0), server: &controller.Server{}}
		if s.hasObs {
			ch.server.SetObservation(s.obs)
		}
		s.channels[channel] = ch
	} else if s.hasObs {
		// Keep late observations visible even on long-lived channels.
		ch.server.SetObservation(s.obs)
	}
	return ch
}

// Handle is a Client NETCONF handler: one envelope payload in, zero or more
// wire payloads out (each already includes its 1.0 delimiter).
func (s *ControllerServe) Handle(channel uint32, payload []byte) ([][]byte, error) {
	if len(payload) > DefaultMaxNETCONFMessage+len(netconf10Delimiter) {
		return nil, errors.New("netconf 1.0 message exceeds limit")
	}
	ch := s.channelFor(channel)
	msgs, err := ch.framer.Push(payload)
	if err != nil {
		return msgsToWire(nil, nil), err
	}
	var out [][]byte
	for _, m := range msgs {
		reply, err := ch.server.HandleMessage(m)
		if err != nil {
			return nil, err
		}
		if reply == nil {
			continue
		}
		wire, err := EncodeNETCONF10(reply, 0)
		if err != nil {
			return nil, err
		}
		out = append(out, wire)
	}
	return out, nil
}

func msgsToWire(_ [][]byte, _ error) [][]byte { return nil }

// Attach installs this surface on c.
func (s *ControllerServe) Attach(c *Client) {
	c.SetNETCONFHandler(s.Handle)
}

// ProbeHelloWire returns the probe <hello> with its 1.0 delimiter, ready
// to send proactively on a fresh NETCONF channel.
func ProbeHelloWire() ([]byte, error) {
	return EncodeNETCONF10([]byte(controller.ProbeHelloDoc), 0)
}
