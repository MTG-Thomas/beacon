package callhome

import (
	"github.com/MTG-Thomas/beacon/manager/internal/netconfrpc"
)

// DiscoveryPoller wires the read-only NETCONF discovery poll behind the
// existing session registry. It returns a netconfrpc.Poller bound to the
// server's registry and store; the poller never dials a device and performs
// no SNMP. The caller supplies the established callhome channel byte stream
// to Poll. A nil store (registry-only mode) yields a poller whose OpenSession
// rejects with "store is required".
func (s *Server) DiscoveryPoller() *netconfrpc.Poller {
	var st netconfrpc.Store
	if s.store != nil {
		st = s.store
	}
	return &netconfrpc.Poller{
		Registry: s.registry,
		Store:    st,
		Now:      s.nowFn,
	}
}
