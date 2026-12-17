// Package netconfrpc implements the manager side of NETCONF 1.0.
//
// Read path (P0): the manager CONSUME side over established callhome
// channels. It is stdlib-only and read-only: it sends <hello> and <get>
// requests and parses <rpc-reply> responses. The Poller never emits
// <edit-config> or any other write, never dials a device beyond the
// established callhome channel byte stream the caller provides, and
// never performs SNMP.
//
// Write framework (P4, editconfig.go + client.go): building
// <edit-config> requests from xpath-ish targets, parsing ok/rpc-error
// replies, and a DirectSession that reads a leaf, edits it, reads it
// back, and rolls back on mismatch. DirectSession operates only on a
// caller-dialed byte stream and performs writes only when driven by the
// guarded `beacon netconf-set` command (exact --confirm WRITE, dry-run
// builds without connecting). The write wire is proven only against a
// virtual netopeer2 device; the C1200/Cisco write wire remains
// unobserved and out of scope.
//
// Wire contract (synthetic, loopback-tested):
//
//   - Framing is NETCONF base 1.0 end-of-message (RFC 6242 section 4.3):
//     "]]>]]>" terminates each message. A message, or its delimiter, may be
//     split across channel byte-stream chunks (envelope payloads), and one
//     chunk may carry several messages. Each channel feeds its bytes, in
//     order, to its own Framer10. The framing semantics are ported from the
//     callhome accept side and contracts corpus; this package does not
//     import them (separate modules). Base 1.1 chunked framing is not
//     implemented.
//
//   - Hello exchange: the peer hello is parsed for capabilities, including
//     base 1.0 vs 1.1 and controller YANG advertisement. The manager
//     advertises base 1.0 only (like the observed Beacon hello). A peer
//     without base 1.0 is a hello mismatch and the session must not proceed.
//     Controller capabilities are synthetic stand-ins
//     (urn:example:beacon:controller-oa-*) for the unqualified vendor
//     models: presence of any known controller capability gates callhome
//     discovery (not direct sessions).
//
//   - Discovery payloads are <rpc> <get> requests for system, interfaces,
//     and neighbors (LLDP/topology) data. Replies are parsed as ok, data,
//     or rpc-error. Parsed data feeds store.ApplyObservation as inventory
//     Observations (local-state only).
//
// All peers in tests are synthetic loopback fakes with recorded shapes. No
// hardware, real credentials, captures, or secrets appear.
package netconfrpc
