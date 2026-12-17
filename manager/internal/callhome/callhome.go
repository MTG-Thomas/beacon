// Package callhome implements the manager ACCEPT side of
// GET /callhome/ws/v2 (parity P0 step 1).
//
// It is stdlib-only: the RFC 6455 server upgrade and frame parse mirror
// go-probe/ws.go semantics with the mask direction inverted (clients must
// be masked, server frames are unmasked), the 6-byte envelope demux mirrors
// go-probe/envelope.go, control JSON mirrors go-probe/control.go (tolerating
// the native jsronrpc typo on receipt, never emitting it), and NETCONF
// byte-stream reassembly mirrors go-probe/netconf.go Framer10.
//
// Wire contract:
//
//   - TLS listener presenting the manager cert (configurable cert/key
//     paths, ephemeral loopback self-signed default for dev/tests).
//   - HTTP upgrade at GET /callhome/ws/v2 with Authorization: Bearer
//     verification against the JWT keys (same Verify as northbound;
//     callhome tokens carry the same claims shape).
//   - 6-byte envelope demux: 0x21 NETCONF byte-stream per channel into
//     per-channel Framer10 semantics (counted, never parsed here), 0x22
//     control on channel 0 only.
//   - Control handlers: agent-hello (reply version), services-notification
//     (register in internal/session), session-request (open channel record),
//     termination-request (close), token-request (issue jwt-token).
//   - Manager-initiated Relay Sessions (internal/relay): each live
//     Connection hands out a RelayDialer; session-request replies
//     complete pending dials and kind 0x21 bytes on bound Channels
//     stream to the session's net.Conn instead of the NETCONF framer.
//   - Sessions feed inventory Observations via store.ApplyObservation
//     (local-state only, never dials devices).
//
// All peers in tests are synthetic loopback fakes with test certs and
// synthetic keys. No hardware, real creds, captures, or secrets appear.
package callhome
