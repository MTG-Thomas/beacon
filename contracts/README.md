# Compatibility tests

These synthetic fixtures are an independent oracle. Keep the expectations
independent of the implementation. When changing a message, document the
wire behavior and add both valid and invalid vectors before editing either
endpoint. Never generate expected bytes by running the new encoder.

| Boundary | Tests |
| --- | --- |
| Callhome framing, channels and control messages | [Envelope](envelope), [control](control) |
| Relay session IDs, parameter types, termination | [Relay](relay), [shared JSON vectors](relay/testdata) |
| NETCONF 1.0 framing and split messages | [NETCONF](netconf) |
| Signed API access and inventory pagination | [API tokens](apitoken), [inventory](inventory) |
| C1200 XML, ports, VLAN interfaces, PoE | [XML inputs](../manager/internal/c1200/testdata), [snapshot expectations](../manager/cmd/c1200read/testdata) |

Run `go test ./contracts/...` at the root. Also run the manager and
probe suites in their own modules. They exercise the implementations against
the shared relay vectors. Partial inventory polls must neither delete nodes
nor mark a device offline.

Synthetic interoperability checks do not establish support for an entire
hardware family. For hardware qualification record the exact product ID,
firmware, source revision and observed differences. Keep device identifiers,
packet captures, raw XML, installers and operator credentials private.
