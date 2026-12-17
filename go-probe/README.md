# Beacon probe

The portable probe handles callhome, relay sessions and a bounded
SNMPv2c poll. Use the [collector](../docs/collect.md) instead for direct
C1200 XML reports to Fleet.

Build from this directory with `go build -o beacon-probe .`. Run the
binary without arguments for available commands. Enroll only against a
trusted manager with independently verified TLS. Protect persisted
identity and key files. Explicitly constrain the network destinations
reachable from a probe host.

Run `go test ./...` in this directory with the sibling manager and
contracts directories present. The loopback tests build both peers,
connect them with synthetic credentials and exercise reconnect behavior.
Keep new wire fixtures in [contracts](../contracts/README.md).
