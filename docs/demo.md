# Explore the switch fleet

Run these commands from the repository root with Go installed.

```sh
cd manager
go run ./cmd/beacon-demo
```

Open [the local console](http://127.0.0.1:8080/). If that port is busy, use
`go run ./cmd/beacon-demo -port 0` and follow the URL printed in your terminal.

1. Choose **CLINIC-SW01**. Browse its 52 physical ports, including four SFP
   ports. Select **gi17** to inspect power and VLAN information.
2. Go back to the fleet and select **Needs attention**. Compare the stale
   reading with the firmware mismatch. A stale observation leaves current
   reachability unknown.
3. Open **Administration** to explore a separate synthetic node inventory.
   **Exit sample** opens the setup instructions. Visit the root URL again
   to return to the sample switches.

This demo uses a fixed synthetic snapshot and an in-memory inventory. It
listens on IPv4 loopback, ignores manager settings, and serves only read-only
pages, their stylesheet and a health check. It never contacts a device.
Press Ctrl+C to stop it.
