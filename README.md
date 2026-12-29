# Beacon

A self-hosted network manager written in Go. See switch inventory, firmware,
VLANs, link state and power on a port map. Beacon keeps the last good reading
when a poll is incomplete and tells you when that reading goes stale.

[Try the demo](docs/demo.md) · [Run with PostgreSQL](docs/compose.md) · [Collect from a switch](docs/collect.md) · [Wire contracts](contracts/README.md)

## Try it locally

With Go 1.26.12 or later, run these commands from a checkout.

```sh
go -C manager run ./cmd/beacon-demo
```

Open [the console](http://127.0.0.1:8080/), choose **CLINIC-SW01** and
select a port. Compare a firmware mismatch with a stale reading. This
loopback-only demo serves synthetic data and never contacts a device.

## Run your own manager

The [Compose guide](docs/compose.md) starts two containers, a Go manager
and PostgreSQL 17. The manager embeds its HTML, CSS and schema migrations.
Keep one active manager per database. The [Kubernetes bases](deploy/README.md)
also support an existing database.

Use the [Go collector](docs/collect.md) when a switch is behind a firewall.
It reads one explicitly assigned device over pinned HTTPS, checks its model
and serial, and submits a signed observation. Run once or at an interval.
No hosted controller, Java runtime, Python interpreter or external automation
service is required.

| Component | Purpose |
| --- | --- |
| [Manager](manager/cmd/beacon) | Fleet UI, API, events, signed intake and probe connections |
| [Collector](manager/cmd/beacon-collect) | One read-only C1200 target on a reachable network |
| [Agent](manager/cmd/beacon-agent) | Reads an assigned switch [on request](docs/live-refresh.md) over one outbound connection |
| [Probe](go-probe) | Persistent callhome and relay, or a one-shot SNMP poll |
| [C1200 reader](manager/cmd/c1200read) | Capture an observation directly or use the [dedicated Windows runner](docs/dedicated-runner.md) |
| [Contracts](contracts) | Independent protocol vectors for compatibility testing |

## Compatibility and limits

The initial hardware target is the Cisco Catalyst C1200-48P-4G. The
read-only XML driver has been exercised on firmware 4.1.3.36. Coverage
varies by model and firmware. SNMP system inventory alone cannot establish
port state or serial identity. Native device association and configuration
writes on Cisco hardware are unqualified. Treat the enrollment wizard and
NETCONF write experiments as lab features.

Keep the console behind an authentication proxy. The UI can show data
across organizations. A query filter is not an access control. Read the
[security guidance](SECURITY.md) before connecting a device or exposing
a listener.

Beacon is an independent project. Cisco product names identify equipment
and protocols. Cisco software, firmware and proprietary UI assets are
excluded from this distribution.

## Contribute

See [development and tests](CONTRIBUTING.md). Hardware access is optional.
Use synthetic fixtures when opening a pull request.

## License

Beacon is licensed under the [GNU Affero General Public License, version 3 only](LICENSE)
(`AGPL-3.0-only`). See [third-party notices](THIRD_PARTY_NOTICES.md).
Modified network deployments must offer their users the corresponding
source. [Build and distribution guidance](CONTRIBUTING.md#distributing-a-build)
explains how to point the console at the source for your version.
