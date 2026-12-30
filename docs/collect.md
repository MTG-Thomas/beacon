# Report one switch to Fleet

`beacon-collect` runs where it can reach one assigned C1200 on TCP 443
and a private Beacon manager over HTTPS. It only reads switch inventory.
It does not discover devices, issue configuration commands or listen for
network connections. Only enable a schedule for an approved target.

## Prepare

1. Register the switch in the manager's Fleet manifest using protocol
   `c1200-xml`. The site, target, IP, base product ID and serial below
   must match that claim. Use a canonical unicast IPv4 or IPv6 address.
2. Verify the switch leaf certificate through a trusted channel. Record
   the SHA-256 digest of its DER bytes as 64 hex digits. The collector
   has no trust-on-first-use mode. Provide the manager's trusted CA
   certificate bundle in PEM format. Its HTTPS certificate must match
   the manager hostname.
3. Use a dedicated read-only switch account when available. Mount the
   username and password as separate single-line files, readable only by
   the collector account. Each file can contain at most 4096 bytes including
   a final LF or CRLF. Spaces are significant.
4. Provide a separate site key file containing **only** the standard padded
   base64 encoding of the manager's 32-byte key for that site. Omit the
   site name and colon. Never give this process the manager's list of site
   keys or its API keys. A site key can sign reports for that entire site.
5. Synchronize the collector and manager clocks. If a reverse proxy fronts
   Beacon, restrict the intake path to trusted collectors and preserve the
   request body and headers over TLS to the manager.

## Run once

From the `manager` module, run `go build ./cmd/beacon-collect`. Substitute
the actual claim, manager origin, secret mounts and verified pin for the
example values. The site and device below match the
[synthetic manifest](../deploy/fleet/sites.example.json).

```sh
./beacon-collect \
  --site demo --target-id lab-edge --ip 192.0.2.79 \
  --model C1200-48P-4G --serial PVN000000000 \
  --pin-sha256 "$SWITCH_CERT_SHA256" \
  --user-file /run/secrets/switch-user \
  --password-file /run/secrets/switch-password \
  --manager https://beacon.example.org \
  --manager-ca-file /run/secrets/manager-ca.pem \
  --site-key-file /run/secrets/demo-key
```

The collector requires a successful pinned read, logout and exact device
identity match. It posts one signed schema v3 observation to
`/beacon/v1/observations`. The signature covers the exact JSON bytes from
the shared port serializer, including the final newline. On success, stdout
contains one receipt line per observation, for example

```json
{"run_id":"1fd4cd2f-e4ee-4e04-b7a1-bfa4330b69e3","event_id":"evt-0000000001","duplicate":false}
```

Check the latest observation time and interface evidence in `/fleet`.
Observations older than 15 minutes are stale. For a switch with a
[live-refresh agent](live-refresh.md) the limit is 75 minutes.

## Schedule and recovery

Add `--interval 10m` to collect immediately and then roughly every ten
minutes. The minimum nonzero interval is one minute. Each cycle reloads
the files, uses a fresh switch session and gets its own run ID. One
process handles one switch synchronously and skips missed ticks. Run
one instance per target. Stop it with Ctrl+C or SIGTERM.

A read error or unverified receipt stops the process with a nonzero exit.
Do not configure automatic retries. If the error includes a run ID and
the outcome is unclear, check the manager's receipt for that site and
run before resuming. A new invocation starts a new read. It cannot replay
an earlier request or recover a lost response. The collector stores no
outbox and never prints credentials, request bodies or device responses.
