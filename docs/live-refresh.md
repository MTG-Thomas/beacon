# Refresh a switch on request

`beacon-agent` keeps one outbound HTTPS connection from a site to the manager.
A **Refresh now** button on the switch page asks it to read that switch. The new
reading passes the same checks as a scheduled one and usually appears within a
few seconds. The [scheduled collector](collect.md) stays responsible for regular
readings, and one an hour is enough for a switch with an agent. The console calls
it stale after 75 minutes instead of 15.

When a reading is more than 67 minutes old, the manager asks the agent for a new
one without a click. That covers a scheduler that is late, for example because
other work occupies its runner. The manager checks every minute and leaves a
switch alone for three minutes after each attempt. It logs each reading it gets
this way, and a repeated failure once.

The agent accepts one instruction: read a switch that its own configuration
lists. The manager sends only a site and target name, never an address, command
or credential. The agent opens no port, runs no commands and writes nothing to a
switch. It supports the protocols `c1200-xml` and `sg-xml`.

## Prepare the agent

1. Build it from a reviewed commit with `go build ./cmd/beacon-agent` in the
   `manager` module. Record the SHA-256 digest of the executable.
2. Create a directory that only administrators and the service account can
   read. Run `beacon-agent identity --dir <directory>`. It creates
   `identity.json` once and prints two public keys. The private halves stay in
   that file and never leave the machine.
3. Write `config.json` in the same directory. Both URLs need a certificate that
   the machine already trusts. Unknown fields are rejected.

```json
{
  "agent": "demo-agent",
  "manager": "https://beacon-agent.example.org",
  "logins": "https://jobs.example.org/api/endpoints/agent-logins",
  "logins_key": "<endpoint key>",
  "targets": [
    {
      "site": "demo",
      "target_id": "lab-edge",
      "ip": "192.0.2.79",
      "protocol": "c1200-xml",
      "pin_sha256": "<64 lowercase hex digits>"
    }
  ]
}
```

4. Run `beacon-agent check --dir <directory>`. It validates both files without
   using the network.
5. Start `beacon-agent run --dir <directory>`. On Windows, register that command
   as a service named `BeaconAgent`. The virtual account
   `NT SERVICE\BeaconAgent` needs read access to the directory and nothing else.
   Set a recovery action that restarts the service. Messages go to the
   Application event log when an event source with the same name exists.

## Enroll it in the manager

Add the agent to the Fleet manifest with its `signing_public_key`. Each switch
can have one agent, and each agent needs its own key.

```json
"agents": [
  {
    "id": "demo-agent",
    "public_key": "<signing_public_key>",
    "targets": [{"site": "demo", "target_id": "lab-edge"}]
  }
]
```

Without `agents`, the endpoint does not exist and no button is shown.

Older managers reject a manifest that contains `agents`. Upgrade the manager
first, then add the entry. To roll back, remove the entry before you start the
older version.

Upgrade the collectors of these switches too, before you add the entry. An older
`beacon-collect` stops when its reading arrives after a newer live one, because
it does not know the `superseded` receipt.

## Expose the endpoint

Agents use only `POST /beacon/v1/agent`. Give them their own hostname and
forward that single route over TLS. Never expose the console on it. The proxy must

- pass the `X-Beacon-Agent`, `X-Beacon-Time` and `X-Beacon-Signature` headers
  and the body unchanged
- accept bodies of 72 KiB and reject larger ones
- allow at least 75 seconds without a response, because an idle poll is held
  for 50 seconds
- limit the request rate per client.

The button sends an empty form to the page it is on, as `POST /fleet/device`.
Forward it only behind the same authentication as the console, and pass
`Sec-Fetch-Site` so that the manager can refuse a form on another website. A proxy
that removes this header must itself require the value `same-origin`. Don't check
`Origin` instead: browsers send `null` there when the console's referrer policy is
`no-referrer`.

## Wire format v1

Requests have a JSON body with `op`, which is `poll` or `result`.

| Header | Value |
| --- | --- |
| `X-Beacon-Agent` | Agent ID |
| `X-Beacon-Time` | Unix milliseconds, never reused by an agent |
| `X-Beacon-Signature` | Padded base64 Ed25519 signature |

The signature covers these lines joined with one LF and without a final one:
`beacon.agent/v1`, the agent ID, the time, and the lowercase hex SHA-256 of the
exact body. The manager allows 25 seconds of clock difference and refuses a
repeated time, so keep the clocks at both ends synchronized.

- A `poll` returns 204 when nothing was asked, or 200 with `id`, `site` and
  `target_id`. Only the newest poll of an agent can receive a job. An older one
  ends with 409, and its agent waits before it tries again.
- A `result` repeats the `id` as `job`. It has either `observation`, with the
  snapshot a scheduled collector would send, or `refused`, with one of
  `unassigned`, `no_login`, `login_rejected` and `read_failed`. Text from a
  switch is never sent.
- The manager waits 30 seconds for a result. It refuses a reading that names
  another switch or was taken before the request.

## Provide switch logins

The agent requests its logins at start and then every hour, or sooner while one
is missing. A refresh that has no usable login also requests them, at most once a
minute. The agent keeps them in memory only. The endpoint belongs to your
scheduler or secret store. The agent posts `agent`, `stamp` (Unix milliseconds)
and `signature` as JSON strings, with its key in the `X-Bifrost-Key` header. The
signature covers
`beacon.agent.logins/v1`, the agent ID and the stamp, joined as above. Verify it
with the enrolled signing key and reject an old stamp.

Reply with status 200:

```json
{"status":"Success","result":{"logins":[{"site":"demo","target_id":"lab-edge","sealed":"<base64>"}]}}
```

Seal each login to the agent's `sealing_public_key`, so that the endpoint and
its storage never need a readable password.

1. Create a new X25519 key for this login and compute the shared secret with the
   agent's public key.
2. Derive 32 bytes with HKDF-SHA256. The salt is the new public key followed by
   the agent's public key. The info is `beacon.login/v1`, the agent ID, the site
   and the target, joined with LF.
3. Encrypt `{"username":"…","password":"…","expires_at":<Unix seconds>}` with
   AES-256-GCM, a nonce of 12 zero bytes and no associated data. The key is used
   once, so the nonce never repeats.
4. Send the base64 of the new public key followed by the ciphertext and tag.

A fixed vector is in
[the tests](../manager/internal/agentwire/agentwire_test.go).

The agent does not use a login after it expires. When a switch refuses a login,
the agent does not try it again for an hour, or until the endpoint supplies a
different one. Repeated refreshes therefore cannot lock the account.

## When a refresh fails

The page keeps the last good reading and says why. A failed refresh changes
nothing else, and the next scheduled reading is unaffected. When a scheduled
reading arrives after a newer live one, the manager acknowledges it with
`"superseded": true` and an empty `event_id`, and keeps the newer one.

To remove the agent, stop and delete the service, remove its manifest entry and
delete its directory. Rotate the endpoint key if the machine was compromised.
