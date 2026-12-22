# Dedicated Windows collector

Use the optional runner mode of `c1200read` to collect a version 3 HTTPS
inventory for a single enrolled device. A scheduler and a compatible job
exchange must be in place first. The ordinary collector flags are unchanged.
The Windows launcher supplies only two canonical, nonzero, lowercase UUIDs.

```text
c1200read.exe --runner --profile <profile> --request-id <request-id>
```

A host schedule can start the collector instead, with no launcher passing a
request:

```text
c1200read.exe --runner --profile <profile> --next
```

It asks the exchange for this profile's open request every ten seconds for up to
140 seconds, collects once, and exits. Start it just after each coordinator slot
as SYSTEM, from a task that ignores a second instance. The collector checks its
own image against the profile, so protect its folder as described below.

## Installation and trust

Build the collector from a reviewed commit. Record its SHA-256 digest
independently of the installed copy. Protect the executable, its parent
directories and `C:\ProgramData\Beacon` against replacement, reparse points
and access by other users. Create the profiles and receipts directories
with inherited permissions restricted to SYSTEM and local administrators
before running the collector as SYSTEM. Do not put a profile in Git.

Each `C:\ProgramData\Beacon\profiles\<profile>.json` is a JSON object with
exactly these string fields.

| Field | Meaning |
| --- | --- |
| `endpoint` | HTTPS POST endpoint with a trusted certificate. No URL credentials, query or fragment. |
| `api_key` | Restricted exchange key sent only in the `X-Bifrost-Key` header. |
| `secret` | Unique random 32-byte key for this profile, standard padded base64. |
| `ip` | Canonical switch IP address. |
| `target_id` | Stable inventory target identity. |
| `pin_sha256` | Independently verified lowercase hex SHA-256 of the switch certificate. |
| `collector_sha256` | Lowercase hex SHA-256 of the approved executable. |

The launcher must verify the binary before execution. The process checks
its own image again. Never put a switch password, a command, or the
enrollment secret in scheduler arguments. Stop scheduling and drain the
active job before rotating any binding.

## Exchange v1

All byte strings below use padded standard base64 unless named as hex.
Each POST is a JSON object with `profile`, `request_id`, `op`, `payload` and
`mac`. All five are strings. Responses must be HTTP 200 with a JSON
`status` of `Success` and a `result` object containing the same request ID.
The client rejects redirects. TLS authenticates the server.

Let `join` concatenate ASCII fields with one LF between fields and no
trailing LF. Let `H(k, ...)` be HMAC-SHA256 with key k over those joined
fields. With profile secret S, profile P and request ID J, derive keys as
`H(S, "beacon.runner/v1", purpose, J)`. Use the raw bytes. The request
`mac` is lowercase hex of `H(proofKey, P, op, payload)`, using purpose
`proof`.

0. **Next (host schedule only).** The process knows no request yet. It sends op
   `next` with a fresh random UUID as both `request_id` and `payload`. The `mac`
   is `H(H(S, "beacon.runner/v1", "next", P), P, "next", payload)`. The result
   echoes `request_id` with `status=idle`, or `status=ready` and the open
   request as `job`. This reveals a request ID and grants nothing: Start must
   still prove the secret for that request. Only offer a request that has not
   been started and can still be granted.
1. **Start.** Generate a new RSA-3072 key with exponent 65537 in memory.
   For op `start`, encode a JSON object containing the public `modulus`
   (384 bytes), `ip`, `target_id`, `pin_sha256`, `collector_sha256` and
   `binding`. The binding is lowercase hex of
   `H(S, "beacon.runner/v1", "key", P, J, modulus, ip, target_id, pin_sha256, collector_sha256)`.
   Base64-encode the JSON bytes as the payload. A result with
   `status=waiting` and `request_id` permits another identical start.
   The scheduler must bind the first offer atomically, refuse a changed
   offer and independently verify all fields before resolving credentials.
2. **Grant.** A result with `status=granted` and `request_id` also contains
   integer `expires_at` (Unix seconds), `username` and `password` separately
   encrypted to the offered key using RSA-OAEP with SHA-256, MGF1-SHA256
   and an empty label, and a lowercase hex `binding` equal to
   `H(S, "beacon.runner/v1", "grant", P, J, decimalExpiry, username, password)`
   over the ciphertext strings. Allow at most 180 seconds to start. Bind
   one request to one enrollment and never issue a grant for an old slot.
3. **Finish.** Use op `finish` and purpose `report`. Encrypt the exact
   snapshot bytes or `{"error":"collection_failed"}` with AES-256-GCM.
   The associated data is `join(P, J)`. Base64-encode the 12-byte random
   nonce followed by ciphertext and the 16-byte tag. Commit the encrypted
   message durably before responding. The result contains `status=accepted`,
   `request_id` and `sha256` (lowercase hex SHA-256 of the ASCII payload).
   A repeated identical finish returns the same receipt. A different
   finish for the same request must fail.

## Failure behavior

An exclusive Windows handle serializes collections for a switch IP. An
exclusive per-request marker is written before login. An interrupted
marker prevents another login for that request. The process saves the
encrypted terminal message before sending it. A lost reply can repeat
delivery with identical bytes. Restarting with that request can only
redeliver a saved message or return the recorded outcome once reserved.
The runner prunes old receipts after 24 hours on subsequent launches.
The coordinator must enforce the original expiry even after pruning.

A successful exchange acknowledges receipt. Check downstream publication
separately, including run ID, model, serial and observation time. A failed
or partial poll must preserve the last inventory. Stop scheduling and
verify any active operation has ended before reverting to direct mode.
