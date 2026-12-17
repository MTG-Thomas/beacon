# A local Beacon manager with PostgreSQL

Use this for a disposable lab on a single trusted workstation. The manager
reads the synthetic [site manifest](../deploy/fleet/sites.example.json).
It never polls those addresses. No probe, discovery loop or webhook runs.

## First start

Use a non-root account, a Linux container engine with Docker Compose v2 or
later, and the Go version from [manager/go.mod](../manager/go.mod). From
the repository root, run the first two commands **once** for this database.

```sh
go -C manager run ./cmd/beacon-init
go -C manager run ./cmd/beacon gen-cert --dir ../.beacon-local/tls
docker compose --env-file .beacon-local/compose.env config --quiet
docker compose --env-file .beacon-local/compose.env up --build -d
```

Wait for PostgreSQL to initialize, then verify the HTTPS listener using the
generated lab CA. Look for `"backend":"postgres"` and `"store_ok":true`.

```sh
curl --cacert .beacon-local/tls/ca.pem https://127.0.0.1:18443/healthz
```

On Windows, the generated lab CA has no revocation service. If Schannel
reports an unknown revocation status, use the following for this lab only.
The client still verifies the certificate chain and the IP address.

```powershell
curl.exe --ssl-revoke-best-effort --cacert .beacon-local/tls/ca.pem https://127.0.0.1:18443/healthz
```

Open [Fleet](https://127.0.0.1:18443/fleet). Browsers do not trust this
private lab CA by default. Use a dedicated test browser profile if you need
to import it. Keep the certificate out of production trust stores. The
synthetic assignments initially have no observations. To choose a different
local port, set `BEACON_LOCAL_PORT` in `.beacon-local/compose.env` and use
that port in both URLs.

## Local data and access

- Compose publishes HTTPS on IPv4 loopback only. The UI assumes the operator
  is already trusted. Do not expose it to other users or the Internet.
- PostgreSQL accepts local connections only through a shared Unix socket
  with SCRAM authentication. It has no network interface beyond loopback.
  The manager uses its own database role. Database files persist in the
  project's `data` volume.
- Keep `.beacon-local/` private. It contains the TLS key, database
  passwords and independent API and site signing keys. Docker administrators
  can read container environment variables. Use `config --quiet` to avoid
  printing them. Never include this directory in a support request.
- Setup refuses to overwrite existing credentials. If the database already
  exists, use its original settings. Recovery requires the matching secrets.

## Stop and resume

```sh
docker compose --env-file .beacon-local/compose.env down
docker compose --env-file .beacon-local/compose.env up -d
```

Keep the same Compose project name and directory. Omitting `--volumes`
preserves data. Run a single manager per database.
