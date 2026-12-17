# Kubernetes deployment

Start with the [local Compose lab](../docs/compose.md) to explore the UI.
The bases here require an operator-provided registry, TLS, credentials,
storage and access controls. They create no public ingress.

| Base | Components |
| --- | --- |
| [manager](manager) | One manager with a private service, for an existing PostgreSQL 17 database |
| [standalone](standalone) | Manager and a single PostgreSQL instance with a 10 GiB claim |
| [fleet](fleet) | Standalone plus a mounted switch manifest and independent site keys |

1. Create an isolated namespace. Build the [manager image](../CONTRIBUTING.md#distributing-a-build)
   and push to your registry. In a site-specific Kustomize overlay replace
   `registry.invalid/beacon-manager` with the published image pinned by
   digest. Set the namespace and any required pull credentials. Use one
   active manager per Beacon database.
2. Create secrets with your secret manager. Keep values out of Git and
   shell history. Use independently generated random keys and passwords.
3. Configure DNS and TLS. The manager service uses HTTPS on 443 and
   callhome on 2069. Restrict access to trusted callers. Authenticate UI
   users at your gateway and forward the [source offer](../CONTRIBUTING.md#distributing-a-build)
   as well. Review [the trust boundaries](../SECURITY.md).
4. Render the overlay with `kubectl kustomize`. Use a server-side dry run
   and inspect the diff before applying to a dedicated test environment.
   Verify the database and manager are ready, `/healthz` reports a healthy
   PostgreSQL store, and anonymous management API reads fail.

## Required secrets

| Name | Entries |
| --- | --- |
| `beacon-tls` | `tls.crt`, `tls.key` for the manager and callhome names |
| `beacon-runtime` | `pg-password`, `pg-ca.crt`, `jwt-keys` |
| `beacon-pg-admin` | `password` for database initialization in standalone and fleet |
| `beacon-pg-tls` | `tls.crt` and `tls.key` for the database service in standalone and fleet |
| `beacon-fleet` | `sites.json` and `site-keys` for fleet |

By default the app connects as `beacon` to database `beacon` at
`beacon-postgres` using full TLS verification. Its role must own the
database for migrations. Adjust the host and connection settings when
using an external database. Initialize standalone storage only on an empty
volume. Back up the database and trust material and test restore in isolation.

Set `jwt-keys` to comma-separated `kid:base64secret` pairs. Use independent
random 32-byte secrets. For Fleet, customize the [example manifest](fleet/sites.example.json).
Use `site-id:base64key` pairs separated by commas for `site-keys`, with a
different 32-byte key per site. Verify organization and serial bindings
before the first submission. Give each [collector](../docs/collect.md)
only its own site's key.
