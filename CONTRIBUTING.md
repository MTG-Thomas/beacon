# Contributing to Beacon

Use a short-lived branch based on `main`. Describe the behavior, tests,
remaining coverage gaps and rollback in your pull request. Contributions
must be yours to license under AGPL-3.0-only. Retain attribution and
update [third-party notices](THIRD_PARTY_NOTICES.md) for dependencies.

## Verify a change

Use Go 1.26.12 or later. Run one command from the root, in any shell:

```sh
go run ./tools/check
```

It checks the format of the source, vets every package for Linux and Windows
without cgo, as production builds do, runs all tests, and reports every
failure together. Options:

| Command | Purpose |
| --- | --- |
| `go run ./tools/check -fix` | Format the source first |
| `go run ./tools/check -race` | Run the tests with the race detector |
| `go run ./tools/check manager/internal/c1200` | Vet and test only these packages |
| `go run ./tools/check manager/internal/c1200 -- -run TestPort -count=1` | Pass flags to `go test` |

Run `-race` for changes to concurrent code. It needs a C compiler: gcc on
Linux, or [MSYS2](https://www.msys2.org) gcc on Windows, which the command
finds without a `PATH` change.

The command hides `BEACON_*` settings from the tests, so they cannot reach a
live system. The database integration tests skip unless you pass `-postgres`
with `BEACON_PG_DSN` set to a dedicated disposable PostgreSQL 17 database.
**Never** point it at a database with valuable data.

[CI](.github/workflows/check.yml) runs the same command for every pull request:
on Linux with `-race` and PostgreSQL, and on Windows. It also builds the
manager image. A [separate scan](.github/workflows/vulnerabilities.yml) looks for
known vulnerabilities on `main`, every week, and when a pull request changes
dependencies.

The repository has three Go modules: the root, `manager` and `go-probe`.
`go.work` joins them, so plain Go commands also take paths from the root, for
example `go test ./manager/internal/c1200`. `./...` at the root covers only
the root module. Use the [local demo](docs/demo.md) for a visual check.

Keep tests offline and deterministic. For protocol changes, start with
a failing [contract](contracts/README.md), exercise both peers and retain
negative cases. Reports from the field should identify model and firmware
without identifying customers, switches, endpoints or credentials.

Review contributions in isolation. This repository has no access to
deployment credentials or private CI runners. Do not run unreviewed code
in an environment with device reachability.

## Distributing a build

Include the license and notices with binaries. Provide the complete
corresponding source including build instructions, scripts and changes
for that version. Keep the source available to all entitled recipients.
For network use, preserve the visible source offer on `/fleet/source`.
Allow it through the same gateway as the console.

The default link points to this project. When releasing a build, use
a stable HTTPS URL for its exact source. Set `SOURCE_URL` to a download
or source tree that all users of the build can access. A modified or
private build needs a link to its own corresponding source.

```sh
CGO_ENABLED=0 go -C manager build -trimpath \
  -ldflags "-X github.com/MTG-Thomas/beacon/manager/internal/web.sourceURL=$SOURCE_URL" \
  -o ../beacon ./cmd/beacon
docker build --build-arg SOURCE_URL="$SOURCE_URL" -t beacon-manager:local manager
```

In PowerShell, set variables on their own line. `NAME=value command` fails there.

```powershell
$env:CGO_ENABLED = '0'
$SOURCE_URL = 'https://example.org/your-exact-source'
go -C manager build -trimpath -ldflags "-X github.com/MTG-Thomas/beacon/manager/internal/web.sourceURL=$SOURCE_URL" -o ../beacon.exe ./cmd/beacon
```

Keep site configuration, private keys, API tokens and database contents
out of source archives. Check the source link and build from the archive
before publishing.
