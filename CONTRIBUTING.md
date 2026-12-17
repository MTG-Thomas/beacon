# Contributing to Beacon

Use a short-lived branch based on `main`. Describe the behavior, tests,
remaining coverage gaps and rollback in your pull request. Contributions
must be yours to license under AGPL-3.0-only. Retain attribution and
update [third-party notices](THIRD_PARTY_NOTICES.md) for dependencies.

## Verify a change

The repository has three Go modules. Run the following from the root.
Use Go 1.26.12 or later. Unset any live Beacon settings first. The
database integration tests require a dedicated disposable PostgreSQL 17
database. **Never** point `BEACON_PG_DSN` at a database with valuable data.
Without it, the PostgreSQL tests skip.

```sh
go test ./contracts/...
go -C manager test ./...
go -C go-probe test ./...
go vet ./contracts/...
go -C manager vet ./...
go -C go-probe vet ./...
gofmt -l contracts manager go-probe
```

On supported hosts repeat the test commands with `-race`. This requires
a C toolchain for instrumentation. Production binaries build with
`CGO_ENABLED=0`. Use the [local demo](docs/demo.md) for a visual check.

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

Keep site configuration, private keys, API tokens and database contents
out of source archives. Check the source link and build from the archive
before publishing.
