# Working in this repository

[CONTRIBUTING.md](CONTRIBUTING.md) has the rules and the
[pull request template](.github/pull_request_template.md) the required
sections. This repository is public: keep customers, internal hosts, addresses,
credentials and device captures out of code, commits and pull requests.

## Check your work

Stay in the repository root and run `go run ./tools/check`. It runs every gate
for all three modules and lists all failures. Add `-fix` to format, `-race` for
concurrent code, or package paths to check less:

    go run ./tools/check -race manager/internal/callhome -- -run TestRelay -count=20

- Do not use WSL or a container to run tests. `-race` finds gcc itself, also when
  it is not on `PATH`.
- The PostgreSQL tests skip without a database. That is expected: CI runs them.
- CI repeats the check on Linux, with `-race` and PostgreSQL, and on Windows.
  Run it locally first, and put the results in the pull request. `main` accepts
  only commits on which `linux`, `windows` and `image` passed.

## Commands that fail on Windows

The shell is usually PowerShell. Most failed commands were one of these:

| Instead of | Use |
| --- | --- |
| `CGO_ENABLED=0 go build …` | `$env:CGO_ENABLED = '0'; go build …` |
| `… \| head -20`, `grep`, `sed -n` | `… \| Select-Object -First 20`, `rg`, `Get-Content` |
| `rg PATTERN dir/*.go`, `gofmt -w dir/*.go` | `rg PATTERN dir -g '*.go'`, `go run ./tools/check -fix` |
| `rg PATTERN {manager,go-probe}` | `rg PATTERN manager go-probe` |
| `curl.exe --cacert …` against the lab | Add `--ssl-revoke-best-effort` ([details](docs/compose.md)) |

Exit code 1 from `rg`, `git grep` or `Get-Command -ErrorAction SilentlyContinue`
means "not found". As the last statement it makes the whole command look failed,
so put searches first and the statement whose result matters last.

PowerShell must be version 7. Version 5.1 has no `&&`, reports normal progress
on stderr as an error, and drops double quotes inside arguments.

Find a file with `rg --files | rg NAME` before opening it.
