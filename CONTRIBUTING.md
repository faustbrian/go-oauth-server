# Contributing

This repository implements an experimental OAuth protocol core. Native adapter
composition and full provider/release qualification remain separate. Read
[AGENTS.md](AGENTS.md), [the selected profile](docs/selected-profile.md),
[the complete goal](docs/goal.md) and [SECURITY.md](SECURITY.md).

## Verification

Use Go 1.27.3; the module minimum remains Go 1.27.0. An isolated checkout
needs no sibling repositories or coordination goal files for these checks.

`scripts/check.sh` runs the same checks as CI: `go vet`, `go test` (with
`-race` for the root, `oidc` and `device` modules), the glippy lint configured
in `.glippy.toml` and govulncheck, for every module. Tool versions are pinned
in `tools/go.mod`, so the Go toolchain is the only prerequisite. Run one step
with `scripts/check.sh test` (or `vet`, `lint`, `vuln`). CI runs the `postgres`
module's untagged tests and compilation only, not PostgreSQL behavior. During
development, run focused affected tests in the owning module; full release
qualification is separate. No application release is authorized by green
checks.

Native acceptance runs explicitly with
`go test -race -tags=integration,oauthflow` against a task-owned PostgreSQL
cluster; use the [native fixture instructions](postgres/README.md).

glippy accepts the existing findings recorded in each module's
`.glippy-baseline.json`; new findings fail. Fix a finding, or suppress it
inline with `//glippy:ignore <rule> <reason>`. Secret scanning runs gitleaks
with `.gitleaks.toml` over new commits on every change and over full history
on the weekly schedule; reviewed false positives go in `.gitleaksignore` as
exact finding fingerprints.
