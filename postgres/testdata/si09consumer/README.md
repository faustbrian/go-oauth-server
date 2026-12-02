# SI-09 selected external consumer

Copy [consumer_test.go](consumer_test.go) and
[postgres_test.go](postgres_test.go) into a clean module outside this repository.
They compose the public `identity/http/oauthserver/base` adapter, the ordinary
native OAuth PostgreSQL constructor, and the real selected persistence owners.
No `go.work`, local `replace`, Reference server, or private domain implementation
is needed.

This is the finite selected-composition case for shared-issuer item 9, not
qualification of the complete shared-issuer goal. It selects workload
`client_credentials`, owning-client introspection, revocation, health and
readiness. The test checks selected HTTP metadata, absent unselected routes,
real token issuance and withdrawal, durable audit/outbox effects, absent
device/password/session history, and readiness after shutdown. It starts an
actual loopback TLS listener with certificate verification for
`https://issuer.example`; its custom dialer never resolves or contacts that
public hostname. PostgreSQL also stays on loopback.

## Prerequisites and version selection

- Use Go 1.27 and PostgreSQL 18 tools (`initdb`, `pg_ctl`, `postgres`) on `PATH`.
  Run as an ordinary local user, not root. These commands create a new private
  cluster; never substitute an existing database or production service.
- Obtain the two fixture files from the exact source revision being qualified.
  Set `SI09_FIXTURE_DIR` below to their absolute directory.
- Set `SI09_NATIVE_VERSION` to the exact verified public version of
  `github.com/faustbrian/go-oauth-server/postgres` that contains the dependency
  separation. The root OAuth module is versioned independently; keep the version
  resolved by the selected published modules. Do not use a local checkout,
  `latest`, or an invented pseudo-version.
- The already-proved HTTP adapter pin is
  `github.com/faustbrian/go-identity/http/oauthserver@v0.0.0-20261130115617-d3448faef27d`.
  Preserve that identity when qualifying the native publication. Inspect the
  resolved versions after `tidy`; an upstream requirement can raise a requested
  Go module version.

The following is a consumer recipe, not a claim that this README ran it.
Run the blocks in the same shell. Stop on any failure and perform the cleanup
below, including after interruption. Retain the command outcomes, selected
versions and compiled-package list before deleting the private directory.

## Clean module and private caches

Set these two inputs before running the remaining commands:

```sh
export SI09_FIXTURE_DIR='/absolute/path/to/si09consumer'
export SI09_NATIVE_VERSION='REPLACE_WITH_VERIFIED_PUBLISHED_NATIVE_VERSION'
```

```sh
set -eu
test "$SI09_NATIVE_VERSION" != 'REPLACE_WITH_VERIFIED_PUBLISHED_NATIVE_VERSION'
test -f "$SI09_FIXTURE_DIR/consumer_test.go"
test -f "$SI09_FIXTURE_DIR/postgres_test.go"
SI09_RUN_DIR="$(mktemp -d "${TMPDIR:-/tmp}/si09-consumer.XXXXXXXX")"
SI09_RUN_DIR="$(cd "$SI09_RUN_DIR" && pwd -P)"
export SI09_RUN_DIR
printf 'Private run directory: %s\n' "$SI09_RUN_DIR"
mkdir "$SI09_RUN_DIR/consumer" "$SI09_RUN_DIR/go-build" \
  "$SI09_RUN_DIR/go-mod" "$SI09_RUN_DIR/go-tmp" "$SI09_RUN_DIR/pgsocket"
export GOWORK=off GOTOOLCHAIN=go1.27.4
export GOCACHE="$SI09_RUN_DIR/go-build"
export GOMODCACHE="$SI09_RUN_DIR/go-mod"
export GOTMPDIR="$SI09_RUN_DIR/go-tmp"
cp "$SI09_FIXTURE_DIR/consumer_test.go" "$SI09_RUN_DIR/consumer/"
cp "$SI09_FIXTURE_DIR/postgres_test.go" "$SI09_RUN_DIR/consumer/"
cd "$SI09_RUN_DIR/consumer"
go version
go mod init example.com/si09consumer
go mod edit -go=1.27.0
go get "github.com/faustbrian/go-oauth-server/postgres@$SI09_NATIVE_VERSION" \
  github.com/faustbrian/go-identity/http/oauthserver@v0.0.0-20261130115617-d3448faef27d
go mod tidy
go list -m github.com/faustbrian/go-oauth-server \
  github.com/faustbrian/go-oauth-server/postgres \
  github.com/faustbrian/go-identity/http/oauthserver
go mod verify
```

Confirm that the listed versions are the intended immutable publications and
that `go.mod` has no `replace` directives. A download failure, version drift or
an unresolved native publication is not a passing clean-consumer result.

## Independent compiled-dependency check

Inspect the actual compiled package graph, including this consumer's tests,
separately from the runtime assertions:

```sh
go list -deps -test -f '{{.ImportPath}}' . > compiled-packages.txt
if grep -E '^github\.com/faustbrian/(go-oauth-server/(device|postgres/device)($|/)|go-identity/(reference|password|oauth|http/(oauth|password|device|oauthserver/device))($|/)|go-sso($|/)|go-scim($|/))' compiled-packages.txt; then
  printf '%s\n' 'Unselected implementation entered the compiled consumer graph.' >&2
  exit 1
fi
```

No match is required. Review `compiled-packages.txt` as well as the check result.
The excluded packages are device, Reference, social OAuth and password
workflows, enterprise SSO and SCIM implementations. The selected
`identity/http/oauthserver/base` package is allowed. Standard password
verification support such as `go-password/v2` is allowed for Basic client
secrets. A module recorded only in `go.mod` or `go.sum`, without an imported
compiled implementation, is not a violation of this boundary.

## Disposable PostgreSQL and actual HTTPS run

Use a free local port; a bind failure must stop this run, not redirect it to
another cluster. The fixture independently checks PostgreSQL 18, the literal
`127.0.0.1` host, and `SHOW data_directory` against the absolute clean path below.
It also refuses a cluster with pre-existing `audit_writer`, `audit_reader` or
`audit_retention` roles. Its administrative user needs permission to create
databases and these roles. The new cluster's `si09` user has that authority.
Local trust authentication is confined to this short-lived loopback fixture;
the PostgreSQL connection uses no production credential.

```sh
test "$(postgres --version | awk '{print $NF}' | cut -d. -f1)" = 18
export SI09_POSTGRES_PORT=55439
initdb -D "$SI09_RUN_DIR/pgdata" -U si09 -A trust --no-locale --encoding=UTF8
pg_ctl -D "$SI09_RUN_DIR/pgdata" -l "$SI09_RUN_DIR/postgres.log" \
  -o "-h 127.0.0.1 -p $SI09_POSTGRES_PORT -k $SI09_RUN_DIR/pgsocket" -w start
read -r SI09_POSTGRES_PID < "$SI09_RUN_DIR/pgdata/postmaster.pid"
ps -p "$SI09_POSTGRES_PID" -o command=
export OAUTH_POSTGRES_TEST_DSN="postgres://si09@127.0.0.1:$SI09_POSTGRES_PORT/postgres?sslmode=disable"
export OAUTH_POSTGRES_TEST_DATA_DIRECTORY="$SI09_RUN_DIR/pgdata"
go test -count=1 -timeout=120s -run '^TestSelectedBaseHTTPAndNativePostgresConsumer$' -v .
```

There is no service-absent skip: missing or mismatched prerequisites fail the
test. The fixture creates one generated database, installs and replays the
selected public migration histories, and bootstraps the actual service-account
authority. Its cleanup closes the pools, drops its generated database and then
removes only the audit roles proven absent before the run and free of remaining
dependencies. The HTTP server and TLS client are also drained by test cleanup.
The enclosing cluster remains owned by this recipe until stopped below.

## Cleanup and evidence boundary

Preserve the resolved `go.mod`, `go.sum`, compiled-package list, test result and
exact fixture/native source identities in the qualification evidence first.
Then stop only this cluster, leave its directory, and remove only this run's
private directory (including all three Go caches). Use cleanup after a failed
test too. If startup failed, inspect this exact cluster's status before trying
to stop it; never stop a service by name or remove a directory still in use.

```sh
pg_ctl -D "$SI09_RUN_DIR/pgdata" -m fast -w stop
cd "$SI09_FIXTURE_DIR"
printf '%s\n' "$SI09_RUN_DIR"
```

After confirming the printed path is this run's generated `si09-consumer.*`
directory, remove it as a separate command:

```sh
rm -rf -- "${SI09_RUN_DIR:?}"
unset OAUTH_POSTGRES_TEST_DSN OAUTH_POSTGRES_TEST_DATA_DIRECTORY
unset GOCACHE GOMODCACHE GOTMPDIR GOWORK GOTOOLCHAIN
unset SI09_RUN_DIR SI09_POSTGRES_PID SI09_POSTGRES_PORT
```

A passing run qualifies only the exact copied fixture, selected published
dependency graph, toolchain and local service configuration recorded with it.
It does not establish other shared-issuer cases, production behavior or a
release merely because the source compiles.
