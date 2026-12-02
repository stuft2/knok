# Development

## Validation

Requires Go 1.27.4 or newer. From the repository root:

```sh
gofmt -l cmd internal
go vet ./...
go test -race ./...
go build -o knok ./cmd/knok
```

The tests use local HTTP/TLS servers, injected browser callbacks and keyrings,
and temporary configuration/session directories. They cover host selection,
nonsecret schema migration, credential isolation, token responses, PKCE/state,
refresh-token rotation, refresh/logout concurrency, encryption and tampering,
ephemeral nonpersistence, redirect boundaries, streaming, and exit codes. No live
accounts, native keyring, or real browser are required by the default tests.

With the Go vulnerability scanner installed:

```sh
govulncheck ./...
```

## Build identity

Unstamped builds report `v0-dev`. A version can be supplied at build time:

```sh
go build -ldflags '-X github.com/stuft2/knok/internal/cli.Version=v0.0.0' -o knok ./cmd/knok
```

Local builds do not create or publish a release. GitHub Actions runs lint, test,
and build checks on pull requests and `main`; Release Please manages versioning
and release PRs. See [release instructions](releases.md) for the automated flow,
local archive builds, and asset recovery.

## YAML dependency review

The v0 implementation plan explicitly selected `go.yaml.in/yaml/v3 v3.0.5` for
this personal CLI. Upstream is maintained by the YAML organization, with a stable
v3 API and security fixes. Its licenses are MIT and Apache-2.0. It has no transitive
runtime module dependencies and requires no C toolchain, runtime network access,
filesystem access, or subprocess execution for parsing.

Sources:

- [Upstream project and maintenance](https://github.com/yaml/go-yaml).
- [Pinned module metadata](https://github.com/yaml/go-yaml/blob/v3.0.5/go.mod).
- [GoBook's proposed YAML decision](https://github.com/byu-oit/gobook/blob/main/reference/adrs/deps/0018-parse-yaml-in-go-services.md).

The GoBook decision was still proposed at review time; this implementation does
not claim organizational dependency approval. Its parser guidance informed the
bounded input, schema validation, alias/tag rejection, and safe errors used here.
Go's standard library has no YAML parser. JSON would require changing the chosen
format; maintaining a YAML subset parser would add unnecessary grammar and
security maintenance.

The parser is confined to `internal/config`. It decodes application-owned data;
configuration never executes credential commands. Its primary
risks are resource exhaustion and unexpected interpretation, controlled by input
and nesting limits, rejecting unsupported syntax and fields, and parser tests.
Keep the exact version pinned and rerun vulnerability scanning for changes.
Replacing it requires adapting that parser boundary and retaining its tests; no
session migration is needed. This review records the existing GoBook proposal
rather than creating a duplicate dependency ADR.

## Keyring dependency

`github.com/zalando/go-keyring v0.2.8` (MIT) provides native macOS Keychain,
Windows Credential Manager, and Linux Secret Service integration. It is also
used by `byu-oit/cli`. Its platform dependencies are pinned in go.mod/go.sum.
Only a random 32-byte vault encryption key is stored there, avoiding native
secret-size limits for larger OAuth tokens. The dependency is confined to
`internal/auth/store.go` behind an injectable interface. No shell or configured
credential command is executed; macOS integration invokes `/usr/bin/security`
and supplies key material through its stdin, not its process arguments.

To smoke-test a real platform store, use a dedicated synthetic host/config and
pipe a synthetic token into `auth login`, inspect `auth status`, and run
`auth logout`. This explicitly changes the user's native credential store and
is not part of automated testing. Linux requires a Secret Service session;
Windows/macOS require an accessible user credential store. There is no plaintext
fallback. Cross-compilation verifies the adapters build, not their runtime OS
behavior.
