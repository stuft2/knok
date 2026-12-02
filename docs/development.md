# Development

## Validation

Requires Go 1.27.4 or newer. From the repository root:

```sh
gofmt -l cmd internal
go vet ./...
go test -race ./...
go build -o knok ./cmd/knok
```

Tests use local HTTP and TLS servers, test implementations of browser callbacks
and keyrings, and temporary configuration and session directories. They cover
host selection, configuration migration, credential isolation, token responses,
PKCE and state validation, refresh token rotation, concurrent refresh and logout,
encryption, tampering, ephemeral credentials, redirect restrictions, streaming,
and exit status. The default tests do not require live accounts, a native
keyring, or a browser.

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

The parser is confined to `internal/config` and decodes application-owned data.
Configuration does not execute commands to retrieve credentials. Input and
nesting limits, rejection of unsupported syntax and fields, and parser tests
address the risks of resource exhaustion and unexpected interpretation.
Keep the exact version pinned and rerun vulnerability scanning for changes.
Replacing it requires adapting that parser boundary and retaining its tests; no
session migration is needed. This review records the existing GoBook proposal
rather than creating a duplicate dependency ADR.

## Keyring dependency

`github.com/zalando/go-keyring v0.2.8` (MIT) provides native macOS Keychain,
Windows Credential Manager, and Linux Secret Service integration. Its platform
dependencies are pinned in go.mod/go.sum. The keyring stores a random 32-byte
vault encryption key, which avoids native storage limits for larger OAuth
tokens. The dependency is confined to `internal/auth/store.go` behind an
interface that tests can replace. It does not execute a shell or commands from
configuration. On macOS, it invokes `/usr/bin/security` and supplies key material
through standard input without including it in process arguments.

To test a native credential store, create a separate configuration for a test
host and pipe a test token into `auth login`. Check `auth status`, then run
`auth logout`. This procedure modifies the user's credential store and is not
part of the automated tests. Linux requires a Secret Service session. Windows
and macOS require access to the user's credential store. Storage failures do
not fall back to plaintext. Cross-compilation checks that platform adapters
build; it does not verify their behavior on the target OS.
