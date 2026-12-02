# knok

## Overview

knok is an HTTP command-line client with authentication selected automatically
from exact-host entries in a YAML configuration file. It supports header-based API keys, Bearer tokens,
Basic authentication, OAuth2 client credentials, and browser OAuth2 login with
automatic token refresh. Configuration contains no secrets; credentials arrive
through explicit piped input and can be saved in protected sessions.

**Status:** v0 development. The configuration and command interface may change.

## Installation

### Prebuilt binaries (no Go required)

Download the archive matching your operating system and CPU from the
[latest release](https://github.com/stuft2/knok/releases/latest). Releases include
macOS, Linux, and Windows binaries for amd64 (Intel/AMD) and arm64 (including
Apple Silicon).

On macOS or Linux, extract the `.tar.gz` archive, then run these commands from the
extracted directory:

```sh
mkdir -p "$HOME/.local/bin"
install -m 0755 knok "$HOME/.local/bin/knok"
export PATH="$HOME/.local/bin:$PATH"
knok --version
```

Add that `export PATH` line to your shell startup file to keep it available in new
terminals. On Windows, extract the `.zip` and add the folder containing
`knok.exe` to your user `Path`.

See the [installation guide](docs/installation.md) for platform selection,
download commands, checksum verification, and Windows setup.

### With Go

Requires Go 1.27.4 or newer:

```sh
go install github.com/stuft2/knok/cmd/knok@latest
knok_bin="$(go env GOBIN)"
export PATH="${knok_bin:-$(go env GOPATH)/bin}:$PATH"
knok --help
```

Go installs to `GOBIN` when configured, otherwise to the `bin` directory under
`GOPATH`; make sure that directory is on your `PATH`. Use `@main` instead of
`@latest` to install the current development branch.

## How to Use This

```sh
knok https://api.example.com/users
knok -X POST -H 'Content-Type: application/json' -d '{"name":"Sam"}' https://api.example.com/users
knok --location --include https://example.com
knok -d @payload.json --output response.json https://api.example.com/users
```

Put authentication settings in `~/.config/knok/config.yaml` (or
`$XDG_CONFIG_HOME/knok/config.yaml`):

```yaml
version: 2
hosts:
  api.example.com:
    auth:
      type: bearer
```

Pipe a token from your password manager to save a protected session:

```sh
op read 'op://Work/Example/token' |
  knok auth login --host api.example.com --token-stdin
knok https://api.example.com/users
knok auth status --host api.example.com
knok auth logout --host api.example.com
```

Use `--secret-stdin` for Basic passwords, API keys, and OAuth client secrets.
For one-off requests, combine `--token-stdin` or `--secret-stdin` with
`--ephemeral`; no saved credentials or keyring access are used. Saved sessions
require an available OS keyring. See [configuration and authentication](docs/configuration.md)
for browser login, headless use, and migration from configuration version 1,
and [the example configuration](examples/config.yaml) for all auth methods.

Use `knok --help` for options and `knok cache clear` to remove legacy plaintext
token caches. Response bodies go to stdout; diagnostics go to stderr. Completed HTTP
responses, including 4xx and 5xx, exit successfully. Runtime failures exit 1;
invalid arguments or configuration exit 2.

### API keys

Use `type: api-key` and `header: X-API-Key`, then pipe a key into
`knok auth login --host HOST --secret-stdin`. See the
[API-key configuration guide](docs/configuration.md#api-keys) for examples.

## How to Build Locally

Requires Go 1.27.4 or newer.

```sh
git clone git@github.com:stuft2/knok.git
cd knok
go build -o knok ./cmd/knok
./knok --help
```

## How to Publish

Release Please opens a version/changelog PR from Conventional Commits on `main`.
Merging that PR creates a GitHub release with binaries and checksums for macOS,
Linux, and Windows (amd64 and arm64). See [release instructions](docs/releases.md).

## Architectural Overview

The CLI composes nonsecret configuration parsing, encrypted sessions backed by
the OS keyring, OAuth authorization/refresh, and Go's `net/http` client. Runtime
dependencies provide YAML parsing and OS keyring integration.
Configured authentication requires HTTPS. Redirect following is opt-in and limited
to the original origin. No curl executable, libcurl, wildcard host matching, or application-level
automatic request retries are used.

## How to Test

```sh
go test -race ./...
go vet ./...
```

CI runs formatting checks, `go vet`, race-enabled tests, and a build on pull
requests and on `main` before release processing. Tests use temporary directories
and local HTTP/TLS servers; no external API credentials are required. See
[development notes](docs/development.md) for the vulnerability check and dependency
review.

## Security

See the [security policy](SECURITY.md) for supported versions and private
vulnerability reporting.

## License

[MIT](LICENSE) © 2026 Spencer Tuft.