# Configuration and authentication

## Configuration version 2

knok reads `~/.config/knok/config.yaml`. An absolute `XDG_CONFIG_HOME` changes
that base directory; `--config FILE` selects another file. If the default file
does not exist, knok allows unauthenticated requests. A missing file selected
explicitly, an unknown field, malformed YAML, or an invalid entry causes an
error, including when `--no-auth` is set.

Configuration files contain settings that do not require secrecy. The parser
rejects tokens, passwords, client secrets, and references to credential sources
in environment variables or external commands. Client IDs are public identifiers
and must be literal strings. knok does not run commands from configuration to
retrieve secrets.

```yaml
version: 2
hosts:
  api.example.com:
    auth:
      type: oauth2-client-credentials
      token_url: https://auth.example.com/token
      client_id: registered-app
      scopes: [read]
      token_auth_method: client_secret_basic
```

See [the complete example](../examples/config.yaml). Each host's `auth` entry
accepts the following settings:

| Type | Required settings | Optional settings |
| --- | --- | --- |
| `bearer` | None | None |
| `basic` | `username` | None |
| `api-key` | `header` | None |
| `oauth2-client-credentials` | `token_url`, `client_id` | `scopes`, `token_auth_method` |
| `oauth2-authorization-code` | `token_url`, `authorize_url`, `client_id`, `redirect_uri` | `scopes`, `token_auth_method`, `pkce` |

Host keys are exact DNS hostnames or IP addresses without scheme, port, or path.
Matching is case-insensitive, ignores a trailing DNS dot, and ignores request
ports. Wildcards and duplicate normalized hosts are rejected. Unmatched hosts
receive no configured authentication. Quote numeric client IDs. The parser
rejects aliases, anchors, custom tags, multiple documents, excessive nesting,
and input over 1 MiB. Error messages do not quote configuration values.

## Piped login and saved sessions

Run the login command to save credentials in an encrypted session:

```sh
op read 'op://Work/Example/client-secret' |
  knok auth login --host api.example.com --secret-stdin
knok https://api.example.com/resources
knok auth status --host api.example.com
knok auth logout --host api.example.com
```

When using a custom configuration file, specify `--config FILE` for both
authentication commands and requests. Use `--token-stdin` for Bearer tokens and
`--secret-stdin` for HTTP Basic passwords, API keys, and confidential OAuth
clients. Public clients using the authorization code grant require no client
secret. These flags do not accept values.

Credential input is limited to 64 KiB. knok removes one trailing CRLF or LF,
preserves other whitespace, and rejects empty input. Pipe credentials directly
from your secret manager. Avoid literal secrets in shell commands or
intermediate files.

Status returns JSON with `saved`, `valid`, `can_renew`, and `expires_at` when
expiration is known. It does not renew tokens or output credentials. An OAuth
token with an unknown expiration is not reported as valid. Logout deletes the
local vault and key for the selected configuration identity without revoking
tokens at the provider. To remove an existing session, log out before changing
the host's authentication settings.

Saved sessions live in `sessions/` beside the selected configuration file.
Access tokens, refresh tokens, passwords, API keys, and client secrets are
encrypted with AES-256-GCM using a random key stored in the OS keyring. Session
files are replaced using a synchronized encrypted temporary file. On Linux and
macOS, directory metadata is also synchronized after replacement or deletion;
Windows does not guarantee directory crash durability. The keyring account identifies the session
directory, normalized hostname, and authentication settings. Changing the
client ID, endpoints, scopes, or authentication method selects a different
session. Encryption protects stored credentials. An agent running as the same
user can still use the permissions granted to a saved session.

macOS uses Keychain, Windows uses Credential Manager, and Linux requires a
running Secret Service provider. If the credential store is locked or
unavailable, operations on saved sessions fail without falling back to plaintext
storage. The OS may require you to unlock the store or approve access. Complete
that step before running unattended requests.

Login, token refresh, and logout use a lock shared by processes accessing the
same session. Lock acquisition times out after 15 seconds. The operating system releases locks automatically after a crash. The `.lck`
file remains in place and must not be removed while Knok may be running. Logout waits for an active refresh to finish before deleting
the session, preventing that refresh from restoring the deleted session.

## Ephemeral use

For a single request, pipe a credential and specify `--ephemeral`:

```sh
op read 'op://Work/Downloads/token' |
  knok --token-stdin --ephemeral https://downloads.example.com/files

op read 'op://Work/Service/api-key' |
  knok --secret-stdin --ephemeral https://service.example.com/resources

op read 'op://Work/Example/client-secret' |
  knok --secret-stdin --ephemeral https://api.example.com/resources
```

These examples require a matching host entry in configuration. Use
`--token-stdin` for a Bearer token or an existing OAuth access token. Use
`--secret-stdin` for an HTTP Basic password, an API key, or an OAuth client secret
with the client credentials grant. For the authorization code grant, ephemeral
requests require an existing access token; they do not accept a client secret
or start browser login.

Ephemeral mode uses credentials only in memory for the current invocation. It
does not read or modify saved sessions, access the keyring, or persist acquired
access tokens. knok has no credential environment variables. Callers may pipe
values injected by a CI system and must prevent their exposure through shell
tracing or other caller behavior.

Credential stdin conflicts with `-d @-`, `--no-auth`, and explicit authentication
headers. Conflicts are rejected before reading credentials or making requests.
Use a saved session to keep stdin available for request bodies, or use `-d @file`
with ephemeral credentials. Credential file descriptors are not supported.

## Browser OAuth and refresh

```yaml
version: 2
hosts:
  school.instructure.com:
    auth:
      type: oauth2-authorization-code
      authorize_url: https://school.instructure.com/login/oauth2/auth
      token_url: https://school.instructure.com/login/oauth2/token
      client_id: 'registered-client-id'
      redirect_uri: http://127.0.0.1:8765/callback
      token_auth_method: client_secret_post
```

```sh
op read 'op://Work/Canvas/client-secret' |
  knok auth login --host school.instructure.com --secret-stdin
knok https://school.instructure.com/api/v1/courses
```

This configuration template has not been tested against a school's Canvas
instance. Canvas may require application credentials issued by the institution
and a registered redirect URI. Confirm the hostname, client registration, and
PKCE support with the administrator. See [Canvas's OAuth documentation](https://developerdocs.instructure.com/services/canvas/oauth2/file.oauth).

Login opens the system browser and waits up to two minutes for a loopback
callback with a valid OAuth state parameter. `redirect_uri` requires HTTP, a
literal loopback IP
(`127.0.0.1` or `::1`), explicit port, and path. Port `0` selects an available
port only when the provider registration permits dynamic loopback ports.
Authorization and token endpoints require HTTPS; token redirects are never
followed. No out-of-band or device-code flow is implemented.

PKCE defaults to `S256`. Set `pkce: disabled` only when the provider does not
support PKCE. knok does not disable it automatically. Public clients use
`token_auth_method: none` (the authorization-code default). Confidential clients
use `client_secret_basic` or `client_secret_post` with a client secret supplied
through standard input during login. The client credentials grant defaults to
`client_secret_basic`. This setting selects either OAuth-encoded HTTP Basic
credentials or credentials in the token request form.

Requests renew renewable OAuth access tokens when they are within 30 seconds of
known expiration, or when an access token is missing or expired. Rotated refresh
tokens are saved in the protected session. If the provider omits a replacement
refresh token, knok retains the current one. Tokens with unknown expiration are
reused without inventing a lifetime; status does not report them as confirmed
valid. If a provider rejects such a token, run login again.

If a session is missing or cannot be refreshed, run login again. Errors from
the token endpoint do not include the provider's response body. Resource
responses, including HTTP 401, are returned without automatic request replay or
browser login. Calling code must determine whether a request is safe to retry.

## API keys

Use `type: api-key` and a valid HTTP header name, such as `header: X-API-Key`.
Supply the key through `auth login --secret-stdin` or use `--secret-stdin` for an
ephemeral request.
Keys and Bearer tokens must contain visible ASCII without whitespace. Transport
headers such as Host, Content-Length, Connection, and Proxy-Authorization are
rejected. Query-parameter API keys are not a configured authentication mode.

An explicit configured API-key header bypasses session lookup, including an
explicit empty header. Duplicate API-key or Authorization headers are rejected.
An explicit Authorization header also bypasses configured authentication.
`--no-auth` disables configured credentials but preserves explicit headers.
Callers control explicit headers and request bodies. knok does not scan them
for secrets. Literal header values passed as arguments may appear in process
listings or shell history. Diagnostics, status, and login output exclude
credentials. API responses are returned as supplied by the server.

## Migrating from version 1

1. Stop old knok processes. Clear their plaintext access-token cache using
   `knok cache clear` (this command remains available independently of config).
2. Remove `token`, `password`, `key`, and `client_secret` fields, including all
   literal, `env`, and `command` sources. Replace referenced `client_id` values
   with literal nonsecret identifiers. Change `version` to `2`.
3. Pipe credentials into explicit login commands or use ephemeral requests.

Migration is manual. knok does not rewrite configuration files, import legacy
secrets, or use legacy plaintext tokens as a fallback. Removing a value from
configuration does not remove copies in backups or Git history. The cleanup
command removes legacy cache entries. Use `auth logout` to remove saved sessions.
On Windows the earlier plaintext cache was disabled; cleanup is unnecessary and
`cache clear` retains its earlier platform restriction.

## Request behavior

Configured authentication requires HTTPS. Redirects are disabled by default;
`--location` follows only the original scheme, hostname, and effective port.
TLS certificate verification remains enabled. Go's HTTP_PROXY, HTTPS_PROXY,
and NO_PROXY settings apply. Requests default to a 30-second overall timeout.

`-d` defaults the method to POST; otherwise it defaults to GET. `-X` overrides
that choice. Data is literal text, `@file`, or `@-`. Set Content-Type explicitly.
Bodies read from files or standard input are streamed and are not replayed for
HTTP 307 or 308 redirects. Responses are also streamed, so a failure may leave
partial output on standard output or in a file. `--include` writes final status
and headers beside the body; `--output -` selects stdout.
HTTP 4xx/5xx responses still exit successfully; runtime failures exit 1 and
invalid arguments/configuration exit 2. Options may precede or follow the URL;
combined short flags are unsupported.
