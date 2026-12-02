# Configuration and authentication

## Configuration version 2

knok reads `~/.config/knok/config.yaml`. An absolute `XDG_CONFIG_HOME` changes
that base directory; `--config FILE` selects another file. Missing default
configuration permits unauthenticated requests. Missing explicit configuration,
unknown fields, malformed YAML, and invalid entries fail even with `--no-auth`.

Configuration contains **nonsecret settings only**. Tokens, passwords, client
secrets, environment-variable credential references, and credential-command
references are rejected. Client IDs are public identifiers and remain literal
strings. knok never runs secret-retrieval commands from configuration.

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

See [the complete example](../examples/config.yaml). Each host's `auth` has:

| Type | Required nonsecret settings | Optional settings |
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

Run an explicit login to save credentials in protected storage:

```sh
op read 'op://Work/Example/client-secret' |
  knok auth login --host api.example.com --secret-stdin
knok https://api.example.com/resources
knok auth status --host api.example.com
knok auth logout --host api.example.com
```

Use `--config FILE` on both the auth commands and requests when using a custom
configuration. Bearer login uses `--token-stdin`. Basic passwords, API keys, and
confidential OAuth clients use `--secret-stdin`. Public authorization-code clients
need no secret input. Secret flags take no values. Input is limited to 64 KiB;
exactly one final CRLF or LF is removed. Other whitespace is preserved. Empty
input is rejected. Retrieve credentials directly from your secret manager;
do not use literal secrets in shell commands or intermediate files.

Status emits JSON with `saved`, `valid`, `can_renew`, and a known `expires_at`.
It never renews tokens or emits credentials. An unknown OAuth expiry is not
reported as valid. Logout deletes this configuration identity's local vault and
key; it does not revoke tokens at the provider. Log out before changing the
host's authentication settings if you want to remove its old session.

Saved sessions live in `sessions/` beside the selected configuration file.
Access/refresh tokens, passwords, API keys, and client secrets are encrypted with
AES-256-GCM using a random key held in the OS keyring. Files are replaced
atomically. The keyring account includes the session-directory location and an
identity covering the normalized host and authentication settings. Changed
client IDs, endpoints, scopes, or auth methods select a different session.
Encryption protects credentials at rest; an agent running as the same user can
still exercise a saved session's permissions.

macOS uses Keychain; Windows uses Credential Manager; Linux requires a running
Secret Service provider. A locked or unavailable store fails saved-session
operations without plaintext fallback. The OS may require an initial unlock or
access consent. Prepare that session before unattended agent requests.

Operations for one session share a cross-process lock, including login, refresh,
and logout. Lock acquisition times out after 15 seconds. After a crash, remove
that identity's `.lock` directory only after confirming no knok process owns it.
A refresh already in progress finishes before logout deletes the session, so
that refresh cannot silently restore it after logout returns.

## Ephemeral use

For a one-off request, explicitly pipe a credential with `--ephemeral`:

```sh
op read 'op://Work/Downloads/token' |
  knok --token-stdin --ephemeral https://downloads.example.com/files

op read 'op://Work/Service/api-key' |
  knok --secret-stdin --ephemeral https://service.example.com/resources

op read 'op://Work/Example/client-secret' |
  knok --secret-stdin --ephemeral https://api.example.com/resources
```

These examples require matching host configuration. Use `--token-stdin` for a
Bearer token or an existing OAuth access token; use `--secret-stdin` for Basic,
API-key, or OAuth client-credentials acquisition. Authorization-code ephemeral
requests accept an existing access token, not a client secret or a browser login.
Ephemeral mode never reads, writes, or falls back to saved sessions, and never
accesses the keyring. It does not persist acquired access tokens. There are no
credential environment variables. A caller can pipe CI-injected values, but is
responsible for avoiding shell tracing or other exposure in that caller.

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

This is a configuration template, not a verified school integration. Canvas may
require institution-issued application credentials and a registered redirect
URI. Verify the actual Canvas hostname, client registration, and PKCE support
with the administrator. See [Canvas's OAuth documentation](https://developerdocs.instructure.com/services/canvas/oauth2/file.oauth).

Login opens the system browser and waits up to two minutes for a state-validated
loopback callback. `redirect_uri` requires HTTP, a literal loopback IP
(`127.0.0.1` or `::1`), explicit port, and path. Port `0` selects an available
port only when the provider registration permits dynamic loopback ports.
Authorization and token endpoints require HTTPS; token redirects are never
followed. No out-of-band or device-code flow is implemented.

PKCE defaults to `S256`. Only when a provider explicitly lacks support, configure
`pkce: disabled`; there is no silent fallback. Public clients use
`token_auth_method: none` (the authorization-code default). Confidential clients
use `client_secret_basic` or `client_secret_post` and piped login secrets. Client
credentials default to `client_secret_basic`; OAuth-encoded Basic credentials or
form credentials are selected by this method.

Normal requests renew OAuth tokens within 30 seconds of expiration. Refresh-token
rotation is persisted atomically; an omitted replacement preserves the current
refresh token. Unknown expiration prevents reuse on subsequent invocations.
Missing or unrefreshable sessions require explicit login. Token endpoint errors
do not echo provider response bodies. Resource responses, including 401, are
returned normally without automatic replay or browser login. Application code
should decide whether a request is safe to retry.

## API keys

Use `type: api-key` and a valid HTTP header name, such as `header: X-API-Key`.
Supply the key through `auth login --secret-stdin` or ephemeral `--secret-stdin`.
Keys and Bearer tokens must contain visible ASCII without whitespace. Transport
headers such as Host, Content-Length, Connection, and Proxy-Authorization are
rejected. Query-parameter API keys are not a configured authentication mode.

An explicit configured API-key header bypasses session lookup, including an
explicit empty header. Duplicate API-key or Authorization headers are rejected.
An explicit Authorization header also bypasses configured authentication.
`--no-auth` disables configured credentials but preserves explicit headers.
Generic headers and request bodies remain under caller control: knok does not
scan arbitrary payloads for secrets. Literal header values passed as arguments
may appear in process listings or shell history. Diagnostics, status, and login
output never intentionally expose credentials; selected API response output is
returned as supplied by the server.

## Migrating from version 1

1. Stop old knok processes. Clear their plaintext access-token cache using
   `knok cache clear` (this command remains available independently of config).
2. Remove `token`, `password`, `key`, and `client_secret` fields, including all
   literal, `env`, and `command` sources. Replace referenced `client_id` values
   with literal nonsecret identifiers. Change `version` to `2`.
3. Pipe credentials into explicit login commands or use ephemeral requests.

Migration is manual: knok does not rewrite configurations, import legacy secrets,
or use legacy plaintext tokens as a fallback. Removing a config value does not
remove it from existing backups or Git history. The cleanup command removes
legacy cache entries, not protected sessions; use `auth logout` for sessions.
On Windows the earlier plaintext cache was disabled; cleanup is unnecessary and
`cache clear` retains its earlier platform restriction.

## Request behavior

Configured authentication requires HTTPS. Redirects are disabled by default;
`--location` follows only the original scheme, hostname, and effective port.
Standard TLS verification stays enabled. Go's HTTP_PROXY, HTTPS_PROXY, and
NO_PROXY settings apply. Requests default to a 30-second overall timeout.

`-d` defaults the method to POST; otherwise it defaults to GET. `-X` overrides
that choice. Data is literal text, `@file`, or `@-`. Set Content-Type explicitly.
File/stdin bodies are streamed and not replayed for 307/308 redirects. Response
output is streamed, so failures may leave partial stdout or files. `--include`
writes final status and headers beside the body; `--output -` selects stdout.
HTTP 4xx/5xx responses still exit successfully; runtime failures exit 1 and
invalid arguments/configuration exit 2. Options may precede or follow the URL;
combined short flags are unsupported.
