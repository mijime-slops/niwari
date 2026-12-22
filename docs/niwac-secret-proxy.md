# niwac: secret-injecting proxy and per-user initial environment

This document describes the design and trade-offs for the `niwac` companion to the gateway. It covers route configuration, how secrets are stored and injected, how approvals work, how the container environment is assembled, and the security assumptions.

## Components

| Component | Location | Responsibility |
|---|---|---|
| Gateway daemon | `cmd/niwari` | Loads `niwac.toml`, starts the proxy, passes the per-user proxy URL and CA into every container spec, serves the UI/API |
| Proxy service | `internal/secretproxy` | Route interception and passthrough allow-list, proxy authentication, CA/leaf certificates, header injection, approvals, control API, mandatory route auditing |
| Container CLI | `cmd/niwac` (`bin/niwac`) | `niwac status` and `niwac env`; talks only to the control API and never reads secrets |
| Web UI/API | `internal/server/secrets.go` | Secret registration/overwrite/disable/enable/delete, approval decisions, initial environment CRUD, RBAC and UI audit entries |
| Storage | `internal/store` | Encrypted `user_secrets` rows and plaintext `user_env_vars` rows; metadata queries never select ciphertext |
| Container spec | `internal/manager`, `internal/runtime` | Injects proxy/CA/initial environment variables, CA config file (0644), and the `niwac` binary mount |

No additional third-party dependency is required: TOML uses the existing `github.com/pelletier/go-toml/v2`, encryption uses the existing `auth.Cipher` (AES-256-GCM), and the proxy/CLI use the Go standard library.

## Storage and backups

The proxy state directory defaults to `~/.local/share/niwari/niwac`
(`NIWARI_NIWAC_STATE_DIR`, mode 0700). It holds the dedicated CA certificate
`ca.pem` (0644), the CA private key `ca-key.pem` (0600), the persisted
32-byte proxy token key `token.key` (0600), and pending/approved approval
state (grants are kept in memory). Back up `ca-key.pem` if containers should
keep trusting the same CA across host rebuilds; losing the state generates a
new CA, and existing containers must be recreated to receive the new CA file.
Secret values themselves are stored encrypted in `gateway.db` using the
gateway's `master.key`, never in this directory or in `niwac.toml`.

## Route configuration (`niwac.toml`)

`~/.config/niwari/niwac.toml` (override with `NIWARI_NIWAC_CONFIG`) lists secret names, hosts, paths, methods, injection headers, approval modes, and an optional passthrough host allow-list — never secret values — so it is safe to commit. A missing config file is valid: no secret-injecting routes are configured, and non-route hosts are passed through by default.

```toml
approval_timeout = "60s"   # how long a request waits for a human decision
approval_window  = "15m"   # how long a "once" approval remains valid
passthrough = ["*.opencode.ai"]  # optional host patterns for non-route CONNECT; omitted = allow all
passthrough_audit = "host"       # "host" (default) or "none"

[[secrets]]
name = "api_token"
kind = "bearer"            # only "bearer" is currently supported

[[routes]]
name = "example-api"
secret = "api_token"
host = "api.example.test"  # host[:port]; port omitted matches any port
paths = ["/v1/*"]          # "*" wildcard; absolute path pattern (leading "/" is added if omitted)
methods = ["GET", "POST"]
inject = { header = "Authorization", format = "Bearer {secret}" }  # text/template; legacy {secret} still works
approval = "none"          # "none", "once", or "always"
audit = true               # accepted for clarity; auditing is mandatory
```

- Defaults: `approval_timeout = "60s"`, `approval_window = "15m"`, `kind = "bearer"`, `header = "Authorization"`, `format = "Bearer {secret}"`, `approval = "none"`, `passthrough` unset (all non-route hosts allowed), `passthrough_audit = "host"`, and `name = "<secret>@<host>"` when omitted.
- Strict parsing rejects unknown TOML fields, duplicate or unknown secret names, unsupported kinds, invalid hosts/ports/paths/methods, invalid headers/formats, invalid passthrough host patterns or audit modes, and `audit = false` at startup.
- Path patterns use the absolute request path; a pattern without a leading `/` is normalized by adding one. Path matching rejects dot segments and backslashes before matching, so `/v1/../other` cannot slip past a `/v1/*` allow-list.
- The proxy accepts only `CONNECT` tunnels (HTTPS). Plain HTTP requests (except the reserved control API) receive `403`. Hosts matching a route are TLS-terminated and matched by path and method. Other hosts are passed through as opaque CONNECT tunnels unless a configured `passthrough` allow-list excludes them; excluded hosts receive `403` and an audited denial with `reason=passthrough_denied`.
- Each route-matched host gets a short-lived leaf certificate signed by `niwac`'s dedicated CA in the state directory, and the upstream connection is verified against the system root store.
- Host entries are case-insensitive. A route host without a port matches the hostname on any port; a host with an explicit port requires that port too. IPv6 literals must be bracketed.
- Passthrough patterns match the CONNECT target hostname with the port ignored, are case-insensitive, and use `*` as a wildcard for any sequence of characters including dots. For example, `*.opencode.ai` matches `models.opencode.ai` but not the apex `opencode.ai`; `*` matches every host. Patterns cannot contain a scheme, path, or port. An explicitly empty `passthrough = []` denies every non-route host.

## Request path and routing

1. A container process uses `https_proxy`/`HTTPS_PROXY` with the per-user URL (`http://niwac:<token>@host.containers.internal:<port>`).
2. The proxy authenticates the Basic token. Tokens are deterministic HMACs of the user ID keyed by a persisted random 32-byte `token.key` (0600); no per-user token table needs to be stored.
3. `CONNECT host:port` is matched against configured routes. If a route matches, the proxy terminates TLS with a leaf certificate for that host signed by the dedicated CA (ECDSA P-256, 10-year CA persisted in the state directory; CA key 0600, certificate 0644). If no route matches, the host is checked against the optional `passthrough` allow-list (unset allows all non-route hosts): disallowed hosts receive `403` and an audited `secret_proxy_denied` entry with `reason=passthrough_denied`; allowed hosts are connected to directly and tunneled as raw TCP without terminating TLS, so the upstream certificate reaches the client unchanged. Proxy authentication is required before either path.
4. Inside a route-matched tunnel, the HTTP request is matched by path and method against that host's routes. Requests that do not match are denied and audited. Dot segments, backslashes and control characters are rejected before matching so path normalization cannot escape an allow-list.
5. After approval, the current secret ciphertext is loaded from the database, decrypted in memory, injected into the configured header using `format`, and forwarded upstream over a verified TLS connection using the system root store.
6. Every route-proxied request writes a `secret_request` audit row; route-level denials write `secret_proxy_denied`. Details contain the secret **name**, method, path, status and reason, never the value or injected header. Passthrough tunnels are opaque, so when `passthrough_audit = "host"` is enabled (the default) they write `secret_proxy_passthrough` with only the authenticated user and target `host:port`; `passthrough_audit = "none"` disables those rows. Paths, request/response contents, and injected headers are never recorded for passthrough.

Only `CONNECT` tunnels are supported. Plain HTTP requests other than the reserved control API are denied with `403` and are not passed through. Host routes omit a port to match any port, or include `host:port` to require one; IPv6 literals must be bracketed. Path patterns without a leading `/` are normalized to absolute paths.

### Inject format templates

`inject.format` is evaluated as a Go `text/template` for each request. The template data is only `.Secret`, and the only custom functions registered are:

| Function | Result |
|---|---|
| `basic USERNAME SECRET` | `base64(USERNAME + ":" + SECRET)` using standard padded Base64 |
| `b64 VALUE` | standard padded Base64 of `VALUE` |

No other custom helpers are registered, so templates cannot read environment variables or files. Legacy `{secret}` placeholders are rewritten internally to `{{ .Secret }}` and remain supported; the default format is still `Bearer {secret}`.

```toml
# Bearer token (template form of the legacy default)
inject = { header = "Authorization", format = "Bearer {{ .Secret }}" }

# GitHub git smart-HTTP: Basic base64("x-access-token:<PAT>")
inject = { header = "Authorization", format = 'Basic {{ basic "x-access-token" .Secret }}' }
```

GitHub's git smart-HTTP endpoints do not accept `Authorization: Bearer <PAT>`; register the PAT once (for example as `github_pat`) and use the `basic` helper with the fixed username `x-access-token`. The same secret can still be used by routes that need `format = "Bearer {{ .Secret }}"`.

Formats are validated at startup: template parse errors, unknown functions and formats that do not actually reference `.Secret` are rejected, and the raw format cannot contain CR/LF/NUL. At request time, template evaluation errors and rendered results containing CR/LF/NUL reject the request with `403` and record a `secret_request` audit row with `status=403; reason=inject_failed`; neither the secret value nor the rendered header is recorded or returned in an error.

### Control API

`niwac` from inside a container calls `http://niwac.internal/status` and `/env` through the proxy using the same authenticated proxy URL. The control API is scoped to the authenticated user:

- `/status`: proxy OK flag, CA SHA-256 fingerprint, route metadata (name, secret name, host, paths, methods, approval) and the user's initial environment **keys**
- `/env`: the user's initial environment key/value pairs

The CLI compares the CA file fingerprint with the proxy's `/status` fingerprint and exits non-zero on a missing, corrupt or mismatched CA. The reserved control host bypasses route matching (so it works with an empty route config) but still requires proxy authentication and only serves `GET`/`HEAD`. It never returns a secret value.

## Secrets: storage, registration, RBAC

- Registered secrets live in `user_secrets` with `kind = "bearer"` and an AES-256-GCM ciphertext encrypted with the gateway `master.key`.
- `GetUserSecret` / `ListUserSecrets` select metadata only. `GetUserSecretValue` is used only by the proxy service.
- Registration validates the name (`[A-Za-z0-9][A-Za-z0-9._-]{0,63}`) and value (non-empty, one line, <= 16 KiB). The value is never logged, audited or included in an error.
- Users with `secret.read` open `/niwari/home/secrets` to see their own secret names, kind, status, registration time, and provenance ("registered by user" or "registered by administrator"); values are never shown or downloadable. `secret.update` lets the owner register/overwrite, disable/enable, and decide pending approvals for their own secrets. `secret.delete` lets the owner delete them. A user with `secret.admin` can do the same for another user from the account detail page (`/niwari/admin/users/<id>`), see/decide all pending approvals at `/niwari/admin/approvals`, and see the global admin views. The home secrets screen lists only the caller's own secrets and own pending approvals, even for `secret.admin`.
- The default `member` role has no `secret.*` permission, so grant them explicitly (the built-in `admin` role has them via `*`).
- The target user can always disable or delete a secret registered for them by an administrator. The list shows an explicit "registered by administrator" badge and the registrant name.
- Overwriting replaces the ciphertext, re-enables the entry, updates the registrant/provenance and clears approval grants. Disabling/deleting also clears grants.
- Audit actions (`secret_register`, `secret_overwrite`, `secret_disable`, `secret_enable`, `secret_delete`) record actor, target user and secret name in the detail, never the value. After registration no UI, API or audit path returns the stored value.

### `DefaultMember()` stays unchanged

The existing built-in `member` role is generated from `perms.DefaultMember()` and is covered by a test asserting it matches the pre-role member abilities. Adding `secret.read/update/delete/admin` there would widen every existing member on upgrade, violating that invariant. Therefore secret self-service requires an explicit grant (custom role or per-user allow). The built-in `admin` role uses the wildcard, so it receives `secret.admin` and the other new permissions automatically.

The initial environment screen (`/niwari/home/env`) is self-service for any authenticated user and does not require `secret.*`, because it holds non-secret configuration only.

## Approvals

- `approval = "none"` forwards without prompting.
- `approval = "once"` holds the first request until a human approves it, then permits that user + route for `approval_window` (default 15 minutes). Concurrent requests for the same user + route share one pending entry.
- `approval = "always"` creates a pending entry for every request.
- Pending entries expire after `approval_timeout` (default 60 seconds), returning `504`; rejected requests return `403`; a client disconnect cancels the wait.
- Pending metadata is kept in memory and rendered on `/niwari/home/secrets` for the owner's own requests only (the home approval handlers enforce owner-only access even for `secret.admin`), and on `/niwari/admin/approvals` for all pending requests (`secret.admin`). Decisions update grants and are audited (`secret_approval_approve` / `secret_approval_reject`).
- After a decision, the proxy reloads the secret row and refuses the request if it was deleted or disabled in the meantime; an overwrite injects the new value. This avoids injecting a stale value after a waiting request is approved.

Grants are intentionally in memory: restarting `niwari` forgets them and pending requests fail (the client retries). They are invalidated by overwrite, disable, delete or enable changes.

## Initial environment variables

`/niwari/home/env` manages non-secret variables injected into every container
of the logged-in user (for example `GIT_AUTHOR_NAME` and `GIT_AUTHOR_EMAIL`).
Values are visible and editable and stored unencrypted, so do not put secrets
here. The initial environment screen is self-service for every authenticated
user and needs no `secret.*` grant.

- Stored in `user_env_vars` (plaintext) keyed by `(user_id, key)`.
- Key syntax `[A-Za-z_][A-Za-z0-9_]*`, max 128; value single line, max 4096; values are shown verbatim in the UI.
- Gateway/proxy-owned names are reserved and rejected: `HOME`, `PATH`, `TMPDIR`, `LD_PRELOAD`, `LD_LIBRARY_PATH`, `BASH_ENV`, `ENV`, XDG directories (`XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_STATE_HOME`, `XDG_CACHE_HOME`), proxy variables (`http_proxy`/`HTTP_PROXY`, `https_proxy`/`HTTPS_PROXY`, `all_proxy`/`ALL_PROXY`, `no_proxy`/`NO_PROXY`), CA variables (`GIT_SSL_CAINFO`, `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `NIWAC_CA_FILE`), `NIWARI_LLM_API_KEY`, `OPENCODE_PASSWORD`, `OPENCODE_CONFIG_CONTENT`, `NIWARI_PORT`, `NIWARI_PUBLIC_URL`, and `NIWARI_TRUSTED_HOST`. The manager also skips reserved or malformed rows defensively if an older database contains them.
- `specWithKey` loads the variables and injects them into the container env file alongside service defaults, then adds proxy/CA variables last so user variables cannot override them. Per-user variables apply to all services of that user.
- **Restart semantics:** environment variables and config files are only applied when a container is created/started. `specHash` includes the env and CA file, so once a container is stopped, the next `Ensure` sees the changed hash, removes the old container and recreates it with the new environment while keeping the `/data` volume. A currently running container is not mutated; the UI and docs tell users to stop and restart the instance.
- RBAC: users view/edit their own variables at `/niwari/home/env`. Admins with `user.manage` can view and delete another user's variables on the account detail page. There is deliberately no admin edit endpoint; the admin form was removed to match "admins view/delete others' via `user.manage`". Retired pre-split environment-edit and screen paths under `/niwari/` return `404` without redirects.
- Audit entries `user_env_update` / `user_env_delete` include the key and target, not the value.

## Container setup details

- `https_proxy` / `HTTPS_PROXY` contain the per-user proxy URL.
- `GIT_SSL_CAINFO`, `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `NIWAC_CA_FILE` all point at `/etc/niwac-ca.pem`.
- `no_proxy` / `NO_PROXY` include `localhost,127.0.0.1,::1`, so loopback services inside the container do not try to use the host proxy.
- `NIWARI_LLM_NETWORK` can be enabled at the same time: `createArgs` appends the shared network *after* the per-instance bridge network, so `host.containers.internal` still resolves through the unchanged first network while containers can resolve Otari on the shared network. Only `https_proxy`/`HTTPS_PROXY` point at `niwac`; plain HTTP LLM traffic such as `http://otari:8000/api/v1` is not sent through the proxy.
- The CA certificate is written as a host config file with mode 0644 and mounted read-only at `/etc/niwac-ca.pem`. `runtime.ConfigFile.Mode` was added; existing config files default to 0600.
- `NiwacBin` (from `NIWARI_NIWAC_BIN`, or auto-detected as the sibling `niwac` of the `niwari` executable) is validated as an absolute path without `:`/newlines and mounted read-only at `/usr/local/bin/niwac`. It is omitted from the spec JSON when empty so existing container hashes stay stable when the feature is not deployed.
- The proxy validates the upstream TLS certificate with system roots. Tests replace the root pool with a loopback test CA.

## Container CLI (`niwac`)

`bin/niwac` is mounted read-only at `/usr/local/bin/niwac`. Inside a container:

```bash
niwac status   # proxy reachability, CA fingerprint match, visible routes and env keys
niwac env      # shell export lines for the proxy/CA and the user's initial variables
eval "$(niwac env)"
```

Both commands read the control API on the reserved `niwac.internal` host through the authenticated proxy. `niwac status` reports route names, hosts, secret names, paths, methods, approval mode, CA status, and environment keys without printing secret values, and exits non-zero when the proxy is unreachable or the CA is missing, corrupt, or does not match the proxy's CA. `niwac env` prints the exported proxy/CA variables and the user's initial environment variables.

## Audit

Auditing is mandatory for route-intercepted requests, so although `audit` is accepted in `niwac.toml` for readability, `audit = false` is rejected at startup. The `Route.Audit` field is always true.

For route-intercepted requests, recorded fields are: user, secret name, host (target), method, path, upstream status (or denial reason/timeout/client cancellation). Not recorded: secret value, `Authorization`/injected header, request body, response body. Audit writes use a short detached context so a canceled client request still leaves a record.

For passthrough tunnels, only the user and target host:port are recorded (`secret_proxy_passthrough`), because TLS is not terminated and the proxy cannot see paths or contents. Set `passthrough_audit = "none"` to disable passthrough connection rows; denials from a configured passthrough allow-list (`secret_proxy_denied`, `reason=passthrough_denied`) are still recorded.

## Security assumptions and limitations

- The proxy listens on `0.0.0.0:38127` by default so rootless containers can reach it through `host.containers.internal`. It authenticates every connection with the per-user token, denies non-control plain HTTP, and denies non-route CONNECT hosts excluded by a configured `passthrough` allow-list. When `passthrough` is unset, non-route hosts are tunneled by default, so configure `passthrough` if you want host-level egress restrictions. Host firewalls / tailnet ACLs should still restrict who can reach the port. Set `NIWARI_NIWAC_LISTEN` to narrow the bind address if needed, or change `NIWARI_NIWAC_ADVERTISE_HOST` if the container-to-host hostname differs.
- The proxy URL embedded in container environment variables is a bearer credential for that user's proxy identity. Anything running inside the container can read it and use the proxy: for configured routes with that user's own registered secrets, and for allowed passthrough hosts without secret injection. A user cannot use another user's secrets.
- The dedicated CA private key (`ca-key.pem`) is as sensitive as the gateway's ability to issue trusted intercepted certificates. It is stored 0600 in a 0700 directory; do not copy it into containers. Losing state causes a new CA to be generated, and existing containers must be recreated to receive the new CA file.
- The proxy terminates container TLS for route-matched hosts, so it sees request headers/bodies in plaintext on the host (in memory) for those hosts. It must not log them; current code does not log request bodies, query strings are reduced to `URL.Path` in audit. Passthrough hosts are not decrypted by the proxy and keep their upstream certificates; the tunnel audit contains only the user and target host:port.
- Path allow-lists are simple glob patterns (`*` matches any characters including `/`), not full URL policy. Use specific prefixes rather than `*` where possible.
- Plain HTTP proxy requests (other than the reserved control API) are denied. CONNECT tunnels to non-route hosts pass raw TCP bytes without inspecting the encapsulated protocol.
- Loopback addresses bypass the proxy via `no_proxy`. Host loopback services are not reachable from rootless containers through the container's own `127.0.0.1`; this is to avoid breaking local services.
- `niwac.toml` has no secrets and is safe to commit. The database and `master.key` are not.

## Verification and known gaps

- Unit/integration tests cover config parsing/strict validation, route matching (including traversal and IPv6), proxy injection, passthrough certificate preservation and host-only audit, passthrough authentication and allow-list denials, per-user isolation, proxy auth, control API scoping, encryption-at-rest, overwrite/disable/delete invalidation, approval once/window/always/timeout/reject/reload-after-decision, CA/token persistence across restart, UI/RBAC/audit flows, CLI output/failure modes, manager spec injection and runtime mount/mode/env-file behavior.
- A loopback HTTPS upstream exercises the real proxy service and built `niwac` binary; running a real Podman container smoke test and full host deployment are environment-dependent and should be verified on the target host with `make build`, `go test ./...`, and the checks described in the main README.
