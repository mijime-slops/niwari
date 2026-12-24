# niwac: secret-injecting proxy and per-user initial environment

Design/trade-offs for the `niwac` companion to the gateway: route config, secret storage/injection, approvals, container environment, and security assumptions.

## Components

| Component | Location | Responsibility |
|---|---|---|
| Gateway daemon | `cmd/niwari` | Loads `niwac.toml`, starts proxy, passes per-user proxy URL/CA into every container spec, serves UI/API |
| Proxy service | `internal/secretproxy` | Route/passthrough matching, proxy auth, CA/leaf certs, header injection, approvals, control API, mandatory audit |
| Container CLI | `cmd/niwac` (`bin/niwac`) | `niwac status`/`env`; talks only to control API, never reads secrets |
| Web UI/API | `internal/server/secrets.go` | Secret register/overwrite/disable/enable/delete, approval decisions, initial env CRUD, RBAC/UI audit |
| Storage | `internal/store` | Encrypted `user_secrets` rows, plaintext `user_env_vars`; metadata queries never select ciphertext |
| Container spec | `internal/manager`, `internal/runtime` | Injects proxy/CA/initial env vars, CA config file (0644), `niwac` binary mount |

No new third-party dependency: TOML uses `github.com/pelletier/go-toml/v2`, encryption uses existing `auth.Cipher` (AES-256-GCM), proxy/CLI use Go stdlib.

## Storage and backups

State dir defaults to `~/.local/share/niwari/niwac` (`NIWARI_NIWAC_STATE_DIR`, 0700): dedicated CA `ca.pem` (0644), private key `ca-key.pem` (0600), persisted 32-byte proxy token key `token.key` (0600), and pending/approved approval state (grants in memory). Back up `ca-key.pem` so containers keep trusting the CA across host rebuilds; losing state generates a new CA and existing containers must be recreated to receive it. Secret values live encrypted in `gateway.db` with `master.key`, never in this dir or `niwac.toml`.

## Route configuration (`niwac.toml`)

`~/.config/niwari/niwac.toml` (`NIWARI_NIWAC_CONFIG`) holds secret names, hosts, paths, methods, injection headers, approval modes, and optional passthrough host allow-list — never values, safe to commit. Missing file is valid: no injecting routes, non-route hosts passed through by default.

```toml
approval_timeout = "60s"   # how long a request waits for human decision
approval_window  = "15m"   # how long a "once" approval stays valid
passthrough = ["*.opencode.ai"]  # optional host patterns for non-route CONNECT; omitted = allow all
passthrough_audit = "host"       # "host" (default) or "none"

[[secrets]]
name = "api_token"
kind = "bearer"            # only "bearer" currently supported

[[routes]]
name = "example-api"
secret = "api_token"
host = "api.example.test"  # host[:port]; port omitted matches any port
paths = ["/v1/*"]          # "*" wildcard; absolute pattern (leading "/" added if omitted)
methods = ["GET", "POST"]
inject = { header = "Authorization", format = "Bearer {secret}" }  # text/template; legacy {secret} works
approval = "none"          # "none", "once", or "always"
audit = true               # accepted for clarity; auditing is mandatory
```

Defaults: `approval_timeout="60s"`, `approval_window="15m"`, `kind="bearer"`, `header="Authorization"`, `format="Bearer {secret}"`, `approval="none"`, `passthrough` unset (all non-route hosts allowed), `passthrough_audit="host"`, `name="<secret>@<host>"` when omitted. Strict parsing rejects unknown TOML fields, duplicate/unknown secret names, unsupported kinds, invalid hosts/ports/paths/methods/headers/formats, invalid passthrough patterns/audit modes, and `audit = false`.

- Path patterns match absolute request paths; missing leading `/` normalized. Matching rejects dot segments/backslashes first so `/v1/../other` cannot bypass `/v1/*`.
- Proxy accepts only `CONNECT` tunnels (HTTPS); plain HTTP (except reserved control API) gets `403`. Route-matched hosts are TLS-terminated and matched by path/method; other hosts pass as opaque CONNECT tunnels unless excluded by configured `passthrough` (then `403` + audited `reason=passthrough_denied`).
- Each route-matched host gets a short-lived leaf cert signed by `niwac`'s dedicated CA; upstream verified against system roots.
- Hosts case-insensitive. No port = any port; explicit port required too. IPv6 literals must be bracketed.
- Passthrough patterns match CONNECT hostname ignoring port, case-insensitive, `*` wildcard for any character sequence including dots (`*.opencode.ai` matches `models.opencode.ai`, not apex `opencode.ai`; `*` matches all). No scheme/path/port allowed. `passthrough = []` denies every non-route host.

## Request path and routing

```mermaid
flowchart TD
  C[Container process] -->|https_proxy + per-user Basic token| P[niwac proxy]
  P -->|auth token HMAC userID keyed by persisted token.key| A{CONNECT target}
  A -->|route host| T[TLS terminate with CA-signed leaf cert]
  T --> M{path + method route match}
  M -->|no| D403[403 + access-log secret_proxy_denied]
  M -->|yes, approval| AP{approval mode}
  AP -->|none / once granted| INJ[load/decrypt current secret in memory, inject format header]
  AP -->|once/always needs human| WAIT[pending approval wait, timeout 504/reject 403/disconnect cancel]
  WAIT -->|approved, reload row| INJ
  INJ --> UP[forward over verified TLS to upstream]
  A -->|non-route host| PT{passthrough allowed?}
  PT -->|unset or match| TUN[opaque raw TCP tunnel, upstream cert unchanged]
  PT -->|excluded| D403
  UP --> AUD[access-log secret_request: name, method, path, status, reason; never value/header]
  TUN --> AUD2[access-log secret_proxy_passthrough host:port only, or none]
```

Steps: (1) container uses `http://niwac:<token>@host.containers.internal:<port>`; (2) proxy authenticates Basic token — deterministic HMAC of user ID keyed by persisted random 32-byte `token.key` (0600), no token table; (3) `CONNECT host:port` matched against routes; route terminates TLS with leaf cert (ECDSA P-256, 10-year CA persisted; key 0600, cert 0644); non-route checked against optional passthrough allow-list (unset allows all; denied `403` + audit); auth required before both paths; (4) inside route tunnel match path/method; unmatched denied and written to access log; dot segments/backslashes/control chars rejected before matching; (5) after approval load current ciphertext from DB, decrypt in memory, inject configured header via `format`, forward verified TLS to upstream; (6) logged to the access log: every route request writes `secret_request`; denials write `secret_proxy_denied`; details contain secret **name**, method, path, status, reason (never value or injected header); passthrough with `passthrough_audit="host"` (default) writes `secret_proxy_passthrough` with user + `host:port` only (paths/contents/headers never recorded); `"none"` disables passthrough rows. Only CONNECT supported; plain HTTP except control API denied `403`.

### Inject format templates

`inject.format` is Go `text/template` per request; data only `.Secret`; custom functions only: `basic USERNAME SECRET` → padded standard Base64 of `USERNAME:SECRET`; `b64 VALUE` → padded standard Base64 of `VALUE`. Cannot read env/files. Legacy `{secret}` rewritten internally to `{{ .Secret }}`; default `Bearer {secret}`.

```toml
inject = { header = "Authorization", format = "Bearer {{ .Secret }}" }
# GitHub git smart-HTTP: Basic base64("x-access-token:<PAT>")
inject = { header = "Authorization", format = 'Basic {{ basic "x-access-token" .Secret }}' }
```

GitHub smart-HTTP rejects `Authorization: Bearer <PAT>`; register PAT once (e.g. `github_pat`) and use `basic` with fixed `x-access-token`; same secret can still serve Bearer routes. Startup rejects parse errors, unknown functions, and formats not referencing `.Secret`; raw format rejects CR/LF/NUL. At request time template errors or rendered CR/LF/NUL reject with `403` and write access-log `secret_request` `status=403; reason=inject_failed`; no value/rendered header recorded or returned.

### Control API

`niwac` inside a container calls `http://niwac.internal/status` and `/env` through the same authenticated proxy URL; scoped to authenticated user: `/status` returns proxy OK, CA SHA-256 fingerprint, route metadata (name, secret name, host, paths, methods, approval), user's initial env **keys**; `/env` returns initial env key/value pairs. CLI compares CA file fingerprint with `/status` and exits non-zero on missing/corrupt/mismatch. Reserved control host bypasses route matching (works with empty routes) but still requires auth and only serves `GET`/`HEAD`; never returns secret values.

## Secrets: storage, registration, RBAC

- Registered secrets in `user_secrets` (`kind="bearer"`), AES-256-GCM with gateway `master.key`. `GetUserSecret`/`ListUserSecrets` select metadata only; `GetUserSecretValue` used only by proxy.
- Registration validates name `[A-Za-z0-9][A-Za-z0-9._-]{0,63}` and value (non-empty, one line, <=16 KiB); value never logged, recorded in audit/access logs, or returned in errors.
- `secret.read` opens `/niwari/home/secrets` showing own names, kind, status, registration time, provenance ("registered by user"/"administrator"); values never shown/downloadable. `secret.update` lets owner register/overwrite/disable/enable/decide own approvals; `secret.delete` lets owner delete. `secret.admin` does same for another user from account detail (`/niwari/admin/users/<id>`), sees/decides all pending at `/niwari/admin/approvals`, and sees global admin views; home screen lists only caller's own secrets/approvals even for `secret.admin`.
- Default `member` has no `secret.*`; grant explicitly (built-in `admin` has them via `*`). Target user can always disable/delete a secret registered by an admin; list shows "registered by administrator" badge + registrant name.
- Overwrite replaces ciphertext, re-enables, updates registrant/provenance, and clears approval grants; disable/delete also clears grants.
- Audit `secret_register`/`secret_overwrite`/`secret_disable`/`secret_enable`/ `secret_delete` record actor, target, name, never value. After registration no UI/API/audit path returns the stored value.
- `DefaultMember()` stays unchanged: built-in `member` comes from `perms.DefaultMember()`, with a test asserting pre-role abilities; adding `secret.*` would widen existing members on upgrade. Self-service requires an explicit grant (custom role or per-user allow). Built-in `admin` wildcard gets new permissions automatically. `/niwari/home/env` is self-service and does not require `secret.*` (non-secret config only).

## Approvals

- `none` forwards immediately; `once` holds first request until human approval then permits that user+route for `approval_window` (15m default; concurrent same user+route share one pending entry); `always` creates pending entry per request.
- Pending expires after `approval_timeout` (60s default) → `504`; rejected `403`; client disconnect cancels.
- Pending metadata in memory rendered on `/niwari/home/secrets` for owner only (enforced even for `secret.admin`) and `/niwari/admin/approvals` for all (`secret.admin`). Decisions update grants and audit `secret_approval_approve`/`_reject`.
- After decision proxy reloads secret row and refuses if deleted/disabled in meantime; overwrite injects new value (avoids stale value injection).
- Grants are intentionally in memory: restart forgets them, pending requests fail (client retries). Overwrite/disable/delete/enable changes invalidate them.

## Initial environment variables

`/niwari/home/env` manages non-secret variables injected into every container of the logged-in user (e.g. `GIT_AUTHOR_NAME`, `GIT_AUTHOR_EMAIL`). Values are visible/editable and stored unencrypted — never put secrets here. Self-service for every authenticated user, no `secret.*` needed.

- Stored plaintext in `user_env_vars` keyed by `(user_id, key)`; key syntax `[A-Za-z_][A-Za-z0-9_]*` max 128; value single line max 4096; shown verbatim.
- Reserved rejected names: `HOME`, `PATH`, `TMPDIR`, `LD_PRELOAD`, `LD_LIBRARY_PATH`, `BASH_ENV`, `ENV`, `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_STATE_HOME`, `XDG_CACHE_HOME`, `http_proxy`/`HTTP_PROXY`, `https_proxy`/`HTTPS_PROXY`, `all_proxy`/`ALL_PROXY`, `no_proxy`/`NO_PROXY`, `GIT_SSL_CAINFO`, `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `NIWAC_CA_FILE`, `NIWARI_LLM_API_KEY`, `OPENCODE_PASSWORD`, `OPENCODE_CONFIG_CONTENT`, `NIWARI_PORT`, `NIWARI_PUBLIC_URL`, `NIWARI_TRUSTED_HOST`. Manager defensively skips reserved/malformed older DB rows.
- `specWithKey` loads variables into the container env file with service defaults, adding proxy/CA vars last so user vars cannot override; applies to all user's services.
- Restart semantics: env/config applied only on create/start. `specHash` includes env + CA file; once stopped, next `Ensure` sees changed hash, removes old container, recreates with new env keeping `/data`. Running containers are not mutated; UI/docs tell users to stop/restart.
- RBAC: own vars at `/niwari/home/env`; admins with `user.manage` view/delete another's variables on account detail. No admin edit endpoint (view/delete only); retired pre-split env-edit/screen paths return `404` without redirect. Audit `user_env_update`/`user_env_delete` include key and target, not value.

## Container setup details

- Env: `https_proxy`/`HTTPS_PROXY` per-user proxy URL; `GIT_SSL_CAINFO`, `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `NIWAC_CA_FILE` → `/etc/niwac-ca.pem`; `no_proxy`/`NO_PROXY` include `localhost,127.0.0.1,::1` so loopback services don't use host proxy.
- `NIWARI_LLM_NETWORK` can coexist: `createArgs` appends shared network after the per-instance bridge network, so `host.containers.internal` resolves via the unchanged first network while Otari resolves on shared network. Only HTTPS proxy vars point at `niwac`; plain HTTP LLM traffic stays direct.
- CA host config file mode 0644 mounted read-only at `/etc/niwac-ca.pem` (`runtime.ConfigFile.Mode` added; existing config files default 0600). The file begins with the niwac CA (so `niwac status` fingerprinting still matches the first PEM block) and appends the host's public system CA roots, so tools that honor `SSL_CERT_FILE`/`CURL_CA_BUNDLE` can still verify passthrough hosts whose upstream certificates are not signed by niwac.
- `NiwacBin` from `NIWARI_NIWAC_BIN` or sibling `niwac` of `niwari` executable validated absolute without `:`/newlines, mounted read-only at `/usr/local/bin/niwac`; omitted from spec JSON when empty so hashes stay stable when undeployed.
- Proxy validates upstream TLS with system roots; tests replace root pool with loopback test CA.

## Container CLI (`niwac`)

`bin/niwac` is mounted read-only at `/usr/local/bin/niwac`.

```bash
niwac status   # proxy reachability, CA fingerprint match, visible routes and env keys
niwac env      # shell export lines for proxy/CA and initial variables
eval "$(niwac env)"
```

Both read control API on reserved `niwac.internal` via authenticated proxy. `niwac status` reports route names, hosts, secret names, paths, methods, approval mode, CA status, env keys (no secret values) and exits non-zero if proxy unreachable or CA missing/corrupt/mismatched. `niwac env` prints exported proxy/CA vars and user's initial env.

## Audit

Secret registration/overwrite/enable/disable/delete and approval decisions (`secret_register`, `secret_overwrite`, `secret_disable`, `secret_enable`, `secret_delete`, `secret_approval_approve`, `secret_approval_reject`) remain in the audit log (`/niwari/admin/audit`). Proxied request traffic is written to the separate access log (`access_logs`, `/niwari/admin/access`): every route request writes `secret_request`; denials write `secret_proxy_denied`; passthrough tunnels with `passthrough_audit="host"` (default) write `secret_proxy_passthrough` with only user + `host:port`. Existing databases migrate legacy secret-proxy request/denial/passthrough rows from `audit_logs` to `access_logs` at startup.

Mandatory for route-intercepted requests (`audit` accepted in TOML for readability; `audit=false` rejected at startup; `Route.Audit` always true). Recorded for route requests: user, secret name, host (target), method, path, upstream status or denial reason/timeout/client cancel. Not recorded: secret value, `Authorization`/injected header, request/response body, query string. Access-log writes use a short detached context so canceled requests still leave a record. `passthrough_audit="none"` disables passthrough connection rows (no access row); denials from a configured allow-list (`secret_proxy_denied`, `reason=passthrough_denied`) are still recorded.

## Security assumptions and limitations

- Proxy listens on `0.0.0.0:38127` by default to be reachable from rootless containers via `host.containers.internal`. Authenticates every connection with per-user token, denies plain HTTP except control API, denies excluded non-route CONNECT hosts. `passthrough` unset tunnels non-route hosts by default; configure it for host-level egress restrictions. Host firewalls / tailnet ACLs should still restrict port reachability. Narrow bind with `NIWARI_NIWAC_LISTEN` or change `NIWARI_NIWAC_ADVERTISE_HOST`.
- Proxy URL in container env is a bearer credential for that user's proxy identity. Anything in the container can read/use it for configured routes with that user's secrets and allowed passthrough hosts; cannot use another user's secrets.
- Dedicated CA private key (`ca-key.pem`) is as sensitive as issuing trusted intercepted certs; stored 0600 in 0700 dir; do not copy into containers. Losing state creates a new CA; existing containers need recreation.
- Proxy terminates container TLS for route-matched hosts, seeing headers/bodies in plaintext on host (memory); must not log them (current code logs no bodies; query strings reduced to `URL.Path` in the access log). Passthrough hosts aren't decrypted and keep upstream certs; tunnel audit has only user + host:port.
- Path allow-lists are simple globs (`*` matches any character including `/`), not URL policy; prefer specific prefixes over `*`.
- Plain HTTP proxy requests other than reserved control API are denied; CONNECT tunnels to non-route hosts pass raw TCP without inspecting protocol.
- Loopback bypasses proxy via `no_proxy`; host loopback services are not reachable from rootless containers via container `127.0.0.1`, avoiding breaking local services.
- `niwac.toml` has no secrets and is safe to commit; database and `master.key` are not.

## Verification and known gaps

Unit/integration tests cover config parsing/strict validation, route matching (traversal/IPv6), injection, passthrough cert preservation and host-only audit, passthrough auth/allow-list denials, per-user isolation, proxy auth, control API scoping, encryption-at-rest, overwrite/disable/delete invalidation, approvals (once/window/always/timeout/reject/reload-after-decision), CA/token persistence across restart, UI/RBAC and audit/access-log separation, CLI output/failure modes, manager spec injection, runtime mount/mode/env-file behavior. A loopback HTTPS upstream exercises the real proxy service and built `niwac` binary; real Podman container smoke test and full host deployment are environment-dependent — verify on target host with `make build`, `go test ./...`, and main README checks.
