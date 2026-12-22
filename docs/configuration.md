# Configuration

Niwari reads gateway settings from environment variables, optional TOML
files under `~/.config/niwari/`, and service manifests. Runtime secrets and
mutable state live outside the repository; keep them out of Git.

## Secrets and state

Niwari keeps runtime configuration, secrets, and mutable state outside the
repository. Back up what you need; never commit these files.

| Path | Mode | Contents / notes |
|---|---|---|
| `~/.config/niwari/gateway.env` | 0600 | Process environment for `niwari.service`: `NIWARI_BASE_URL`, LLM/Otari endpoints and credentials, `NIWARI_OTARI_MASTER_KEY`, `NIWARI_OTARI_SIGNIN_PASSWORD`, etc. `deploy/otari-model-sync.py` also reads this file |
| `~/.config/niwari/services.toml` | Recommended 0600 | Service definitions. Container `env` can contain secrets; keep proxy Basic-auth passwords in `gateway.env` and reference them with `password_env` instead of writing them here |
| `~/.config/niwari/niwac.toml` | 0644 | Secret-proxy route/passthrough configuration (TOML): secret **names**, intercepted hosts, paths, methods, approval modes, and optional passthrough host allow-list — never secret values — so it is safe to commit |
| `~/.config/niwari/image-update.env` | 0600 | Optional pins and overrides for `deploy/image-update.py` |
| `~/.local/share/niwari/master.key` | Auto-created 0600 | Random 32-byte AES key used to encrypt backend credentials, per-user LLM keys and registered secret values stored in `gateway.db` |
| `~/.local/share/niwari/gateway.db` | 0600 | SQLite database: users, sessions, roles, audit log, deploy requests, encrypted credentials, registered secrets and per-user LLM keys |
| `~/.local/share/niwari/niwac/` | Auto-created 0700 | Dedicated `niwac` proxy CA, per-user proxy token key, and pending/approved state (grants are in memory). `ca.pem` is 0644; `ca-key.pem` and `token.key` are 0600. Back up `ca-key.pem` if containers should keep trusting the same CA across host rebuilds |
| `~/.config/niwari/`, `~/.local/share/niwari/` | 0700 | Configuration and data directories; keep them readable only by the gateway's Unix user |

The default config and data directories follow `XDG_CONFIG_HOME` and
`XDG_DATA_HOME` when set (`$XDG_CONFIG_HOME/niwari` and
`$XDG_DATA_HOME/niwari`), falling back to `~/.config/niwari` and
`~/.local/share/niwari`.

- `NIWARI_MASTER_KEY` can point to a different master-key path; the key is
  generated on first start if missing and must be exactly 32 bytes. Back up
  `master.key` together with `gateway.db`: without the key, encrypted entries
  in the database cannot be decrypted.
- The Otari master key (`NIWARI_OTARI_MASTER_KEY`) and operator sign-in
  password stay only in the gateway process environment (`gateway.env`),
  never in containers. Per-user LLM keys are encrypted with `master.key` and
  injected as `NIWARI_LLM_API_KEY` only into that user's containers.
- Backend secrets injected into containers (LLM API keys, per-instance
  Basic-auth passwords, and `secret_env` values) are replaced with `***` in
  proxied JSON responses up to 1 MiB. SSE, WebSocket, and larger bodies are
  not buffered, so do not design services that echo secrets over those
  channels (see [Service definition file](#service-definition-file)).
- If the optional `unitgate` integration is used, its caller tokens and its
  `master.key`/`secrets.dat` live under `~/.config/unitgate/` and
  `~/.local/share/unitgate/` (0600/0700). The Niwari caller deliberately has
  no secret-store capabilities; see
  [deploy.md](deploy.md) and
  [`deploy/unitgate/README.md`](../deploy/unitgate/README.md).
- Do not place secrets in `NIWARI_SHARED_DIR`; it is mounted read-only into
  every user's containers.
- If you keep setup outputs (such as admin/operator notes) on disk, store them
  at mode 0600 outside the repository. Rotate credentials by updating
  `gateway.env`, restarting the service, and, for LLM keys, recreating
  affected containers as needed.

## Environment variables

Gateway settings are read from the process environment (normally loaded from
`~/.config/niwari/gateway.env` by `niwari.service`).

| Variable | Default | Description |
|---|---|---|
| `NIWARI_LISTEN_ADDR` | `127.0.0.1:8080` | Listen address |
| `NIWARI_DB` | `~/.local/share/niwari/gateway.db` | SQLite database |
| `NIWARI_MASTER_KEY` | `~/.local/share/niwari/master.key` | Encryption key for backend credentials |
| `NIWARI_BASE_URL` | `http://127.0.0.1:8080` | External URL |
| `NIWARI_COOKIE_SECURE` | `true` | Secure attribute for the session cookie |
| `NIWARI_CONTROL_PANEL` | `true` | Inject Niwari's control panel into proxied HTML pages |
| `NIWARI_WEBAUTHN_RPID` | Unset | RP ID that enables passkeys (WebAuthn). Completely disabled when unset |
| `NIWARI_WEBAUTHN_ORIGINS` | `https://<RPID>` | Allowed origins (comma-separated). Must be explicit on ports other than 443 |
| `NIWARI_TRUSTED_PROXIES` | Unset | CIDRs (or bare IPs) whose `X-Forwarded-For` is trusted. Empty means loopback only (the local TLS terminator) |
| `NIWARI_PODMAN` | `podman` | Podman binary |
| `NIWARI_OPENCODE_IMAGE` | `ghcr.io/anomalyco/opencode:2.4.2` | OpenCode image (default when no service definition file exists) |
| `NIWARI_OPENCODE_WORKTREE_DIR` | Unset | OpenCode `worktree.directory`. Parent directory for worktree sessions (absolute path recommended, e.g. `/data/worktrees`). OpenCode's default when unset |
| `NIWARI_OPENCODE_DISABLE_TERMINAL` | `false` | Denies the OpenCode agent shell tool. OpenCode's HTTP shell/PTY APIs remain reachable because they cannot be disabled in config |
| `NIWARI_DSH_IMAGE` | `localhost/dsh-web:local` | DeepSeek Harness image |
| `NIWARI_SHARED_DIR` | Unset | Source of the `/mnt/shared:ro` mount ([Shared read-only directory](#shared-read-only-directory-for-all-users)) |
| `NIWARI_LLM_BASE_URL` | Unset (opencode-go: `https://opencode.ai/zen/go/v1`) | OpenAI-compatible base URL of the LLM gateway as seen from service containers |
| `NIWARI_LLM_NETWORK` | Unset | Existing shared Podman network attached to service containers so they can reach the LLM gateway by container DNS name |
| `NIWARI_LLM_API_KEY` | Unset | Shared-mode/fallback LLM gateway API key |
| `NIWARI_LLM_BACKEND` | Resolved from key mode (`per-user` → `otari`, otherwise `shared`) | LLM backend: `otari`, `shared`, or `opencode-go`. `opencode-go` requires explicit `NIWARI_LLM_MODEL` and `NIWARI_LLM_MODELS` |
| `NIWARI_LLM_KEY_MODE` | `auto` | `auto` (per-user when a master key is set), `per-user`, or `shared` |
| `NIWARI_LLM_KEY_FALLBACK` | `fail` | Behavior when per-user key issuance fails: `fail` (startup fails) or `shared` (fall back to the shared key) |
| `NIWARI_LLM_USER_BUDGET_USD` | `5` | Budget cap per user (USD) for each reset period. `0` disables the cap |
| `NIWARI_LLM_USER_BUDGET_RESET` | `calendar_month` | Budget reset boundary (`calendar_day` / `calendar_week` / `calendar_month`) |
| `NIWARI_OTARI_ADMIN_URL` | `NIWARI_LLM_BASE_URL` | Base URL of the Otari management API (gateway only; the dashboard upstream is also derived from it) |
| `NIWARI_OTARI_MASTER_KEY` | Unset | Master key for the Otari management API (never passed to containers) |
| `NIWARI_OTARI_TENANT` | `niwari` | Prefix for Otari user/budget IDs |
| `NIWARI_OTARI_SIGNIN_EMAIL` | Unset | Operator email for dashboard auto-login (must be set together with `_PASSWORD`; with backend `otari`, startup validation fails if only one is set) |
| `NIWARI_OTARI_SIGNIN_PASSWORD` | Unset | Operator password for dashboard auto-login (must be set together with `_EMAIL`) |
| `NIWARI_OTARI_ALLOWED_MODELS` | Unset | Model allow-list pushed to issued keys (`instance:model` selectors passed to Otari verbatim; not applied when unset) |
| `NIWARI_LLM_MODEL` | `deepseek-v4.1-flash` | Default model ID (must be set explicitly for `opencode-go`) |
| `NIWARI_LLM_MODELS` | `deepseek-v4.1-flash,glm-5.3-flash,glm-5.3` | Model IDs selectable in the UI (must be set explicitly for `opencode-go`) |
| `NIWARI_IDLE_TIMEOUT` | `2h` | Time before automatic stop (minimum one minute) |
| `NIWARI_STOPPED_RETENTION` | `168h` (7 days) | Time a stopped container and its `/data` volume are kept before automatic deletion; `0` disables deletion |
| `NIWARI_SHELL_TIMEOUT` | `60s` | Per-command timeout for the shell execution API |
| `NIWARI_SESSION_TTL` | `168h` | Login session lifetime |
| `NIWARI_SETUP_TTL` | `15m` | Setup URL lifetime |
| `NIWARI_MEMORY` | `4g` | Memory limit per container |
| `NIWARI_CPUS` | `2` | CPU limit per container |
| `NIWARI_PIDS` | `512` | PID limit per container |
| `NIWARI_SERVICES_FILE` | `~/.config/niwari/services.toml` | Service definition file (TOML; built-in defaults when omitted) |
| `NIWARI_NIWAC_CONFIG` | `~/.config/niwari/niwac.toml` | `niwac` route/passthrough configuration file (TOML). Missing file = no secret-injecting routes; non-route hosts pass through by default |
| `NIWARI_NIWAC_LISTEN` | `0.0.0.0:38127` | `niwac` secret-proxy listen address (containers reach the host through `host.containers.internal`) |
| `NIWARI_NIWAC_ADVERTISE_HOST` | `host.containers.internal` | Host name embedded in per-user `https_proxy` URLs handed to containers |
| `NIWARI_NIWAC_STATE_DIR` | `~/.local/share/niwari/niwac` | State directory for the dedicated CA and proxy token key (0700) |
| `NIWARI_NIWAC_BIN` | Sibling `niwac` next to the `niwari` executable | Host path of the `niwac` CLI mounted read-only at `/usr/local/bin/niwac` in every container |
| `NIWARI_DEPLOY_SOCKET` | Unset | Unix socket of the host-side `unitgate` (generic core in the same repository). Deployment integration is completely disabled when unset |
| `NIWARI_DEPLOY_TOKEN_FILE` | Unset | Token file for `unitgate`'s `niwari` caller (0600). Required when the socket is set |
| `NIWARI_DEPLOY_CALLER` | `niwari` | Caller name presented to `unitgate` |
| `NIWARI_DEPLOY_TIMEOUT` | `15s` | Timeout for `unitgate` API calls |

`NIWARI_PORT`, `NIWARI_PUBLIC_URL`, and `NIWARI_TRUSTED_HOST` are injected
into token-auth service containers and are not gateway settings. Servers with
`auth = "basic"` receive `OPENCODE_PASSWORD`; the secret proxy injects
`https_proxy`/`HTTPS_PROXY`, CA variables, and the user's initial environment
as described in [niwac-secret-proxy.md](niwac-secret-proxy.md).

The optional `deploy/otari-model-sync.py` script also reads
`NIWARI_MODEL_SYNC_EXCLUDE` and `NIWARI_MODEL_SYNC_PROVIDER` from its
environment or `gateway.env`; the optional `deploy/image-update.py` reads the
`OTARI_PIN`, `OPENCODE_PIN`, `DSH_PIN`, `IMAGE_UPDATE_*`, `OTARI_HEALTH_URL`,
`DSH_FORK_REPO`, `PODMAN_BIN`, `SYSTEMCTL_BIN`, and `GITHUB_TOKEN` values
described in [setup.md](setup.md#image-update-timer). E2E test variables are
documented in [development.md](development.md#e2e-against-a-running-instance).

`NIWARI_OTARI_PROXY_ADDR` is retired; Niwari logs a warning if it is still
present. Remove it and the old second `tailscale serve` entry.

## Secret-injecting proxy (`niwac`)

Niwari runs a host-side HTTPS-inspecting proxy, `niwac`, that adds registered
secrets to allow-listed requests from containers. Requests to hosts with a
configured route are TLS-terminated, matched by path and method, and injected
with the user's secret. Requests to hosts without a route are passed through
as opaque authenticated CONNECT tunnels without TLS termination, so the
upstream certificate reaches the client unchanged; by default any non-route
host is allowed, and an optional `passthrough = ["*.opencode.ai", ...]`
host-pattern allow-list in `niwac.toml` restricts egress (unlisted hosts
receive `403` and an audited `reason=passthrough_denied`). Proxy
authentication is required for both routes and passthrough. The configuration
is read from `~/.config/niwari/niwac.toml` (override with
`NIWARI_NIWAC_CONFIG`); a missing file is valid, with no secret-injecting
routes and default passthrough. The file holds secret names, hosts, paths,
methods, approval modes, and passthrough settings, never secret values, so it
is safe to commit. Plain HTTP proxy requests other than the reserved control
API are still denied with `403`.

The route and passthrough TOML reference, format template helpers, control
API, secret/RBAC/audit behavior, approval flow, container environment, initial
environment-variable rules, and security assumptions are maintained in
[niwac-secret-proxy.md](niwac-secret-proxy.md). The screen
`/niwari/home/env` manages non-secret initial environment variables for every
container of the logged-in user; secrets are managed at
`/niwari/home/secrets` and `/niwari/admin/approvals`.

## OpenTelemetry

Only when `OTEL_EXPORTER_OTLP_ENDPOINT` is set does Niwari send traces and
metrics over OTLP/HTTP. The service name is `OTEL_SERVICE_NAME` (default
`niwari`). When unset, instrumentation is not enabled at all (no-op), so
behavior is unchanged. Logs are not sent over OTLP; slog continues writing to
stderr as before. If initialization fails, a warning is logged and startup
continues without instrumentation.

```sh
OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318 \
OTEL_SERVICE_NAME=niwari \
niwari serve
```

## Shared read-only directory for all users

When `NIWARI_SHARED_DIR` is set, the same directory is mounted read-only at
`/mnt/shared:ro` in every user's every service container.

```dotenv
NIWARI_SHARED_DIR=/home/you/niwari-shared
```

Inside the container:

```text
/mnt/shared  read-only
```

Notes:

- Not mounted when unset
- Create the host directory beforehand
- It must be readable by UID 1000 inside the container
- It is not writable
- Do not put secrets in the mount source

## Service definition file

You can define each service's container and URL in
`~/.config/niwari/services.toml` (`NIWARI_SERVICES_FILE`). If the file does
not exist, built-in defaults are used (OpenCode at `/`, dsh at `/dsh/`, and
`/opencode` as an alias for `/`). Add Hermes Agent to this file as in the
`hermes` block of
[`deploy/services.example.toml`](../deploy/services.example.toml). See that
file for the format.

- `kind`: Service type. Defaults to `container` (starts a Podman container per
  user). `proxy` has no container and forwards directly to `upstream`
  (absolute http(s) URL, optional base path). Use it to put something already
  running elsewhere, such as a shared Hermes or an internal dashboard, behind
  Niwari's authentication and role control
  - For proxy services, container-only fields such as
    `image`/`port`/`command`/`env`/`health`/`idle_timeout`/`mount` are
    configuration errors (nothing is started)
  - `path = "/"` (root service) is for absolute-path SPAs (Hermes, Otari
    dashboard, etc.). It becomes the default root of the user who opens the
    alias (e.g. `/hermes-shared`) and is placed at the origin root so it does
    not break. `root_default = true` is not allowed
  - `path = "/prefix/"` is for subpath-safe upstreams. The mount prefix is
    stripped before forwarding
  - `auth = "basic"` (optional) injects fixed credentials. The username is
    `username` (defaults to the service name), and the password is read from
    the **gateway startup environment variable** named by `password_env` (do
    not write secrets into services.toml). If you run a shared instance from
    Niwari's Hermes image, the entrypoint creates htpasswd from
    `OPENCODE_PASSWORD`, so injecting the same value works directly
  - `upstream` is used only from the gateway process. It may be
    `127.0.0.1` (unrelated to `NIWARI_LLM_BASE_URL`, which is injected into
    containers)
- `roles`: Roles allowed to open the service. A subset of `["admin"]`,
  `["member"]`, `["member","admin"]`; all users when omitted. **Works for
  container services too**. Users outside the target roles see no home card,
  and every entry point — alias, path, and `X-Niwari-Service` — returns 403
- `path`: Mount point of the service. `"/"` (root service) or `"/prefix/"`.
  Multiple root services are allowed (exactly one sets `root_default = true`;
  each user chooses their default root via aliases)
- `aliases`: Aliases. For root services, the switching entry point that sets
  the service as your default and opens `/` (e.g. `/opencode`); for path
  services, a redirect to the mount
- `auth`: `basic` (gateway injects Basic auth with a per-instance password)
  or `token` (launch-token exchange; contract below)
- `health`: Startup readiness check. For basic, the default is
  `GET /api/info` (authenticated); for token, it is required
- `enabled`: Set to `false` to hide from `/niwari/home` and prevent starting
- `idle_timeout`: Per-service automatic stop time (defaults to
  `NIWARI_IDLE_TIMEOUT`)
- `command` / `env` / `workdir`: Container launch recipe. If unspecified,
  `serve --hostname 0.0.0.0 --port <port>`. Token services receive
  `NIWARI_PORT`, `NIWARI_PUBLIC_URL` (= BaseURL + path), and
  `NIWARI_TRUSTED_HOST`
- `config_file`: A file rendered with Go text/template and mounted read-only
  into the container (`target` = container path, `content` = inline, or
  `template` = host file). Template variables: `.InstanceID`, `.LLMBaseURL`,
  `.LLMAPIKey`, `.LLMModel`, `.LLMModels`
- `secret_env`: Names of `env` variables that must not leak into responses.
  Their values are replaced with `***` inside proxied JSON bodies (protects
  against a backend echoing its config). The per-instance Basic auth password
  and LLM API key injected by the gateway are always redacted without
  declaration
- `mount`: Mount a host directory into the container **writable**
  (`[[service.mount]]`, `host` = absolute host path that must exist, `target`
  = absolute container path). Services with mounts run in a keep-id user
  namespace, and **edits made inside the IDE appear on the host as files
  owned by the gateway's Unix user** (good for sharing a git working tree)
- `tmp_exec`: When `true`, mounts the container's `/tmp` executable (default
  is `noexec`). Go and similar tools write and execute test binaries in
  `/tmp`, so this is required for development services that build and test
  inside the container. Leave `noexec` for normal services

**Secret redaction**: The gateway automatically replaces secrets it passed
to a container (LLM API keys, per-instance Basic auth passwords, `secret_env`
values) with `***` in proxied JSON responses. OpenCode v2.4.x's
`/api/config` returns resolved plaintext keys for `{env:...}` references
(verified on v2.4.2/v2.4.3), so the gateway guards against it. SSE,
WebSocket, and bodies larger than 1MiB are not buffered and are out of scope
(do not design services that echo secrets over those channels, even with
`secret_env`).

**Token contract** (dsh is the reference implementation): The container
prints a line containing a launch token in its startup logs (capture group 1
of `token_pattern` is the token), exchanges `{path}?token=` for its own
cookie (`<auth_cookie_prefix>*`), and returns 401 when expired (the gateway
re-fetches and redirects). It also works for token services that do not need
LLM configuration. Since `env` can contain secrets, services.toml is
recommended to be mode 0600.

OpenCode's Web UI serves both assets and APIs from root-absolute paths
(`/_assets/*`, `/api/*`), so a true subpath deployment such as
`path = "/opencode/"` is not possible. Place it at the root and use
`aliases = ["/opencode"]` as the entry point. Hermes Agent uses a root
service plus a `/hermes` alias for the same reason. dsh can run under a
subpath because Niwari passes `--public-url` / `--trusted-host`. Apply
configuration changes with `systemctl --user restart niwari` (existing
containers get a different spec hash and are recreated on next access).

## Connecting to an LLM gateway such as Otari

The Podman Quadlet definition for Otari itself is in
[`deploy/otari.container`](../deploy/otari.container). Provider information
and API keys managed in the dashboard are stored in SQLite inside the
persistent `otari` volume.

Both OpenCode and dsh can use models through the LLM gateway. Attach service
containers to the shared Podman network from
[`deploy/niwari-llm.network`](../deploy/niwari-llm.network)
(`NIWARI_LLM_NETWORK=niwari-llm`); containers then reach Otari by its
container DNS name, `otari`, instead of a host IP address. Host-side processes
(the gateway's management API, the model sync script, and the dashboard
proxy) reach Otari over loopback via `NIWARI_OTARI_ADMIN_URL`.

```bash
export NIWARI_LLM_BASE_URL="http://otari:8000/api/v1"
export NIWARI_LLM_NETWORK="niwari-llm"
export NIWARI_OTARI_ADMIN_URL="http://127.0.0.1:8000/api/v1"
export NIWARI_LLM_API_KEY="tk-..."
export NIWARI_LLM_MODEL="deepseek-v4.1-flash"
export NIWARI_LLM_MODELS="deepseek-v4.1-flash,glm-5.3-flash,glm-5.3,iceman-contributor-free,muse-spark-1.3-contributor"
```

Niwari generates an OpenAI provider configuration for OpenCode and a
dedicated patch for dsh. API keys are passed only as environment variables
and are not written to config files.

### Per-user API keys

When `NIWARI_OTARI_MASTER_KEY` is set (the default with
`NIWARI_LLM_KEY_MODE=auto`), Niwari automatically issues a dedicated Otari
API key for each Niwari user on first access.

- Creates Otari user `niwari-<userID>`, budget `niwari-<userID>-budget`, and
  key `niwari/<username>`
- The default budget is `$5` / `calendar_month`. Change it with
  `NIWARI_LLM_USER_BUDGET_USD` and `NIWARI_LLM_USER_BUDGET_RESET`
- Key scopes are only `inference:run` and `usage:read` (the latter lets the
  user read their own remaining budget)
- Only when `NIWARI_OTARI_ALLOWED_MODELS` is set does Niwari apply its
  entries verbatim to the remote user's and key's `allowed_models`, letting
  Otari reject requests. When the setting changes, it is synced on next
  access without rotating the key
- Issued keys are encrypted with `master.key` and stored in `gateway.db`,
  then injected as `NIWARI_LLM_API_KEY` only into that user's containers
- Disabling a user also disables the Otari key; enabling resumes it
- Changing the configured budget syncs the Otari-side budget on next access
  (without rotating the key)
- Administrators (`user.manage`) can override the budget per user on the
  admin user detail page. Leave the field blank to inherit the configured
  default, or enter `0` for no cap; the change is pushed to Otari immediately
  without rotating the key

Place the master key only in the Niwari process environment, never in
containers. If issuance fails, **startup fails** (it does not silently fall
back to the shared key). Set `NIWARI_LLM_KEY_FALLBACK=shared` only when you
prioritize availability.

`NIWARI_LLM_API_KEY` is used only in `shared` mode and for fallback. It may be
empty in `per-user` mode.

```dotenv
NIWARI_LLM_BASE_URL=http://otari:8000/api/v1
NIWARI_LLM_NETWORK=niwari-llm
NIWARI_OTARI_ADMIN_URL=http://127.0.0.1:8000/api/v1
NIWARI_OTARI_MASTER_KEY=otari-mk-...
NIWARI_LLM_KEY_MODE=per-user
NIWARI_LLM_USER_BUDGET_USD=5
NIWARI_LLM_USER_BUDGET_RESET=calendar_month
```

Rotating a key or switching modes changes the container spec hash, so the
container is recreated on next access (the data volume is preserved).

When using OpenCode Go as an OpenAI-compatible provider in Otari, add
`x-opencode-session` in Otari's Client options JSON.

```json
{"default_headers":{"x-opencode-session":"ses_niwari_local_gateway"}}
```

`NIWARI_LLM_API_KEY` is visible from inside each user container. Per-user
mode applies a per-user key and budget cap, so set a dedicated key and budget
cap only when using `shared` mode, and use it only within a trusted tailnet.

### Open the Otari dashboard (admin only)

When the LLM backend is otari, Niwari **automatically adds the Otari
dashboard as a built-in proxy service**. No extra port or configuration is
needed.

- The "Otari" card appears only to administrators on the home screen
  (`/niwari/home`)
- Opening `/otari` makes the dashboard that user's default root (the same
  mechanism as other root services). The dashboard is an SPA using absolute
  paths (`/assets`, `/api/v1`), so placing it at the origin root keeps it
  working. To return to OpenCode, open `/opencode`
- Members see neither the card nor `/otari` (403)
- The upstream is derived from `NIWARI_OTARI_ADMIN_URL` (or
  `NIWARI_LLM_BASE_URL` when unset). It is used only from the gateway
  process; setting `NIWARI_OTARI_ADMIN_URL=http://127.0.0.1:8000/api/v1`
  keeps management API and dashboard forwarding over loopback (unrelated to
  `NIWARI_LLM_BASE_URL`, which is passed to containers on the shared Podman
  network)
- Niwari's session cookie is not forwarded to Otari. Otari's session cookies
  (`otari_*`) do not flow into user containers either (stripped when
  forwarding to containers)
- If you define your own service with `name = "otari"` in `services.toml`, the
  built-in definition is not added (you can customize upstream or roles, or
  hide it with `enabled = false`, but auto-login is not applied)

**Open without login (auto-login)**: When `NIWARI_OTARI_SIGNIN_EMAIL` and
`NIWARI_OTARI_SIGNIN_PASSWORD` are set to an Otari operator account (the one
registered during setup), Niwari signs in on the server side and hands over
the session cookie in the same response. No Otari login screen appears in the
browser. On every page open, Niwari checks the session's validity and signs
in again if it has expired. The credentials live in gateway.env (recommended
0600) and are never sent to the browser. When unset, or when Otari rejects
them, Otari's own login screen appears as before.

- Right after setup (before the operator is claimed),
  `NIWARI_OTARI_MASTER_KEY` alone can also sign in. Once the account is
  claimed with an email/password, master-key sign-in is rejected, so use
  `_SIGNIN_EMAIL` / `_SIGNIN_PASSWORD` afterward

**Migration from the old dedicated-port setup**: `NIWARI_OTARI_PROXY_ADDR`
and the second `tailscale serve --https=8444` entry are retired. Remove the
variable from gateway.env and delete the corresponding tailscale serve entry
(startup logs a warning if it is still present).

### Allow only DeepSeek Flash / GLM + contributor models in Otari

Model restriction happens in two layers. **Restricting model serving in the
dashboard's Hosted providers is the primary control** (it applies to all keys
regardless of Niwari's configuration).

1. **Provider-level serving restriction** (set in the dashboard; applies to
   all keys): In the OpenCode Go provider of the Otari dashboard, configure:
   - Enable DeepSeek V4.1 Flash
   - Enable GLM 5.3 / GLM 5.3 Flash
   - Enable the contributor models (Iceman Contributor, Muse Spark 1.3
     Contributor)
   - **Disable the free models (Beam Free, HungerG Free, Hy4 flash Free)** —
     OpenCode Go's OpenAI-compatible endpoint rejects them with 410 (Gone) or
     400, so they cannot be called through Otari
   - Disable models from other vendors
   - Disable DeepSeek V4 Pro
   - Disable Muse Spark 1.2 Contributor
   - Disable `Serve unlisted models`

   With this, only the five models above can be called from keys issued
   through Niwari. Set prices on Otari's Pricing screen. Match contributor
   prices to OpenCode Go actual costs (Iceman $0; Muse Spark 1.3
   $0.10/$0.20 per 1M) (`require_pricing` is enabled, so models without
   prices cannot have serving turned on. They can also be set via the
   management API
   `PATCH /api/v1/hosted-providers/OpenCode%20Go/models/<row-id>`).

2. **Per-key allow-list** (`NIWARI_OTARI_ALLOWED_MODELS`, optional): Pushes
   `allowed_models` into the remote user and issued key. **Entries must use
   Otari's `instance:model` selector syntax** (e.g. `openai:gpt-4o`,
   `openai:*`, catalog ID `mistralai/mistral-small-3`). Bare aliases (such as
   `deepseek-v4.1-flash`) cannot be used in the allow-list.

   **Important limitation**: Models served **only** through Hosted providers
   registered in the dashboard (DB-managed instances) cannot be named in
   allow-list entries, so this layer cannot restrict them (setting it rejects
   all models and container startup fails). In Hosted provider deployments,
   leave this variable **unset** and restrict via layer 1's Provider settings.
   It works for any-llm vendor providers or instances declared under
   `providers:` in `config.yml`.

3. **Daily automatic sync of contributor models** (`otari-model-sync.timer`,
   optional): Instead of maintaining layer 1's contributor models by hand,
   [`deploy/otari-model-sync.py`](../deploy/otari-model-sync.py) fetches the
   roster daily at 00:00 (±10 minutes, `Persistent=true`) and automatically
   enables models whose IDs contain `contributor` (free models are excluded
   because they return 410/400 through Otari). When OpenCode Go adds a new
   contributor model, it is picked up the next day.
   - Models without a price are filled in as `-free` suffix → $0/$0 (Iceman
     style), otherwise → $0.10/$0.20 (existing prices are never changed)
   - IDs listed in `NIWARI_MODEL_SYNC_EXCLUDE` (gateway.env, comma-separated)
     are removed from management and switched off if serving is on
     (currently: `muse-spark-1.2-contributor`; when a new Muse Spark appears,
     add the older one here)
   - Rewrites `NIWARI_LLM_MODELS` to "operator models that do not match the
     pattern + managed models (sorted)", and restarts `niwari.service` only
     when the list changes
   - Check operation: `journalctl --user -u otari-model-sync.service`; dry run
     only: `python3 deploy/otari-model-sync.py --dry-run`

See [setup.md](setup.md#model-sync-timer) for installing the timer.
