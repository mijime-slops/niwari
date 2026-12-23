# Configuration

Niwari reads gateway settings from environment variables, optional TOML files under `~/.config/niwari/`, and service manifests. Secrets and mutable state live outside the repository; never commit them.

## Secrets and state

| Path | Mode | Contents / notes |
|---|---|---|
| `~/.config/niwari/gateway.env` | 0600 | Process env for `niwari.service`: `NIWARI_BASE_URL`, LLM/Otari endpoints/credentials, `NIWARI_OTARI_MASTER_KEY`, `NIWARI_OTARI_SIGNIN_PASSWORD`, etc.; `otari-model-sync` also reads it |
| `~/.config/niwari/services.toml` | 0600 recommended | Service definitions; container `env` can hold secrets. Keep proxy Basic passwords in `gateway.env` and use `password_env` |
| `~/.config/niwari/niwac.toml` | 0644 | `niwac` routes/passthrough: secret **names**, hosts, paths, methods, approval modes, optional passthrough allow-list; never values, safe to commit |
| `~/.config/niwari/image-update.env` | 0600 | Optional pins/overrides for `bin/image-update` |
| `~/.local/share/niwari/master.key` | 0600 auto | Random 32-byte AES key encrypting backend credentials, per-user LLM keys, and registered secrets in `gateway.db` |
| `~/.local/share/niwari/gateway.db` | 0600 | SQLite: users, sessions, roles, audit and access logs, deploy requests, encrypted credentials, secrets, per-user LLM keys |
| `~/.local/share/niwari/niwac/` | 0700 auto | Dedicated `niwac` CA, proxy token key, pending/approved state (grants in memory); `ca.pem` 0644, `ca-key.pem`/`token.key` 0600; back up `ca-key.pem` to preserve trust across rebuilds |
| `~/.config/niwari/`, `~/.local/share/niwari/` | 0700 | Config/data directories, readable only by the gateway Unix user |

Defaults follow `XDG_CONFIG_HOME`/`XDG_DATA_HOME` (`$XDG_CONFIG_HOME/niwari`, `$XDG_DATA_HOME/niwari`), falling back to `~/.config/niwari` and `~/.local/share/niwari`.

- `NIWARI_MASTER_KEY` can point elsewhere; missing keys are generated as exactly 32 bytes. Back up `master.key` with `gateway.db`; without it encrypted entries cannot be decrypted.
- `NIWARI_OTARI_MASTER_KEY` and operator sign-in credentials stay only in the gateway environment (`gateway.env`), never in containers. Per-user LLM keys are encrypted with `master.key` and injected as `NIWARI_LLM_API_KEY` only into that user's containers.
- Backend secrets in proxied JSON (LLM keys, per-instance Basic passwords, `secret_env`) are replaced with `***` up to 1 MiB; SSE, WebSocket, and larger bodies are not buffered (do not echo secrets over them).
- If the optional `niwamon` integration is used, its caller tokens and `master.key`/`secrets.dat` live under `~/.config/niwamon/` and `~/.local/share/niwamon/` (0600/0700); the Niwari caller has no secret-store capabilities. See [deploy.md](deploy.md) and [deploy/niwamon/README.md](../deploy/niwamon/README.md).
- Never place secrets in `NIWARI_SHARED_DIR` (mounted read-only into every user's containers). Store setup outputs/operator notes at 0600 outside Git; rotate by updating `gateway.env`, restarting, and for LLM keys recreating affected containers as needed.

## Environment variables

Read from the process environment (normally `~/.config/niwari/gateway.env` by `niwari.service`).

| Variable | Default | Description |
|---|---|---|
| `NIWARI_LISTEN_ADDR` | `127.0.0.1:8080` | Listen address |
| `NIWARI_DB` | `~/.local/share/niwari/gateway.db` | SQLite database |
| `NIWARI_MASTER_KEY` | `~/.local/share/niwari/master.key` | Encryption key for backend credentials |
| `NIWARI_BASE_URL` | `http://127.0.0.1:8080` | External URL |
| `NIWARI_COOKIE_SECURE` | `true` | Secure attribute on session cookie |
| `NIWARI_CONTROL_PANEL` | `true` | Inject control panel into proxied HTML |
| `NIWARI_WEBAUTHN_RPID` | Unset | WebAuthn RP ID; passkeys completely disabled when unset |
| `NIWARI_WEBAUTHN_ORIGINS` | `https://<RPID>` | Comma-separated allowed origins; must be explicit on ports other than 443 |
| `NIWARI_TRUSTED_PROXIES` | Unset | CIDRs/bare IPs whose `X-Forwarded-For` is trusted; empty = loopback only (local TLS terminator) |
| `NIWARI_PODMAN` | `podman` | Podman binary |
| `NIWARI_OPENCODE_IMAGE` | `ghcr.io/anomalyco/opencode:2.4.2` | OpenCode image (default when no service file exists) |
| `NIWARI_OPENCODE_WORKTREE_DIR` | Unset | OpenCode `worktree.directory` parent (absolute recommended, e.g. `/data/worktrees`); OpenCode default when unset |
| `NIWARI_OPENCODE_DISABLE_TERMINAL` | `false` | Denies OpenCode agent shell tool; HTTP shell/PTY APIs cannot be disabled in config |
| `NIWARI_DSH_IMAGE` | `localhost/dsh-web:local` | DeepSeek Harness image |
| `NIWARI_SHARED_DIR` | Unset | Source of `/mnt/shared:ro`; see [Shared directory](#shared-read-only-directory-for-all-users) |
| `NIWARI_LLM_BASE_URL` | Unset (`opencode-go`: `https://opencode.ai/zen/go/v1`) | OpenAI-compatible LLM gateway base URL as seen by containers |
| `NIWARI_LLM_NETWORK` | Unset | Existing shared Podman network attached to containers for gateway DNS reachability |
| `NIWARI_LLM_API_KEY` | Unset | Shared-mode/fallback LLM gateway key |
| `NIWARI_LLM_BACKEND` | From key mode (`per-user`→`otari`, else `shared`) | `otari`, `shared`, or `opencode-go`; `opencode-go` requires explicit `NIWARI_LLM_MODEL` and `NIWARI_LLM_MODELS` |
| `NIWARI_LLM_KEY_MODE` | `auto` | `auto` (per-user when a master key is set), `per-user`, or `shared` |
| `NIWARI_LLM_KEY_FALLBACK` | `fail` | On issuance failure: `fail` (startup fails) or `shared` (fallback to shared key) |
| `NIWARI_LLM_USER_BUDGET_USD` | `5` | Budget cap per user per reset period (USD); `0` disables |
| `NIWARI_LLM_USER_BUDGET_RESET` | `calendar_month` | Reset boundary: `calendar_day`/`calendar_week`/`calendar_month` |
| `NIWARI_OTARI_ADMIN_URL` | `NIWARI_LLM_BASE_URL` | Otari management API base URL (gateway only; dashboard upstream derived from it) |
| `NIWARI_OTARI_MASTER_KEY` | Unset | Otari management API master key (never passed to containers) |
| `NIWARI_OTARI_TENANT` | `niwari` | Prefix for Otari user/budget IDs |
| `NIWARI_OTARI_SIGNIN_EMAIL` | Unset | Operator email for dashboard auto-login (must pair with `_PASSWORD`; with backend `otari`, startup fails if only one is set) |
| `NIWARI_OTARI_SIGNIN_PASSWORD` | Unset | Operator password for dashboard auto-login (pair with `_EMAIL`) |
| `NIWARI_OTARI_ALLOWED_MODELS` | Unset | Key-level allow-list of `instance:model` selectors passed verbatim to Otari; not applied when unset |
| `NIWARI_LLM_MODEL` | `deepseek-v4.1-flash` | Default model ID (built-in example default; override for your deployment; explicit for `opencode-go`) |
| `NIWARI_LLM_MODELS` | `deepseek-v4.1-flash,glm-5.3-flash,glm-5.3` | Models selectable in UI (built-in example list; override to match served models; explicit for `opencode-go`) |
| `NIWARI_IDLE_TIMEOUT` | `2h` | Automatic-stop idle time (minimum one minute) |
| `NIWARI_STOPPED_RETENTION` | `168h` (7d) | Time stopped container + `/data` volume kept before deletion; `0` disables |
| `NIWARI_SHELL_TIMEOUT` | `60s` | Per-command shell API timeout |
| `NIWARI_SESSION_TTL` | `168h` | Login session lifetime |
| `NIWARI_SETUP_TTL` | `15m` | Setup URL lifetime |
| `NIWARI_AUDIT_RETENTION` | `4320h` (180 days) | Audit log retention; nonzero values below 180 days are rejected, `0` retains indefinitely |
| `NIWARI_ACCESS_RETENTION` | `72h` | Access log retention; must be positive (about 86,400 rows/day at 1 proxied request/s, ~260,000 rows over 72h) |
| `NIWARI_MEMORY` | `4g` | Container memory limit |
| `NIWARI_CPUS` | `2` | Container CPU limit |
| `NIWARI_PIDS` | `512` | Container PID limit |
| `NIWARI_SERVICES_FILE` | `~/.config/niwari/services.toml` | Service definition file (built-in defaults when omitted) |
| `NIWARI_NIWAC_CONFIG` | `~/.config/niwari/niwac.toml` | `niwac` route/passthrough TOML; missing = no injecting routes, default passthrough |
| `NIWARI_NIWAC_LISTEN` | `0.0.0.0:38127` | `niwac` listen address (containers reach host via `host.containers.internal`) |
| `NIWARI_NIWAC_ADVERTISE_HOST` | `host.containers.internal` | Host name in per-user `https_proxy` URLs |
| `NIWARI_NIWAC_STATE_DIR` | `~/.local/share/niwari/niwac` | State dir for CA and proxy token key (0700) |
| `NIWARI_NIWAC_BIN` | Sibling `niwac` next to `niwari` | Host `niwac` binary mounted read-only at `/usr/local/bin/niwac` in every container |
| `NIWARI_DEPLOY_SOCKET` | Unset | Unix socket of host-side `niwamon` (generic core in this repo); deployment disabled when unset |
| `NIWARI_DEPLOY_TOKEN_FILE` | Unset | Token file for `niwamon`'s `niwari` caller (0600); required with socket |
| `NIWARI_DEPLOY_CALLER` | `niwari` | Caller name presented to `niwamon` |
| `NIWARI_DEPLOY_TIMEOUT` | `15s` | `niwamon` API call timeout |

- `NIWARI_AUDIT_RETENTION` and `NIWARI_ACCESS_RETENTION` control the hourly cleanup of `audit_logs` and `access_logs`; access traffic (proxy requests/streams, Basic auth outcomes, secret-proxy request/denial/passthrough, transfer download/list) is stored separately from state-change audit rows. Existing databases migrate legacy access-action rows out of `audit_logs` on startup.

`NIWARI_PORT`, `NIWARI_PUBLIC_URL`, and `NIWARI_TRUSTED_HOST` are injected into token-auth containers, not gateway settings; `auth = "basic"` services get `OPENCODE_PASSWORD`; the secret proxy injects `https_proxy`/`HTTPS_PROXY`, CA variables, and the user's initial environment ([niwac-secret-proxy.md](niwac-secret-proxy.md)).

Model-sync and image-update variables: `otari-model-sync` reads `NIWARI_MODEL_SYNC_EXCLUDE` and `NIWARI_MODEL_SYNC_PROVIDER` from the environment/`gateway.env`; `image-update` reads `OTARI_PIN`, `OPENCODE_PIN`, `DSH_PIN`, `IMAGE_UPDATE_*`, `OTARI_HEALTH_URL`, `DSH_FORK_REPO`, `PODMAN_BIN`, `SYSTEMCTL_BIN`, `GITHUB_TOKEN` (see [setup.md](setup.md#image-update-timer)). E2E variables: [development.md](development.md#e2e-against-a-running-instance).

`NIWARI_OTARI_PROXY_ADDR` is retired; startup warns if present. Remove it and the old second `tailscale serve` entry.

## Secret-injecting proxy (`niwac`)

Host-side HTTPS-inspecting proxy adding registered secrets to allow-listed requests. Hosts with a route are TLS-terminated and matched by path/method and injected per user; non-route hosts pass through as opaque authenticated CONNECT tunnels without TLS termination (upstream certificate reaches the client unchanged). By default any non-route host is allowed; optional `passthrough = ["*.opencode.ai", ...]` restricts egress (unlisted hosts get `403` and audited `reason=passthrough_denied`). Authentication is required for both. Config `~/.config/niwari/niwac.toml` (override `NIWARI_NIWAC_CONFIG`): missing is valid (no injecting routes, default passthrough), holds only names settings (safe to commit), plain HTTP except the reserved control API returns `403`. Full TOML reference, helpers, control API, approvals, RBAC, env rules, and security assumptions: [niwac-secret-proxy.md](niwac-secret-proxy.md). Screens: `/niwari/home/env` manages non-secret initial env; secrets at `/niwari/home/secrets`; approvals at `/niwari/admin/approvals`.

## OpenTelemetry

With `OTEL_EXPORTER_OTLP_ENDPOINT` set, Niwari sends traces/metrics over OTLP/HTTP; service name `OTEL_SERVICE_NAME` (default `niwari`). Unset disables all instrumentation (no-op). Logs stay on stderr via slog, not OTLP. Init failure logs a warning and continues without instrumentation.

```sh
OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318 OTEL_SERVICE_NAME=niwari niwari serve
```

## Shared read-only directory for all users

`NIWARI_SHARED_DIR` (e.g. `/home/you/niwari-shared`) mounts the same directory read-only at `/mnt/shared:ro` in every user's every container. Unset = not mounted; create the host directory beforehand; readable by UID 1000 inside the container; not writable; never put secrets there.

## Service definition file

`~/.config/niwari/services.toml` (`NIWARI_SERVICES_FILE`). If absent, built-in defaults apply: OpenCode at `/`, dsh at `/dsh/`, and `/opencode` alias for `/`. Format examples: [deploy/services.example.toml](../deploy/services.example.toml).

- **`kind`**: `container` (default; per-user Podman container) or `proxy` (no container; forwards to absolute `upstream` http(s) URL, optional base path). Proxy services reject container-only fields (`image`/`port`/`command`/`env`/ `health`/`idle_timeout`/`mount`) as configuration errors.
- **`path` / `aliases`**: `/` (root service, e.g. absolute-path SPAs) or `/prefix/` (prefix stripped before forwarding). Multiple root services are allowed; `root_default = true` on exactly one for users without a preference (not allowed for proxy). Users select default root via aliases (root alias enters and sets default; path alias redirects). `path = "/"` serves at origin root.
- **`roles`**: allowed subset of `["admin"]`/`["member"]`/both (default both), also for container services. Others see no home card; alias, path, and `X-Niwari-Service` all return 403.
- **`auth`**: `basic` (gateway injects per-instance Basic credentials; username defaults to service name, password from **gateway startup env** variable named by `password_env` — never write secrets into services.toml; Hermes nginx builds htpasswd from `OPENCODE_PASSWORD`) or `token` (launch-token exchange). This gateway→container injection is separate from clients using HTTP Basic at the gateway, which always requires Niwari user + API token ([operations.md](operations.md#app-connection-with-basic-auth)).
- **`health`**: startup readiness; basic default `GET /api/info` authenticated; required for token.
- **`enabled`** (`false` hides/prevent start), **`idle_timeout`** (default `NIWARI_IDLE_TIMEOUT`), **`upstream`** (gateway process only; may be `127.0.0.1`, unrelated to `NIWARI_LLM_BASE_URL` injected into containers).
- **`command`/`env`/`workdir`**: launch recipe; default `serve --hostname 0.0.0.0 --port <port>`. Token services receive `NIWARI_PORT`, `NIWARI_PUBLIC_URL` (= BaseURL + path), `NIWARI_TRUSTED_HOST`.
- **`config_file`**: Go text/template rendered and mounted read-only (`target`, inline `content`, or host `template`); variables `.InstanceID`, `.LLMBaseURL`, `.LLMAPIKey`, `.LLMModel`, `.LLMModels`.
- **`secret_env`**: env var names whose values are replaced with `***` in proxied JSON (auto-redacts Basic password and LLM key regardless).
- **`mount`** (`[[service.mount]]`): writable host dir (`host` absolute/existing → `target` absolute container path); services with mounts use keep-id user namespace, so edits land on host owned by gateway user (good for shared git worktrees).
- **`tmp_exec`**: `true` mounts container `/tmp` executable (default noexec); needed for dev services that build/test inside the container.

**Secret redaction**: gateway replaces passed secrets (LLM keys, per-instance Basic passwords, `secret_env`) with `***` in proxied JSON. OpenCode v2.4.x `/api/config` returns resolved plaintext `{env:...}` keys (verified 2.4.2/2.4.3) so the gateway guards it. SSE, WebSocket, and >1MiB bodies are not buffered/out of scope.

**Token contract** (dsh reference): container prints startup line whose `token_pattern` capture group 1 is the launch token; exchanges `{path}?token=` for its own `<auth_cookie_prefix>*` cookie; returns 401 when expired (gateway re-fetches and redirects). Works for token services without LLM configuration. Prefer 0600 for `services.toml` since `env` may hold secrets.

OpenCode serves assets/APIs from root-absolute paths (`/_assets/*`, `/api/*`), so subpath deployment is impossible: use `path = "/"` + `aliases = ["/opencode"]`. Hermes uses root + `/hermes` alias for the same reason. dsh can use a subpath via `--public-url`/`--trusted-host`. Apply changes with `systemctl --user restart niwari` (spec hash changes recreate containers on next access).

## Connecting to an LLM gateway such as Otari

Otari's Quadlet is [`deploy/otari.container`](../deploy/otari.container); provider settings/keys live in SQLite in the persistent `otari` volume. Attach services to [`deploy/niwari-llm.network`](../deploy/niwari-llm.network) (`NIWARI_LLM_NETWORK=niwari-llm`) to reach `otari` by container DNS name; host processes (management API, model sync, dashboard proxy) reach Otari over loopback via `NIWARI_OTARI_ADMIN_URL`.

```dotenv
NIWARI_LLM_BASE_URL=http://otari:8000/api/v1
NIWARI_LLM_NETWORK=niwari-llm
NIWARI_OTARI_ADMIN_URL=http://127.0.0.1:8000/api/v1
NIWARI_LLM_API_KEY=tk-...
# Example model IDs; replace with the models served by your LLM gateway.
NIWARI_LLM_MODEL=<default-model-id>
NIWARI_LLM_MODELS=<default-model-id>,<another-model-id>
```

Niwari generates an OpenAI provider config for OpenCode and a dsh patch; keys are passed only as env variables, never written to config files.

### Per-user API keys

When `NIWARI_OTARI_MASTER_KEY` is set (default with `NIWARI_LLM_KEY_MODE=auto`), Niwari issues a dedicated Otari key per Niwari user on first access.

- Creates Otari user `niwari-<userID>`, budget `niwari-<userID>-budget`, key `niwari/<username>`.
- Default budget `$5`/`calendar_month`; configure with `NIWARI_LLM_USER_BUDGET_USD`/`_RESET`.
- Key scopes only `inference:run` and `usage:read` (read own remaining budget).
- Only when `NIWARI_OTARI_ALLOWED_MODELS` is set does Niwari apply entries verbatim to remote user/key `allowed_models`, so Otari rejects requests; setting changes sync on next access without rotating the key.
- Keys encrypted with `master.key` in `gateway.db`, injected as `NIWARI_LLM_API_KEY` only into that user's containers. Disabling a user disables the Otari key; enabling resumes it. Budget config changes sync on next access without rotating.
- Admins (`user.manage`) can override per-user budget on the admin user detail page: blank inherits default, `0` = no cap; pushed to Otari immediately without rotating.
- Place the master key only in the Niwari process environment, never containers. Failure to issue **fails startup** by default; set `NIWARI_LLM_KEY_FALLBACK=shared` only to prioritize availability.
- `NIWARI_LLM_API_KEY` is only for `shared`/fallback and may be empty in per-user mode. Rotating a key or switching modes changes the spec hash and recreates the container on next access (volume preserved).
- With OpenCode Go as an OpenAI-compatible provider in Otari, add `x-opencode-session` to Otari Client options: `{"default_headers":{"x-opencode-session":"ses_niwari_local_gateway"}}`.
- `NIWARI_LLM_API_KEY` is visible inside user containers; use a dedicated key and budget only in `shared` mode, within a trusted tailnet.

```dotenv
NIWARI_LLM_BASE_URL=http://otari:8000/api/v1
NIWARI_LLM_NETWORK=niwari-llm
NIWARI_OTARI_ADMIN_URL=http://127.0.0.1:8000/api/v1
NIWARI_OTARI_MASTER_KEY=otari-mk-...
NIWARI_LLM_KEY_MODE=per-user
NIWARI_LLM_USER_BUDGET_USD=5
NIWARI_LLM_USER_BUDGET_RESET=calendar_month
```

### Open the Otari dashboard (admin only)

With LLM backend `otari`, Niwari adds a built-in proxy service automatically (no extra port/config). The "Otari" card appears only to administrators; opening `/otari` makes it that user's default root (SPA with absolute `/assets`, `/api/v1`); `/opencode` returns to OpenCode; members see neither card nor `/otari` (403). Upstream derives from `NIWARI_OTARI_ADMIN_URL` (or `NIWARI_LLM_BASE_URL`); setting the admin URL to loopback keeps management and dashboard traffic on loopback (separate from container-facing `NIWARI_LLM_BASE_URL`). Niwari's session cookie is not forwarded to Otari; Otari `otari_*` cookies are stripped when forwarding to containers. A custom `name = "otari"` service replaces the built-in (can customize upstream/roles or `enabled = false`; auto-login is then not applied).

**Auto-login**: with `NIWARI_OTARI_SIGNIN_EMAIL` and `NIWARI_OTARI_SIGNIN_PASSWORD` set to the operator account registered during setup, Niwari signs in server-side and hands over the session cookie in the same response (no Otari login screen); every page open verifies session validity and re-signs if expired. Credentials live in `gateway.env` (0600 recommended) and never reach the browser. Unset or rejected → Otari's own login. Before the operator is claimed, `NIWARI_OTARI_MASTER_KEY` alone can sign in; after claiming with email/password, master-key sign-in is rejected, so use the sign-in pair afterward. `NIWARI_OTARI_PROXY_ADDR` and its second `tailscale serve --https=8444` entry are retired (remove variable and entry; startup warns if present).

### Restrict Otari to a selected model set (example)

The model catalog and prices change upstream; treat the model IDs and rates below as examples and set them from your provider's current dashboard. Two layers; **dashboard Hosted provider serving settings are the primary control** (apply to all keys). `require_pricing` is enabled, so models without prices cannot be enabled.

1. **Provider-level serving** (dashboard, or `PATCH /api/v1/hosted-providers/<provider>/models/<row-id>`, with the provider name URL-encoded): enable only the hosted models you intend to serve (for example your chosen primary/contributor models); disable free, unlisted, unused, and retired models, and `Serve unlisted models`. Set prices on the Pricing screen to match your provider's current rates (for example `$0` for free models, or an example `$0.10/$0.20` per 1M input/output for paid contributor models — check current pricing rather than relying on these values). Only the enabled models are callable.
2. **Per-key allow-list** (`NIWARI_OTARI_ALLOWED_MODELS`, optional): pushes `allowed_models` to remote user/key. Entries must use Otari's `instance:model` syntax (`openai:gpt-4o`, `openai:*`, catalog `mistralai/mistral-small-3`); bare aliases like `deepseek-v4.1-flash` are invalid. **Limitation**: models served only via Hosted providers registered in the dashboard (DB-managed) cannot be named, so setting rejects all models and container startup fails; leave unset for Hosted provider deployments and restrict via layer 1. Works for any-llm vendor providers or instances declared under `providers:` in `config.yml`.
3. **Automatic daily contributor sync** (`otari-model-sync.timer`, optional): fetches the roster daily 00:00 local (±10 min, `Persistent=true`) and enables IDs containing `contributor` (free models excluded: 410/400); picks up new contributor models next day. Fills missing prices using the built-in defaults (`-free` suffix → $0/$0, otherwise an example $0.10/$0.20 per 1M; edit `freePriceInput`/`freePriceOutput`/`paidPriceInput`/`paidPriceOutput` in [`internal/modelsync/modelsync.go`](../internal/modelsync/modelsync.go) to match current provider pricing; existing prices untouched), switches off IDs in `NIWARI_MODEL_SYNC_EXCLUDE` (comma-separated in `gateway.env`; e.g. older contributor model ids to retire), rewrites `NIWARI_LLM_MODELS` to sorted "operator non-matching models + managed models", restarts `niwari.service` only when the list changes. Logs: `journalctl --user -u otari-model-sync.service`; dry run `bin/otari-model-sync --dry-run`. Installation: [setup.md](setup.md#model-sync-timer).
