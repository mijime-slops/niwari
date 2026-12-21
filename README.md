# Niwari

Niwari is a small, single-host Go gateway that keeps AI agents from working directly on the host home directory and provides an isolated work environment per user inside a tailnet.

## Concept

### What it is for

- **Keep agents inside containers** — Niwari is a gateway for preventing AI agents from working directly on the host home directory. An agent runs inside a per-user, per-service container, and its filesystem work scope is limited to that container (the persistent `/data` volume and any mounts explicitly configured by an administrator). The host home directory is not visible by default.
- **Humans decide users and permissions** — An administrator creates users and decides who can do what through roles (a default role plus additional roles) and per-user allow/deny overrides. Deny always wins, and only explicitly permitted operations pass. Agents log in with a user account, so what an agent can do is bounded by that account's permissions. There is no separate permission model for agents.
- **Files move through the transfer space** — To exchange files with an agent, use each instance's `/data/transfer/` directory through the `/niwari/transfer` API or the `/niwari/home/files` screen; the whole workspace is not exposed through the API. This is only for passing files to and from agents, not a feature for sharing files between users.
- **Production changes go through human approval** — Deployments follow the flow "request → human approval → fixed-menu execution". For deployment, agents and members can only submit requests, and execution happens only when an administrator approves. On the host, `unitgate` is a generic core that executes only the systemd user units and operations allowed by a manifest through a fixed menu. Niwari is one adapter that provides authentication, UI, approval, and auditing for it; arbitrary commands and arbitrary `systemctl` arguments are not accepted.
- **Tailnet-only, single host** — The gateway listens on `127.0.0.1` and is published only inside the tailnet via Tailscale Serve, with reachability restricted by Tailscale ACLs. The design fits on a single host with small Go binaries (`niwari` and `unitgate`), SQLite, and rootless Podman.

### What it does not do (boundaries)

- It does not hand the entire host home directory to agents. The only host-side directories that enter a container are the read-only `/mnt/shared` from `NIWARI_SHARED_DIR`, or paths explicitly specified by an administrator via `mount` in `services.toml`. Mounting the same host directory into multiple users or services shares that scope (self-hosting shares a working tree this way).
- It does not provide file sharing between users. The transfer space is only for exchanging files between your own instance and an external agent. Email delivery, SSO, and SCIM are not supported.
- It does not let agents operate production directly. Deployment targets, units, and allowed operations are fixed by host-side manifests, and Niwari only exposes authorized request, approval, deploy, and rollback paths. Direct deploy and rollback are limited to human users to whom an administrator has granted `deploy.execute` / `deploy.rollback`.
- It is not a hardened sandbox or a multi-host platform. Rootless Podman shares the host kernel, and the host Unix user is inside the trust boundary. If you handle hostile external users, consider gVisor, Kata, microVMs, or similar (see "Security assumptions" for details).
- Niwari itself does not terminate TLS for internet exposure or manage ACLs. Exposure and reachability control are delegated to Tailscale, and the gateway is not meant to open ports directly to the outside world.

## Main features

- Administrators create users and issue one-time setup URLs
- Username/password authentication (Argon2id)
- One persistent instance per user and service
- Start and stop containers with rootless Podman
- Backends are published only on random `127.0.0.1` ports
- Automatic stop when idle
- Published only inside the tailnet via Tailscale Serve
- Reverse proxy for HTTP, WebSocket, and SSE
- Quint state models and Rapid Go property-based tests

## Service switching

After login, choose a service at `/niwari/home`.

| URL | Service |
|---|---|
| `/niwari/home` | Service selection screen |
| `/niwari/home/env` | The user's initial environment variables |
| `/niwari/home/secrets` | The user's secrets and own pending approvals (`secret.read` / `secret.update` / `secret.delete` / `secret.admin`) |
| `/niwari/home/files` | File transfer (`transfer.list`) |
| `/niwari/home/deploy` | The user's own deploy requests and job details (`deploy.request` and related permissions) |
| `/niwari/login` | Login |
| `/niwari/admin` | Admin screen (administrators only) |
| `/niwari/admin/approvals` | All pending secret-proxy approvals (`secret.admin`) |
| `/niwari/admin/deploy` | Global deploy controls, requests and jobs (deploy admin permissions) |
| `/` | The user's default root service (OpenCode initially) |
| `/opencode` | Make OpenCode the default root and open `/` |
| `/dsh/` | DeepSeek Harness (dsh) |
| `/hermes` | Make Hermes Agent the default root and open `/` |
| `/otari` | Make the Otari dashboard the default root and open `/` (administrators only; added automatically when the LLM backend is otari) |

Niwari's own screens are grouped under `/niwari/*`; all other paths are proxied. Legacy paths (`/login`, `/home`, `/admin`, `/setup?token=...`) redirect to `/niwari/*`, so setup URLs already issued keep working.

The home/admin screen split removed the old HTML screen paths: `/niwari/env`, `/niwari/secrets`, `/niwari/files`, `/niwari/deploy` and their subpaths now return **404** explicitly (no compatibility redirects), so the generic gateway catch-all cannot redirect them to `/niwari/home`. Externally called endpoints keep their existing paths: `/niwari/transfer*`, `/niwari/deploy/api/*`, `/niwari/shell/exec`, `/niwari/passkey/*`, `/niwari/login`, `/niwari/logout`, `/niwari/setup`, `/niwari/lang`, and `/niwari/static/*`.

**PWA manifest**: `GET /niwari/manifest.json` is served publicly (no login required) and every gateway page includes `<link rel="manifest" href="/niwari/manifest.json">`. The manifest names the app `Niwari`, uses `start_url` `/niwari/home`, `display` `standalone`, and serves `niwari-icon-192.png` / `niwari-icon-512.png` from `/niwari/static/` (the 512 icon is also declared `maskable`). Niwari does not register its own root service worker; the `/sw.js` passthrough below remains.

**Niwari answers `/sw.js`**: root services (such as OpenCode) register a PWA Service Worker at `/sw.js`. Because the script is at the root, its scope is `/`; left alone, it would override every navigation with the service's SPA shell and make `/niwari/admin` and `/niwari/login` unreachable. When a root service is defined, Niwari returns a passthrough worker at `/sw.js` that intercepts nothing, replacing the service's worker (the only trade-off is that the service's offline cache is disabled; online behavior is unchanged).

The OpenCode v2 HTTP API is grouped under `/api/*`. The v1 spellings (`/session`, `/global/health`, `/config`) do not exist in v2; **OpenCode itself** returns the SPA shell (GET) or 405 (POST). Seeing these responses still means the proxy is working normally. Use the following paths to verify behavior after login (the integration test `TestNiwariPodmanIntegration` checks the same things):

| Purpose | Path | Response |
|---|---|---|
| Server info | `GET /api/info` | JSON |
| Create session | `POST /api/session` | JSON (`"id":"ses_..."`) |
| Event stream | `GET /api/event` | `text/event-stream` (SSE, unbuffered) |
| Config file list | `GET /api/config` | JSON |
| Project list | `GET /api/project` | JSON |

Unauthenticated access redirects browser navigations to `/niwari/login`, while fetch/XHR/curl receive a `401` JSON response instead of HTML.

**Shared root and per-user default**: Multiple services with `path = "/"` (root services) can be defined. When a user opens a root service's alias (for example `/opencode`), that service is recorded as their default root (`users.default_root_service`). Subsequent `/` requests route to that user's default root; users without one fall back to the service with `root_default = true`. The same user cannot open two root services "at the same time"; they switch via aliases (deep links opening the shell of a different app after switching is a known limitation).

**Header routing for APIs/automation**: The `X-Niwari-Service: <name>` header routes a request to a root service to any enabled basic service (the path is forwarded unchanged, path mounts always take precedence, `Vary: X-Niwari-Service, Cookie` is set, and the header is not forwarded to the backend). Browser navigations cannot attach arbitrary headers, so the UI uses aliases and mount paths.

OpenCode, dsh, and Hermes Agent use separate containers, volumes, and networks. One user's data is never visible to another user or another service.

dsh uses its own launch token and signed cookie in addition to Niwari's login authentication. The launch token is reused while the dsh process lives, and Niwari performs the token exchange on the user's behalf. The cookie Path is isolated to `/dsh/`.

Hermes Agent is added as a root service (its dashboard serves root-absolute assets). nginx inside the container validates Niwari's Basic auth and forwards to the loopback Hermes dashboard, so Hermes's own login screen does not appear. Data is isolated in a per-user, per-service volume like the other services.

## Multilingual UI

Niwari's own screens (login, setup, home, admin, error pages, and the control panel injected into proxied HTML) support Japanese and English.

- On first access the language is chosen from the browser's `Accept-Language` header, falling back to Japanese when no supported language matches.
- Choosing a language from the top-right switcher (日本語 / English) stores it for one year in the `niwari_lang` cookie.
- Completion messages and errors for admin operations are also shown in the selected language.
- Recorded data itself, such as audit-log action names and target IDs, is not translated.

The language switch works as `GET /niwari/lang?lang=en&next=/niwari/admin`; `next` accepts only paths under `/niwari/`.

## Architecture

```text
Browser
  ↓ HTTPS / Tailscale Serve
Go Gateway (127.0.0.1:8080)
  ├─ /niwari/*  Niwari itself (login / setup / admin / static)
  ├─ /          Proxy to default root (OpenCode / Hermes Agent, etc.)
  ├─ /dsh/      Proxy to DeepSeek Harness
  ├─ /hermes    Switch default root to Hermes Agent
  ├─ /otari     Switch default root to the Otari dashboard (admin only)
  │             ↑ Proxy services without containers forward directly to upstream
  └─ /tool/     Arbitrary proxy services declared in services.toml
                      ↓
              rootless Podman
              Per-user, per-service container + volume
                      ↓
                  Otari / LLM Provider
```

## Requirements

- Linux
- Go 1.26+ and `make` (building with mise is shown below)
- Podman 6+ with rootless mode configured for your user
- Tailscale with Tailscale Serve
- An image for dsh (below)
- An image for Hermes Agent (optional; below)
- Python 3 (for the optional model-sync and image-update helper scripts)
- systemd user manager with lingering enabled when running continuously (`loginctl enable-linger "$USER"`; see [`deploy/README.md`](deploy/README.md#prerequisites))

Run Podman rootless. Run the gateway as the same Unix user that runs Podman.

### dsh image

The default is `localhost/dsh-web:local`. [`deploy/dsh.Containerfile`](deploy/dsh.Containerfile) in the Niwari repository builds a fork of [shiguredo/deepseek-harness](https://github.com/shiguredo/deepseek-harness) from source at the commit in `DSH_FORK_COMMIT`. The npm package `@deepseek-ai/dsh` is not used.

```bash
cd ~/src/niwari
podman build -f deploy/dsh.Containerfile -t localhost/dsh-web:local .
```

When updating the fork, change `DSH_FORK_COMMIT` in `deploy/dsh.Containerfile` to the new commit and rebuild. The build takes a few minutes and the image is about 4.5GB. The optional `image-update.timer` refreshes Otari, OpenCode, and dsh images weekly and can pin versions through `~/.config/niwari/image-update.env`; see [Image update timer](deploy/README.md#image-update-timer).

To use another image, set `NIWARI_DSH_IMAGE`. The image must support Node 24.22.3 or later, or 26.13.1 or later, and Linux x64 native addons.

The image includes mise, so repositories under `/data/workspace` can install their toolchains according to `.mise.toml` (run `mise install` the first time). Installs go into the instance volume under `/data`, so they survive container recreation. Go and other toolchains are not baked into the image.

### Hermes Agent image

[`deploy/hermes.Containerfile`](deploy/hermes.Containerfile) adapts the official [`nousresearch/hermes-agent`](https://hub.docker.com/r/nousresearch/hermes-agent) image for Niwari.

```bash
cd ~/src/niwari
podman build -f deploy/hermes.Containerfile -t localhost/hermes-agent:local .
```

The official image assumes root+s6 and rejects `--user`, but Niwari runs it as `1000:1000` with a read-only rootfs and a `/data` volume. This derived image replaces s6 with a small non-root launcher and keeps all state under `/data`. The dashboard binds to `127.0.0.1:9119`, and nginx inside the container validates Niwari's Basic auth and forwards to it, so no additional Hermes login is needed.

See the `hermes` block in [`deploy/services.example.toml`](deploy/services.example.toml) for the service definition. It is a root service with `path = "/"`, and `/hermes` is the switching alias. Only on first boot is `config_file` copied to `/data/config.yaml`; edits made in the dashboard take precedence afterward. Configure email integration (Gmail IMAP/SMTP, etc.) and messaging credentials from the dashboard or the shell API after the first login.

The example sets `idle_timeout = "2h"`, but Hermes's gateway also runs cron jobs and polls messaging. If you rely on scheduled runs or continuous mail reception, raise `idle_timeout` (for example to `"8760h"`) or keep the instance running. Niwari stops idle containers, which stops the gateway with them. Stopped containers and their `/data` volumes are deleted after `NIWARI_STOPPED_RETENTION` (default 7 days); raise it or set `0` to disable that cleanup if the Hermes data must be kept indefinitely.

The image is pinned to the upstream `v0.23.6` manifest digest. To follow upstream, update the tag and digest in the Containerfile and rebuild.

## Build

The examples assume the repository is checked out at `~/src/niwari`; substitute your checkout path if different.

```bash
cd ~/src/niwari
make build   # builds static bin/niwari, bin/niwac, and bin/unitgate
# The Makefile sets CGO_ENABLED=0. To build static binaries individually:
# CGO_ENABLED=0 go build -o bin/niwari ./cmd/niwari
# CGO_ENABLED=0 go build -o bin/niwac ./cmd/niwac
# CGO_ENABLED=0 go build -o bin/unitgate ./cmd/unitgate
```

The `build` command in a unitgate service manifest (`deploy/unitgate/services/niwari.toml.example`) runs directly on the host and bypasses the Makefile, so it does not inherit `CGO_ENABLED=0`. Use a static build there too, for example `["env", "CGO_ENABLED=0", "go", "build", "-o", "bin/niwari", "./cmd/niwari"]`. Static (`CGO_ENABLED=0`) binaries avoid the host C library dependency when services are built/rebuilt or run across environments.

`niwari serve` looks for `niwac` next to the `niwari` executable by default; set `NIWARI_NIWAC_BIN` to override the host path mounted into containers at `/usr/local/bin/niwac`.

If Go is not installed, install it with mise as follows:

```bash
mise use -g go@1.26.0
```

## First-time setup

The examples assume the repository is checked out at `~/src/niwari`, the gateway is published at `https://niwari.example.ts.net:8443`, and configuration lives under `~/.config/niwari/`. Adjust paths and hostnames to match your host.

For a new installation, follow this order:

1. Build the binaries (see [Build](#build)) and required service images ([dsh image](#dsh-image); optionally [Hermes Agent image](#hermes-agent-image))
2. Check the Tailscale URL, then write `~/.config/niwari/gateway.env` (mode 0600) with at least the values below. Keep credentials in that file and never in the repository; see [Secrets and state](#secrets-and-state)
3. Create the administrator and set the password through the one-time setup URL
4. Start the gateway and confirm it responds (for example `curl -fsS http://127.0.0.1:8080/healthz`)
5. Publish the gateway with Tailscale Serve and restrict access with Tailscale ACLs
6. For continuous operation, install the host systemd/Quadlet units in the documented order: Otari, Niwari, timers, and optionally unitgate (see [Host installation order](deploy/README.md#host-installation-order) and [Running continuously with systemd](#running-continuously-with-systemd)). Stop any foreground `niwari serve` before starting `niwari.service`
7. Sign in and create users (see [Creating users](#creating-users))

### 1. Check the Tailscale URL

```bash
tailscale status
```

The examples below use `https://niwari.example.ts.net:8443`.

### 2. Prepare configuration and secrets

Create the configuration directory and environment file readable only by your user:

```bash
umask 077
mkdir -p ~/.config/niwari
chmod 700 ~/.config/niwari
cat > ~/.config/niwari/gateway.env <<'EOF'
NIWARI_BASE_URL=https://niwari.example.ts.net:8443
NIWARI_COOKIE_SECURE=true
EOF
chmod 600 ~/.config/niwari/gateway.env
```

Add LLM/Otari and deploy settings to the same file later as needed. For the foreground commands below, load it into the shell first:

```bash
set -a
. ~/.config/niwari/gateway.env
set +a
```

### 3. Create the administrator

```bash
./bin/niwari bootstrap --username admin
```

Open the printed `/niwari/setup?token=...` URL in a browser and set the administrator password. The URL expires after 15 minutes and can be used only once.

### 4. Start the gateway

```bash
./bin/niwari serve
```

By default it listens on `127.0.0.1:8080`.

### 5. Publish with Tailscale Serve

```bash
tailscale serve --bg --https=8443 127.0.0.1:8080
```

Restrict which users/devices can access it with Tailscale ACLs.

## Secrets and state

Niwari keeps runtime configuration, secrets, and mutable state outside the repository. Back up what you need; never commit these files.

| Path | Mode | Contents / notes |
|---|---|---|
| `~/.config/niwari/gateway.env` | 0600 | Process environment for `niwari.service`: `NIWARI_BASE_URL`, LLM/Otari endpoints and credentials, `NIWARI_OTARI_MASTER_KEY`, `NIWARI_OTARI_SIGNIN_PASSWORD`, etc. `deploy/otari-model-sync.py` also reads this file |
| `~/.config/niwari/services.toml` | Recommended 0600 | Service definitions. Container `env` can contain secrets; keep proxy Basic-auth passwords in `gateway.env` and reference them with `password_env` instead of writing them here |
| `~/.config/niwari/niwac.toml` | 0644 | Secret-proxy route allow-list (TOML). Holds secret **names**, hosts, paths, methods and approval mode — never secret values — so it is safe to commit |
| `~/.local/share/niwari/master.key` | Auto-created 0600 | Random 32-byte AES key used to encrypt backend credentials, per-user LLM keys and registered secret values stored in `gateway.db` |
| `~/.local/share/niwari/gateway.db` | 0600 | SQLite database: users, sessions, roles, audit log, deploy requests, encrypted credentials, registered secrets and per-user LLM keys |
| `~/.local/share/niwari/niwac/` | Auto-created 0700 | Dedicated `niwac` proxy CA, per-user proxy token key, and pending/approved state (grants are in memory). `ca.pem` is 0644; `ca-key.pem` and `token.key` are 0600. Back up `ca-key.pem` if containers should keep trusting the same CA across host rebuilds |
| `~/.config/niwari/`, `~/.local/share/niwari/` | 0700 | Configuration and data directories; keep them readable only by the gateway's Unix user |

- `NIWARI_MASTER_KEY` can point to a different master-key path; the key is generated on first start if missing and must be exactly 32 bytes. Back up `master.key` together with `gateway.db`: without the key, encrypted entries in the database cannot be decrypted.
- The Otari master key (`NIWARI_OTARI_MASTER_KEY`) and operator sign-in password stay only in the gateway process environment (`gateway.env`), never in containers. Per-user LLM keys are encrypted with `master.key` and injected as `NIWARI_LLM_API_KEY` only into that user's containers.
- Backend secrets injected into containers (LLM API keys, per-instance Basic-auth passwords, and `secret_env` values) are replaced with `***` in proxied JSON responses up to 1 MiB. SSE, WebSocket, and larger bodies are not buffered, so do not design services that echo secrets over those channels (see [Service definition file](#service-definition-file)).
- If the optional `unitgate` integration is used, its caller tokens and its `master.key`/`secrets.dat` live under `~/.config/unitgate/` and `~/.local/share/unitgate/` (0600/0700). The Niwari caller deliberately has no secret-store capabilities; see [`deploy/unitgate/README.md`](deploy/unitgate/README.md).
- Do not place secrets in `NIWARI_SHARED_DIR`; it is mounted read-only into every user's containers.
- If you keep setup outputs (such as admin/operator notes) on disk, store them at mode 0600 outside the repository. Rotate credentials by updating `gateway.env`, restarting the service, and, for LLM keys, recreating affected containers as needed.

## Secret-injecting proxy (`niwac`) and initial environment

Niwari runs a host-side HTTPS-inspecting proxy, `niwac`, that adds registered secrets to allow-listed requests from containers. It is **not** a general egress proxy: only requests matching a configured route are forwarded, and everything else is denied.

### Route configuration (`niwac.toml`)

`~/.config/niwari/niwac.toml` (override with `NIWARI_NIWAC_CONFIG`) describes secret names and routes, never secret values, so it is safe to commit:

```toml
approval_timeout = "60s"   # how long a request waits for a human decision
approval_window  = "15m"   # how long a "once" approval remains valid

[[secrets]]
name = "api_token"
kind = "bearer"            # only "bearer" is currently supported

[[routes]]
name = "example-api"
secret = "api_token"
host = "api.example.test"  # host[:port]; port omitted matches any port
paths = ["/v1/*"]          # "*" wildcard; absolute path per pattern (leading "/" is added if omitted)
methods = ["GET", "POST"]
inject = { header = "Authorization", format = "Bearer {secret}" }  # text/template; legacy {secret} still works
approval = "none"          # "none", "once", or "always"
audit = true               # accepted for clarity; auditing is mandatory
```

- A missing config file is valid and denies all requests.
- Unknown TOML fields, unknown secrets, invalid hosts/paths/methods and `audit = false` are rejected at startup.
- `inject.format` is a `text/template` evaluated with only `.Secret` as data and only two custom helpers: `basic USERNAME SECRET` (`base64(username:secret)`) and `b64 VALUE` (Base64). Legacy `{secret}` is converted to `{{ .Secret }}`. For GitHub git smart-HTTP, use one PAT secret with `format = 'Basic {{ basic "x-access-token" .Secret }}'`. Parse errors, unknown functions, formats without `.Secret`, and raw or rendered CR/LF/NUL are rejected; runtime evaluation failures return `403` and are audited without values.
- Path patterns use the absolute request path; a pattern without a leading `/` is normalized by adding one. Path matching rejects dot segments and backslashes before matching, so `/v1/../other` cannot slip past a `/v1/*` allow-list.
- Only HTTPS `CONNECT` tunnels are proxied. Plain HTTP requests (except the reserved control API) and unmatched hosts, paths or methods receive `403`.
- Each allowed host gets a short-lived leaf certificate signed by `niwac`'s dedicated CA in the state directory, and the upstream connection is verified against the system root store.

### Registering and managing secrets

- Users with `secret.read` open **`/niwari/home/secrets`** to see their own secret names, kind, status, registration time, and whether each entry was registered by the user or an administrator. Values are never shown or downloadable.
- Users with `secret.update` can register or overwrite a secret and disable/enable it; `secret.delete` can delete it. The default `member` role has no `secret.*` permission, so grant these explicitly (the built-in admin role has them via `*`).
- An administrator with `secret.admin` can register, disable/enable, or delete a secret for another user from `/niwari/admin/users/<id>`. The target user sees the "registered by administrator" provenance and can disable or delete the entry themselves.
- Values are encrypted at rest with AES-256-GCM using `master.key`; after registration nobody — not the owner, not an administrator — can read the value back. Overwriting replaces the ciphertext (and re-enables the entry). Registration, overwrite, enable/disable, deletion and approval decisions are audited with actor, target, secret name and time, never the value.
- `secret.update` lets the owner decide pending approvals for their own secret on `/niwari/home/secrets`; that page only lists/decides the caller's own pending requests. `secret.admin` can view and decide all pending approvals on `/niwari/admin/approvals` (and still cannot decide another user's approval through the home route). `secret.read` alone is metadata-only.

### Approvals

| `approval` | Behavior |
|---|---|
| `none` | The injected request is forwarded without prompting |
| `once` | The first request waits for an approval in `/niwari/home/secrets` (owner) or `/niwari/admin/approvals` (`secret.admin`); after approval that user+route combination is allowed without prompting for `approval_window` |
| `always` | Every request waits for its own decision |

A pending request is held up to `approval_timeout`, then returns `504`. Rejection returns `403`. Overwriting, disabling or deleting the secret invalidates existing grants and pending requests reload the current secret after the decision, so a stale value is never injected. The proxy is default-deny and audits every proxied request (`secret_request`) and denial (`secret_proxy_denied`) with user, secret name, host, method, path and upstream status; secret values and injected headers are never recorded.

### Container environment and the `niwac` CLI

Containers receive:

- `https_proxy` and `HTTPS_PROXY` pointing at the per-user proxy URL (token embedded)
- `GIT_SSL_CAINFO`, `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS` and `NIWAC_CA_FILE` pointing at `/etc/niwac-ca.pem`
- `no_proxy` / `NO_PROXY` for loopback addresses so local services are not sent to the proxy

`bin/niwac` is mounted read-only at `/usr/local/bin/niwac`. Inside a container:

```bash
niwac status   # proxy reachability, CA fingerprint match, visible routes and env keys
niwac env      # shell export lines for the proxy/CA and the user's initial variables
eval "$(niwac env)"
```

Both commands read the control API on the reserved `niwac.internal` host through the authenticated proxy. They show route names, hosts, secret names, paths, methods, approval mode, CA status and environment keys; they never read or print secret values. `niwac status` exits non-zero when the proxy is unreachable or the CA is missing, corrupt or does not match the proxy's CA.

`NIWARI_LLM_NETWORK` (for example `niwari-llm` to reach Otari at `http://otari:8000/api/v1`) can be enabled together with `niwac`. The per-instance bridge network stays first in the container's Podman `--network` list, so `host.containers.internal` continues to reach the host proxy, while only `https_proxy`/`HTTPS_PROXY` point at `niwac`; plain HTTP LLM traffic goes directly over the shared network and is not sent to the proxy.

### Initial environment variables

**`/niwari/home/env`** manages non-secret variables injected into every container of the logged-in user (for example `GIT_AUTHOR_NAME` and `GIT_AUTHOR_EMAIL`). Values are visible and editable; they are stored unencrypted, so do not put secrets here. Keys must match `[A-Za-z_][A-Za-z0-9_]*` (max 128 characters) and values must be a single line of at most 4096 characters. Gateway-owned names (`PATH`, `HOME`, `https_proxy`, `HTTPS_PROXY`, `GIT_SSL_CAINFO`, `SSL_CERT_FILE`, `NIWAC_CA_FILE`, `NIWARI_LLM_API_KEY`, `OPENCODE_*`, etc.) are reserved and rejected.

Changes apply when a container is next created or started. A running container keeps its old environment: stop the instance and start it again (the gateway recreates it with the new values while keeping its volume). Administrators with `user.manage` can view and delete another user's initial variables on that account's detail page; only the user edits their own list. `user_env_update` / `user_env_delete` audit entries record the key and target, not the value.

See [`docs/niwac-secret-proxy.md`](docs/niwac-secret-proxy.md) for design decisions, RBAC trade-offs and security assumptions.

## Creating users

1. Open `/niwari/admin` as an administrator
2. Create a user with a username and permissions
3. Hand the displayed one-time setup URL to the user
4. The user sets their own password
5. After logging in, open OpenCode or dsh from `/niwari/home`

There is no email delivery. The administrator hands over the setup URL directly.

## Roles and permissions

Authorization is decided solely by server-side **permissions**. The UI only hides operations you cannot perform; the same check runs at every entry point: API, proxy, and screens. The default is deny, and only explicitly permitted operations pass.

### Resolution order

1. **Roles** — Combine the permissions of the user's default role (`users.role`, `admin` / `member`) and any assigned additional roles (multiple allowed)
2. **Per-user allow** — `allow` adds one permission
3. **Per-user deny** — `deny` removes a permission and takes precedence over roles and allows

Deny always wins. Unknown values outside the catalog are ignored, so stale rows can never widen access.

### Permission list

| Permission | Operation |
|---|---|
| `deploy.request` | Submit deployment requests |
| `deploy.approve` | Approve/reject deployments |
| `deploy.execute` | Direct deployment |
| `deploy.rollback` | Rollback |
| `logs.view` | View audit logs, deploy jobs, and logs |
| `transfer.list` | List transfer files and open the transfer screen |
| `transfer.upload` | Upload transfer files |
| `transfer.download` | Download transfer files |
| `transfer.delete` | Delete transfer files |
| `shell.exec` | Shell execution API |
| `instance.start` | Start instances |
| `instance.stop` | Stop instances |
| `instance.delete` | Delete instances |
| `instance.access` | View another user's container on their behalf (view-as) |
| `user.read` | View the user list and details |
| `user.manage` | Create users, issue setup URLs, enable/disable/delete users |
| `role.manage` | Manage roles, assign roles to users, and set per-user overrides |
| `secret.read` | View registered secret names, metadata and provenance (never values) |
| `secret.update` | Register/overwrite, disable/enable, and approve uses of your own registered secrets; with per-user grants, self-service |
| `secret.delete` | Delete your own registered secrets |
| `secret.admin` | Administrator capability: register, disable/enable and delete secrets for another user, and view/decide all pending proxy approvals. Never reveals values |
| `service.open` | Use home service cards and the proxy |

`deploy.*` is used by the deployment integration. `secret.read` / `secret.update` / `secret.delete` control a user's **own** secrets in the `/niwari/home/secrets` screen; `secret.admin` lets an administrator manage secrets on another account's detail page, see all pending approvals at `/niwari/admin/approvals`, and decide them there. The default `member` role does not include any `secret.*` permission (keeping existing role semantics), so an administrator must grant them explicitly before a member can self-register secrets. The initial environment-variable screen `/niwari/home/env` is self-service for every authenticated user and needs no `secret.*` grant. The `unitgate` secret store remains separate and is not exposed to the Niwari adapter.

### Built-in roles (migration)

Two built-in roles are created at startup. Existing users' `users.role` values are not changed and are resolved as their default role, so **existing users' permissions neither widen nor narrow**. `user_roles` is not backfilled.

| Role | Contents | Editing |
|---|---|---|
| `admin` | All permissions (wildcard `*`) | Cannot be changed or deleted. Automatically includes permissions added in the future |
| `member` | `deploy.request`, `transfer.*`, `shell.exec`, `service.open` | Only permissions are editable. Cannot be deleted |

`member`'s initial permissions are exactly what members could do before roles existed (transfer, shell, service use), plus deployment requests, which the deployment integration previously allowed for every user. It does not include administrative operations.

### Admin pages

- `/niwari/admin` — Summary rows for users (`user.read` / `user.manage` / `role.manage`) and the audit log (`logs.view`). Each section is shown according to permissions
- `/niwari/admin/approvals` — All pending secret-proxy approvals with approve/reject controls (`secret.admin`). The home screen `/niwari/home/secrets` shows only the caller's own pending approvals and decisions, even for `secret.admin`
- `/niwari/admin/roles` — Role list summary rows. Create at `/niwari/admin/roles/new`, edit name, description, and permissions (searchable collapsible groups) at `/niwari/admin/roles/<id>`, and delete custom roles
- `/niwari/admin/users/<id>` — In the "Permissions" section, set the default role and additional roles (multiple); per-user overrides show only explicit exceptions (allow / deny). Add via the picker; returning to `Inherited` removes the override. Effective permissions can be reviewed in a collapsed view
- `/niwari/admin/deploy` — Global deployment controls (start/rollback) and every requester's requests and jobs. `/niwari/home/deploy` only offers the caller's own request form, requests, and owned job details

The built-in `admin` is read-only, and `member` allows editing permissions only. Custom roles are managed by users with `role.manage`.

### Protecting administrative permissions

- Changes that remove the last `role.manage` holder (default role change, role deletion, user disable/delete) are rejected
- Changes that remove your own `role.manage` are rejected even if another administrator exists
- Instance operations such as `instance.start` are limited to your own instances unless you have `user.read`

### Audit log

Permission changes are recorded as `role_create` / `role_update` / `role_delete` / `user_permissions_update`. `user_permissions_update` records the actor, target user, resulting roles, added/removed permissions, and allow/deny contents in `detail`. Role edits record added/removed permissions in `detail`.

### Mapping to the deployment integration

The deployment screen also authorizes through this mechanism.

| Entry point | Permission |
|---|---|
| `GET /niwari/home/deploy` | `deploy.request` (own requests/jobs only) |
| `POST /niwari/home/deploy/requests` | `deploy.request` |
| `GET /niwari/home/deploy/jobs/{id}` | `deploy.request` and the job must belong to the caller's own request |
| `GET /niwari/admin/deploy` and `GET /niwari/admin/deploy/jobs/{id}` | `logs.view` / `deploy.approve` / `deploy.execute` / `deploy.rollback` (global view) |
| Approve / reject on `/niwari/admin/deploy/requests/{id}/approve` or `/reject` | `deploy.approve` |
| Direct deployment `POST /niwari/admin/deploy` | `deploy.execute` |
| Rollback `POST /niwari/admin/deploy/rollback` | `deploy.rollback` |
| `GET /niwari/deploy/api/requests`, `/niwari/deploy/api/requests/{id}`, `/niwari/deploy/api/jobs/{id}`, `/logs` | Existing API permissions (unchanged paths) |


## Passkey (WebAuthn) login

Password login remains available; passkeys can be used as an additional login method. Logged-in users manage only their own passkeys from `/niwari/home` (administrator management of other users' passkeys is out of scope).

```dotenv
NIWARI_WEBAUTHN_RPID=niwari.example.ts.net
# Defaults to "https://" + RPID. Multiple origins are comma-separated.
# You must set this explicitly when publishing on a port other than 443.
NIWARI_WEBAUTHN_ORIGINS=https://niwari.example.ts.net:8443
```

- If `NIWARI_WEBAUTHN_RPID` is unset, passkeys are completely disabled. `/niwari/passkey/*` returns 404, and no UI appears on the login or home screens
- If `NIWARI_WEBAUTHN_ORIGINS` is unset, `https://` + RPID is the only allowed origin. **When deploying on a port other than 443, the browser sends an origin containing the port, so you must set that origin explicitly in `NIWARI_WEBAUTHN_ORIGINS`**
- Registration and deletion require re-entering the current password. Login uses discoverable credentials without entering a username, and UserVerification is required
- Successful passkey login goes through the same session issuance path as password login and issues the `niwari_session` cookie
- Audit log records `passkey_registered` / `passkey_deleted` / `passkey_login`

## Viewing another user's container (admin)

In the admin screen, open "Details" for a user row and press "Open" on an instance to open that user's container in a new tab with the administrator session intact.

- Authorization, CSRF, and auditing stay with the administrator (the actor); only the proxy target becomes the target user's container
- While viewing, the top of the Niwari screen shows `Viewing <user>'s container as administrator`; "Exit" returns to your own view
- Disabled target users cannot be opened. A stopped container starts when opened
- Start and exit are recorded in the audit log as `admin_instance_access` / `admin_instance_access_end`
- View-as is per session. Other tabs in the same browser also view the target user's container, so exit before returning to your own work

## Control panel (injected into proxied HTML)

A garden-motif icon button is injected at the top center of OpenCode and dsh screens (HTML navigations). Pressing it opens a menu with "Service selection", "Admin" (administrators only), and "Logout" for all users, plus "Exit `<user>`" while in view-as. The icon can be dragged, and its position is stored in `localStorage` (shared across services because the origin is the same).

- Only `200` responses with `Content-Type: text/html` navigations are targeted. API/JSON/SSE/WebSocket traffic passes through untouched
- HTML over 4MiB and compressed responses are passed through without injection
- Because the panel contains the session's CSRF token, injected pages get `Cache-Control: no-store`
- Disable with `NIWARI_CONTROL_PANEL=false`
- If a service's CSP forbids inline styles, the panel appears unstyled (links and buttons still work)

## Transfer file API (/niwari/transfer)

A dedicated transfer API for passing files between an external agent such as Muse and an instance. Only the `/data/transfer/` directory inside your own instance is exposed (created on upload if missing); the whole workspace is not visible through the API. It is intended to replace pasting base64 into prompts.

| Endpoint | Method | CSRF | Behavior |
|---|---|---|---|
| `/niwari/transfer/<name>` | PUT | Required | Writes the raw request body directly to the file. Overwrites an existing file of the same name |
| `/niwari/transfer/<name>` | GET | Not required | Download as raw binary (`application/octet-stream`, with Content-Length) |
| `/niwari/transfer` | GET | Not required | List (JSON) |
| `/niwari/transfer/<name>` | DELETE | Required | Delete. Returns 404 if missing |

- **Authentication**: Same scheme as the shell API (`POST /niwari/shell/exec`). In addition to `niwari_session` cookie session authentication, state-changing PUT/DELETE requests pass the CSRF token in the `X-CSRF-Token` header. Get the token from the `csrf-token` meta tag in the HTML of `/niwari/home`. Unauthenticated requests (like the shell API) get a 303 redirect to the login screen
- **Instance resolution**: Same rules as the shell API. Only when you have multiple instances and none corresponds to your default root do you specify one with the `?instance_id=` query parameter (another user's instance ID is 404)
- **Size limit**: 100MB per file. Both the Content-Length pre-check and the streaming check return 413. An upload over the limit never corrupts an existing file (it writes to a temporary file and atomically replaces it afterward)
- **File name rules**: A single path segment only. Empty names, `.`, `..`, slashes (URL-encoded `%2F` is rejected after decoding too), backslashes, control characters, invalid UTF-8, and names over 255 bytes are rejected with 400
- **List format**: `{"instance_id":"ins_...","files":[{"name":"report.pdf","size":1234,"modified_at":1734048000}, ...]}` (sorted by name)
- **Browser UI**: Open `/niwari/home/files` from "File transfer" on `/niwari/home` after login to list, upload (select or drag and drop), download, and delete (with confirmation) using the same API
- **Audit log**: Records `transfer_upload` / `transfer_download` / `transfer_list` / `transfer_delete`. `detail` contains only the file name and size; **file contents are never recorded**
- Old files are not deleted automatically. Clean up the transfer directory yourself
- Names starting with a dot (such as `.hidden`) can be uploaded and downloaded but do not appear in the list

```bash
BASE=https://niwari.example.ts.net:8443

# 1. Log in, save the cookie, and extract the CSRF token
curl -fsS -c jar -d 'username=muse&password=…' "$BASE/niwari/login" -o /dev/null
CSRF=$(curl -fsS -b jar "$BASE/niwari/home" | sed -n 's/.*name="csrf-token" content="\([^"]*\)".*/\1/p')

# 2. Upload (raw binary)
curl -fsS -b jar -H "X-CSRF-Token: $CSRF" -T report.pdf "$BASE/niwari/transfer/report.pdf"

# 3. Download
curl -fsS -b jar -o report.pdf "$BASE/niwari/transfer/report.pdf"

# 4. List
curl -fsS -b jar "$BASE/niwari/transfer"

# 5. Delete
curl -fsS -b jar -X DELETE -H "X-CSRF-Token: $CSRF" "$BASE/niwari/transfer/report.pdf"
```

## Start and stop on demand

- Accessing a service starts its container using the existing volume
- Containers stop after 2 hours without access
- Sessions, settings, and workspaces are saved in the volume
- You can also start, stop, and delete from the admin screen
- Deleting an instance also deletes its volume
- Containers left stopped longer than `NIWARI_STOPPED_RETENTION` are deleted automatically, including their volume (see below)
- When settings such as images, models, or the shared directory change, the container is recreated while keeping the volume

OpenCode's SSE `/api/event` is excluded from idle detection. Normal HTTP requests and active WebSocket connections delay stopping.

### Stopped container retention

Niwari records when an instance enters the `stopped` state (idle timeout, manual/admin stop, or forced stop such as disabling a user) and checks stopped instances every minute. Once an instance has been stopped for longer than `NIWARI_STOPPED_RETENTION` (default `168h` = 7 days; `0` disables automatic deletion), it deletes the container and its instance resources. Running containers and instances with active connections are never deleted.

**What is deleted:** the container, its Podman network, its Podman data volume (`niwari-<service>-<id>-data`, mounted at `/data`), and the instance row. All data on `/data` is permanently lost: workspaces, `/data/transfer` files, settings, sessions, home/config/state directories, and toolchains installed in the volume. The next access creates a new instance with a fresh volume and a new backend password.

**What is not deleted:** host directories mounted with writable `[[service.mount]]`, the read-only `NIWARI_SHARED_DIR`, the gateway database and audit log, and the user account or LLM gateway credential. For token services, the gateway-side rendered config directory under the data directory is removed too; for basic services, the gateway-side rendered config files are left behind (they contain no user workspace data).

If deletion fails, Niwari logs a warning and retries on the next minute's check; the instance row stays until runtime deletion succeeds so the remaining container, network, or volume is not leaked. Each successful automatic deletion writes an `instance_retention_delete` audit entry with the stop time, retention period, container name, and volume name.

## Read-only sharing for all users

When `NIWARI_SHARED_DIR` is set, the same directory is mounted read-only at `/mnt/shared:ro` in every user's every service container.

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

## Environment variables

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
| `NIWARI_DSH_IMAGE` | `localhost/dsh-web:local` | DeepSeek Harness image (as above) |
| `NIWARI_SHARED_DIR` | Unset | Source of the `/mnt/shared:ro` mount |
| `NIWARI_LLM_BASE_URL` | Unset | OpenAI-compatible base URL of the LLM gateway as seen from service containers |
| `NIWARI_LLM_NETWORK` | Unset | Existing shared Podman network attached to service containers so they can reach the LLM gateway by container DNS name |
| `NIWARI_LLM_API_KEY` | Unset | Shared-mode/fallback LLM gateway API key |
| `NIWARI_LLM_BACKEND` | Resolved from key mode (`per-user` → `otari`, otherwise `shared`) | LLM backend: `otari`, `shared`, or `opencode-go` |
| `NIWARI_LLM_KEY_MODE` | `auto` | `auto` (per-user when a master key is set), `per-user`, or `shared` |
| `NIWARI_LLM_KEY_FALLBACK` | `fail` | Behavior when per-user key issuance fails: `fail` (startup fails) or `shared` (fall back to the shared key) |
| `NIWARI_LLM_USER_BUDGET_USD` | `5` | Budget cap per user (USD) for each reset period. `0` disables the cap |
| `NIWARI_LLM_USER_BUDGET_RESET` | `calendar_month` | Budget reset boundary (`calendar_day` / `calendar_week` / `calendar_month`) |
| `NIWARI_OTARI_ADMIN_URL` | `NIWARI_LLM_BASE_URL` | Base URL of the Otari management API (gateway only; the dashboard upstream is also derived from it) |
| `NIWARI_OTARI_MASTER_KEY` | Unset | Master key for the Otari management API (never passed to containers) |
| `NIWARI_OTARI_TENANT` | `niwari` | Prefix for Otari user/budget IDs |
| `NIWARI_OTARI_SIGNIN_EMAIL` | Unset | Operator email for dashboard auto-login (set together with `_PASSWORD`) |
| `NIWARI_OTARI_SIGNIN_PASSWORD` | Unset | Operator password for dashboard auto-login |
| `NIWARI_OTARI_ALLOWED_MODELS` | Unset | Model allow-list pushed to issued keys (`instance:model` selectors passed to Otari verbatim; not applied when unset) |
| `NIWARI_LLM_MODEL` | `deepseek-v4.1-flash` | Default model ID |
| `NIWARI_LLM_MODELS` | `deepseek-v4.1-flash,glm-5.3-flash,glm-5.3` | Model IDs selectable in the UI |
| `NIWARI_IDLE_TIMEOUT` | `2h` | Time before automatic stop |
| `NIWARI_STOPPED_RETENTION` | `168h` (7 days) | Time a stopped container and its `/data` volume are kept before automatic deletion; `0` disables deletion |
| `NIWARI_SHELL_TIMEOUT` | `60s` | Per-command timeout for the shell execution API |
| `NIWARI_SESSION_TTL` | `168h` | Login session lifetime |
| `NIWARI_SETUP_TTL` | `15m` | Setup URL lifetime |
| `NIWARI_MEMORY` | `4g` | Memory limit per container |
| `NIWARI_CPUS` | `2` | CPU limit per container |
| `NIWARI_PIDS` | `512` | PID limit per container |
| `NIWARI_SERVICES_FILE` | `~/.config/niwari/services.toml` | Service definition file (TOML; built-in defaults when omitted) |
| `NIWARI_NIWAC_CONFIG` | `~/.config/niwari/niwac.toml` | `niwac` route configuration file (TOML). Missing file = deny all routes |
| `NIWARI_NIWAC_LISTEN` | `0.0.0.0:38127` | `niwac` secret-proxy listen address (containers reach the host through `host.containers.internal`) |
| `NIWARI_NIWAC_ADVERTISE_HOST` | `host.containers.internal` | Host name embedded in per-user `https_proxy` URLs handed to containers |
| `NIWARI_NIWAC_STATE_DIR` | `~/.local/share/niwari/niwac` | State directory for the dedicated CA and proxy token key (0700) |
| `NIWARI_NIWAC_BIN` | Sibling `niwac` next to the `niwari` executable | Host path of the `niwac` CLI mounted read-only at `/usr/local/bin/niwac` in every container |
| `NIWARI_DEPLOY_SOCKET` | Unset | Unix socket of the host-side `unitgate` (generic core in the same repository). Deployment integration is completely disabled when unset |
| `NIWARI_DEPLOY_TOKEN_FILE` | Unset | Token file for `unitgate`'s `niwari` caller (0600). Required when the socket is set |
| `NIWARI_DEPLOY_CALLER` | `niwari` | Caller name presented to `unitgate` |
| `NIWARI_DEPLOY_TIMEOUT` | `15s` | Timeout for `unitgate` API calls |

`NIWARI_PORT`, `NIWARI_PUBLIC_URL`, and `NIWARI_TRUSTED_HOST` are injected into token-auth service containers and are not gateway settings. The optional `deploy/otari-model-sync.py` script also reads `NIWARI_MODEL_SYNC_EXCLUDE` and `NIWARI_MODEL_SYNC_PROVIDER` from its environment or `gateway.env`.

## OpenTelemetry

Only when `OTEL_EXPORTER_OTLP_ENDPOINT` is set does Niwari send traces and metrics over OTLP/HTTP. The service name is `OTEL_SERVICE_NAME` (default `niwari`). When unset, instrumentation is not enabled at all (no-op), so behavior is unchanged. Logs are not sent over OTLP; slog continues writing to stderr as before. If initialization fails, a warning is logged and startup continues without instrumentation.

```sh
OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318 \
OTEL_SERVICE_NAME=niwari \
niwari serve
```

## Service definition file

You can define each service's container and URL in `~/.config/niwari/services.toml`. If the file does not exist, built-in defaults are used (OpenCode at `/`, dsh at `/dsh/`, and `/opencode` as an alias for `/`). Add Hermes Agent to this file as in the `hermes` block of [`deploy/services.example.toml`](deploy/services.example.toml). See that file for the format.

- `kind`: Service type. Defaults to `container` (starts a Podman container per user). `proxy` has no container and forwards directly to `upstream` (absolute http(s) URL, optional base path). Use it to put something already running elsewhere, such as a shared Hermes or an internal dashboard, behind Niwari's authentication and role control
  - For proxy services, container-only fields such as `image`/`port`/`command`/`env`/`health`/`idle_timeout`/`mount` are configuration errors (nothing is started)
  - `path = "/"` (root service) is for absolute-path SPAs (Hermes, Otari dashboard, etc.). It becomes the default root of the user who opens the alias (e.g. `/hermes-shared`) and is placed at the origin root so it does not break. `root_default = true` is not allowed
  - `path = "/prefix/"` is for subpath-safe upstreams. The mount prefix is stripped before forwarding
  - `auth = "basic"` (optional) injects fixed credentials. The username is `username` (defaults to the service name), and the password is read from the **gateway startup environment variable** named by `password_env` (do not write secrets into services.toml). If you run a shared instance from Niwari's Hermes image, the entrypoint creates htpasswd from `OPENCODE_PASSWORD`, so injecting the same value works directly
  - `upstream` is used only from the gateway process. It may be `127.0.0.1` (unrelated to `NIWARI_LLM_BASE_URL`, which is injected into containers)
- `roles`: Roles allowed to open the service. A subset of `["admin"]`, `["member"]`, `["member","admin"]`; all users when omitted. **Works for container services too**. Users outside the target roles see no home card, and every entry point — alias, path, and `X-Niwari-Service` — returns 403
- `path`: Mount point of the service. `"/"` (root service) or `"/prefix/"`. Multiple root services are allowed (exactly one sets `root_default = true`; each user chooses their default root via aliases)
- `aliases`: Aliases. For root services, the switching entry point that sets the service as your default and opens `/` (e.g. `/opencode`); for path services, a redirect to the mount
- `auth`: `basic` (gateway injects Basic auth with a per-instance password) or `token` (launch-token exchange; contract below)
- `health`: Startup readiness check. For basic, the default is `GET /api/info` (authenticated); for token, it is required
- `enabled`: Set to `false` to hide from `/niwari/home` and prevent starting
- `idle_timeout`: Per-service automatic stop time (defaults to `NIWARI_IDLE_TIMEOUT`)
- `command` / `env` / `workdir`: Container launch recipe. If unspecified, `serve --hostname 0.0.0.0 --port <port>`. Token services receive `NIWARI_PORT`, `NIWARI_PUBLIC_URL` (= BaseURL + path), and `NIWARI_TRUSTED_HOST`
- `config_file`: A file rendered with Go text/template and mounted read-only into the container (`target` = container path, `content` = inline, or `template` = host file). Template variables: `.InstanceID`, `.LLMBaseURL`, `.LLMAPIKey`, `.LLMModel`, `.LLMModels`
- `secret_env`: Names of `env` variables that must not leak into responses. Their values are replaced with `***` inside proxied JSON bodies (protects against a backend echoing its config). The per-instance Basic auth password and LLM API key injected by the gateway are always redacted without declaration
- `mount`: Mount a host directory into the container **writable** (`[[service.mount]]`, `host` = absolute host path that must exist, `target` = absolute container path). Services with mounts run in a keep-id user namespace, and **edits made inside the IDE appear on the host as files owned by the gateway's Unix user** (good for sharing a git working tree)
- `tmp_exec`: When `true`, mounts the container's `/tmp` executable (default is `noexec`). Go and similar tools write and execute test binaries in `/tmp`, so this is required for development services that build and test inside the container. Leave `noexec` for normal services

**Secret redaction**: The gateway automatically replaces secrets it passed to a container (LLM API keys, per-instance Basic auth passwords, `secret_env` values) with `***` in proxied JSON responses. OpenCode v2.4.x's `/api/config` returns resolved plaintext keys for `{env:...}` references (verified on v2.4.2/v2.4.3), so the gateway guards against it. SSE, WebSocket, and bodies larger than 1MiB are not buffered and are out of scope (do not design services that echo secrets over those channels, even with `secret_env`).

**Token contract** (dsh is the reference implementation): The container prints a line containing a launch token in its startup logs (capture group 1 of `token_pattern` is the token), exchanges `{path}?token=` for its own cookie (`<auth_cookie_prefix>*`), and returns 401 when expired (the gateway re-fetches and redirects). It also works for token services that do not need LLM configuration. Since `env` can contain secrets, services.toml is recommended to be mode 0600.

OpenCode's Web UI serves both assets and APIs from root-absolute paths (`/_assets/*`, `/api/*`), so a true subpath deployment such as `path = "/opencode/"` is not possible. Place it at the root and use `aliases = ["/opencode"]` as the entry point. Hermes Agent uses a root service plus a `/hermes` alias for the same reason. dsh can run under a subpath because Niwari passes `--public-url` / `--trusted-host`. Apply configuration changes with `systemctl --user restart niwari` (existing containers get a different spec hash and are recreated on next access).

## Developing niwari through niwari (self-hosting)

Mounting the same host directory (for example `~/src`) into the workspaces of OpenCode, dsh, and Hermes Agent lets every service edit the same checkout. All users who have an instance of the same service — such as the administrator and muse — share **the same working tree**.

```bash
# 1. Image with development tools (mise, git, C compiler; Go etc. installed per repository)
podman build -f deploy/opencode-dev.Containerfile -t localhost/opencode-dev:local .
```

```toml
# 2. Replace the image in the opencode service in services.toml and declare the mount
[[service]]
name  = "opencode"
image = "localhost/opencode-dev:local"
# Make /tmp executable. Without this, go cannot run test binaries
tmp_exec = true
idle_timeout = "2h"
# ... (defaults: path = "/" / aliases = ["/opencode"] / root_default = true)

[[service.mount]]
host   = "/home/<user>/src"
target = "/data/workspace/src"
```

Add the same `[[service.mount]]` for dsh or Hermes Agent, and `/data/workspace/src` has the same contents (keep existing settings such as `auth = "token"` for dsh).

```toml
[[service]]
name = "dsh"
# ... (existing path / auth / command / config_file, etc.)

[[service.mount]]
host   = "/home/<user>/src"
target = "/data/workspace/src"
```

3. `systemctl --user restart niwari`. Existing instances are recreated on next access (volumes are kept; with keep-id, file ownership inside the volume aligns with the gateway's Unix user).

Neither opencode-dev nor dsh bakes language toolchains into the image; both include only mise. Install toolchains inside the IDE according to the repository's `.mise.toml` the first time. Installs go into the `/data` instance volume, so they survive container recreation.

```bash
cd /data/workspace/src/niwari
mise install
go version   # the Go version from .mise.toml (e.g. 1.26)
```

`.mise.toml` files under `/data/workspace` are trusted, so `mise trust` is not needed. In directories without `.mise.toml`, it falls back to existing tools on `PATH`.

Inside the IDE, `cd /data/workspace/src/niwari` and run `go build ./...`, `go test ./...`, `go test -race ./...`, and `git` directly; edits and commits go **straight into the host working tree**. Specify the git identity with `git -c user.name=muse -c user.email=muse@example commit` and similar (the image defaults to `niwari-dev`). For `-race`, the image includes gcc and musl-dev and sets `CGO_ENABLED=1`.

- The host terminal and the IDE touch **the same checkout**. Be careful with concurrent edits
- The location for OpenCode worktree sessions (sessions started in a new worktree) is controlled by `NIWARI_OPENCODE_WORKTREE_DIR` (e.g. `/data/worktrees`). When unset, it uses OpenCode's default relative to the project's primary checkout
- There is no podman inside the container, so run Podman integration tests on the host (`NIWARI_*_INTEGRATION=1`)
- The mount target (`target`) can be any absolute path that does not collide with `/data` (the instance volume) or `/mnt/shared`

## Connecting to an LLM gateway such as Otari

The Podman Quadlet definition for Otari itself is in [`deploy/otari.container`](deploy/otari.container). Provider information and API keys managed in the dashboard are stored in SQLite inside the persistent `otari` volume.

Both OpenCode and dsh can use models through the LLM gateway. Attach service containers to the shared Podman network from [`deploy/niwari-llm.network`](deploy/niwari-llm.network) (`NIWARI_LLM_NETWORK=niwari-llm`); containers then reach Otari by its container DNS name, `otari`, instead of a host IP address. Host-side processes (the gateway's management API, the model sync script, and the dashboard proxy) reach Otari over loopback via `NIWARI_OTARI_ADMIN_URL`.

```bash
export NIWARI_LLM_BASE_URL="http://otari:8000/api/v1"
export NIWARI_LLM_NETWORK="niwari-llm"
export NIWARI_OTARI_ADMIN_URL="http://127.0.0.1:8000/api/v1"
export NIWARI_LLM_API_KEY="tk-..."
export NIWARI_LLM_MODEL="deepseek-v4.1-flash"
export NIWARI_LLM_MODELS="deepseek-v4.1-flash,glm-5.3-flash,glm-5.3,iceman-contributor-free,muse-spark-1.3-contributor"
```

Niwari generates an OpenAI provider configuration for OpenCode and a dedicated patch for dsh. API keys are passed only as environment variables and are not written to config files.

### Per-user API keys

When `NIWARI_OTARI_MASTER_KEY` is set (the default with `NIWARI_LLM_KEY_MODE=auto`), Niwari automatically issues a dedicated Otari API key for each Niwari user on first access.

- Creates Otari user `niwari-<userID>`, budget `niwari-<userID>-budget`, and key `niwari/<username>`
- The default budget is `$5` / `calendar_month`. Change it with `NIWARI_LLM_USER_BUDGET_USD` and `NIWARI_LLM_USER_BUDGET_RESET`
- Key scopes are only `inference:run` and `usage:read` (the latter lets the user read their own remaining budget)
- Only when `NIWARI_OTARI_ALLOWED_MODELS` is set does Niwari apply its entries verbatim to the remote user's and key's `allowed_models`, letting Otari reject requests. When the setting changes, it is synced on next access without rotating the key
- Issued keys are encrypted with `master.key` and stored in `gateway.db`, then injected as `NIWARI_LLM_API_KEY` only into that user's containers
- Disabling a user also disables the Otari key; enabling resumes it
- Changing the configured budget syncs the Otari-side budget on next access (without rotating the key)
- Administrators (`user.manage`) can override the budget per user on the admin user detail page. Leave the field blank to inherit the configured default, or enter `0` for no cap; the change is pushed to Otari immediately without rotating the key

Place the master key only in the Niwari process environment, never in containers. If issuance fails, **startup fails** (it does not silently fall back to the shared key). Set `NIWARI_LLM_KEY_FALLBACK=shared` only when you prioritize availability.

`NIWARI_LLM_API_KEY` is used only in `shared` mode and for fallback. It may be empty in `per-user` mode.

```dotenv
NIWARI_LLM_BASE_URL=http://otari:8000/api/v1
NIWARI_LLM_NETWORK=niwari-llm
NIWARI_OTARI_ADMIN_URL=http://127.0.0.1:8000/api/v1
NIWARI_OTARI_MASTER_KEY=otari-mk-...
NIWARI_LLM_KEY_MODE=per-user
NIWARI_LLM_USER_BUDGET_USD=5
NIWARI_LLM_USER_BUDGET_RESET=calendar_month
```

Rotating a key or switching modes changes the container spec hash, so the container is recreated on next access (the data volume is preserved).

When using OpenCode Go as an OpenAI-compatible provider in Otari, add `x-opencode-session` in Otari's Client options JSON.

```json
{"default_headers":{"x-opencode-session":"ses_niwari_local_gateway"}}
```

`NIWARI_LLM_API_KEY` is visible from inside each user container. Per-user mode applies a per-user key and budget cap, so set a dedicated key and budget cap only when using `shared` mode, and use it only within a trusted tailnet.

### Open the Otari dashboard (admin only)

When the LLM backend is otari, Niwari **automatically adds the Otari dashboard as a built-in proxy service**. No extra port or configuration is needed.

- The "Otari" card appears only to administrators on the home screen (`/niwari/home`)
- Opening `/otari` makes the dashboard that user's default root (the same mechanism as other root services). The dashboard is an SPA using absolute paths (`/assets`, `/api/v1`), so placing it at the origin root keeps it working. To return to OpenCode, open `/opencode`
- Members see neither the card nor `/otari` (403)
- The upstream is derived from `NIWARI_OTARI_ADMIN_URL` (or `NIWARI_LLM_BASE_URL` when unset). It is used only from the gateway process; setting `NIWARI_OTARI_ADMIN_URL=http://127.0.0.1:8000/api/v1` keeps management API and dashboard forwarding over loopback (unrelated to `NIWARI_LLM_BASE_URL`, which is passed to containers on the shared Podman network)
- Niwari's session cookie is not forwarded to Otari. Otari's session cookies (`otari_*`) do not flow into user containers either (stripped when forwarding to containers)
- If you define your own service with `name = "otari"` in `services.toml`, the built-in definition is not added (you can customize upstream or roles, or hide it with `enabled = false`, but auto-login is not applied)

**Open without login (auto-login)**: When `NIWARI_OTARI_SIGNIN_EMAIL` and `NIWARI_OTARI_SIGNIN_PASSWORD` are set to an Otari operator account (the one registered during setup), Niwari signs in on the server side and hands over the session cookie in the same response. No Otari login screen appears in the browser. On every page open, Niwari checks the session's validity and signs in again if it has expired. The credentials live in gateway.env (recommended 0600) and are never sent to the browser. When unset, or when Otari rejects them, Otari's own login screen appears as before.

  - Right after setup (before the operator is claimed), `NIWARI_OTARI_MASTER_KEY` alone can also sign in. Once the account is claimed with an email/password, master-key sign-in is rejected, so use `_SIGNIN_EMAIL` / `_SIGNIN_PASSWORD` afterward

**Migration from the old dedicated-port setup**: `NIWARI_OTARI_PROXY_ADDR` and the second `tailscale serve --https=8444` entry are retired. Remove the variable from gateway.env and delete the corresponding tailscale serve entry (startup logs a warning if it is still present).

### Allow only DeepSeek Flash / GLM + contributor models in Otari

Model restriction happens in two layers. **Restricting model serving in the dashboard's Hosted providers is the primary control** (it applies to all keys regardless of Niwari's configuration).

1. **Provider-level serving restriction** (set in the dashboard; applies to all keys): In the OpenCode Go provider of the Otari dashboard, configure:
   - Enable DeepSeek V4.1 Flash
   - Enable GLM 5.3 / GLM 5.3 Flash
   - Enable the contributor models (Iceman Contributor, Muse Spark 1.3 Contributor)
   - **Disable the free models (Beam Free, HungerG Free, Hy4 flash Free)** — OpenCode Go's OpenAI-compatible endpoint rejects them with 410 (Gone) or 400, so they cannot be called through Otari
   - Disable models from other vendors
   - Disable DeepSeek V4 Pro
   - Disable Muse Spark 1.2 Contributor
   - Disable `Serve unlisted models`

   With this, only the five models above can be called from keys issued through Niwari. Set prices on Otari's Pricing screen. Match contributor prices to OpenCode Go actual costs (Iceman $0; Muse Spark 1.3 $0.10/$0.20 per 1M) (`require_pricing` is enabled, so models without prices cannot have serving turned on. They can also be set via the management API `PATCH /api/v1/hosted-providers/OpenCode%20Go/models/<row-id>`).

2. **Per-key allow-list** (`NIWARI_OTARI_ALLOWED_MODELS`, optional): Pushes `allowed_models` into the remote user and issued key. **Entries must use Otari's `instance:model` selector syntax** (e.g. `openai:gpt-4o`, `openai:*`, catalog ID `mistralai/mistral-small-3`). Bare aliases (such as `deepseek-v4.1-flash`) cannot be used in the allow-list.

   **Important limitation**: Models served **only** through Hosted providers registered in the dashboard (DB-managed instances) cannot be named in allow-list entries, so this layer cannot restrict them (setting it rejects all models and container startup fails). In Hosted provider deployments, leave this variable **unset** and restrict via layer 1's Provider settings. It works for any-llm vendor providers or instances declared under `providers:` in `config.yml`.

3. **Daily automatic sync of contributor models** (`otari-model-sync.timer`, optional): Instead of maintaining layer 1's contributor models by hand, [`deploy/otari-model-sync.py`](deploy/otari-model-sync.py) fetches the roster daily at 00:00 (±10 minutes, `Persistent=true`) and automatically enables models whose IDs contain `contributor` (free models are excluded because they return 410/400 through Otari). When OpenCode Go adds a new contributor model, it is picked up the next day.
   - Models without a price are filled in as `-free` suffix → $0/$0 (Iceman style), otherwise → $0.10/$0.20 (existing prices are never changed)
   - IDs listed in `NIWARI_MODEL_SYNC_EXCLUDE` (gateway.env, comma-separated) are removed from management and switched off if serving is on (currently: `muse-spark-1.2-contributor`; when a new Muse Spark appears, add the older one here)
   - Rewrites `NIWARI_LLM_MODELS` to "operator models that do not match the pattern + managed models (sorted)", and restarts `niwari.service` only when the list changes
   - Check operation: `journalctl --user -u otari-model-sync.service`; dry run only: `python3 deploy/otari-model-sync.py --dry-run`

## Running continuously with systemd

The full host setup is documented as one ordered procedure in
[`deploy/README.md`](deploy/README.md#host-installation-order):

1. Enable lingering for your user and verify rootless Podman/Tailscale Serve prerequisites ([Prerequisites](deploy/README.md#prerequisites))
2. Install and start Otari (`otari.container` → `otari.service`)
3. Install and enable `niwari.service` after completing the setup above
4. Optionally enable `otari-model-sync.timer` and `image-update.timer` after the services work
5. Optionally install `unitgate.service` and configure the deployment integration ([deploy/unitgate/README.md](deploy/unitgate/README.md))

The minimal Niwari unit configuration follows. `~/.config/niwari/gateway.env`:

```dotenv
NIWARI_BASE_URL=https://niwari.example.ts.net:8443
NIWARI_COOKIE_SECURE=true
NIWARI_OPENCODE_IMAGE=ghcr.io/anomalyco/opencode:2.4.2
NIWARI_DSH_IMAGE=localhost/dsh-web:local
NIWARI_LLM_BASE_URL=http://otari:8000/api/v1
NIWARI_LLM_NETWORK=niwari-llm
NIWARI_OTARI_ADMIN_URL=http://127.0.0.1:8000/api/v1
NIWARI_OTARI_MASTER_KEY=otari-mk-...
NIWARI_LLM_KEY_MODE=per-user
NIWARI_LLM_USER_BUDGET_USD=5
NIWARI_LLM_USER_BUDGET_RESET=calendar_month
NIWARI_LLM_MODEL=deepseek-v4.1-flash
NIWARI_LLM_MODELS=deepseek-v4.1-flash,glm-5.3-flash,glm-5.3,iceman-contributor-free,muse-spark-1.3-contributor
NIWARI_IDLE_TIMEOUT=2h
```

Store real credentials and connection details only in this file, and never include it in Git. The file layout, backup scope, and rotation notes are summarized in [Secrets and state](#secrets-and-state). Install the unit from [`deploy/niwari.service`](deploy/niwari.service) (adjusting `WorkingDirectory` and `ExecStart` if your checkout is not at `~/src/niwari`). Make sure no foreground `niwari serve` is still using port 8080:

```bash
mkdir -p ~/.config/systemd/user
ln -sf ~/src/niwari/deploy/niwari.service ~/.config/systemd/user/niwari.service
chmod 600 ~/.config/niwari/gateway.env
systemctl --user daemon-reload
systemctl --user enable --now niwari.service
systemctl --user status niwari.service
curl -fsS http://127.0.0.1:8080/healthz
```

Logs:

```bash
journalctl --user -u niwari.service -f
podman ps --filter name=niwari-
podman logs -f <container-name>
```

CSRF failures record the username, User ID, IP, and path, and also write `csrf_reject` to the audit log. The token itself is never recorded.

Because dsh's launch URL contains a token issued when the process starts, also pay attention to who can read `podman logs`.

## Deployment integration (unitgate / Niwari adapter)

This repository contains both **`unitgate`**, a generic host-side agent that performs limited operations on systemd user units, and the **Niwari integration adapter** that uses it. Setting `NIWARI_DEPLOY_SOCKET` and `NIWARI_DEPLOY_TOKEN_FILE` enables the deployment integration screens at `/niwari/home/deploy` (members) and `/niwari/admin/deploy` (administrators).

- **Generic core (independent of Niwari)**: `cmd/unitgate` + `internal/deployer` (client in `internal/deployer/client`). It listens only on a Unix socket and executes only units and operations allowed by manifests through a fixed menu (`deploy(service, branch)` / `status(job)` / `logs(job)` / `rollback(service)` / `restart` / `start` / `stop` / `status` on allowed units / secret management and injection). It does not accept arbitrary commands or arbitrary systemctl arguments. See [`deploy/unitgate/README.md`](deploy/unitgate/README.md) for configuration, unit and manifest examples, and details.
- **Niwari adapter**: `internal/deploy` (unitgate client), `internal/server/deploy.go` + `templates/deploy.html`, and `deploy_requests` in `internal/store` provide authentication, roles, CSRF, approval flow, screens, and Niwari-side audit logs. Niwari is one client of the generic core.
- **Administrators (`admin`)**: At `/niwari/admin/deploy`, start direct deployments, roll back, approve/reject requests, and view job status and logs. Form endpoints: `POST /niwari/admin/deploy`, `POST /niwari/admin/deploy/rollback`, `POST /niwari/admin/deploy/requests/{id}/approve`, `POST /niwari/admin/deploy/requests/{id}/reject` (state changes require CSRF). The existing JSON API paths under `/niwari/deploy/api/*` are unchanged: `GET /niwari/deploy/api/jobs/{id}` and `GET /niwari/deploy/api/jobs/{id}/logs`.
- **Members/agents**: Submit requests with `POST /niwari/home/deploy/requests` and see their own requests/job details at `/niwari/home/deploy` (CSRF required). `GET /niwari/deploy/api/requests` and `GET /niwari/deploy/api/requests/{id}` show their own requests and linked job status. Direct deploy, approve, reject, rollback, and viewing other users' requests or logs return 403/404.
- **Approval boundary**: Member requests are stored as `pending` in the `deploy_requests` table, and only when an administrator approves does Niwari send `deploy` to unitgate. Approval atomically transitions to `approving` in the database and returns to `pending` if the unitgate call fails.
- **Jobs surviving Niwari restarts**: Jobs run asynchronously on the unitgate side, and job state and logs are persisted on the host. Niwari stores only the job ID, so even if deploying Niwari itself restarts Niwari, once it comes back the results are available in the `/niwari/home/deploy` list (own requests) and `/niwari/admin/deploy` list (all jobs) and details.
- **Secrets**: The Niwari adapter's caller is not given `unitgate`'s `secrets.admin` / `secrets.use` capabilities. Secret values never appear in Niwari screens, APIs, audit logs, or job logs.
- **Audit log**: Records `deploy_start` / `deploy_start_failed` / `deploy_rollback` / `deploy_request_create` / `deploy_request_approve` / `deploy_request_approve_failed` / `deploy_request_reject` in Niwari's audit log.
- **When disabled**: If the environment variables are unset, each route returns 404 and no deployment links appear in the home page or navigation.

## Tests

### Static analysis and Git hooks

Configuration is in `.golangci.yml` (golangci-lint) and `lefthook.yml` (Git hooks). When using mise, `.mise.toml` pins matching versions of Go, golangci-lint, and lefthook.

```bash
mise install   # installs go / golangci-lint / lefthook
make hooks     # pre-commit: lint + go mod tidy check / pre-push: go test
make lint
make fmt       # applies gofmt / goimports
make check     # lint + test
```

`make hooks` installs hooks into `.git/hooks`. To remove them, run `lefthook uninstall`.

### Go + Rapid

```bash
go test ./...
go test -race ./...
go vet ./...
```

### Podman integration tests

OpenCode:

```bash
NIWARI_PODMAN_INTEGRATION=1 go test ./internal/runtime ./internal/server -run 'Test(Podman|NiwariPodman)Integration' -v
```

DeepSeek Harness:

```bash
NIWARI_DSH_PODMAN_INTEGRATION=1 go test ./internal/runtime ./internal/server -run 'Test(DSH|NiwariDSH)PodmanIntegration' -v
```

The dsh integration test verifies startup, health check, launch token, read-only shared mount, recreation on config change, WebSocket upgrade, and disconnection on logout.

### E2E against a running instance

Accesses a deployed Niwari at its real URL and verifies the Tailscale certificate, authentication, legacy path redirects, OpenCode, dsh token exchange, and session invalidation after logout. It does not build or start containers. Replace the URL and password-file path with your deployment's values.

```bash
NIWARI_E2E_BASE_URL=https://niwari.example.ts.net:8443 \
NIWARI_E2E_ADMIN_PASSWORD="$(sed -n 's/^Password: //p' ~/.config/niwari/niwari-admin.txt)" \
make e2e
```

| Variable | Default | Description |
|---|---|---|
| `NIWARI_E2E_BASE_URL` | Unset | Target URL. E2E is skipped when unset |
| `NIWARI_E2E_ADMIN_USERNAME` | `admin` | Administrator username |
| `NIWARI_E2E_ADMIN_PASSWORD` | Required | Administrator password |
| `NIWARI_E2E_MEMBER_USERNAME` | Unset | Username when verifying the proxy as a Member |
| `NIWARI_E2E_MEMBER_PASSWORD` | Unset | Password for the same |
| `NIWARI_E2E_DESTRUCTIVE` | Unset | `1` verifies that WebSockets are disconnected on logout |
| `NIWARI_E2E_INSECURE_TLS` | Unset | `1` allows self-signed certificates (not needed with Tailscale certificates) |

The `NIWARI_E2E_DESTRUCTIVE=1` test logs out the administrator, which also disconnects other WebSockets opened as that administrator.

### Quint

```bash
npx @informalsystems/quint typecheck spec/auth.qnt
npx @informalsystems/quint typecheck spec/instances.qnt
npx @informalsystems/quint test spec/auth.qnt
npx @informalsystems/quint test spec/instances.qnt
npx @informalsystems/quint run spec/auth.qnt --max-samples=5000 --max-steps=15
npx @informalsystems/quint run spec/instances.qnt --max-samples=5000 --max-steps=20
```

## Security assumptions

- Use only within a tailnet
- Restrict exposure with Tailscale ACLs
- Do not expose gateway ports directly to the outside
- Do not expose the Podman API socket to the network
- Backend containers are published only on random `127.0.0.1` ports
- Do not pass the host Docker/Podman socket into user containers
- Only the configured shared directory is mounted read-only from the host
- Use rootless Podman
- Back up `master.key` and `gateway.db`

Rootless Podman is isolated from host root, but containers share the host kernel. If you handle hostile external users, consider moving to gVisor, Kata, microVMs, or similar.

dsh is an owner-privileged service with agent code execution and network access. Do not treat Niwari's authentication and read-only root filesystem as the only boundary. Logout, user disabling, and Niwari session expiry also disconnect established WebSockets.

## Limitations

- Built-in defaults are OpenCode and DeepSeek Harness. Add arbitrary basic/token services such as Hermes Agent via `services.toml`. Services with `kind = "proxy"` and no container can also be defined (the Otari dashboard is added automatically when the LLM backend is otari)
- Permissions are operation-level. Built-in roles are `admin` / `member`; custom roles and per-user `allow` / `deny` overrides are supported (deny wins). Per-service access control via `roles` is also available (both proxy and container services)
- Email delivery, SSO, and SCIM are not supported
- Single-host SQLite/Podman architecture
- Container disk usage depends on Podman volumes
- Administrators can start, stop, delete, and view all services for all users
- Setup URLs and dsh launch URLs appear in query strings, so be careful with history and logs

## License

MIT License. See [LICENSE](LICENSE).
