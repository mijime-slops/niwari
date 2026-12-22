# Setup and host installation

This guide covers requirements, builds, first-time setup, and the host-side
systemd user services, Podman Quadlet units, and timers used by a full Niwari
installation. Configuration variables are documented in
[configuration.md](configuration.md); deployment integration is in
[deploy.md](deploy.md).

The examples assume the repository is checked out at `~/src/niwari`, the
gateway is published at `https://niwari.example.ts.net:8443`, and
configuration lives under `~/.config/niwari/`. The unit files hardcode
`%h/src/niwari`; if your checkout is elsewhere, adjust `WorkingDirectory` and
`ExecStart` in the unit files you install. Substitute your own checkout path,
hostname, and paths as needed.

## Requirements

- Linux with rootless Podman 6+ configured for the same Unix user that runs
  Niwari, the timers, and `unitgate`. Confirm that `podman info` reports
  rootless mode (user namespaces and subordinate UID/GID ranges must be set up
  for that user according to your distribution).
- Go 1.26+ and `make` for building. If Go is not installed, install it with
  mise: `mise use -g go@1.26.0`.
- A systemd user manager with lingering enabled when running continuously, so
  user services and timers run without an active login and start at boot:

  ```bash
  loginctl enable-linger "$USER"
  loginctl show-user "$USER" -p Linger   # expect: Linger=yes
  ```

- Tailscale installed and connected on the host, with permission to configure
  `tailscale serve` (run with `sudo` if your user is not a Tailscale
  operator). Niwari is published only through Tailscale Serve and restricted
  with Tailscale ACLs.
- Python 3 (for the optional model-sync and image-update helper scripts),
  Git, and OpenSSL (for generating `unitgate` tokens).
- A Go toolchain available to `unitgate.service` builds through
  `%h/.local/share/mise/shims` on `PATH`; if Go is installed elsewhere, extend
  `Environment=PATH=...` in that unit.
- The binaries built with `make build`, the local service images you use
  (dsh, Hermes, optional opencode-dev), and `~/.config/niwari/gateway.env`
  created with mode 0600.

## Build

The Go module path is `github.com/mijime-slops/niwari`.

```bash
cd ~/src/niwari
make build   # builds static bin/niwari, bin/niwac, and bin/unitgate
```

The Makefile sets `CGO_ENABLED=0`. To build static binaries individually:

```bash
CGO_ENABLED=0 go build -o bin/niwari ./cmd/niwari
CGO_ENABLED=0 go build -o bin/niwac ./cmd/niwac
CGO_ENABLED=0 go build -o bin/unitgate ./cmd/unitgate
```

The `build` command in a unitgate service manifest
(`deploy/unitgate/services/niwari.toml.example`) runs directly on the host
and bypasses the Makefile, so it does not inherit `CGO_ENABLED=0`. Use a
static build there too, for example
`["env", "CGO_ENABLED=0", "go", "build", "-o", "bin/", "./cmd/niwari", "./cmd/unitgate", "./cmd/niwac"]`.
Including `./cmd/unitgate` in the manifest build is what lets unitgate
self-update after an idle deploy finishes.
Static (`CGO_ENABLED=0`) binaries avoid the host C library dependency when
services are built/rebuilt or run across environments.

`niwari serve` looks for `niwac` next to the `niwari` executable by default;
set `NIWARI_NIWAC_BIN` to override the host path mounted into containers at
`/usr/local/bin/niwac`.

When using mise, `.mise.toml` pins matching versions of Go, golangci-lint, and
lefthook:

```bash
mise install
```

## Images

### dsh image

The default is `localhost/dsh-web:local`.
[`deploy/dsh.Containerfile`](../deploy/dsh.Containerfile) in the Niwari
repository builds a fork of
[shiguredo/deepseek-harness](https://github.com/shiguredo/deepseek-harness)
from source at the commit in `DSH_FORK_COMMIT`. The npm package
`@deepseek-ai/dsh` is not used.

```bash
cd ~/src/niwari
podman build -f deploy/dsh.Containerfile -t localhost/dsh-web:local .
```

When updating the fork, change `DSH_FORK_COMMIT` in
`deploy/dsh.Containerfile` to the new commit and rebuild. The build takes a
few minutes and the image is about 4.5GB. The optional `image-update.timer`
refreshes Otari, OpenCode, and dsh images weekly and can pin versions through
`~/.config/niwari/image-update.env`; see
[Image update timer](#image-update-timer).

To use another image, set `NIWARI_DSH_IMAGE`. The image must support Node
24.22.3 or later, or 26.13.1 or later, and Linux x64 native addons.

The image includes mise, so repositories under `/data/workspace` can install
their toolchains according to `.mise.toml` (run `mise install` the first
time). Installs go into the instance volume under `/data`, so they survive
container recreation. Go and other toolchains are not baked into the image.

### Hermes Agent image

[`deploy/hermes.Containerfile`](../deploy/hermes.Containerfile) adapts the
official
[`nousresearch/hermes-agent`](https://hub.docker.com/r/nousresearch/hermes-agent)
image for Niwari:

```bash
cd ~/src/niwari
podman build -f deploy/hermes.Containerfile -t localhost/hermes-agent:local .
```

The upstream image expects to start as root under s6 and rejects an arbitrary
`--user`, while Niwari runs containers as `1000:1000` with a read-only root
filesystem and a writable `/data` volume. The derived image replaces the s6
entrypoint with a small non-root launcher, keeps all state under `/data`, and
runs the dashboard on loopback at `127.0.0.1:9119`. nginx listens on the
service port, checks the per-instance Basic credential Niwari injects
(`OPENCODE_PASSWORD`), and proxies to the dashboard over loopback, so the
dashboard's own login form is not used. nginx also presents a loopback
`Host`/`Origin` to Hermes' DNS-rebinding guard; using `dashboard.public_url`
instead would satisfy the guard but re-enable Hermes' own login gate,
defeating the single sign-in.

The service definition is in the `hermes` block of
[`deploy/services.example.toml`](../deploy/services.example.toml). It is a
root service with `path = "/"` and `aliases = ["/hermes"]` because the
dashboard serves root-absolute assets. The first boot copies the rendered
`config_file` to `/data/config.yaml`; it points the model at Niwari's
OpenAI-compatible endpoint and leaves the key as `${NIWARI_LLM_API_KEY}`.
Later edits made in the dashboard survive restarts. Set messaging
credentials (for example Gmail IMAP/SMTP) from the dashboard or the shell API
after the first login. Hermes Agent's data includes sessions, memories,
skills, cron jobs, and `.env` secrets, so back up its instance volume like
the gateway database.

The example sets `idle_timeout = "2h"`, but Hermes's gateway also runs cron
jobs and polls messaging. If you rely on scheduled runs or continuous mail
reception, raise `idle_timeout` (for example to `"8760h"`) or keep the
instance running. Niwari stops idle containers, which stops the gateway with
them. Stopped containers and their `/data` volumes are deleted after
`NIWARI_STOPPED_RETENTION` (default 7 days); raise it or set `0` to disable
that cleanup if the Hermes data must be kept indefinitely.

The image is pinned to the upstream `v0.23.6` manifest digest. To follow
upstream, update the tag and digest in the Containerfile and rebuild.

### Optional development image

For self-hosting Niwari through Niwari, build the development image described
in [development.md](development.md#developing-niwari-through-niwari).

## First-time setup

For a new installation, follow this order:

1. Build the binaries (see [Build](#build)) and required service images
   ([dsh image](#dsh-image); optionally
   [Hermes Agent image](#hermes-agent-image)).
2. Check the Tailscale URL, then write `~/.config/niwari/gateway.env` (mode
   0600) with at least the values below. Keep credentials in that file and
   never in the repository; see
   [Secrets and state](configuration.md#secrets-and-state).
3. Create the administrator and set the password through the one-time setup
   URL.
4. Start the gateway and confirm it responds (for example
   `curl -fsS http://127.0.0.1:8080/healthz`).
5. Publish the gateway with Tailscale Serve and restrict access with
   Tailscale ACLs.
6. For continuous operation, install the host systemd/Quadlet units in the
   documented order ([Host installation order](#host-installation-order)).
   Stop any foreground `niwari serve` before starting `niwari.service`.
7. Sign in and create users (see
   [Creating users](operations.md#creating-users)).

### 1. Check the Tailscale URL

```bash
tailscale status
```

The examples below use `https://niwari.example.ts.net:8443`.

### 2. Prepare configuration and secrets

Create the configuration directory and environment file readable only by your
user:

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

Add LLM/Otari and deploy settings to the same file later as needed (see
[configuration.md](configuration.md) and [deploy.md](deploy.md)). For the
foreground commands below, load it into the shell first:

```bash
set -a
. ~/.config/niwari/gateway.env
set +a
```

The minimal Niwari environment for a full installation is:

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

Store real credentials and connection details only in this file, and never
include it in Git. The file layout, backup scope, and rotation notes are
summarized in [Secrets and state](configuration.md#secrets-and-state).

### 3. Create the administrator

```bash
./bin/niwari bootstrap --username admin
```

Open the printed `/niwari/setup?token=...` URL in a browser and set the
administrator password. The URL expires after 15 minutes and can be used only
once.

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

## Host installation order

Install the units in this order. Skip a step only if that component is not
used:

1. **Otari Quadlet** (`niwari-llm.network` → `otari.container` →
   `otari.service`): the Niwari unit declares `Wants=`/`After=otari.service`,
   and the model sync timer talks to Otari, so install the shared network and
   Otari first.
2. **Niwari** (`niwari.service`): finish the first-time setup above and stop
   any foreground `niwari serve` before enabling the unit.
3. **Model sync timer** (`otari-model-sync.timer`): after Otari and Niwari are
   running and the OpenCode Go provider is configured in Otari. It reads
   `gateway.env` and restarts `niwari.service` when the model list changes.
4. **Image update timer** (`image-update.timer`): after the initial Otari,
   OpenCode, and dsh images and services work. Optional but recommended for
   weekly refresh and rollback.
5. **unitgate** (`unitgate.service`, optional): install and configure the
   host agent before adding `NIWARI_DEPLOY_*` to `gateway.env` and restarting
   Niwari. Follow [docs/deploy.md](deploy.md); if the host already runs
   `unitdeploy`, use the
   [`Migrating from unitdeploy`](deploy.md#migrating-from-unitdeploy) runbook
   to switch the paths, state, socket, and unit together.

## Otari

Otari is managed with Podman Quadlet. The source of truth is
[`otari.container`](../deploy/otari.container), which joins the shared
[`niwari-llm.network`](../deploy/niwari-llm.network) with the network alias
`otari`. Service containers attach to the same network
(`NIWARI_LLM_NETWORK=niwari-llm`) and reach the API at
`http://otari:8000/api/v1`, so no host IP address is hardcoded. Otari
publishes its API on loopback only for host-side Niwari, the model sync
script, and health checks.

The installed units are symlinks:

```text
~/.config/containers/systemd/niwari-llm.network
  -> ~/src/niwari/deploy/niwari-llm.network
~/.config/containers/systemd/otari.container
  -> ~/src/niwari/deploy/otari.container
```

Install and start the Quadlet units:

```bash
mkdir -p ~/.config/containers/systemd
ln -sf ~/src/niwari/deploy/niwari-llm.network ~/.config/containers/systemd/niwari-llm.network
ln -sf ~/src/niwari/deploy/otari.container ~/.config/containers/systemd/otari.container
systemctl --user daemon-reload
systemctl --user enable --now otari.service
systemctl --user status otari.service
```

After changing `otari.container` or `niwari-llm.network`, apply the change
with:

```bash
systemctl --user daemon-reload
systemctl --user restart otari.service
```

In `gateway.env`, point service containers at the shared network name and keep
gateway-side management traffic on loopback:

```dotenv
NIWARI_LLM_BASE_URL=http://otari:8000/api/v1
NIWARI_LLM_NETWORK=niwari-llm
NIWARI_OTARI_ADMIN_URL=http://127.0.0.1:8000/api/v1
```

Provider credentials, models, pricing, and API keys are managed in the Otari
dashboard and stored in the persistent `otari` Podman volume. They are not
stored in this file.

When `NIWARI_OTARI_MASTER_KEY` is set (the default `auto` key mode), Niwari
mints a separate Otari user, budget, and API key for every Niwari user on
first use, and stores the encrypted key in the gateway database. The master
key stays in `gateway.env`; it is never handed to a container.
`NIWARI_LLM_API_KEY` is only needed for the shared mode or the explicit shared
fallback. Restrict the models users may call on the Otari dashboard's Hosted
providers page; the optional `NIWARI_OTARI_ALLOWED_MODELS` pushes a key-level
allow-list instead, which does not apply to models served only through a
hosted provider instance. Administrators can override the monthly budget per
user from the admin user detail page; a blank override uses
`NIWARI_LLM_USER_BUDGET_USD`, and `0` disables the cap for that user.

To reach the Otari dashboard itself through Niwari, no extra port is needed
anymore: when the LLM backend is otari, Niwari automatically adds an
admin-only "otari" root proxy service. Administrators open `/otari` (or the
home card), which makes the dashboard their default root; the dashboard is a
SPA with absolute paths, so it is served at the origin root rather than a
sub-path. With `NIWARI_OTARI_SIGNIN_EMAIL` and
`NIWARI_OTARI_SIGNIN_PASSWORD` set to the operator account, Niwari also signs
the administrator in server-side and hands the dashboard session over on the
same response, so no Otari login form appears; without them the dashboard
keeps its own sign-in. The dashboard and management API upstreams are derived
from `NIWARI_OTARI_ADMIN_URL` (default `NIWARI_LLM_BASE_URL`); set the admin
URL to `http://127.0.0.1:8000/api/v1` so gateway-side traffic stays on
loopback while containers use the shared network name in
`NIWARI_LLM_BASE_URL`. See
[Connecting to an LLM gateway](configuration.md#connecting-to-an-llm-gateway-such-as-otari)
for per-user key details, model restrictions, and the dashboard proxy.

The retired `NIWARI_OTARI_PROXY_ADDR` second-listener setup should be removed
from `gateway.env` and from `tailscale serve`; startup logs a warning if it is
still present.

## Niwari

Niwari runs as a user systemd service. The unit definition is
[`niwari.service`](../deploy/niwari.service), installed through a symlink at
`~/.config/systemd/user/niwari.service`. Complete the first-time setup above
(including creating the administrator and `gateway.env`) and stop any
foreground `niwari serve`, then install and start the unit:

```bash
mkdir -p ~/.config/systemd/user
ln -sf ~/src/niwari/deploy/niwari.service ~/.config/systemd/user/niwari.service
systemctl --user daemon-reload
systemctl --user enable --now niwari.service
systemctl --user status niwari.service
curl -fsS http://127.0.0.1:8080/healthz
```

Runtime configuration, including the database path, Tailscale URL, service
images, optional shared directory, and LLM gateway credentials, is kept
outside the repository at:

```text
~/.config/niwari/gateway.env
```

That file must be readable only by the user. The unit uses
`EnvironmentFile=%h/.config/niwari/gateway.env` and
`WorkingDirectory=%h/src/niwari`. After changing the unit file, apply it with:

```bash
systemctl --user daemon-reload
systemctl --user restart niwari.service
```

Make sure no foreground `niwari serve` is still using port 8080. Logs:

```bash
journalctl --user -u niwari.service -f
podman ps --filter name=niwari-
podman logs -f <container-name>
```

Because dsh's launch URL contains a token issued when the process starts, pay
attention to who can read `podman logs`. CSRF failure auditing is described in
[security.md](security.md#audit-log).

## Model sync timer

The `otari-model-sync` user units keep the OpenCode Go contributor models
allowed without manual dashboard work. Install them after Otari and Niwari
are running and the OpenCode Go provider is configured in Otari. The oneshot
service reads `~/.config/niwari/gateway.env` directly (it needs
`NIWARI_LLM_BASE_URL`, `NIWARI_OTARI_MASTER_KEY`, and the model variables)
and restarts `niwari.service` when `NIWARI_LLM_MODELS` changes. The timer runs
daily in the host's local timezone with up to 10 minutes of random delay. They
are installed as symlinks, like the other units:

```text
~/.config/systemd/user/otari-model-sync.service
~/.config/systemd/user/otari-model-sync.timer
  -> ~/src/niwari/deploy/otari-model-sync.*
```

[`deploy/otari-model-sync.py`](../deploy/otari-model-sync.py) runs daily at
00:00 local time (±10 min, `Persistent=true` so a missed run catches up on
the next boot) and:

- enables every roster model whose id contains `contributor` on the OpenCode
  Go hosted provider, filling in a price where `require_pricing` would block
  enabling (`-free` suffix -> $0/$0, otherwise -> $0.10/$0.20; a price already
  set is never touched). Free-tier ids such as `beam-free` are deliberately
  not managed: the upstream OpenAI-compatible endpoint refuses them
  (410/400), so they do not work through Otari;
- switches serving off for ids listed in `NIWARI_MODEL_SYNC_EXCLUDE`
  (gateway.env, comma-separated; currently `muse-spark-1.2-contributor`);
- rewrites `NIWARI_LLM_MODELS` in gateway.env as the operator's
  non-matching models plus the managed set, restarting `niwari.service` only
  when the list changed. A run with nothing to do writes nothing.

Install and start the timer with:

```bash
ln -sf ~/src/niwari/deploy/otari-model-sync.service ~/.config/systemd/user/otari-model-sync.service
ln -sf ~/src/niwari/deploy/otari-model-sync.timer ~/.config/systemd/user/otari-model-sync.timer
systemctl --user daemon-reload
systemctl --user enable --now otari-model-sync.timer
systemctl --user list-timers otari-model-sync.timer
```

Check runs with `journalctl --user -u otari-model-sync.service`, or plan a
one-off with `python3 deploy/otari-model-sync.py --dry-run`. New upstream
free/contributor models are picked up on the next run; retire an unwanted one
by adding it to the exclude list. The provider name defaults to "OpenCode Go"
and can be overridden with `NIWARI_MODEL_SYNC_PROVIDER`.

## Image update timer

The `image-update` user units refresh the Otari, OpenCode, and dsh images
weekly on Sunday at 04:00 in the host's local timezone (up to 15 minutes of
random delay, `Persistent=true`). Enable them after the initial images and
services are working. Install the units as symlinks, like the other timers:

```bash
ln -sf ~/src/niwari/deploy/image-update.service ~/.config/systemd/user/image-update.service
ln -sf ~/src/niwari/deploy/image-update.timer ~/.config/systemd/user/image-update.timer
systemctl --user daemon-reload
systemctl --user enable --now image-update.timer
systemctl --user list-timers image-update.timer
```

The service runs [`deploy/image-update.py`](../deploy/image-update.py) with an
optional environment file at `~/.config/niwari/image-update.env` (0600; the
unit uses `EnvironmentFile=-` so the file may be absent). Values:

- `OTARI_PIN`: Otari image reference or digest; empty follows `:latest`.
- `OPENCODE_PIN`: OpenCode release version or base image reference; empty
  follows the latest upstream release.
- `DSH_PIN`: full 40-character DeepSeek Harness fork commit; empty follows the
  fork HEAD.
- `IMAGE_UPDATE_PRUNE=0`: skip cleanup of stale updater tags, unused OpenCode
  base tags, and dangling images (enabled by default).
- Other optional overrides supported by the script include
  `OTARI_HEALTH_URL`, `IMAGE_UPDATE_STATE_DIR`,
  `IMAGE_UPDATE_HEALTH_TIMEOUT`, `IMAGE_UPDATE_BUILD_TIMEOUT`,
  `IMAGE_UPDATE_PULL_TIMEOUT`, `DSH_FORK_REPO`, `PODMAN_BIN`,
  `SYSTEMCTL_BIN`, and `GITHUB_TOKEN` for the OpenCode release lookup.

What a run does:

- **Otari**: pulls `docker.io/mzdotai/otari:latest` (or `OTARI_PIN`) to a
  versioned local tag, starts a temporary container on a spare loopback port
  with a fresh volume, and checks `/api/v1/health`. On success it re-points
  the stable tag, restarts `otari.service`, and checks the live endpoint
  (`OTARI_HEALTH_URL`, default `http://127.0.0.1:8000/api/v1/health`). If the
  restart or live check fails, it restores the previous image tag, restarts
  again, and records the rollback. The Otari restart briefly interrupts
  in-flight LLM requests.
- **OpenCode / dsh**: builds a candidate under a temporary tag (OpenCode from
  the latest GitHub release or `OPENCODE_PIN`, dsh from the fork HEAD or
  `DSH_PIN`), starts it in an isolated preflight container, and checks the
  service health endpoint (dsh also checks the `dsh web:` token line). Only
  after that does it re-point `localhost/opencode-dev:local` or
  `localhost/dsh-web:local` to the new image and keep the old image under a
  `:release-<id>` tag.
- **Running sessions**: Niwari does not restart or remove running user
  containers when a stable tag changes. A stopped container compares its
  image ID with the tag on its next cold start and is recreated from the new
  image while keeping its `/data` volume. Existing active sessions stay on
  the old image until the normal idle stop.
- **Cleanup**: stale updater release/candidate tags beyond the recorded
  current and previous images are removed, unused
  `ghcr.io/anomalyco/opencode:*` base tags are dropped (keeping the current
  and previous base references), and `podman image prune -f` removes dangling
  images. Tags still referenced by a container are left for a later run.
  Volumes are never touched.

Every run logs to journald and to
`~/.local/state/niwari-image-update/` (`updates.log`, `runs.jsonl`,
`last-run.json`, `state.json`, and the last build log per service). A failed
update or failed rollback exits non-zero, so the oneshot unit is marked failed
and visible with `systemctl --user --failed`.

Check or operate it by hand:

```bash
journalctl --user -u image-update.service
deploy/image-update.py --dry-run
deploy/image-update.py --service opencode --dry-run
deploy/image-update.py --rollback opencode
```

`--rollback <service>` restores the recorded previous image. For OpenCode and
dsh the rollback re-points the stable tag and takes effect on the next cold
start; for Otari it also restarts and health-checks the service. The
versioned tags and state file preserve the previous image until a later
successful update prunes it.

## Verification status

These instructions were checked against the unit files in this repository.
Starting the Quadlet/service units, enabling lingering, configuring rootless
Podman and Tailscale Serve, and running the timers depend on the target host
environment. Verify each step with `systemctl --user status <unit>`,
`systemctl --user list-timers`, and the unit logs
(`journalctl --user -u <unit>`) on that host.
