# Deployment

This guide covers the host-side systemd user services, Podman Quadlet unit,
and timers used by a full Niwari installation. The examples assume the
repository is checked out at `~/src/niwari` and that `systemctl --user` runs
as the gateway's Unix user. The unit files hardcode `%h/src/niwari`; if your
checkout is elsewhere, adjust `WorkingDirectory`/`ExecStart` in the unit files
you install.

## Prerequisites

- Linux with rootless Podman configured for the same Unix user that runs
  Niwari, the timers, and `unitgate`. Confirm that `podman info` reports
  rootless mode (user namespaces and subordinate UID/GID ranges must be set up
  for that user according to your distribution).
- A systemd user manager with lingering enabled, so user services and timers
  run without an active login and start at boot:

  ```bash
  loginctl enable-linger "$USER"
  loginctl show-user "$USER" -p Linger   # expect: Linger=yes
  ```

- Tailscale installed and connected on the host, with permission to configure
  `tailscale serve` (run with `sudo` if your user is not a Tailscale operator).
  Niwari is published only through Tailscale Serve and restricted with
  Tailscale ACLs.
- Python 3 (for `deploy/otari-model-sync.py` and `deploy/image-update.py`),
  Git, `make`, OpenSSL (for generating `unitgate` tokens), and a Go
  toolchain for builds. `unitgate.service` runs builds with
  `%h/.local/share/mise/shims` on `PATH`; if Go is installed elsewhere,
  extend `Environment=PATH=...` in that unit.
- The binaries built with `make build`, the local service images you use
  (dsh, Hermes, opencode-dev), and `~/.config/niwari/gateway.env` created with
  mode 0600 as described in the main README.

## Host installation order

Install the units in this order. Skip a step only if that component is not
used:

1. **Otari Quadlet** (`niwari-llm.network` → `otari.container` →
   `otari.service`): the Niwari unit declares `Wants=`/`After=otari.service`,
   and the model sync timer talks to Otari, so install the shared network and
   Otari first.
2. **Niwari** (`niwari.service`): finish the README's first-time setup and
   stop any foreground `niwari serve` before enabling the unit.
3. **Model sync timer** (`otari-model-sync.timer`): after Otari and Niwari are
   running and the OpenCode Go provider is configured in Otari. It reads
   `gateway.env` and restarts `niwari.service` when the model list changes.
4. **Image update timer** (`image-update.timer`): after the initial Otari,
   OpenCode, and dsh images and services work. Optional but recommended for
   weekly refresh and rollback.
5. **unitgate** (`unitgate.service`, optional): install and configure the
   host agent before adding `NIWARI_DEPLOY_*` to `gateway.env` and restarting
   Niwari. If the host already runs `unitdeploy`, use the
   [`Migrating from unitdeploy`](unitgate/README.md#migrating-from-unitdeploy)
   runbook to switch the paths, state, socket, and unit together. See the
   detailed setup in [`unitgate/README.md`](unitgate/README.md).

## Otari

Otari is managed with Podman Quadlet. The source of truth is
[`otari.container`](otari.container), which joins the shared
[`niwari-llm.network`](niwari-llm.network) with the network alias `otari`.
Service containers attach to the same network (`NIWARI_LLM_NETWORK=niwari-llm`)
and reach the API at `http://otari:8000/api/v1`, so no host IP address is
hardcoded. Otari publishes its API on loopback only for host-side Niwari, the
model sync script, and health checks.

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
mints a separate Otari user, budget, and API key for every Niwari user on first
use, and stores the encrypted key in the gateway database. The master key stays
in `gateway.env`; it is never handed to a container. `NIWARI_LLM_API_KEY` is
only needed for the shared mode or the explicit shared fallback. Restrict the
models users may call on the Otari dashboard's Hosted providers page; the
optional `NIWARI_OTARI_ALLOWED_MODELS` pushes a key-level allow-list instead,
which does not apply to models served only through a hosted provider instance.
Administrators can override the monthly budget per user from the admin user
detail page; a blank override uses `NIWARI_LLM_USER_BUDGET_USD`, and `0`
disables the cap for that user.

To reach the Otari dashboard itself through Niwari, no extra port is
needed anymore: when the LLM backend is otari, Niwari automatically adds an
admin-only "otari" root proxy service. Administrators open `/otari` (or the
home card), which makes the dashboard their default root; the dashboard is a
SPA with absolute paths, so it is served at the origin root rather than a
sub-path. With `NIWARI_OTARI_SIGNIN_EMAIL` and `NIWARI_OTARI_SIGNIN_PASSWORD`
set to the operator account, Niwari also signs the administrator in
server-side and hands the dashboard session over on the same response, so no
Otari login form appears; without them the dashboard keeps its own sign-in.
The dashboard and management API upstreams are derived from
`NIWARI_OTARI_ADMIN_URL` (default `NIWARI_LLM_BASE_URL`); set the admin URL to
`http://127.0.0.1:8000/api/v1` so gateway-side traffic stays on loopback while
containers use the shared network name in `NIWARI_LLM_BASE_URL`.

The retired `NIWARI_OTARI_PROXY_ADDR` second-listener setup should be
removed from `gateway.env` and from `tailscale serve`.

## Niwari

Niwari runs as a user systemd service. The unit definition is
[`niwari.service`](niwari.service), installed through a symlink at
`~/.config/systemd/user/niwari.service`. Complete the main README's
first-time setup first (including creating the administrator and
`gateway.env`) and stop any foreground `niwari serve`, then install and start
the unit:

```bash
mkdir -p ~/.config/systemd/user
ln -sf ~/src/niwari/deploy/niwari.service ~/.config/systemd/user/niwari.service
systemctl --user daemon-reload
systemctl --user enable --now niwari.service
systemctl --user status niwari.service
curl -fsS http://127.0.0.1:8080/healthz
```

Runtime configuration, including the database path, Tailscale URL, service
images, optional shared directory, and LLM gateway credentials, is kept outside
the repository at:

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

## Model sync timer

The `otari-model-sync` user units keep the OpenCode Go contributor models
allowed without manual dashboard work. Install them after Otari and Niwari
are running and the OpenCode Go provider is configured in Otari. The
oneshot service reads `~/.config/niwari/gateway.env` directly (it needs
`NIWARI_LLM_BASE_URL`, `NIWARI_OTARI_MASTER_KEY`, and the model variables) and
restarts `niwari.service` when `NIWARI_LLM_MODELS` changes. The timer runs
daily in the host's local timezone with up to 10 minutes of random delay.
They are installed as symlinks, like the other units:

```text
~/.config/systemd/user/otari-model-sync.service
~/.config/systemd/user/otari-model-sync.timer
  -> ~/src/niwari/deploy/otari-model-sync.*
```

`deploy/otari-model-sync.py` runs daily at 00:00 local time (±10 min,
`Persistent=true` so a missed run catches up on the next boot) and:

- enables every roster model whose id contains `contributor` on the
  OpenCode Go hosted provider, filling in a price where `require_pricing`
  would block enabling (`-free` suffix -> $0/$0, otherwise -> $0.10/$0.20;
  a price already set is never touched). Free-tier ids such as
  `beam-free` are deliberately not managed: the upstream
  OpenAI-compatible endpoint refuses them (410/400), so they do not work
  through Otari;
- switches serving off for ids listed in `NIWARI_MODEL_SYNC_EXCLUDE`
  (gateway.env, comma-separated; currently `muse-spark-1.2-contributor`);
- rewrites `NIWARI_LLM_MODELS` in gateway.env as the operator's
  non-matching models plus the managed set, restarting `niwari.service`
  only when the list changed. A run with nothing to do writes nothing.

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
free/contributor models are picked up on the next run; retire an unwanted
one by adding it to the exclude list. The provider name defaults to
"OpenCode Go" and can be overridden with `NIWARI_MODEL_SYNC_PROVIDER`.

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

The service runs `deploy/image-update.py` with an optional environment file at
`~/.config/niwari/image-update.env` (0600; the unit uses `EnvironmentFile=-`
so the file may be absent). Values:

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

## DeepSeek Harness image

Niwari starts a dsh container per user and service instance. Build the local
image before enabling the service:

```bash
cd ~/src/niwari
podman build -f deploy/dsh.Containerfile -t localhost/dsh-web:local .
```

The Containerfile builds the [shiguredo
fork](https://github.com/shiguredo/deepseek-harness) from source at the
`DSH_FORK_COMMIT` pinned in the file, not the npm package. To follow the fork,
update that commit and rebuild; the build takes several minutes and the image
is about 4.5GB.

Set `NIWARI_DSH_IMAGE` in `gateway.env` if a different image is used. Set
`NIWARI_SHARED_DIR` only after creating the host directory; it is mounted
read-only at `/mnt/shared` in every user container.

The image carries mise instead of language toolchains. Repositories under
`/data/workspace` install their pinned versions into the instance volume on
first use:

```bash
cd /data/workspace/src/niwari
mise install
```

## Hermes Agent image

[`hermes.Containerfile`](hermes.Containerfile) adapts the official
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
runs the dashboard on loopback. nginx listens on the service port, checks the
per-instance Basic credential Niwari injects (`OPENCODE_PASSWORD`), and proxies
to the dashboard over loopback, so the dashboard's own login form is not used.
nginx also presents a loopback `Host`/`Origin` to Hermes' DNS-rebinding guard;
using `dashboard.public_url` instead would satisfy the guard but re-enable
Hermes' own login gate, defeating the single sign-in.

The service definition is in
[`services.example.toml`](services.example.toml). It is a root service with
`aliases = ["/hermes"]` because the dashboard serves root-absolute assets.
The first boot copies the rendered `config_file` to `/data/config.yaml`; it
points the model at Niwari's OpenAI-compatible endpoint and leaves the key as
`${NIWARI_LLM_API_KEY}`. Later edits made in the dashboard survive restarts.
Set messaging credentials (for example Gmail IMAP/SMTP) from the dashboard or
the shell API after the first login. Hermes Agent's data includes sessions,
memories, skills, cron jobs, and `.env` secrets, so back up its instance volume
like the gateway database.

The example keeps `idle_timeout = "2h"` like the other services. Hermes' gateway
also ticks cron jobs and messaging pollers, so if you rely on scheduled or email
runs, raise `idle_timeout` (for example `"8760h"`) or keep the instance active;
Niwari stops an idle container and its gateway with it.

The image is pinned to the upstream `v0.23.6` manifest digest. To follow
upstream, bump the tag and digest in the Containerfile and rebuild.

## unitgate (limited systemd user unit operations / deployment core)

Optional deployment integration for the generic core `cmd/unitgate` +
`internal/deployer` and the Niwari integration adapter in the same repository.

- systemd user unit example: [`unitgate/unitgate.service`](unitgate/unitgate.service)
- configuration example: [`unitgate/unitgate.toml.example`](unitgate/unitgate.toml.example)
- per-service manifest examples: [`unitgate/services/niwari.toml.example`](unitgate/services/niwari.toml.example) / [`unitgate/services/otari.toml.example`](unitgate/services/otari.toml.example)
- `gateway.env` → rendered env drop-in example: [`unitgate/niwari-env.dropin.conf`](unitgate/niwari-env.dropin.conf)
- legacy host migration and rollback: [`Migrating from unitdeploy`](unitgate/README.md#migrating-from-unitdeploy)
- details (architecture, permission model, threat model, installation, limitations): [`unitgate/README.md`](unitgate/README.md)

Installation order in brief (full details, including secret migration, are in
[`unitgate/README.md`](unitgate/README.md)):

1. Build with `make build` from the repository root (static `CGO_ENABLED=0`
   `bin/niwari` and `bin/unitgate`), and make sure `go` is available to the
   service through `PATH` (by default via `~/.local/share/mise/shims`). Note
   that the `build =` command in `deploy/unitgate/services/niwari.toml.example`
   bypasses the Makefile and sets `CGO_ENABLED=0` explicitly for static builds.
2. Create `~/.config/unitgate/` and `~/.local/share/unitgate/` (mode
   0700/0600 as appropriate), generate the operator/Niwari caller tokens, and
   copy `unitgate.toml.example` and the service manifests into
   `~/.config/unitgate/`. The config path defaults to
   `~/.config/unitgate/unitgate.toml` and can be overridden with
   `UNITGATE_CONFIG` or `--config`.
3. Install and start the unit:

   ```bash
   mkdir -p ~/.config/systemd/user
   ln -sf ~/src/niwari/deploy/unitgate/unitgate.service ~/.config/systemd/user/unitgate.service
   systemctl --user daemon-reload
   systemctl --user enable --now unitgate.service
   systemctl --user status unitgate.service
   ```

4. Add the `NIWARI_DEPLOY_SOCKET`, `NIWARI_DEPLOY_TOKEN_FILE`,
   `NIWARI_DEPLOY_CALLER`, and `NIWARI_DEPLOY_TIMEOUT` values to
   `~/.config/niwari/gateway.env`, then restart `niwari.service`:

   ```bash
   systemctl --user restart niwari.service
   ```

5. Confirm `/niwari/home/deploy` (members) and `/niwari/admin/deploy`
   (administrators) are available after login and check
   `journalctl --user -u unitgate.service` if they are not. The old screen
   path `/niwari/deploy` returns 404; `/niwari/deploy/api/*` is unchanged.

The default socket in the examples is
`/run/user/1000/unitgate/unitgate.sock` and the example
`NIWARI_DEPLOY_TOKEN_FILE` uses `/home/you`; replace `1000` with `id -u` and
`/home/you` with your gateway user's home if they differ.

## Verification status

These instructions were checked against the unit files in this repository.
Starting the Quadlet/service units, enabling lingering, configuring rootless
Podman and Tailscale Serve, and running the timers were **not** executed in a
clean host environment as part of this documentation change. Verify each
step with `systemctl --user status <unit>`, `systemctl --user list-timers`,
and the unit logs (`journalctl --user -u <unit>`) on the target host.
