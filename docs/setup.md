# Setup and host installation

Requirements, builds, first-time setup, and host-side systemd user services, Podman Quadlet units, and timers. Configuration variables: [configuration.md](configuration.md); deployment: [deploy.md](deploy.md). Examples assume checkout `~/src/niwari`, gateway `https://niwari.example.ts.net:8443`, config `~/.config/niwari/`, and unit files hardcode `%h/src/niwari`; adjust paths/`WorkingDirectory`/`ExecStart` as needed.

## Requirements

- Linux with rootless Podman 6+ for the gateway Unix user (`podman info` reports rootless; user namespaces and subordinate UID/GID ranges configured).
- Go 1.26+ and `make` (e.g. `mise use -g go@1.26.0`).
- systemd user manager with lingering so services/timers run without login and start at boot:
  ```bash
  loginctl enable-linger "$USER"
  loginctl show-user "$USER" -p Linger   # expect: Linger=yes
  ```
- Tailscale connected, with permission to configure `tailscale serve` (`sudo` if not a Tailscale operator). Niwari is published only through Tailscale Serve and restricted by Tailscale ACLs.
- Git, OpenSSL (tokens).
- Go toolchain visible to `niwamon.service` through `%h/.local/share/mise/shims` on `PATH`; otherwise extend `Environment=PATH=...` in its unit.
- Built binaries (`make build`), local service images used (dsh, Hermes, optional opencode-dev), and `~/.config/niwari/gateway.env` (0600).

## Build

Module path `github.com/mijime-slops/niwari`.

```bash
cd ~/src/niwari
make build   # static, trimpath bin/niwari, bin/niwari-cli, bin/niwac, bin/niwamon, bin/image-update, bin/otari-model-sync via CGO_ENABLED=0
CGO_ENABLED=0 go build -trimpath -o bin/niwac ./cmd/niwac      # individually
CGO_ENABLED=0 go build -trimpath -o bin/niwamon ./cmd/niwamon
CGO_ENABLED=0 go build -trimpath -o bin/niwari-cli ./cmd/niwari-cli
CGO_ENABLED=0 go build -trimpath -o bin/niwari ./cmd/niwari
CGO_ENABLED=0 go build -trimpath -o bin/image-update ./cmd/image-update
CGO_ENABLED=0 go build -trimpath -o bin/otari-model-sync ./cmd/otari-model-sync
```

The `build =` command in `deploy/niwamon/services/niwari.toml.example` runs directly bypassing the Makefile, so it must set `CGO_ENABLED=0`, include `-trimpath` (so binaries do not embed host paths), and build all three, e.g. `["env","CGO_ENABLED=0","go","build","-trimpath","-o","bin/","./cmd/niwari","./cmd/niwamon","./cmd/niwac"]`. Including `./cmd/niwamon` lets it self-update after an idle deploy. Static binaries avoid host C-library dependencies.

`niwari serve` finds `niwac` next to `niwari` by default; override the mounted host path with `NIWARI_NIWAC_BIN` (container `/usr/local/bin/niwac`). With mise, `.mise.toml` pins Go/golangci-lint/lefthook: `mise install`.

## Images

### dsh image

Default `localhost/dsh-web:local`; [`deploy/dsh.Containerfile`](../deploy/dsh.Containerfile) builds a fork of [shiguredo/deepseek-harness](https://github.com/shiguredo/deepseek-harness) at `DSH_FORK_COMMIT` (not the `@deepseek-ai/dsh` npm package).

```bash
cd ~/src/niwari
podman build -f deploy/dsh.Containerfile -t localhost/dsh-web:local .
```

Update by changing `DSH_FORK_COMMIT` and rebuilding (a few minutes, ~4.5GB). The optional weekly `image-update.timer` refreshes Otari/OpenCode/dsh and pins via `~/.config/niwari/image-update.env` ([Image update timer](#image-update-timer)). Set `NIWARI_DSH_IMAGE` to use another image; it must support Node 24.22.3+ or 26.13.1+ and Linux x64 native addons. The image includes mise, so repos under `/data/workspace` install toolchains per `.mise.toml` (`mise install` first time); installs go into the instance volume under `/data` and survive recreation. Go/other toolchains are not baked in.

### Hermes Agent image

[`deploy/hermes.Containerfile`](../deploy/hermes.Containerfile) adapts the official [`nousresearch/hermes-agent`](https://hub.docker.com/r/nousresearch/hermes-agent):

```bash
cd ~/src/niwari
podman build -f deploy/hermes.Containerfile -t localhost/hermes-agent:local .
```

Upstream expects root under s6 and rejects arbitrary `--user`, while Niwari runs as `1000:1000` with read-only root and writable `/data`. The derived image replaces s6 with a small non-root launcher, keeps state under `/data`, and runs the dashboard on loopback `127.0.0.1:9119`. nginx listens on the service port, checks the per-instance Basic credential Niwari injects (`OPENCODE_PASSWORD`), and proxies loopback so Hermes' own login form is unused; nginx presents a loopback `Host`/`Origin` to Hermes' DNS-rebinding guard (using `dashboard.public_url` would satisfy the guard but re-enable Hermes' login). Definition: `hermes` block in [`deploy/services.example.toml`](../deploy/services.example.toml), root service with `path = "/"` and `aliases = ["/hermes"]` (absolute assets). First boot copies rendered `config_file` to `/data/config.yaml` (points at Niwari's OpenAI-compatible endpoint, key `${NIWARI_LLM_API_KEY}`); later dashboard edits survive. Set messaging credentials (e.g. Gmail IMAP/SMTP) from the dashboard or shell API after login. Data includes sessions, memories, skills, cron jobs, and `.env` secrets — back up the instance volume like the gateway DB.

Example `idle_timeout = "2h"`; Hermes gateway also runs cron/mail polling — raise it (e.g. `"8760h"`) or keep the instance running for scheduled work. Stopped containers/`/data` are deleted after `NIWARI_STOPPED_RETENTION` (default 7 days); raise it or set `0` to disable cleanup if data must persist. Pinned to upstream `v0.23.6` manifest digest; update tag/digest and rebuild to follow upstream.

### Optional development image

Build per [development.md](development.md#developing-niwari-through-niwari).

## First-time setup

Order: (1) build binaries/images; (2) check Tailscale URL and write `~/.config/niwari/gateway.env` (0600); (3) bootstrap admin via one-time URL; (4) start and check `/healthz`; (5) publish with Tailscale Serve + ACLs; (6) install host units in order (stop any foreground `niwari serve` first); (7) sign in and create users ([operations.md](operations.md#creating-users)).

```bash
tailscale status   # examples use https://niwari.example.ts.net:8443
umask 077 && mkdir -p ~/.config/niwari && chmod 700 ~/.config/niwari
cat > ~/.config/niwari/gateway.env <<'EOF'
NIWARI_BASE_URL=https://niwari.example.ts.net:8443
NIWARI_COOKIE_SECURE=true
EOF
chmod 600 ~/.config/niwari/gateway.env
set -a; . ~/.config/niwari/gateway.env; set +a
./bin/niwari bootstrap --username admin   # open printed /niwari/setup?token=... (15m, once)
./bin/niwari serve                        # listens 127.0.0.1:8080
tailscale serve --bg --https=8443 127.0.0.1:8080
curl -fsS http://127.0.0.1:8080/healthz
```

Typical minimal environment for a full installation (real credentials only in this file, never Git; layout/backup/rotation in [configuration.md](configuration.md#secrets-and-state)):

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
# Example model IDs; replace with the models served by your LLM gateway.
NIWARI_LLM_MODEL=<default-model-id>
NIWARI_LLM_MODELS=<default-model-id>,<another-model-id>
NIWARI_IDLE_TIMEOUT=2h
```

## Host installation order

Skip unused components:

1. **Otari Quadlet** (`niwari-llm.network` → `otari.container` → `otari.service`): Niwari declares `Wants=`/`After=otari.service`; model sync talks to Otari.
2. **Niwari** (`niwari.service`): finish first-time setup; stop foreground serve.
3. **Model sync timer** (`otari-model-sync.timer`): after Otari+Niwari run and OpenCode Go provider configured in Otari; reads `gateway.env` and restarts Niwari on model list changes.
4. **Image update timer** (`image-update.timer`): after initial Otari, OpenCode, dsh images/services work; optional but recommended for weekly refresh and rollback.
5. **niwamon** (`niwamon.service`, optional): install/configure before adding `NIWARI_DEPLOY_*` to `gateway.env` and restarting Niwari; follow [docs/deploy.md](deploy.md), or [docs/migration.md](migration.md) if a previous deployment agent is still running.

## Otari

Managed by Podman Quadlet; source of truth [`otari.container`](../deploy/otari.container), joining shared [`niwari-llm.network`](../deploy/niwari-llm.network) with network alias `otari`. Service containers attach to `niwari-llm` and reach `http://otari:8000/api/v1` (no host IP). Otari publishes API on loopback for host-side Niwari, sync script, and health checks.

```bash
mkdir -p ~/.config/containers/systemd
ln -sf ~/src/niwari/deploy/niwari-llm.network ~/.config/containers/systemd/niwari-llm.network
ln -sf ~/src/niwari/deploy/otari.container ~/.config/containers/systemd/otari.container
systemctl --user daemon-reload
systemctl --user enable --now otari.service
systemctl --user status otari.service
# after changing either Quadlet source:
systemctl --user daemon-reload && systemctl --user restart otari.service
```

`gateway.env`: `NIWARI_LLM_BASE_URL=http://otari:8000/api/v1`, `NIWARI_LLM_NETWORK=niwari-llm`, `NIWARI_OTARI_ADMIN_URL=http://127.0.0.1:8000/api/v1`. Provider credentials, models, pricing, API keys live in the Otari dashboard and persistent `otari` Podman volume, not `gateway.env`. With `NIWARI_OTARI_MASTER_KEY` set (default `auto` key mode), Niwari mints a separate Otari user/budget/API key per user on first use and stores the encrypted key in the DB; the master key stays in `gateway.env`, never containers. `NIWARI_LLM_API_KEY` is needed only for shared mode or explicit shared fallback. Restrict models on the dashboard Hosted providers page; optional `NIWARI_OTARI_ALLOWED_MODELS` pushes a key-level allow-list that does not apply to models served only through a hosted provider instance. Admins override monthly budget per user on the user detail page (blank = `NIWARI_LLM_USER_BUDGET_USD`, `0` = no cap for that user).

No extra port is needed for the dashboard: with backend `otari`, Niwari automatically adds an admin-only `otari` root proxy service (`/otari` or card) making the SPA their default root at origin root. With `NIWARI_OTARI_SIGNIN_EMAIL`/`NIWARI_OTARI_SIGNIN_PASSWORD` set, Niwari signs the administrator in server-side and hands over the dashboard session (no Otari login form); otherwise Otari's own sign-in remains. Dashboard/management upstreams derive from `NIWARI_OTARI_ADMIN_URL` (default `NIWARI_LLM_BASE_URL`); set admin URL to `http://127.0.0.1:8000/api/v1` to keep gateway traffic on loopback while containers use the shared network name. Per-user keys/model restrictions/dashboard: [configuration.md](configuration.md#connecting-to-an-llm-gateway-such-as-otari). The retired `NIWARI_OTARI_PROXY_ADDR` must be removed from `gateway.env` and `tailscale serve`; startup warns if still present.

## Niwari

Unit [`niwari.service`](../deploy/niwari.service), installed as symlink. Complete first-time setup and stop any foreground `niwari serve` first.

```bash
mkdir -p ~/.config/systemd/user
ln -sf ~/src/niwari/deploy/niwari.service ~/.config/systemd/user/niwari.service
systemctl --user daemon-reload
systemctl --user enable --now niwari.service
systemctl --user status niwari.service
curl -fsS http://127.0.0.1:8080/healthz
```

Runtime configuration lives outside the repository at `~/.config/niwari/gateway.env` (gateway user only). The unit uses `EnvironmentFile=%h/.config/niwari/gateway.env` and `WorkingDirectory=%h/src/niwari`. After unit changes: `systemctl --user daemon-reload && systemctl --user restart niwari.service`. Ensure port 8080 is free. Logs: `journalctl --user -u niwari.service -f`, `podman ps --filter name=niwari-`, `podman logs -f <container-name>`. dsh's launch URL contains a token issued at process start — mind who can read `podman logs`. CSRF failure audit: [security.md](security.md#audit-log).

## Model sync timer

`otari-model-sync` units keep OpenCode Go contributor models allowed without manual dashboard work. Install after Otari+Niwari run and OpenCode Go provider is configured in Otari. The oneshot reads `~/.config/niwari/gateway.env` directly (needs `NIWARI_LLM_BASE_URL`, `NIWARI_OTARI_MASTER_KEY`, model variables) and restarts `niwari.service` only when `NIWARI_LLM_MODELS` changes. Timer runs daily 00:00 local time ±10 minutes, `Persistent=true` (catches up after missed boot).

```bash
ln -sf ~/src/niwari/deploy/otari-model-sync.service ~/.config/systemd/user/otari-model-sync.service
ln -sf ~/src/niwari/deploy/otari-model-sync.timer ~/.config/systemd/user/otari-model-sync.timer
systemctl --user daemon-reload && systemctl --user enable --now otari-model-sync.timer
systemctl --user list-timers otari-model-sync.timer
```

[`otari-model-sync`](../cmd/otari-model-sync) behavior:

- Enable every roster model whose id contains `contributor` on the OpenCode Go hosted provider; fill missing prices using the built-in defaults (`-free` suffix → $0/$0, otherwise an example $0.10/$0.20 per 1M; edit the constants in [`internal/modelsync/modelsync.go`](../internal/modelsync/modelsync.go) to match your provider's current pricing; existing prices untouched). Free-tier ids are deliberately not managed: the upstream endpoint rejects them (410/400).
- Switch serving off for ids in `NIWARI_MODEL_SYNC_EXCLUDE` (`gateway.env`, comma-separated; e.g. older contributor model ids to retire).
- Rewrite `NIWARI_LLM_MODELS` as operator non-matching models + sorted managed set; restart Niwari only if changed; no-op writes nothing.

Check `journalctl --user -u otari-model-sync.service`, or plan with `bin/otari-model-sync --dry-run`. New upstream free/contributor models are picked up next run; retire unwanted ones via the exclude list. Provider name defaults to `OpenCode Go`, override with `NIWARI_MODEL_SYNC_PROVIDER`.

## Image update timer

`image-update` units refresh Otari, OpenCode, and dsh weekly Sunday 04:00 local (±15 min, `Persistent=true`). Enable after initial images/services work.

```bash
ln -sf ~/src/niwari/deploy/image-update.service ~/.config/systemd/user/image-update.service
ln -sf ~/src/niwari/deploy/image-update.timer ~/.config/systemd/user/image-update.timer
systemctl --user daemon-reload && systemctl --user enable --now image-update.timer
systemctl --user list-timers image-update.timer
```

Runs [`bin/image-update`](../cmd/image-update) (source [`internal/imageupdate`](../internal/imageupdate)) with optional `~/.config/niwari/image-update.env` (0600; unit uses `EnvironmentFile=-` so it may be absent): `OTARI_PIN` (image ref/digest; empty follows `:latest`), `OPENCODE_PIN` (release version/base image; empty latest), `DSH_PIN` (40-char fork commit; empty fork HEAD), `IMAGE_UPDATE_PRUNE=0` (skips cleanup of stale updater tags/unused OpenCode base tags/dangling images, enabled by default), plus optional `OTARI_HEALTH_URL`, `IMAGE_UPDATE_STATE_DIR`, `IMAGE_UPDATE_HEALTH_TIMEOUT`, `IMAGE_UPDATE_BUILD_TIMEOUT`, `IMAGE_UPDATE_PULL_TIMEOUT`, `DSH_FORK_REPO`, `PODMAN_BIN`, `SYSTEMCTL_BIN`, `GITHUB_TOKEN`.

```mermaid
flowchart TD
  S[image-update run] --> O[Otari: pull pinned/latest to versioned tag]
  O --> OC[Start temporary container + fresh volume on spare loopback port]
  OC --> OH{/api/v1/health 2xx?}
  OH -- yes --> OT[Re-point stable tag, restart otari.service, live health check]
  OT -- fail --> OR[Restore previous tag, restart, record rollback]
  S --> B[OpenCode/dsh: build candidate temp tag from release/pin/fork HEAD]
  B --> BC[Isolated preflight container + service health]
  BC --> BT[Re-point stable tag; dsh also checks 'dsh web:' token line]
  S --> R[Cleanup stale release/candidate tags, unused opencode base tags, dangling images]
```

- **Otari**: pulls `docker.io/mzdotai/otari:latest` (or `OTARI_PIN`) to a versioned tag; temporary container + fresh volume on a spare loopback port; checks `/api/v1/health`; on success re-points stable tag, restarts `otari.service`, checks live endpoint (`OTARI_HEALTH_URL`, default `http://127.0.0.1:8000/api/v1/health`). Failure restores previous tag, restarts, records rollback. Restart briefly interrupts in-flight LLM requests.
- **OpenCode/dsh**: build candidate under temporary tag, isolated preflight container + health (dsh also checks `dsh web:` token line), then re-point `localhost/opencode-dev:local` / `localhost/dsh-web:local` and keep old image under `:release-<id>`.
- **Running sessions**: Niwari does not restart/remove running containers on tag change. A stopped container compares image ID with the tag on next cold start and is recreated from the new image keeping `/data`; active sessions stay on the old image until idle stop.
- **Cleanup**: stale updater release/candidate tags beyond current/previous are removed; unused `ghcr.io/anomalyco/opencode:*` base tags are dropped (current and previous kept); `podman image prune -f` removes dangling images. Tags referenced by a container wait; volumes are never touched.

Logs go to journald and `~/.local/state/niwari-image-update/` (`updates.log`, `runs.jsonl`, `last-run.json`, `state.json`, last build log per service). Failed update/rollback exits non-zero, marking the oneshot failed (`systemctl --user --failed`). Operate manually:

```bash
journalctl --user -u image-update.service
bin/image-update --dry-run
bin/image-update --service opencode --dry-run
bin/image-update --rollback opencode
```

`--rollback <service>` restores the recorded previous image: repoints stable tag for OpenCode/dsh (takes effect next cold start); for Otari also restarts and health-checks. Versioned tags/state preserve the previous image until a later successful update prunes it.

## Verification status

Instructions were checked against repository unit files. Starting Quadlet/service units, lingering, rootless Podman, Tailscale Serve, and timers depend on the target host; verify each with `systemctl --user status <unit>`, `systemctl --user list-timers`, and `journalctl --user -u <unit>` on that host.
