# Deployment assets

This directory contains the host-side deployment assets for Niwari. The
installation and operating procedures live in the documentation:

- [docs/setup.md](../docs/setup.md) — requirements, builds, service images,
  first-time setup, host systemd/Quadlet installation order, Otari, and the
  model-sync and image-update timers.
- [docs/deploy.md](../docs/deploy.md) — optional `unitgate` deployment
  integration: installation, adapter configuration, credential migration,
  approval flow, and the `unitdeploy` migration runbook.
- [docs/configuration.md](../docs/configuration.md) — environment variables,
  secrets/state paths, `services.toml`, LLM/Otari, telemetry, and shared
  directory.
- [docs/security.md](../docs/security.md) — trust boundaries, permissions,
  audit, and threat models.
- [deploy/unitgate/README.md](unitgate/README.md) — generic `unitgate` core
  reference: architecture, Unix socket API, manifests, permissions, deploy
  flow, tests, and limitations.

The examples assume the repository is checked out at `~/src/niwari` and that
`systemctl --user` runs as the gateway's Unix user. The unit files hardcode
`%h/src/niwari`; adjust `WorkingDirectory` and `ExecStart` if your checkout
is elsewhere.

## Assets

| Asset | Purpose |
|---|---|
| [`niwari-llm.network`](niwari-llm.network) | Shared Podman network (`niwari-llm`) connecting service containers to Otari by DNS name |
| [`otari.container`](otari.container) | Podman Quadlet unit for Otari, publishing its API on loopback |
| [`niwari.service`](niwari.service) | systemd user service running `bin/niwari serve` with `gateway.env` |
| [`otari-model-sync.py`](otari-model-sync.py), [`otari-model-sync.service`](otari-model-sync.service), [`otari-model-sync.timer`](otari-model-sync.timer) | Daily OpenCode Go contributor model synchronization |
| [`image-update.py`](image-update.py), [`image-update.service`](image-update.service), [`image-update.timer`](image-update.timer) | Weekly refresh of Otari, OpenCode, and dsh images with rollback |
| [`dsh.Containerfile`](dsh.Containerfile) | Builds the DeepSeek Harness fork image (`localhost/dsh-web:local`) |
| [`hermes.Containerfile`](hermes.Containerfile), [`hermes-entrypoint.sh`](hermes-entrypoint.sh), [`nginx-niwari.conf`](nginx-niwari.conf) | Adapts the official Hermes Agent image for Niwari with a single sign-in |
| [`opencode-dev.Containerfile`](opencode-dev.Containerfile) | Optional development image (`localhost/opencode-dev:local`) for self-hosting |
| [`services.example.toml`](services.example.toml) | Complete example `~/.config/niwari/services.toml`, including OpenCode, dsh, Hermes, and proxy-service examples |
| [`unitgate/unitgate.service`](unitgate/unitgate.service), [`unitgate/unitgate.toml.example`](unitgate/unitgate.toml.example) | Generic `unitgate` agent systemd unit and configuration example |
| [`unitgate/services/niwari.toml.example`](unitgate/services/niwari.toml.example), [`unitgate/services/otari.toml.example`](unitgate/services/otari.toml.example) | Per-service deployment manifests for `unitgate` |
| [`unitgate/niwari-env.dropin.conf`](unitgate/niwari-env.dropin.conf) | Optional Niwari systemd drop-in switching to unitgate's rendered environment file |

See [docs/setup.md](../docs/setup.md#host-installation-order) for the ordered
installation procedure and [docs/deploy.md](../docs/deploy.md#installing-unitgate-on-the-host)
for setting up `unitgate`.
