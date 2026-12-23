# Deployment assets

Host-side deployment assets for Niwari. Procedures and references live in:

- [docs/setup.md](../docs/setup.md) — requirements, builds, images, first-time setup, host systemd/Quadlet order, Otari, model-sync and image-update timers.
- [docs/deploy.md](../docs/deploy.md) — optional `niwamon` deployment integration: installation, adapter configuration, credential migration, approval flow.
- [docs/migration.md](../docs/migration.md) — host migration runbooks for previous deployment-agent names and paths.
- [docs/configuration.md](../docs/configuration.md) — environment variables, secrets/state paths, `services.toml`, LLM/Otari, telemetry, shared directory.
- [docs/security.md](../docs/security.md) — trust boundaries, permissions, audit, threat models.
- [deploy/niwamon/README.md](niwamon/README.md) — generic `niwamon` core reference: architecture, Unix socket API, manifests, permissions, deploy flow, tests, limitations.

Examples assume the checkout is `~/src/niwari` and `systemctl --user` runs as the gateway's Unix user. Unit files hardcode `%h/src/niwari`; adjust `WorkingDirectory`/`ExecStart` if your checkout differs.

## Assets

| Asset | Purpose |
|---|---|
| [`niwari-llm.network`](niwari-llm.network) | Shared Podman network (`niwari-llm`) connecting service containers to Otari by DNS name |
| [`otari.container`](otari.container) | Podman Quadlet unit for Otari, API published on loopback |
| [`niwari.service`](niwari.service) | systemd user service running `bin/niwari serve` with `gateway.env` |
| [`cmd/otari-model-sync`](../cmd/otari-model-sync), [`.service`](otari-model-sync.service), [`.timer`](otari-model-sync.timer) | Daily OpenCode Go contributor-model sync (`bin/otari-model-sync`) |
| [`cmd/image-update`](../cmd/image-update), [`.service`](image-update.service), [`.timer`](image-update.timer) | Weekly Otari/OpenCode/dsh image refresh with rollback (`bin/image-update`) |
| [`dsh.Containerfile`](dsh.Containerfile) | DeepSeek Harness fork image (`localhost/dsh-web:local`) |
| [`hermes.Containerfile`](hermes.Containerfile), [`hermes-entrypoint.sh`](hermes-entrypoint.sh), [`nginx-niwari.conf`](nginx-niwari.conf) | Official Hermes Agent image adapted for Niwari single sign-in |
| [`opencode-dev.Containerfile`](opencode-dev.Containerfile) | Optional development image (`localhost/opencode-dev:local`) for self-hosting |
| [`services.example.toml`](services.example.toml) | Complete `~/.config/niwari/services.toml` example (OpenCode, dsh, Hermes, proxy services) |
| [`niwamon/niwamon.service`](niwamon/niwamon.service), [`niwamon/niwamon.toml.example`](niwamon/niwamon.toml.example) | Generic `niwamon` agent systemd unit and configuration example |
| [`niwamon/services/niwari.toml.example`](niwamon/services/niwari.toml.example), [`niwamon/services/otari.toml.example`](niwamon/services/otari.toml.example) | Per-service manifests for `niwamon` |
| [`niwamon/niwari-env.dropin.conf`](niwamon/niwari-env.dropin.conf) | Optional Niwari drop-in switching to `niwamon`'s rendered env file |

See [docs/setup.md](../docs/setup.md#host-installation-order) and [docs/deploy.md](../docs/deploy.md#installing-niwamon-on-the-host).
