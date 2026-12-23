# Niwari

<p align="center">
  <img src="internal/server/static/niwari-icon-512.png" alt="Niwari icon" width="112" height="112">
</p>

Niwari is a small, single-host Go gateway that keeps AI agents out of the host home directory and gives each user an isolated per-service work environment inside a tailnet.

## What it is and why

- **Agents stay in containers**: each user/service runs in a rootless Podman container with persistent `/data` plus explicit administrator mounts; the host home is hidden by default.
- **Humans decide users and permissions**: administrators manage users, roles, and per-user allow/deny overrides. Deny wins; only explicitly permitted operations pass. Agents use ordinary user accounts, not a separate model.
- **Files move through `/data/transfer/`**: use `/niwari/transfer` or `/niwari/home/files` to exchange files with an agent. The workspace itself is not exposed; this is not file sharing between users.
- **Production changes need human approval**: members/agents submit deploy requests; administrators approve them. Approved changes run from a fixed menu on the host by `niwamon` within the systemd user units and operations allowed by a manifest; arbitrary commands and `systemctl` arguments are rejected.
- **Tailnet-only, single host**: the gateway listens on `127.0.0.1`, is published through Tailscale Serve, and is restricted by Tailscale ACLs. Small static Go binaries (`niwari`, `niwari-cli`, `niwac`, `niwamon`) + SQLite + rootless Podman.

Niwari does not expose the host home, share files between users, let agents operate production directly, terminate TLS for internet exposure, or serve as a hardened multi-host sandbox. See [docs/security.md](docs/security.md) for boundaries, assumptions, RBAC, audit, and threat models.

## Quick start

Prerequisites, images, host units, and verification are in [docs/setup.md](docs/setup.md).

1. Prepare Linux with rootless Podman, Tailscale, Go 1.26+, `make`, and any images from [docs/setup.md](docs/setup.md#images).
2. `make build` creates `bin/niwari`, `bin/niwari-cli`, `bin/niwac`, `bin/niwamon`, `bin/image-update`, and `bin/otari-model-sync`.
3. Create `~/.config/niwari/gateway.env` (0600) with at least:
   ```dotenv
   NIWARI_BASE_URL=https://niwari.example.ts.net:8443
   NIWARI_COOKIE_SECURE=true
   ```
4. Load it, create the first administrator, and start the gateway:
   ```bash
   set -a; . ~/.config/niwari/gateway.env; set +a
   ./bin/niwari bootstrap --username admin
   ./bin/niwari serve
   ```
Open the printed one-time `/niwari/setup?token=...` URL (15 minutes), set the password, then sign in at `/niwari/login`.
5. Publish with Tailscale Serve and restrict access with Tailscale ACLs:
   ```bash
   tailscale serve --bg --https=8443 127.0.0.1:8080
   ```
6. For continuous operation, install the units in [docs/setup.md](docs/setup.md#host-installation-order).

## Documentation

| Document | Contents |
|---|---|
| [docs/setup.md](docs/setup.md) | Requirements, builds, dsh/Hermes images, first-time setup, host unit order, Otari, model-sync and image-update timers |
| [docs/configuration.md](docs/configuration.md) | Environment variables, secrets/state paths, `services.toml`, LLM/Otari, OpenTelemetry, shared directory |
| [docs/operations.md](docs/operations.md) | Routes/screens, service switching, PWA, multilingual UI, passkeys, view-as, control panel, transfer API, idle/retention, users |
| [docs/cli.md](docs/cli.md) | `niwari-cli` token setup, commands, `--json` output, exit codes, transfer/secret/env/approval workflows |
| [docs/security.md](docs/security.md) | Trust boundaries, assumptions, limitations, RBAC/roles/permissions, audit, deployment threat model |
| [docs/niwac-secret-proxy.md](docs/niwac-secret-proxy.md) | `niwac` route/passthrough TOML, injection formats, approvals, secret storage/RBAC, container environment, security assumptions |
| [docs/deploy.md](docs/deploy.md) | Installing `niwamon`, Niwari adapter, approval flow, credential migration |
| [docs/migration.md](docs/migration.md) | Host migration runbooks for previous deployment-agent names, paths, tokens, and rollback |
| [docs/development.md](docs/development.md) | Static analysis/hooks, Go/Rapid tests, Podman integration, E2E, Quint, self-hosting through Niwari |
| [deploy/README.md](deploy/README.md) | Deployment asset index: units, Containerfiles, network, timers |
| [deploy/niwamon/README.md](deploy/niwamon/README.md) | Generic `niwamon` core reference: architecture, socket API, manifests, permissions, deploy flow, tests, limitations |
| [spec/README.md](spec/README.md) | Quint state models for auth and instances |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Development workflow and project checks |
| [SECURITY.md](SECURITY.md) | Private vulnerability reporting |

Examples: [deploy/services.example.toml](deploy/services.example.toml), [deploy/niwamon/niwamon.toml.example](deploy/niwamon/niwamon.toml.example), and [deploy/niwamon/services](deploy/niwamon/services/).

## License

MIT License. See [LICENSE](LICENSE).
