# Niwari

Niwari is a small, single-host Go gateway that keeps AI agents from working
directly on the host home directory and provides an isolated work environment
per user inside a tailnet.

## What it is and why

Niwari keeps agent filesystem work inside per-user, per-service rootless
Podman containers while humans retain control over users, permissions, files,
secrets, and production changes.

- **Agents stay in containers** — An agent runs inside a per-user, per-service
  container whose filesystem scope is the persistent `/data` volume plus any
  mounts an administrator explicitly configures. The host home directory is
  not visible by default.
- **Humans decide users and permissions** — Administrators create users and
  grant operation-level permissions through roles and per-user allow/deny
  overrides. Deny wins, and only explicitly permitted operations pass. Agents
  log in with a user account, so there is no separate permission model for
  agents.
- **Files move through the transfer space** — Use `/data/transfer/` through
  the `/niwari/transfer` API or `/niwari/home/files` to exchange files with
  an agent. The whole workspace is not exposed through the API; this is not
  file sharing between users.
- **Production changes need human approval** — Agents and members submit
  deploy requests; approved changes are executed from a fixed menu by the
  host-side `unitgate` core within the systemd user units and operations
  allowed by a manifest. Arbitrary commands and arbitrary `systemctl`
  arguments are not accepted.
- **Tailnet-only, single host** — The gateway listens on `127.0.0.1` and is
  published inside the tailnet with Tailscale Serve and restricted by
  Tailscale ACLs. The design fits on one host with small static Go binaries
  (`niwari`, `niwac`, `unitgate`), SQLite, and rootless Podman.

Niwari does not hand the host home directory to agents, provide file sharing
between users, let agents operate production directly, terminate TLS for
internet exposure, or act as a hardened multi-host sandbox. See
[docs/security.md](docs/security.md) for boundaries, trust assumptions, RBAC,
audit, and threat models.

## Quick start

Full prerequisites, image builds, host systemd/Quadlet installation, timers,
and verification are in [docs/setup.md](docs/setup.md). In short:

1. Prepare Linux with rootless Podman, Tailscale, Go 1.26+, `make`, and
   optional images from [docs/setup.md](docs/setup.md#images).
2. Build static binaries with `make build` (creates `bin/niwari`,
   `bin/niwac`, and `bin/unitgate`).
3. Create `~/.config/niwari/gateway.env` (mode 0600) with at least:

   ```dotenv
   NIWARI_BASE_URL=https://niwari.example.ts.net:8443
   NIWARI_COOKIE_SECURE=true
   ```

4. Load that file, create the first administrator, and start the gateway:

   ```bash
   set -a
   . ~/.config/niwari/gateway.env
   set +a
   ./bin/niwari bootstrap --username admin
   ./bin/niwari serve
   ```

   Open the printed one-time `/niwari/setup?token=...` URL (valid for 15
   minutes), set the password, then sign in at `/niwari/login`.

5. Publish the gateway with Tailscale Serve and restrict access with Tailscale
   ACLs:

   ```bash
   tailscale serve --bg --https=8443 127.0.0.1:8080
   ```

6. For continuous operation, install the host units in the documented order
   ([docs/setup.md](docs/setup.md#host-installation-order)).

## Documentation

| Document | Contents |
|---|---|
| [docs/setup.md](docs/setup.md) | Requirements, build, dsh/Hermes images, first-time setup, host systemd/Quadlet order, Otari, model sync and image update timers |
| [docs/configuration.md](docs/configuration.md) | Environment variable reference, secrets and state paths, `services.toml`, LLM/Otari setup, OpenTelemetry, shared directory |
| [docs/operations.md](docs/operations.md) | Screens, routes, PWA, service behavior, multilingual UI, passkeys, view-as, control panel, transfer API, idle/retention, creating users |
| [docs/security.md](docs/security.md) | Trust boundaries, security assumptions, limitations, RBAC, roles, permissions, audit, deployment threat model |
| [docs/niwac-secret-proxy.md](docs/niwac-secret-proxy.md) | `niwac` route and passthrough TOML, injection formats, approvals, secret storage/RBAC, container environment, security assumptions |
| [docs/deploy.md](docs/deploy.md) | Installing and migrating `unitgate`, Niwari adapter integration, approval flow, host credential migration, unitdeploy migration runbook |
| [docs/development.md](docs/development.md) | Static analysis/hooks, Go/Rapid tests, Podman integration tests, E2E, Quint, self-hosting Niwari through Niwari |
| [deploy/README.md](deploy/README.md) | Deployment asset index for units, Containerfiles, network and timers |
| [deploy/unitgate/README.md](deploy/unitgate/README.md) | Generic `unitgate` core reference: architecture, Unix socket API, manifests, generic permissions, deploy flow, tests, limitations |
| [spec/README.md](spec/README.md) | Quint state models for auth and instances |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Contribution workflow and development checks |
| [SECURITY.md](SECURITY.md) | Private vulnerability reporting channel |

Configuration examples: [deploy/services.example.toml](deploy/services.example.toml),
[deploy/unitgate/unitgate.toml.example](deploy/unitgate/unitgate.toml.example),
and the per-service manifests under [deploy/unitgate/services](deploy/unitgate/services/).

## License

MIT License. See [LICENSE](LICENSE).
