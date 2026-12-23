# Deployment integration (`niwamon`)

Install/operate the optional host-side deployment integration, migrate `gateway.env` into the `niwamon` secret store, and see [deploy/niwamon/README.md](../deploy/niwamon/README.md) for the generic core (architecture, Unix socket API, manifest schema, permissions, deploy flow, tests, limitations), [security.md](security.md#niwamon-threat-model) for the threat model, and [migration.md](migration.md) for previous host agent names and paths.

## Overview

- **Generic core (independent of Niwari)**: `cmd/niwamon` + `internal/deployer` (client `internal/deployer/client`). Unix socket only; fixed menu: `deploy(service, branch)`, `status(job)`, `logs(job)`, `rollback(service)`, `restart`/`start`/`stop`/`status` on allowed units, and secret management/injection. No arbitrary commands or `systemctl` arguments.
- **Niwari adapter**: `internal/deploy` (`niwamon` client), `internal/server/deploy.go` + `templates/deploy.html`, and `deploy_requests` in `internal/store` supply authentication, roles, CSRF, approvals, screens, and Niwari audit. `NIWARI_DEPLOY_SOCKET` + `NIWARI_DEPLOY_TOKEN_FILE` enable the integration; when unset every route returns 404 and no links appear.
- **Administrators**: `/niwari/admin/deploy` lists all requests/jobs and starts deploys, rollbacks, approvals, and rejections. Form endpoints: `POST /niwari/admin/deploy`, `POST /niwari/admin/deploy/rollback`, `POST /niwari/admin/deploy/requests/{id}/approve`, `POST /niwari/admin/deploy/requests/{id}/reject` (state changes need CSRF). JSON API paths are unchanged: `GET /niwari/deploy/api/jobs/{id}` and `/niwari/deploy/api/jobs/{id}/logs`.
- **Members/agents**: `POST /niwari/home/deploy/requests` and own requests/job details at `/niwari/home/deploy` (CSRF required); `GET /niwari/deploy/api/requests` and `/requests/{id}` show own requests and linked job status. Direct deploy, approve/reject, rollback, and other users' requests/logs return 403/404.
- **Approval boundary**: member requests persist as `pending`; administrator approval atomically moves to `approving` and sends `deploy` to `niwamon`; on call failure it returns to `pending`.
- **Durability**: jobs run asynchronously on `niwamon`; state/logs persist on the host, Niwari stores only the job ID. After a Niwari restart, results appear in both deploy lists/details.
- **Secrets**: the `niwari` caller has no `secrets.admin`/`secrets.use` capability; secret values never appear in Niwari screens, APIs, audit, or job logs.
- **Niwari audit**: `deploy_start`, `deploy_start_failed`, `deploy_rollback`, `deploy_rollback_failed`, `deploy_request_create`, `deploy_request_approve`, `deploy_request_approve_failed`, `deploy_request_reject`. Permission mapping: [security.md](security.md#mapping-to-the-deployment-integration).

```mermaid
flowchart TD
  M[Member/agent] -->|POST /niwari/home/deploy/requests| P[deploy_requests: pending]
  P -->|admin approve| A[atomic: approving]
  A -->|POST /v1/deploy to niwamon| J[async host job + persisted logs]
  A -->|call fails| P
  P -->|admin reject| R[rejected + audit]
  J --> S[/niwari/admin/deploy + own list/API/]
  J -->|failure| F[failed/rolled_back + audit]
```

## Installing niwamon on the host

Host prerequisites are in [setup.md](setup.md#requirements); examples assume the checkout is `~/src/niwari`.

1. **Build**:
   ```bash
   cd ~/src/niwari && make build   # static, trimpath bin/niwari, bin/niwari-cli, bin/niwac, bin/niwamon, bin/image-update, bin/otari-model-sync
   ./bin/niwamon --help
   # or individually:
   CGO_ENABLED=0 go build -trimpath -o bin/niwamon ./cmd/niwamon
   ```
The manifest `build =` runs directly on the host, bypasses the Makefile, and must set `CGO_ENABLED=0` itself. Include `-trimpath` and all commands: `["env","CGO_ENABLED=0","go","build","-trimpath","-o","bin/","./cmd/niwari","./cmd/niwamon","./cmd/niwac"]` so `bin/niwamon` is refreshed for idle self-update and host paths are not embedded. Optional `test = [...]` (same fixed argv) runs after merge and before build; failure resets `target_branch` and stops without restarting; omit to skip.
2. **Config, tokens, directories** (tokens/toml `0600`, dirs `0700`):
   ```bash
   umask 077
   mkdir -p ~/.config/niwamon/services ~/.local/share/niwamon
   openssl rand -base64 32 > ~/.config/niwamon/operator.token
   openssl rand -base64 32 > ~/.config/niwamon/niwari.token
   chmod 600 ~/.config/niwamon/*.token
   cp deploy/niwamon/niwamon.toml.example ~/.config/niwamon/niwamon.toml
   # adjust socket path if UID != 1000
   chmod 600 ~/.config/niwamon/niwamon.toml
   ```
`niwari.token` must be readable by the Niwari process (owned by the gateway user); `operator.token` is for the host CLI. New clients need their own `[[caller]]` and token with minimal capabilities. All `niwamon` commands accept `--config`; fallback is `$NIWAMON_CONFIG`, then `~/.config/niwamon/niwamon.toml` (the unit passes it explicitly).
3. **Per-service manifests**: copy examples to `~/.config/niwamon/services/{niwari,otari}.toml` and adjust `repo`, `unit`, `health_url`, `test`, `build`, `units`, `operations`. Deploys fast-forward `target_branch` or create a merge commit (`git merge --no-edit`); conflicts abort and fail without changing/restarting the service. To try integration without touching `gateway.env`, remove `env_file`, `[[secret]]`, and unneeded `[env]` entries; complete secret import before enabling `[[secret]]`. Any systemd user unit works with `unit`, `units`, and `operations`; empty `operations` denies all direct start/stop/restart/status. Use a 2xx Otari `health_url`; `otari.container` using `latest` cannot roll back an old image with `podman pull` ([limitations](../deploy/niwamon/README.md#known-limitations)).
4. **Systemd user unit**:
   ```bash
   mkdir -p ~/.config/systemd/user
   ln -sf ~/src/niwari/deploy/niwamon/niwamon.service ~/.config/systemd/user/niwamon.service
   systemctl --user daemon-reload && systemctl --user enable --now niwamon.service
   systemctl --user status niwamon.service
   ls -l "$XDG_RUNTIME_DIR/niwamon/niwamon.sock"   # 0600
   ./bin/niwamon services --config ~/.config/niwamon/niwamon.toml
   ```
The unit sets `PATH=%h/.local/share/mise/shims:/usr/local/bin:/usr/bin:/bin`; add your Go path if needed. Startup validates `niwamon.toml`, manifests, and token modes; check `journalctl --user -u niwamon.service` for errors. The sample socket is `/run/user/1000/niwamon/niwamon.sock` (`id -u`).
5. **Secrets** (when migrating; pass values via file/stdin to avoid history):
   ```bash
   printf '%s' "$VALUE" | ./bin/niwamon secret set \
     --config ~/.config/niwamon/niwamon.toml niwari/NIWARI_OTARI_MASTER_KEY
   ./bin/niwamon secret import-env --config ~/.config/niwamon/niwamon.toml \
     --file ~/.config/niwari/gateway.env --prefix niwari/ --dry-run
   ./bin/niwamon secret import-env --config ~/.config/niwamon/niwamon.toml \
     --file ~/.config/niwari/gateway.env --prefix niwari/
   ./bin/niwamon secret list --config ~/.config/niwamon/niwamon.toml
   ```
`secret set --grant alice=read,bob=update ... <name>` sets ACLs; the creator is `operator` (include `operator` yourself if needed, e.g. `--grant operator=read,update,delete`).
6. **Adapter config**: restart Niwari after ensuring the running binary has the integration; add to `~/.config/niwari/gateway.env` (not secrets; use actual home/UID):
   ```dotenv
   NIWARI_DEPLOY_SOCKET=/run/user/1000/niwamon/niwamon.sock
   NIWARI_DEPLOY_TOKEN_FILE=/home/you/.config/niwamon/niwari.token
   NIWARI_DEPLOY_CALLER=niwari
   NIWARI_DEPLOY_TIMEOUT=15s
   ```
Apply with `systemctl --user restart niwari.service`. Confirm `/niwari/home/deploy` (members) and `/niwari/admin/deploy` (admins); retired pre-split `/niwari/` paths return 404, only `/niwari/deploy/api/*` stays.
7. **Approval/API example**:
   ```bash
   BASE=https://niwari.example.ts.net:8443
   curl -fsS -c jar -d 'username=example&password=…' "$BASE/niwari/login" -o /dev/null
   CSRF=$(curl -fsS -b jar "$BASE/niwari/home" | sed -n 's/.*name="csrf-token" content="\([^"]*\)".*/\1/p')
   curl -fsS -b jar -H "X-CSRF-Token: $CSRF" -H 'Content-Type: application/json' \
     -d '{"service":"niwari","branch":"feature/my-change","reason":"fix"}' \
     "$BASE/niwari/home/deploy/requests"
   curl -fsS -b jar "$BASE/niwari/deploy/api/requests"
   curl -fsS -b jar "$BASE/niwari/deploy/api/requests/<drq_id>"
   curl -fsS -c admin.jar -d 'username=admin&password=…' "$BASE/niwari/login" -o /dev/null
   ACSRF=$(curl -fsS -b admin.jar "$BASE/niwari/admin/deploy" | sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' | head -n1)
   curl -fsS -b admin.jar -H "X-CSRF-Token: $ACSRF" -X POST \
     "$BASE/niwari/admin/deploy/requests/<drq_id>/approve" -o /dev/null -w '%{http_code}\n'
   curl -fsS -b admin.jar -H "X-CSRF-Token: $ACSRF" -H 'Content-Type: application/json' \
     -d '{"service":"niwari","branch":"feature/my-change"}' "$BASE/niwari/admin/deploy"
   curl -fsS -b admin.jar "$BASE/niwari/deploy/api/jobs/<job_id>"
   curl -fsS -b admin.jar "$BASE/niwari/deploy/api/jobs/<job_id>/logs"
   curl -fsS -b admin.jar -H "X-CSRF-Token: $ACSRF" -H 'Content-Type: application/json' \
     -d '{"service":"niwari"}' "$BASE/niwari/admin/deploy/rollback"
   ```
Host CLI: `./bin/niwamon deploy|unit|status|logs|jobs|services|audit|secret` with `--config ~/.config/niwamon/niwamon.toml` (e.g. `deploy --service niwari --branch feature/my-change --actor operator`, `unit --service niwari --action status --actor operator`, `status|logs <job_id>`, `audit --limit 50`).

## Existing credential locations and staged migration

| Location | Mode | Contents |
|---|---|---|
| `~/.config/niwari/gateway.env` | 0600 | `EnvironmentFile` for `niwari.service`: DB/BaseURL plus `NIWARI_LLM_API_KEY`, `NIWARI_OTARI_MASTER_KEY`, `NIWARI_OTARI_SIGNIN_PASSWORD`, etc.; `otari-model-sync` also reads it |
| `~/.config/niwari/services.toml` | 0600 | Service definitions; `env` may hold secrets, proxy `password_env` references gateway.env |
| `~/.config/niwari/{niwari,otari}-admin.txt` | 0600 | Initial admin/operator records (not read by service) |
| `~/.config/niwari/niwac.toml` | 0644 | `niwac` routes/passthrough (never values; safe to commit) |
| `~/.local/share/niwari/niwac/` | 0700 | `niwac` CA (`ca.pem` 0644, `ca-key.pem` 0600) and `token.key` (0600) |
| `~/.local/share/niwari/master.key` | 0600 | Key encrypting credentials in `gateway.db` (`NIWARI_MASTER_KEY` target) |
| `~/.local/share/niwari/gateway.db` | 0600 | Sessions, encrypted backend/registered secrets, per-user LLM keys |
| Podman volume `otari` | Podman | Otari provider API keys and database |

Migrate in stages without breaking existing files/units:

1. **Keep current setup**: `niwamon` never reads/modifies `gateway.env`, `services.toml`, or systemd units. Install with `env_file`/`[[secret]]` removed from `niwari.toml`; this enables deployment while keeping `EnvironmentFile=gateway.env`.
2. **Import (optional, later)**: `secret import-env --file ~/.config/niwari/gateway.env --prefix niwari/ [--dry-run]` copies values without changing `gateway.env`. Only simple single-line `KEY=VALUE` (`export`, quotes, comments supported) is handled; multi-line values or variable expansion require individual `secret set`.
3. **Manifest**: set `env_file = "~/.local/share/niwamon/rendered/niwari.env"`, put non-secret values in `[env]` (including `NIWARI_DEPLOY_SOCKET`/`TOKEN_FILE`), and reference `gateway.env` variables through `[[secret]]`.
4. **Drop-in switch**: copy `deploy/niwamon/niwari-env.dropin.conf` to `~/.config/systemd/user/niwari.service.d/10-deployer-env.conf`; run `systemctl --user daemon-reload`; next deploy/restart uses `rendered/niwari.env`. Deploy or `systemctl --user restart niwari.service`, verify `/healthz` and logs; on failure remove the drop-in and reload. After verification remove moved secrets from `gateway.env`.
5. **Caveats**: `otari-model-sync` still reads `gateway.env` and rewrites `NIWARI_LLM_MODELS`; after full migration change its target to the secret store (`secret set ... niwari/NIWARI_LLM_MODELS` + redeploy) or update the tool. Do not delete `gateway.env` before migration is complete. Container `env` in `services.toml` is a separate layer managed by Niwari.
