# unitgate (generic limited systemd user unit operation / deployment core)

`unitgate` is a generic host-side agent for operating only the systemd user
units allowed by a manifest. It is a single Go binary and **listens only on a
Unix socket**. It has no arbitrary command execution API; it exposes only a
fixed menu (deploy, rollback, `restart` / `start` / `stop` / `status` for
allowed units, job status and logs, and secret management).

This code lives in the Niwari repository, but **the core (`internal/deployer`)
does not depend on Niwari**. Niwari is one client adapter that provides
authentication, UI, and the approval flow (`internal/deploy`,
`internal/server/deploy.go`, and `deploy_requests` in `internal/store`). Other
clients can use the same Unix socket API.

- Generic core: `cmd/unitgate` + `internal/deployer` (plus `internal/deployer/client`)
- Niwari integration adapter: `internal/deploy` (Unix socket client), `internal/server/deploy.go` + `templates/deploy.html`, and `deploy_requests` in `internal/store`
- Configuration and unit examples: `deploy/unitgate/`

## Architecture and package boundaries

```text
Clients (multiple expected; Niwari is one of them)
  ├─ Host CLI: unitgate ...
  ├─ Niwari adapter: /niwari/home/deploy + /niwari/admin/deploy
  │                  (login/admin/CSRF/approval/UI/audit)
  └─ Other clients (any caller token + capabilities)
        │
        │ Unix socket (0600) / HTTP+JSON
        │ X-Unitgate-Caller / X-Unitgate-Token
        ▼
┌──────────────────────────────────────────────────────────────┐
│ unitgate core (systemd --user, host)                         │
│ Does not know Niwari packages, environment variables, or URLs│
│                                                              │
│  SO_PEERCRED + caller token authentication / capabilities    │
│  Manifest (services/<name>.toml)                             │
│    - repo / target_branch / build / unit / units / operations│
│    - health_url / rollback / env_file / [[secret]]           │
│  Fixed-menu API:                                             │
│    deploy / rollback / unit(restart|start|stop|status)       │
│    jobs / logs / services / audit / secrets                  │
│  Job persistence, async execution, service/repo locks        │
│  SecretStore (AES-256-GCM, per-secret ACL, audit, redaction) │
│  audit.jsonl (who/when/what/result; values never recorded)   │
└───────┬──────────────────────────────┬───────────────────────┘
        │ systemctl --user             │ git / build / health
        ▼                              ▼
  only allowed units             ~/src/.../<repo>
  restart/start/stop/status      ff-only merge → build → env injection (0600)
                                 → restart → health → automatic rollback
```

### Directory layout (single repository)

```text
niwari/
  cmd/niwari/                      # Niwari gateway
  cmd/unitgate/main.go             # generic unitgate serve / CLI
  internal/deployer/               # generic core (independent of Niwari)
    config.go                      # callers, tokens, paths
    manifest.go                    # per-service manifest validation
    envfile.go                     # dotenv parsing, EnvironmentFile rendering
    secrets.go                     # encrypted SecretStore, per-secret ACL
    audit.go                       # append-only JSONL audit log, redaction
    engine.go                      # jobs, git/build/health/rollback, unit ops
    server.go                      # Unix socket HTTP API, authentication
    types.go                       # job and type definitions
  internal/deployer/client/        # client for the generic core
  internal/deploy/                 # Niwari adapter → unitgate socket client
  internal/server/deploy.go        # Niwari screens/API, authorization, approval, audit
  internal/server/templates/deploy.html
  internal/store/store.go          # deploy_requests table
  deploy/unitgate/
    unitgate.service               # systemd --user unit example
    unitgate.toml.example          # unitgate configuration example
    services/niwari.toml.example   # service manifest example (Niwari)
    services/otari.toml.example    # service manifest example (Otari Quadlet)
    niwari-env.dropin.conf         # Niwari gateway.env switch drop-in example
    README.md                      # this file
```

### Host state files

By default these live under `~/.local/share/unitgate/` (0700).

| Path | Mode | Contents |
|---|---|---|
| `master.key` | 0600 | AES-256 key for SecretStore (generated on first start) |
| `secrets.dat` | 0600 | AES-256-GCM ciphertext (no plaintext values) |
| `jobs/<job>.json` | 0600 | Job state (service, unit/action, branch, actor, result, commit) |
| `jobs/<job>.log` | 0600 | Execution log; secret values are replaced with `***` before writing |
| `generations/<service>.json` | 0600 | Successful generation `current` / `previous` / history (up to 10) |
| `audit.jsonl` | 0600 | Audit log (deploy/rollback/unit/secret operations and denials) |
| `rendered/<service>.env` | 0600 | EnvironmentFile injected into the unit at deploy time (configured by the manifest) |

The Unix socket defaults to `$XDG_RUNTIME_DIR/unitgate/unitgate.sock`
(directory 0700, socket 0600). There is no TCP listener.

## API (fixed menu)

All API calls are JSON over HTTP on the Unix socket. The headers
`X-Unitgate-Caller` and `X-Unitgate-Token` authenticate the caller, and
`SO_PEERCRED` verifies that the connection is from the same UID. There is no
API for arbitrary commands, disallowed units, or disallowed actions.

| Method/path | Required capability | Behavior |
|---|---|---|
| `GET /v1/healthz` | (same UID only) | Health check |
| `GET /v1/services` | `jobs.read` | Non-secret manifest metadata (including unit, allowed units, and allowed operations) |
| `POST /v1/deploy` | `deploy` | Start an asynchronous deploy with `{service, branch, actor}`. 202/409 |
| `POST /v1/rollback` | `rollback` | Asynchronously roll back to the previous successful generation with `{service, actor}` |
| `POST /v1/unit` | `unit.control` | Fixed operation on an allowed unit with `{service, action, unit?, actor}`. `action` is only `restart` / `start` / `stop` / `status` |
| `GET /v1/jobs?service=&limit=` | `jobs.read` | List jobs (newest first) |
| `GET /v1/jobs/{id}` | `jobs.read` | Job state (including unit status output) |
| `GET /v1/jobs/{id}/logs` | `jobs.read` | Redacted logs (text/plain) |
| `GET /v1/audit?limit=` | `audit.read` | Audit log (newest first) |
| `GET /v1/secrets` | `secrets.admin` | Secret metadata only (no values) |
| `POST /v1/secrets` | Create: `secrets.admin` / update: `secrets.use` + the secret's `update` ACL / ACL change: `secrets.admin` | Create or update `{name, value, permissions?}` |
| `GET /v1/secrets/{name}` | `secrets.use` + the secret's `read` ACL | Return the value |
| `DELETE /v1/secrets/{name}` | `secrets.use` + the secret's `delete` ACL | Delete |

### Fixed unit operations (restart / start / stop / status)

- `POST /v1/unit` accepts only actions listed in the manifest's `operations`.
- If the target unit is omitted, the manifest's `unit` is used. If specified,
  it must be included in `units` (the effective unit list, which includes
  `unit`).
- Execution is fixed to `systemctl --user restart <unit>` / `start` / `stop`;
  status is fixed to `systemctl --user status --no-pager <unit>`. No extra
  arguments can be passed.
- For `status`, `systemctl` exit code 3 (inactive/stopped) is treated as a
  normal status result, and its output is stored in the job's `output` and log.
- Unit operations are also persisted and audited as asynchronous jobs
  (`operation: "unit"`, `unit`, `action`) and are mutually exclusive with
  deployments through the same service/repository lock.
- CLI examples:

  ```bash
  ./bin/unitgate unit --config ~/.config/unitgate/unitgate.toml \
    --service niwari --action status --actor operator
  ./bin/unitgate unit --config ~/.config/unitgate/unitgate.toml \
    --service niwari --action restart
  ./bin/unitgate status --config ~/.config/unitgate/unitgate.toml <job_id>
  ./bin/unitgate logs   --config ~/.config/unitgate/unitgate.toml <job_id>
  ```

### Manifest (per service, stored on the host)

`~/.config/unitgate/services/<name>.toml`. The filename and `name` must
match. It cannot be changed through the API.

| Field | Required | Description |
|---|---|---|
| `name` | ✓ | `^[a-z][a-z0-9-]{0,31}$` |
| `repo` | ✓ | Absolute path to the target git repository (`~/` is expanded) |
| `target_branch` | ✓ | Fast-forward merge target (usually `main`) |
| `build` | ✓ | Fixed argv array (for example `["env","CGO_ENABLED=0","go","build","-o","bin/niwari","./cmd/niwari"]`). Not a shell. It bypasses the Makefile, so set `CGO_ENABLED=0` explicitly for static builds |
| `unit` | ✓ | Primary unit restarted on deploy (any systemd **user** `.service` unit) |
| `units` | | Additional units allowed for direct operations (combined with `unit` into the effective unit list) |
| `operations` | | Actions allowed for direct operations: a subset of `restart` / `start` / `stop` / `status`. If omitted, all direct operations are denied (restart within a deploy is still allowed) |
| `health_url` | ✓ | Health check URL (http/https; credentials in the URL are forbidden) |
| `rollback` | ✓ | Currently only `"git"` (`git reset --hard` to the previous commit, then rebuild, restart, and re-check health) |
| `description` | | Display description |
| `daemon_reload` | | Run `systemctl --user daemon-reload` before restarting (for example after Quadlet changes) |
| `health_method` | | `GET` (default) or `HEAD` |
| `health_timeout` | | Default `30s` |
| `health_interval` | | Default `500ms` |
| `build_timeout` | | Default `10m` |
| `restart_timeout` | | Default `60s` |
| `env_file` | Required when referencing secrets | Absolute path of the EnvironmentFile to inject (`~/` is expanded). Rewritten atomically with mode 0600 |
| `[env]` | | Non-secret static environment variables (single-line values only) |
| `[[secret]]` | | `env = "ENV_NAME"` and `name = "name in the secret store"` |

See `deploy/unitgate/services/niwari.toml.example` and
`deploy/unitgate/services/otari.toml.example` for examples. If you omit
`env_file` and `[[secret]]`, deployments can use the existing
`niwari.service` `EnvironmentFile=gateway.env` as-is (staged adoption before
moving secrets into the store).

### Deploy flow

1. Acquire the service and repository locks (per service and per repository;
   concurrent execution returns 409 with the running job ID)
2. Validate input: service exists, branch name (regex plus
   `git check-ref-format --branch`), the branch is not `target_branch`, and
   referenced secrets exist
3. Verify the working tree is clean and on `target_branch`
4. Verify the source branch exists and that `HEAD` is its ancestor
   (fast-forwardable) with `git merge-base --is-ancestor`
5. Run `git merge --ff-only --no-edit <source>`. If fast-forward is not
   possible, fail without changing the repository
6. Run the `build` argv in a fixed current directory. The build environment is
   allow-listed and **does not receive secrets or caller tokens**
7. Resolve the manifest's secret references from SecretStore and atomically
   write `env_file` with mode 0600 (values never appear in logs, APIs, or
   audit)
8. If `daemon_reload` is true, run `systemctl --user daemon-reload`, then
   `systemctl --user restart <unit>`
9. Poll `health_url` until it returns 2xx
10. Record the generation on success. On failure:
    - validation/merge failure: the service is unchanged and the job is `failed`
    - build/injection failure: reset the repository to the previous commit and
      mark `failed` (the service is not restarted)
    - restart/health-check failure: reset to the previous commit and rebuild,
      re-inject, restart, and re-check health. If that succeeds the job is
      `rolled_back`; if rollback also fails it is `failed`
11. Persist job state/logs and the audit log. Execution is asynchronous, so it
    continues even if the HTTP client (Niwari, etc.) disconnects or restarts

A manual `rollback(service)` follows the same procedure to the saved
`previous` generation. If rollback fails, it attempts to restore the original
generation.

## Permission model

### Generic core (Unix socket callers)

Callers are defined in `unitgate.toml` under `[[caller]]` with a name, a
token file (0600), and capabilities. Any client can be added.

| Capability | Meaning |
|---|---|
| `deploy` | `POST /v1/deploy` |
| `rollback` | `POST /v1/rollback` |
| `unit.control` | `POST /v1/unit` (only manifest-allowed units/actions) |
| `jobs.read` | View services / jobs / logs |
| `secrets.admin` | Create/list secrets and change ACLs |
| `secrets.use` | read/update/delete existing secrets (also requires the per-secret ACL) |
| `audit.read` | View audit log |

Example definitions:
- `operator` (host CLI): `deploy`, `rollback`, `unit.control`, `jobs.read`, `secrets.admin`, `secrets.use`, `audit.read`
- `niwari` (Niwari adapter): only `deploy`, `rollback`, `jobs.read`. It is granted neither secret capabilities nor `unit.control` (they can be added through another client or an explicit configuration change, but the Niwari UI currently exposes only deploy/rollback/approval)

### Secrets

Secrets are controlled by two layers: **global capabilities** and
**per-secret ACLs**.

- Per-secret ACL: subset of `principal -> [read, update, delete]`
- Create: requires `secrets.admin`. If the creator omits `permissions`, all permissions are granted to the creator
- Update: `secrets.use` + the secret's `update` ACL
- Read: `secrets.use` + the secret's `read` ACL
- Delete: `secrets.use` + the secret's `delete` ACL
- Changing permissions: `secrets.admin`
- `GET /v1/secrets` returns only metadata (name, ACL, updated time), never values
- Audit log: `secret_create` / `secret_update` / `secret_read` / `secret_delete` / `secret_list`, with denials as `denied`. Records caller, time, secret name, and result only; **values are never logged**
- Job logs and audit logs replace every value in SecretStore (longest first) with `***` before writing
- Encryption: AES-256-GCM (`master.key`, mode 0600). `secrets.dat` contains no plaintext
- Injection: immediately before a deploy restart, only the manifest's `[[secret]]` entries are written atomically to `env_file` with mode 0600. They are never passed to the build environment
- The secret management API is not exposed to the Niwari adapter (no capabilities)

### Niwari adapter side (screens/APIs)

| Operation | member / agent | admin (human) |
|---|---|---|
| View `/niwari/home/deploy` (member) / `/niwari/admin/deploy` (admin) | Own requests and owned job details only | All requests, services, jobs, and service info |
| Request deploy `POST /niwari/home/deploy/requests` | Yes (CSRF required) | Yes |
| Direct deploy `POST /niwari/admin/deploy` | No (403) | Yes (CSRF required) |
| Approve/reject request `POST /niwari/admin/deploy/requests/{id}/approve` `/reject` | No (403) | Yes (CSRF required) |
| Rollback `POST /niwari/admin/deploy/rollback` | No (403) | Yes (CSRF required) |
| Job status/logs `GET /niwari/deploy/api/jobs/*` | No (403) | Yes |
| Own request and linked job status `GET /niwari/deploy/api/requests/{id}` | Yes (own only; others 404) | Yes (all) |
| Secret values | No path | No path |
| Generic unit operations | Not exposed in Niwari UI (core API/CLI follow the permission model above) | Same |

- Approval atomically transitions `pending → approving → approved` in the
  database to prevent double approval. If the unitgate call fails, the
  request returns to `pending`.
- Niwari sends calls to unitgate only from handlers authorized by an
  administrator session. Member/agent requests are stored in the
  `deploy_requests` table, and the administrator's approval action invokes the
  same `deploy` call.
- Audit log (Niwari SQLite): `deploy_start`, `deploy_start_failed`,
  `deploy_rollback`, `deploy_rollback_failed`, `deploy_request_create`,
  `deploy_request_approve`, `deploy_request_approve_failed`,
  `deploy_request_reject`.

### Existing Niwari credential locations and migration notes

Existing storage locations (a deployment survey; **values are not shown or changed**):

| Location | Mode | Contents |
|---|---|---|
| `~/.config/niwari/gateway.env` | 0600 | `EnvironmentFile` for `niwari.service`. Holds `NIWARI_LLM_API_KEY`, `NIWARI_OTARI_MASTER_KEY`, `NIWARI_OTARI_SIGNIN_PASSWORD` and other secrets together with DB/BaseURL settings. `deploy/otari-model-sync.py` also reads it |
| `~/.config/niwari/services.toml` | 0600 | Container service definitions. `env` may hold service secrets; proxy `password_env` references a variable name in `gateway.env` |
| `~/.config/niwari/niwari-admin.txt`, `otari-admin.txt` | 0600 | Initial admin/operator records (not read by the service) |
| `~/.config/niwari/niwac.toml` | 0644 | `niwac` secret-proxy route allow-list (hosts, paths, methods, secret names; never secret values) |
| `~/.local/share/niwari/niwac/` | 0700 | `niwac` dedicated CA (`ca.pem` 0644, `ca-key.pem` 0600) and proxy token key (`token.key` 0600) |
| `~/.local/share/niwari/master.key` | 0600 | Key encrypting credentials in `gateway.db` (target of `NIWARI_MASTER_KEY`) |
| `~/.local/share/niwari/gateway.db` | 0600 | Sessions, encrypted backend secrets, registered secrets, per-user LLM keys |
| Podman volume `otari` | Managed by Podman | Otari provider API keys and database |

Migration approach (**staged migration that does not break existing files or
units**):

1. **Keep the current setup for now**: unitgate does not automatically read
   or modify `gateway.env`, `services.toml`, or systemd units. For the first
   step, follow the installation procedure with `env_file` and `[[secret]]`
   removed from `niwari.toml`; this enables only the deployment integration
   while keeping the existing `EnvironmentFile=gateway.env`.
2. **Import into the secret store (optional, later)**: copy
   `~/.config/niwari/gateway.env` into the new encrypted store without
   changing the original file.
   ```bash
   # First check variable names only (values are not displayed)
   ./bin/unitgate secret import-env --config ~/.config/unitgate/unitgate.toml \
     --file ~/.config/niwari/gateway.env --prefix niwari/ --dry-run
   # Import into the new store (0600, encrypted; gateway.env is untouched)
   ./bin/unitgate secret import-env --config ~/.config/unitgate/unitgate.toml \
     --file ~/.config/niwari/gateway.env --prefix niwari/
   ```
   `import-env` handles only simple single-line `KEY=VALUE` entries (with
   `export `, quotes, and comments supported). Multi-line values and variable
   expansion are not supported; set those individually with `secret set` if
   needed.
3. **Prepare the manifest**: as in
   `deploy/unitgate/services/niwari.toml.example`, set
   `env_file = "~/.local/share/unitgate/rendered/niwari.env"`, put non-secret
   values in `[env]`, and reference the variables from `gateway.env` through
   `[[secret]]`. Put `NIWARI_DEPLOY_SOCKET` / `NIWARI_DEPLOY_TOKEN_FILE` in
   `[env]` as non-secret values.
4. **Switch over (drop-in)**: keep the existing `niwari.service` and replace
   its `EnvironmentFile` with a drop-in (for example, copy
   `deploy/unitgate/niwari-env.dropin.conf` to
   `~/.config/systemd/user/niwari.service.d/10-deployer-env.conf`).
   ```bash
   systemctl --user daemon-reload
   # rendered/niwari.env is used from the next deploy/restart
   ```
   Deploy (or run `systemctl --user restart niwari.service`) and verify
   `/healthz` and the logs. If there is a problem, remove the drop-in and run
   `daemon-reload` to return to `gateway.env`. After verification you can
   remove moved secrets from `gateway.env` (see the note below).
5. **Note (existing integration)**: `deploy/otari-model-sync.py` currently
   reads `gateway.env` directly and rewrites `NIWARI_LLM_MODELS`. After a full
   migration, either change the sync target to the unitgate secret store
   (`secret set ... niwari/NIWARI_LLM_MODELS` plus redeploy) or update the
   sync script. Do not delete `gateway.env` before the migration is complete.
   Container `env` in `services.toml` is a separate layer managed by Niwari;
   unitgate does not touch it.

## Threat model (what is protected if an agent goes rogue)

Assumptions: the agent (for example, Muse) logs in with a Niwari member
account, runs inside a container, and can modify only its workspace under
`~/src`. Restrict the agent's reachability to Niwari with Tailscale ACLs. The
host Unix user (the gateway user) is inside the trust boundary. The generic
core does not depend on any specific client's authentication scheme.

### Protected

| Attack/operation | Result |
|---|---|
| Agent runs arbitrary commands or arbitrary systemd operations through the API | Not possible. The API accepts only `service`/`branch`/`action`/allowed units; commands, units, and actions are fixed by the host manifest allow-list |
| start/stop/restart/status of a disallowed unit | Not possible. Units not in `units`/`unit` return 400; actions not in the manifest's `operations` also return 400 |
| A client without the capability performs unit operations | Not possible. Requires the `unit.control` capability (not granted to the Niwari adapter caller by default) |
| Agent deploys/rolls back directly | Not possible (member gets 403). The agent can only submit a request, which requires human admin approval |
| Agent reads secret values through APIs/UI/logs | Not possible. No Niwari role has a secret-read API, and the unitgate `niwari` caller has no secret capabilities. Job logs and audit logs redact values |
| Agent views other users' requests, jobs, or logs | Not possible (own requests and job status only; others return 404/403) |
| Agent forces a merge other than into `main` or rewrites history | unitgate runs `--ff-only` merges only on a clean working tree on `target_branch`. Non-fast-forward, dirty trees, or other branches fail. Branch names are validated by regex plus git checks to reject option injection and similar attacks |
| Agent creates a restart loop | Concurrent deploys/unit operations are mutually exclusive per service/repository. However, a member can create many requests (see limitations below) |
| Agent reads `gateway.env` | Containers are assumed not to mount the host home directory (Niwari's existing boundary). unitgate's socket/token/state are also under the home directory and invisible to containers |
| Agent reads plaintext secrets from disk | `secrets.dat` is encrypted. Plaintext secrets remain inside `master.key` and host-user permissions (see below) |

### Not protected / remaining risks

- **Compromise of the host Unix user**: unitgate, Niwari, and builds run as
  the same Unix user. Arbitrary code execution as that user on the host can
  read `master.key`, `secrets.dat`, token files, and `gateway.env`. The
  generic core is trusted code outside the container boundary.
- **Arbitrary build execution**: The manifest is trusted 0600 host
  configuration, but if the `build` command invokes repository scripts (such
  as `make`), agent-edited code runs with host user privileges. The sample
  calls `go build` directly. Build sandboxing is not implemented.
- **Approved code contents**: A fast-forwardable branch approved by an
  administrator is built and deployed as-is. There is no code review or
  commit-signature verification in unitgate. An agent can commit an edited
  worktree directly to a branch; the administrator's approval is the final
  human gate.
- **Compromise of the Niwari process or an admin session**: Hijacking an
  administrator cookie or the Niwari process allows direct deployment. This is
  separate from the agent's member permissions, but leaking admin privileges
  crosses the boundary. Leaking another caller token of the generic core
  allows operations within that token's capabilities.
- **Use of secrets by the target service**: Injected secrets are of course
  readable by the target service process. Secrets passed to Niwari user
  containers (such as per-user LLM keys) are Niwari's responsibility;
  unitgate only handles the host unit's EnvironmentFile.
- **Secret value remnants**: `rendered/<service>.env` (0600) keeps old/current
  values until the next deploy. Updating a secret does not automatically
  re-render or restart the service. After `secret delete`, the value remains
  in the file until the next deploy; redeploy or delete the file manually if
  needed.
- **Tailscale ACLs**: Restricting which devices and users can reach Niwari is
  a deployment responsibility. Until an ACL limits agents to Niwari, reachable
  devices can log in or submit requests as a member (deploy still requires
  approval).
- **Audit log integrity**: `audit.jsonl` is append-only with no rotation,
  signing, or WORM protection. It can be modified by the host Unix user.

## Installation

The following steps are performed on the host by the operator. See
[`../README.md`](../README.md#prerequisites) for the shared host prerequisites:
rootless Podman, Tailscale, Python 3, and a systemd user manager with
lingering enabled. The unit example assumes the repository is at
`~/src/niwari`; adjust `ExecStart` if your checkout differs.

### 1. Build

```bash
cd ~/src/niwari
make build   # builds static bin/niwari, bin/niwac, and bin/unitgate (CGO_ENABLED=0)
./bin/unitgate --help
```

Or build static binaries individually:

```bash
CGO_ENABLED=0 go build -o bin/unitgate ./cmd/unitgate
CGO_ENABLED=0 go build -o bin/niwari ./cmd/niwari
CGO_ENABLED=0 go build -o bin/niwac ./cmd/niwac
```

The `build =` command in `services/niwari.toml.example` runs `go build` directly through unitgate and bypasses the Makefile, so it must set `CGO_ENABLED=0` itself (the example uses `["env","CGO_ENABLED=0","go","build",...]`).

### 2. Configuration, tokens, and directories

```bash
umask 077
mkdir -p ~/.config/unitgate/services ~/.local/share/unitgate
openssl rand -base64 32 > ~/.config/unitgate/operator.token
openssl rand -base64 32 > ~/.config/unitgate/niwari.token
chmod 600 ~/.config/unitgate/*.token

cp deploy/unitgate/unitgate.toml.example ~/.config/unitgate/unitgate.toml
# Adjust the socket path in unitgate.toml if your UID is not 1000
# or if you use a different socket location.
chmod 600 ~/.config/unitgate/unitgate.toml
```

`niwari.token` must be readable by the Niwari process, so it must be mode
0600 owned by the gateway user. `operator.token` is for the host CLI. When
adding another client, add its own `[[caller]]` entry and token file and grant
only the minimum required capabilities.

All `unitgate` commands (`serve` and the host CLI) accept `--config`. When it
is omitted, they use `$UNITGATE_CONFIG` if set, otherwise
`~/.config/unitgate/unitgate.toml`. The systemd unit passes the default path
explicitly with `--config`.

### 3. Per-service manifests

```bash
cp deploy/unitgate/services/niwari.toml.example ~/.config/unitgate/services/niwari.toml
cp deploy/unitgate/services/otari.toml.example  ~/.config/unitgate/services/otari.toml
```

- Adjust `repo`, `unit`, `health_url`, `build`, `units`, and `operations` to
  your host's actual values (the examples assume the repository is at
  `~/src/niwari` and the gateway user's home is `/home/you`).
- **To try it first without changing the existing `gateway.env`**: remove the
  `env_file` line and `[[secret]]` blocks from `niwari.toml`, remove any
  unneeded `[env]` entries, and keep the existing `niwari.service`
  (`EnvironmentFile=%h/.config/niwari/gateway.env`) as-is.
- If you migrate to the secret store, complete the import in step 5 before
  enabling `[[secret]]`.
- Any systemd user unit can be managed with the same manifest format; specify
  `unit` (primary unit), `units` (additional allowed units), and `operations`
  (allowed actions) explicitly. If `operations` is empty, all direct
  start/stop/restart/status operations are denied.
- Adjust the `health_url` in `otari.toml.example` to a path where Otari
  returns 2xx. Note that if the image in `deploy/otari.container` is `latest`,
  `podman pull` cannot automatically roll back to an old image (see
  limitations below).

### 4. Install the systemd user service

```bash
mkdir -p ~/.config/systemd/user
ln -sf ~/src/niwari/deploy/unitgate/unitgate.service \
       ~/.config/systemd/user/unitgate.service
systemctl --user daemon-reload
systemctl --user enable --now unitgate.service
systemctl --user status unitgate.service
ls -l "$XDG_RUNTIME_DIR/unitgate/unitgate.sock"   # 0600
```

`unitgate.service` runs builds on the host and sets
`Environment=PATH=%h/.local/share/mise/shims:/usr/local/bin:/usr/bin:/bin`.
If `go` is installed outside those directories, update that line so the
service can run the manifest's build command.

On startup it validates `unitgate.toml`, manifests, and token-file
permissions. Check `journalctl --user -u unitgate.service` on errors. Check
the loaded service names from the host CLI:

```bash
./bin/unitgate services --config ~/.config/unitgate/unitgate.toml
```

### 5. Register secrets (when migrating)

Pass values through a file or standard input so they do not remain in shell
history.

```bash
# Set one value (from stdin; a trailing newline is stripped)
printf '%s' "$VALUE" | ./bin/unitgate secret set \
  --config ~/.config/unitgate/unitgate.toml niwari/NIWARI_OTARI_MASTER_KEY

# Import gateway.env in bulk (run --dry-run first to check names only)
./bin/unitgate secret import-env \
  --config ~/.config/unitgate/unitgate.toml \
  --file ~/.config/niwari/gateway.env --prefix niwari/ --dry-run
./bin/unitgate secret import-env \
  --config ~/.config/unitgate/unitgate.toml \
  --file ~/.config/niwari/gateway.env --prefix niwari/

# Check metadata (values are not displayed)
./bin/unitgate secret list --config ~/.config/unitgate/unitgate.toml
```

To grant permissions to other principals: `secret set --grant alice=read,bob=update ... <name>`
(the creator is `operator`; when permissions are specified, that ACL is set.
Include `operator` in the grants yourself if needed, for example
`--grant operator=read,update,delete`).

### 6. Configure the Niwari adapter integration

1. Make sure the running `bin/niwari` includes the deployment integration,
   then restart Niwari normally. (The deployment integration is part of this
   repository; if you use unitgate to deploy Niwari itself, follow the
   staged procedure above.)
2. Add the following to `~/.config/niwari/gateway.env` (these values are not
   secrets):
   ```dotenv
   NIWARI_DEPLOY_SOCKET=/run/user/1000/unitgate/unitgate.sock
   NIWARI_DEPLOY_TOKEN_FILE=/home/you/.config/unitgate/niwari.token
   NIWARI_DEPLOY_CALLER=niwari
   NIWARI_DEPLOY_TIMEOUT=15s
   ```
   Replace `/home/you` with the gateway user's home directory and `1000` with
   `id -u` if your UID differs. Keep the existing `gateway.env` settings.
   Apply with `systemctl --user restart niwari.service`.
3. Confirm that `/niwari/home/deploy` (members, own requests/request form)
   and `/niwari/admin/deploy` (administrators, global controls/requests/jobs)
   are visible after login. Retired pre-split screen paths under `/niwari/`
   intentionally return 404; only the existing JSON API at
   `/niwari/deploy/api/*` is unchanged.

### 7. Approval flow example (curl)

```bash
BASE=https://niwari.example.ts.net:8443

# Member/agent: log in and get the CSRF token
curl -fsS -c jar -d 'username=muse&password=…' "$BASE/niwari/login" -o /dev/null
CSRF=$(curl -fsS -b jar "$BASE/niwari/home" | sed -n 's/.*name="csrf-token" content="\([^"]*\)".*/\1/p')

# Submit a request (JSON)
curl -fsS -b jar -H "X-CSRF-Token: $CSRF" -H 'Content-Type: application/json' \
  -d '{"service":"niwari","branch":"feature/my-change","reason":"fix"}' \
  "$BASE/niwari/home/deploy/requests"

# Check your own requests and job status (API paths unchanged)
curl -fsS -b jar "$BASE/niwari/deploy/api/requests"
curl -fsS -b jar "$BASE/niwari/deploy/api/requests/<drq_id>"

# Administrator: log in again and approve (form or JSON; CSRF required)
curl -fsS -c admin.jar -d 'username=admin&password=…' "$BASE/niwari/login" -o /dev/null
ACSRF=$(curl -fsS -b admin.jar "$BASE/niwari/admin/deploy" | sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' | head -n1)
curl -fsS -b admin.jar -H "X-CSRF-Token: $ACSRF" -X POST \
  "$BASE/niwari/admin/deploy/requests/<drq_id>/approve" -o /dev/null -w '%{http_code}\n'

# Administrator: direct deploy / status / logs / rollback
curl -fsS -b admin.jar -H "X-CSRF-Token: $ACSRF" -H 'Content-Type: application/json' \
  -d '{"service":"niwari","branch":"feature/my-change"}' "$BASE/niwari/admin/deploy"
curl -fsS -b admin.jar "$BASE/niwari/deploy/api/jobs/<job_id>"
curl -fsS -b admin.jar "$BASE/niwari/deploy/api/jobs/<job_id>/logs"
curl -fsS -b admin.jar -H "X-CSRF-Token: $ACSRF" -H 'Content-Type: application/json' \
  -d '{"service":"niwari"}' "$BASE/niwari/admin/deploy/rollback"
```

Direct host CLI operations:

```bash
./bin/unitgate deploy --config ~/.config/unitgate/unitgate.toml \
  --service niwari --branch feature/my-change --actor operator
./bin/unitgate unit --config ~/.config/unitgate/unitgate.toml \
  --service niwari --action status --actor operator
./bin/unitgate status --config ~/.config/unitgate/unitgate.toml <job_id>
./bin/unitgate logs   --config ~/.config/unitgate/unitgate.toml <job_id>
./bin/unitgate audit  --config ~/.config/unitgate/unitgate.toml --limit 50
```

## Migrating from unitdeploy

Use this runbook when the host already runs the previous `unitdeploy` agent.
The rename changes the binary/command name, default configuration, state, and
systemd unit paths, the socket path, the configuration environment variable
(`UNITDEPLOY_CONFIG` → `UNITGATE_CONFIG`), and the HTTP authentication header
names (`X-Unitdeploy-*` → `X-Unitgate-*`). The Niwari adapter and the agent
must be switched together: an old Niwari binary cannot authenticate to
`unitgate`, and a new Niwari binary cannot authenticate to `unitdeploy`.

Perform the migration in a maintenance window. Stop new deploy requests first,
confirm there are no queued or running jobs, and do not run both agents at the
same time. Keep the old files and the backup until the new service has been
verified.

### Paths and names

| Old (`unitdeploy`) | New (`unitgate`) |
|---|---|
| `bin/unitdeploy` | `bin/unitgate` |
| `cmd/unitdeploy`, `deploy/unitdeploy/` | `cmd/unitgate`, `deploy/unitgate/` |
| `~/.config/unitdeploy/unitdeploy.toml` | `~/.config/unitgate/unitgate.toml` |
| `~/.config/unitdeploy/services/*.toml` | `~/.config/unitgate/services/*.toml` |
| `~/.config/unitdeploy/{operator,niwari}.token` | `~/.config/unitgate/{operator,niwari}.token` |
| `~/.local/share/unitdeploy/` | `~/.local/share/unitgate/` |
| `/run/user/1000/unitdeploy/unitdeploy.sock` | `/run/user/1000/unitgate/unitgate.sock` |
| `~/.config/systemd/user/unitdeploy.service` | `~/.config/systemd/user/unitgate.service` |

Replace UID `1000` in the socket path with `id -u` when it differs. The Niwari
environment variable names stay `NIWARI_DEPLOY_SOCKET`,
`NIWARI_DEPLOY_TOKEN_FILE`, `NIWARI_DEPLOY_CALLER`, and
`NIWARI_DEPLOY_TIMEOUT`; only the socket and token-file values move to the
`unitgate` paths.

### State policy

The recommended policy is to **copy** the whole old state directory to the new
location, leaving the old directory untouched for rollback:

```bash
mkdir -p ~/.local/share/unitgate
cp -a ~/.local/share/unitdeploy/. ~/.local/share/unitgate/
```

This preserves `master.key`, `secrets.dat`, job records, generation/rollback
history, the audit log, and `rendered/` environment files. Existing Niwari
request/job references and host-side rollback generations remain valid, and no
secrets have to be re-entered. Do not copy `master.key` without its matching
`secrets.dat` (or vice versa).

If the host intentionally starts with fresh state instead, skip that copy and
create/import the required secrets before starting `unitgate` or enabling any
manifest with `[[secret]]` entries. Old job/generation history will remain only
in the untouched old state directory and will not appear in the new service.

### Cutover

1. Freeze deploy activity and verify there is no active work. Before stopping
   Niwari, check `/niwari/admin/deploy` (global view) or `/niwari/home/deploy`
   for running or pending approved requests and
   list host jobs with:

   ```bash
   ./bin/unitdeploy jobs --config ~/.config/unitdeploy/unitdeploy.toml
   ```

   Wait until no job is running/queued, then stop Niwari and the old agent:

   ```bash
   systemctl --user stop niwari.service
   systemctl --user disable --now unitdeploy.service
   ```

2. Back up the old configuration, state, binary, Niwari environment, drop-ins,
   and unit file. Create the backup directory with mode 0700 and keep it
   private:

   ```bash
   umask 077
   backup="$HOME/unitdeploy-migration-backup-$(date -u +%Y%m%dT%H%M%SZ)"
   mkdir -p "$backup"
   cp -a ~/.config/unitdeploy ~/.config/niwari/gateway.env \
     ~/.local/share/unitdeploy "$backup"/
   cp -a ~/src/niwari/deploy/unitdeploy "$backup/deploy-unitdeploy"
   cp -a ~/src/niwari/bin/niwari ~/src/niwari/bin/unitdeploy "$backup"/
   cp -a ~/.config/systemd/user/unitdeploy.service "$backup/unitdeploy.service"
   ```

   If `~/.config/systemd/user/niwari.service.d` exists, copy it into the same
   backup directory as well. Export `backup` in the shell so the rollback
   commands below refer to the same directory.

3. Copy the tokens and manifests, and build the new configuration file. Reuse
   the existing token values unless rotating credentials; if rotating, update
   both the token files and Niwari's `NIWARI_DEPLOY_TOKEN_FILE` together.

   ```bash
   mkdir -p ~/.config/unitgate/services
   cp -a ~/.config/unitdeploy/operator.token ~/.config/unitgate/operator.token
   cp -a ~/.config/unitdeploy/niwari.token ~/.config/unitgate/niwari.token
   cp -a ~/.config/unitdeploy/services/. ~/.config/unitgate/services/
   cp ~/.config/unitdeploy/unitdeploy.toml ~/.config/unitgate/unitgate.toml
   chmod 600 ~/.config/unitgate/unitgate.toml ~/.config/unitgate/*.token
   ```

   Edit `~/.config/unitgate/unitgate.toml` so its paths use `unitgate`:

   ```toml
   socket = "/run/user/1000/unitgate/unitgate.sock"
   state_dir = "~/.local/share/unitgate"
   services_dir = "~/.config/unitgate/services"

   [[caller]]
   name = "operator"
   token_file = "~/.config/unitgate/operator.token"

   [[caller]]
   name = "niwari"
   token_file = "~/.config/unitgate/niwari.token"
   ```

   Update an explicit `audit_file`, if present, to the new state directory.
   Keep the existing caller names and capabilities.

4. Update every manifest under `~/.config/unitgate/services/`:

   - Change `env_file` to
     `~/.local/share/unitgate/rendered/<service>.env`.
   - In `[env]`, update `NIWARI_DEPLOY_SOCKET` to
     `/run/user/1000/unitgate/unitgate.sock` and
     `NIWARI_DEPLOY_TOKEN_FILE` to
     `/home/you/.config/unitgate/niwari.token` (using the actual home path).
   - Leave `repo`, `target_branch`, `unit`, `health_url`, `operations`, and the
     secret names unchanged unless the host itself changed.

5. Update Niwari's environment in `~/.config/niwari/gateway.env`:

   ```dotenv
   NIWARI_DEPLOY_SOCKET=/run/user/1000/unitgate/unitgate.sock
   NIWARI_DEPLOY_TOKEN_FILE=/home/you/.config/unitgate/niwari.token
   ```

   Replace `/home/you` and UID `1000` with the host values. If a drop-in uses
   rendered environment (`~/.config/systemd/user/niwari.service.d/10-deployer-env.conf`),
   update its `EnvironmentFile` to
   `%h/.local/share/unitgate/rendered/niwari.env`. If this migration is not
   moving `gateway.env` to the rendered drop-in, leave the existing
   `EnvironmentFile=%h/.config/niwari/gateway.env` in place.

6. From `~/src/niwari` on the new revision, build the binaries and switch the
   unit. `make build` creates `bin/niwari`, `bin/niwac`, and `bin/unitgate`:

   ```bash
   cd ~/src/niwari
   make build
   ./bin/unitgate --help
   rm -f ~/.config/systemd/user/unitdeploy.service
   ln -sf ~/src/niwari/deploy/unitgate/unitgate.service \
     ~/.config/systemd/user/unitgate.service
   systemctl --user daemon-reload
   systemctl --user enable --now unitgate.service
   systemctl --user status unitgate.service --no-pager
   ls -l "${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/unitgate/unitgate.sock"
   ./bin/unitgate services --config ~/.config/unitgate/unitgate.toml
   ```

   The socket must be owned by the gateway user and mode `0600`. Then start
   Niwari with the new binary and environment:

   ```bash
   systemctl --user start niwari.service
   systemctl --user status niwari.service --no-pager
   ```

7. Verify before declaring the migration complete:

   - `/healthz` responds on the gateway.
   - `/niwari/admin/deploy` (and `/niwari/home/deploy`) loads and lists the
     configured services.
   - `./bin/unitgate jobs --config ~/.config/unitgate/unitgate.toml` shows
     historical jobs when state was copied.
   - `journalctl --user -u unitgate.service` shows no token, socket, or
     authentication errors, and `journalctl --user -u niwari.service` shows no
     header/authentication errors.
   - `systemctl --user is-active unitgate.service` is `active` and
     `systemctl --user is-active unitdeploy.service` is not active.
   - Old `~/.config/unitdeploy`, `~/.local/share/unitdeploy`, and `bin/unitdeploy`
     are still present (or archived in the backup) until this verification is
     complete.

Only after verification should the old `unitdeploy.service` symlink and old
runtime socket directory be cleaned up. Keep the backup directory and the old
state directory until the host has been stable and no rollback is expected.

### Rollback

If unitgate, Niwari, socket authentication, or job history fails verification,
roll back before starting any new deployments:

1. Stop the new services so two agents cannot run concurrently:

   ```bash
   systemctl --user stop niwari.service
   systemctl --user disable --now unitgate.service
   ```

2. Restore the old Niwari binary, `gateway.env`, and drop-in from `$backup`.
   The old `~/.config/unitdeploy/`, `~/.local/share/unitdeploy/`, tokens, and
   state are still in place because the migration copied rather than moved
   them.
   Restore the old unit file if needed; the backed-up symlink may refer to the
   old repository path, which is removed by the new revision, so install the
   backed-up unit file content instead:

   ```bash
   cp -a "$backup/gateway.env" ~/.config/niwari/gateway.env
   cp -a "$backup/niwari" ~/src/niwari/bin/niwari
   cp -a "$backup/deploy-unitdeploy/unitdeploy.service" \
     ~/.config/systemd/user/unitdeploy.service
   ```

   Restore `~/.config/systemd/user/niwari.service.d` from `$backup` if it
   existed before the migration.

3. Reload and restart the old agent and Niwari:

   ```bash
   systemctl --user daemon-reload
   systemctl --user enable --now unitdeploy.service
   systemctl --user start niwari.service
   ```

   Verify `/healthz`, `/niwari/admin/deploy` (and `/niwari/home/deploy`), and that the old socket and job history
   work. Remove the `unitgate.service` user unit only after the rollback has
   been verified. New jobs started under unitgate after cutover are recorded
   only in the new state directory and will not appear in the restored old
   history.

## Tests

All tests run on the host and do not touch real services, real system units,
or real secrets (they use temporary git repositories, a fake `systemctl`,
`httptest`, and a fake Unix socket server).

- Generic core (`internal/deployer` / `internal/deployer/client` / `cmd/unitgate`):
  - manifest validation (including unit/units/operations allow-lists), branch validation, env parse/render/0600
  - successful ff merge, non-ff rejection with unchanged HEAD, restore after build failure, automatic rollback on restart failure, automatic rollback on health-check failure
  - concurrent deploy exclusion (service/repository locks), jobs continuing across HTTP server restart, job persistence, manual rollback and generation history
  - fixed unit operations: `restart`/`start`/`stop`/`status`, rejection of disallowed unit/action, rejection without `unit.control`, status exit 3 treated as normal, auditing
  - secret-store encryption, ACLs (read/update/delete), auditing, redaction, injection, socket/authentication/capabilities, client Unix protocol
- Niwari adapter (`internal/deploy` / `internal/server` / `internal/store` / `internal/config`):
  - deploy configuration disabled by default/validation, unitgate client Unix protocol and token-file permissions, `deploy_requests` lifecycle
  - member request → admin approval → job screen/API/logs/direct deploy/rollback/reject/CSRF/permission boundaries/audit, return to pending on approval failure, 404 when disabled, loading example manifests
- Commands: `go vet ./...`, `go test ./...`, `go test -race ./...`, `make lint` (golangci-lint)

## Known limitations

- **Single host, single Unix user**: Remote agents and multi-host distribution are not supported. Unix socket peer-UID checks plus token authentication split callers within the same user by application capabilities.
- **Unit operations in the Niwari UI**: The generic core implements `restart`/`start`/`stop`/`status` and allow-lists, but the Niwari adapter's screens/APIs currently expose only deploy/rollback/approval. Generic unit operations are available from the host CLI / core API (using them from Niwari would require extending the adapter and granting `unit.control`).
- **Builds run with host user privileges**: No sandbox. If a manifest's `build` runs repository scripts, agent-edited code executes with host user privileges. Prefer commands that invoke toolchains directly.
- **No commit signing or review verification**: Any fast-forwardable local branch is eligible. Administrator approval and branch workflow are the review boundary.
- **The secret-store key lives on the same host**: `master.key` is a file (0600); there is no HSM/KMS or OS secret service. Host-user compromise can decrypt all secrets.
- **Secret exposure paths**: A host CLI with the `read` ACL can display values. `rendered/*.env` at deploy time is 0600 but readable by the service/host user. Updating or deleting secrets does not automatically rewrite existing rendered files (that happens on the next deploy). There is no secret history, versioning, or automatic rotation.
- **Secret log redaction is line-level replacement of current SecretStore values**: Unknown secrets, old values during rotation, or other sensitive output from builds/services are not protected.
- **Rollback only restores the previous successful git generation**: History holds up to 10 generations. Build artifacts, external images, DB migrations, and old injected secret values cannot be restored. Otari's `latest` image cannot be rolled back to an old digest by `podman pull`; pin tag/digest if needed.
- **Restarting Niwari vs. restarting unitgate**: Restarting Niwari does not affect jobs, but if unitgate itself restarts during execution, the job becomes `interrupted` (no automatic resume or rollback).
- **Job logs have no size limit**, and audit logs have no rotation or signing.
- **Approval UI uses polling/reload**: There is no automatic update or notification (email, etc.).
- **Full migration of `gateway.env` requires updating `otari-model-sync.py`** to write to the unitgate secret store (or change its target). Container environment in `services.toml` and secrets inside Otari's volume are outside unitgate's secret store.
- **Tailscale ACLs are deployment-specific**: Restricting agents to Niwari must be configured in your tailnet.
