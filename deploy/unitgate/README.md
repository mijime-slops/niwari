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
- Operator installation, Niwari adapter setup, credential migration, and the
  `unitdeploy` migration runbook:
  [docs/deploy.md](../../docs/deploy.md)
- Threat model:
  [docs/security.md](../../docs/security.md#unitgate-threat-model)
- Niwari permissions and audit:
  [docs/security.md](../../docs/security.md#mapping-to-the-deployment-integration)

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
│    - repo / target_branch / test / build / unit / units / ops  │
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
  restart/start/stop/status      merge (ff or merge commit) → test → build
                                 → env injection (0600) → restart → health
                                 → automatic rollback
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
| `target_branch` | ✓ | Merge target (usually `main`) |
| `build` | ✓ | Fixed argv array (for example `["env","CGO_ENABLED=0","go","build","-o","bin/","./cmd/niwari","./cmd/unitgate","./cmd/niwac"]`). Not a shell. It bypasses the Makefile, so set `CGO_ENABLED=0` explicitly for static builds. A Niwari manifest should build `bin/unitgate` too so unitgate can self-update after an idle deploy |
| `test` | | Optional fixed argv array (same format as `build`, for example `["go","test","./..."]`). Runs after the merge and before `build`; a failure restores the previous commit and aborts without restarting the unit. Uses `build_timeout` and the same allow-listed environment |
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
moving secrets into the store). Installation and migration steps are in
[docs/deploy.md](../../docs/deploy.md#installing-unitgate-on-the-host).

### Deploy flow

1. Acquire the service and repository locks (per service and per repository;
   concurrent execution returns 409 with the running job ID)
2. Validate input: service exists, branch name (regex plus
   `git check-ref-format --branch`), the branch is not `target_branch`, and
   referenced secrets exist
3. Verify the working tree is clean and on `target_branch`
4. Verify the source branch exists. Check whether `HEAD` is an ancestor of
   the source with `git merge-base --is-ancestor`
5. Fast-forward merge when possible with `git merge --ff-only --no-edit
   <source>`. Otherwise create a merge commit with `git merge --no-edit
   <source>`. If the merge conflicts, abort it with `git merge --abort`, leave
   `target_branch` unchanged and clean, and fail the job with the conflicted
   file names in the job error and logs
6. If `test = [...]` is configured, run its argv in the repository. The test
   environment is allow-listed and **does not receive secrets or caller
   tokens**
7. Run the `build` argv in a fixed current directory. The build environment is
   allow-listed and **does not receive secrets or caller tokens**
8. Resolve the manifest's secret references from SecretStore and atomically
   write `env_file` with mode 0600 (values never appear in logs, APIs, or
   audit)
9. If `daemon_reload` is true, run `systemctl --user daemon-reload`, then
   `systemctl --user restart <unit>`
10. Poll `health_url` until it returns 2xx
11. Record the generation on success (for a non-fast-forward deploy this is
    the merge commit). On failure:
    - validation/merge failure: the service is unchanged (a conflict is
      aborted), and the job is `failed`
    - test/build/injection failure: reset the repository to the previous
      commit and mark `failed` (the service is not restarted)
    - restart/health-check failure: reset to the previous commit and rebuild,
      re-inject, restart, and re-check health. If that succeeds the job is
      `rolled_back`; if rollback also fails it is `failed`
12. Persist job state/logs and the audit log. Execution is asynchronous, so it
    continues even if the HTTP client (Niwari, etc.) disconnects or restarts

A manual `rollback(service)` follows the same procedure to the saved
`previous` generation. If rollback fails, it attempts to restore the original
generation.

### Self-update after an idle job

`unitgate serve` hashes its executable at startup. When the last active job
finishes and the engine becomes idle (after success, failure, rollback, or a
unit operation), it hashes the executable path again. If the binary changed
(for example because the deploy's `build` command rebuilt `bin/unitgate`), it
persists job state as usual and calls `exec` on itself with the same arguments
and environment. From systemd's perspective the process and PID stay the
same. The manifest's `build` command must therefore include `bin/unitgate`.

The update never runs while a deploy, rollback, or unit job is active: the
engine gate rejects new job starts until the check finishes, and a job that
starts before the check causes it to skip. Waiting for human approval exists
only in Niwari before a request is sent to unitgate, so it does not hold a
unitgate job lock. The Unix listener is close-on-exec; after a successful
exec the old socket fd is closed and the new process removes the stale socket
file and re-binds it during startup. If exec or the hash check fails, unitgate
logs the error and keeps running the old process and listener; a later idle
transition retries.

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

The Niwari adapter's user-facing behavior, approval boundary, screens, APIs,
and audit actions are described in
[docs/deploy.md](../../docs/deploy.md#overview). The RBAC mapping is in
[docs/security.md](../../docs/security.md#mapping-to-the-deployment-integration).

## Tests

All tests run on the host and do not touch real services, real system units,
or real secrets (they use temporary git repositories, a fake `systemctl`,
`httptest`, and a fake Unix socket server).

- Generic core (`internal/deployer` / `internal/deployer/client` / `cmd/unitgate`):
  - manifest validation (including unit/units/operations allow-lists), branch validation, env parse/render/0600
  - successful ff merge, non-ff merge commit with job/generation history and rollback to the previous commit, conflict rejection with unchanged clean HEAD and conflicted file names, test gate ordering/failure restore, restore after build failure, automatic rollback on restart failure, automatic rollback on health-check failure
  - idle self-update: executable hash change re-execs only after a job finishes, active jobs block replacement, exec failure keeps the old process serving, manifest example builds all three binaries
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
- **Builds and tests run with host user privileges**: No sandbox. If a manifest's `test` or `build` runs repository scripts, agent-edited code executes with host user privileges. Prefer commands that invoke toolchains directly.
- **No commit signing or review verification**: Any local branch that merges cleanly (fast-forward or merge commit) is eligible; conflicting branches are aborted without changing `target_branch`. Administrator approval and branch workflow are the review boundary.
- **The secret-store key lives on the same host**: `master.key` is a file (0600); there is no HSM/KMS or OS secret service. Host-user compromise can decrypt all secrets.
- **Secret exposure paths**: A host CLI with the `read` ACL can display values. `rendered/*.env` at deploy time is 0600 but readable by the service/host user. Updating or deleting secrets does not automatically rewrite existing rendered files (that happens on the next deploy). There is no secret history, versioning, or automatic rotation.
- **Secret log redaction is line-level replacement of current SecretStore values**: Unknown secrets, old values during rotation, or other sensitive output from builds/services are not protected.
- **Rollback only restores the previous successful git generation**: History holds up to 10 generations. Build artifacts, external images, DB migrations, and old injected secret values cannot be restored. Otari's `latest` image cannot be rolled back to an old digest by `podman pull`; pin tag/digest if needed.
- **Restarting Niwari vs. restarting unitgate**: Restarting Niwari does not affect jobs, but if unitgate itself restarts during execution, the job becomes `interrupted` (no automatic resume or rollback). The built-in idle self-update avoids restarting unitgate while a job is active; it cannot see Niwari-side requests that are still waiting for human approval.
- **Job logs have no size limit**, and audit logs have no rotation or signing.
- **Approval UI uses polling/reload**: There is no automatic update or notification (email, etc.).
- **Full migration of `gateway.env` requires updating `otari-model-sync.py`** to write to the unitgate secret store (or change its target). Container environment in `services.toml` and secrets inside Otari's volume are outside unitgate's secret store.
- **Tailscale ACLs are deployment-specific**: Restricting agents to Niwari must be configured in your tailnet.
