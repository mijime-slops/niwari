# niwamon (generic limited systemd user unit operation / deployment core)

`niwamon` is a generic host-side agent for operating only systemd user units allowed by a manifest. Single Go binary, **Unix socket only**, fixed menu (deploy, rollback, `restart`/`start`/`stop`/`status` for allowed units, job status/logs, secret management). No arbitrary command API.

Code lives in the Niwari repo, but **the core (`internal/deployer`) does not depend on Niwari**. Niwari is one adapter supplying auth, UI, and approval flow (`internal/deploy`, `internal/server/deploy.go`, `deploy_requests` in `internal/store`); other clients can use the same API.

- Generic core: `cmd/niwamon` + `internal/deployer` (client `internal/deployer/client`)
- Niwari adapter: `internal/deploy` (Unix socket client), `internal/server/deploy.go` + `templates/deploy.html`, `deploy_requests` store
- Config/unit examples: `deploy/niwamon/`
- Install/adapter/credential migration: [docs/deploy.md](../../docs/deploy.md); host rename runbooks: [docs/migration.md](../../docs/migration.md)
- Threat model: [docs/security.md](../../docs/security.md#niwamon-threat-model)
- Niwari permissions/audit: [docs/security.md](../../docs/security.md#mapping-to-the-deployment-integration)

## Architecture and package boundaries

```mermaid
flowchart TD
  C[Clients: host CLI, Niwari adapter, other caller tokens] -->|Unix socket 0600 / HTTP+JSON + caller headers| A["niwamon core (systemd --user, host)"]
  A --> P[SO_PEERCRED + caller token auth / capabilities]
  A --> M["Manifest services/name.toml: repo, target_branch, test, build, units, ops, health, rollback, env_file, secrets"]
  A --> API["Fixed-menu API: deploy, rollback, unit actions, jobs, logs, services, audit, secrets"]
  A --> L[Job persistence, async execution, service/repo locks]
  A --> S[SecretStore AES-256-GCM, per-secret ACL, audit, redaction]
  A --> AU[audit.jsonl, values never recorded]
  A -->|systemctl --user allowed units only| U["restart/start/stop/status"]
  A -->|git / build / health on repo| R["merge ff or commit -> test -> build -> render env 0600 -> restart -> health -> rollback on failure"]
```

Directory layout (single repository):

```text
cmd/niwari/                  # Niwari gateway
cmd/niwamon/main.go          # generic niwamon serve / CLI
internal/deployer/           # generic core (independent of Niwari)
  config.go manifest.go envfile.go secrets.go audit.go engine.go server.go types.go
internal/deployer/client/    # generic core client
internal/deploy/             # Niwari adapter -> niwamon socket client
internal/server/deploy.go    # Niwari screens/API, auth, approval, audit
internal/server/templates/deploy.html
internal/store/store.go      # deploy_requests table
deploy/niwamon/
  niwamon.service, niwamon.toml.example, services/{niwari,otari}.toml.example, niwari-env.dropin.conf, README.md
```

### Host state files

Default under `~/.local/share/niwamon/` (0700), all 0600:

| Path | Contents |
|---|---|
| `master.key` | AES-256 SecretStore key (generated on first start) |
| `secrets.dat` | AES-256-GCM ciphertext (no plaintext values) |
| `jobs/<job>.json` | Job state (service, unit/action, branch, actor, result, commit) |
| `jobs/<job>.log` | Execution log; secret values replaced with `***` before write |
| `generations/<service>.json` | Successful generation `current`/`previous`/history (up to 10) |
| `audit.jsonl` | Audit log (deploy/rollback/unit/secret ops and denials) |
| `rendered/<service>.env` | EnvironmentFile injected into unit at deploy time (manifest `env_file`) |

Unix socket defaults to `$XDG_RUNTIME_DIR/niwamon/niwamon.sock` (dir 0700, socket 0600). No TCP listener.

## API (fixed menu)

JSON over HTTP on Unix socket; `X-Niwamon-Caller` and `X-Niwamon-Token` auth the caller; `SO_PEERCRED` verifies same UID. No API for arbitrary commands, disallowed units, or disallowed actions.

| Method/path | Required capability | Behavior |
|---|---|---|
| `GET /v1/healthz` | Same UID only | Health check |
| `GET /v1/services` | `jobs.read` | Non-secret manifest metadata (unit, allowed units/operations) |
| `POST /v1/deploy` | `deploy` | Async deploy `{service, branch, actor}`; 202/409 |
| `POST /v1/rollback` | `rollback` | Async rollback to previous successful generation `{service, actor}` |
| `POST /v1/unit` | `unit.control` | Fixed op on allowed unit `{service, action, unit?, actor}`; action `restart`/`start`/`stop`/`status` only |
| `GET /v1/jobs?service=&limit=` | `jobs.read` | List jobs newest first |
| `GET /v1/jobs/{id}` | `jobs.read` | Job state (including unit status output) |
| `GET /v1/jobs/{id}/logs` | `jobs.read` | Redacted logs (text/plain) |
| `GET /v1/audit?limit=` | `audit.read` | Audit newest first |
| `GET /v1/secrets` | `secrets.admin` | Secret metadata only (no values) |
| `POST /v1/secrets` | Create `secrets.admin`; update `secrets.use`+`update` ACL; ACL change `secrets.admin` | Create/update `{name, value, permissions?}` |
| `GET /v1/secrets/{name}` | `secrets.use` + secret `read` ACL | Return value |
| `DELETE /v1/secrets/{name}` | `secrets.use` + secret `delete` ACL | Delete |

### Fixed unit operations

- Accepts only actions in manifest `operations`; omitted `unit` defaults to manifest `unit`, specified must be in `units` (effective list includes `unit`).
- Fixed to `systemctl --user restart|start|stop <unit>`; status fixed to `systemctl --user status --no-pager <unit>`. No extra arguments.
- Status exit code 3 (inactive/stopped) is normal; output stored in job `output` and log.
- Persisted/audited async jobs (`operation: "unit"`, `unit`, `action`) and mutually exclusive with deployments via same service/repo lock.
  ```bash
  ./bin/niwamon unit --config ~/.config/niwamon/niwamon.toml --service niwari --action status --actor operator
  ./bin/niwamon unit --config ~/.config/niwamon/niwamon.toml --service niwari --action restart
  ./bin/niwamon status --config ~/.config/niwamon/niwamon.toml <job_id>
  ./bin/niwamon logs   --config ~/.config/niwamon/niwamon.toml <job_id>
  ```

### Manifest (per service, host-owned)

`~/.config/niwamon/services/<name>.toml`; filename and `name` must match; not changeable via API.

| Field | Required | Description |
|---|---|---|
| `name` | ✓ | `^[a-z][a-z0-9-]{0,31}$` |
| `repo` | ✓ | Absolute target git repository (`~/` expanded) |
| `target_branch` | ✓ | Merge target (usually `main`) |
| `build` | ✓ | Fixed argv array (not shell), e.g. `["env","CGO_ENABLED=0","go","build","-trimpath","-o","bin/","./cmd/niwari","./cmd/niwamon","./cmd/niwac"]`; bypasses Makefile so set `CGO_ENABLED=0` and `-trimpath`; include `bin/niwamon` for self-update |
| `test` | | Optional fixed argv (e.g. `["go","test","./..."]`); runs after merge before build; failure restores commit and aborts without restarting; uses `build_timeout` + allow-listed env |
| `unit` | ✓ | Primary systemd **user** `.service` unit restarted on deploy |
| `units` | | Additional units allowed for direct operations (combined with `unit`) |
| `operations` | | Allowed direct actions subset of `restart`/`start`/`stop`/`status`; omitted denies all direct ops (restart within deploy still allowed) |
| `health_url` | ✓ | http/https health URL; credentials in URL forbidden |
| `rollback` | ✓ | Currently only `"git"` (reset `--hard` previous commit, rebuild, restart, re-check health) |
| `description` | | Display description |
| `daemon_reload` | | Run `systemctl --user daemon-reload` before restart (e.g. Quadlet changes) |
| `health_method` | | `GET` (default) or `HEAD` |
| `health_timeout` | | Default `30s` |
| `health_interval` | | Default `500ms` |
| `build_timeout` | | Default `10m` |
| `restart_timeout` | | Default `60s` |
| `env_file` | Required with secrets | Absolute EnvironmentFile path (`~/` expanded); rewritten atomically mode 0600 |
| `[env]` | | Non-secret static env values (single-line only) |
| `[[secret]]` | | `env = "ENV_NAME"` and `name = "secret-store name"` |

Examples: `deploy/niwamon/services/{niwari,otari}.toml.example`. Omitting `env_file`/`[[secret]]` lets deployments use existing `niwari.service` `EnvironmentFile=gateway.env` (staged adoption). Install/migrate: [docs/deploy.md](../../docs/deploy.md#installing-niwamon-on-the-host).

### Deploy flow

```mermaid
flowchart TD
  S[Request deploy service+branch] --> L[Acquire per-service + per-repo locks; concurrent = 409 with running job id]
  L --> V[Validate service, branch regex + git check-ref-format, branch != target_branch, referenced secrets exist]
  V --> C[Verify clean tree on target_branch; source branch exists; ancestor check with merge-base]
  C --> M{fast-forward possible?}
  M -->|yes| FF["git merge --ff-only --no-edit source"]
  M -->|no| MC["git merge --no-edit source; conflict -> merge --abort, target/tree unchanged, job failed"]
  FF --> T{test configured?}
  MC --> T
  T -->|fail| RB[Reset repo to previous commit; service not restarted; job failed]
  T -->|pass/absent| B["build argv in fixed cwd; allow-listed env, no secrets or caller tokens"]
  B -->|fail| RB
  B --> I[Resolve [[secret]] + atomically write env_file 0600; values never in logs/API/audit]
  I --> D[daemon_reload if set; systemctl --user restart unit]
  D --> H{health_url 2xx?}
  H -->|yes| OK[Record generation (merge commit for non-ff); job success; persist logs/audit]
  H -->|fail| R["Reset previous commit, rebuild, re-inject, restart, re-check"]
  R -->|ok| ROC[Job rolled_back]
  R -->|fail| FAIL[Job failed; persist logs/audit]
```

Validation failure/merge conflict leaves service unchanged; test/build/injection failure resets repo to previous commit and does not restart. Execution is asynchronous and continues if HTTP client disconnects/restarts. Manual `rollback(service)` follows same procedure to saved `previous` generation; if rollback fails it attempts restoring original generation.

### Self-update after an idle job

```mermaid
sequenceDiagram
  participant E as engine
  participant U as updater
  participant S as niwamon process
  E->>E: job finishes (success/failure/rollback/unit op)
  E->>U: engine idle gate (rejects new starts during check)
  U->>U: hash executable path again
  alt binary changed (e.g. build rebuilt bin/niwamon)
    U->>S: exec(self, same args + env)
    Note over S: PID unchanged from systemd view; listener close-on-exec,<br/>new process removes stale socket and re-binds
  else unchanged or error
    U->>E: keep serving old process/listener; log error and retry next idle
  end
```

Startup hashes executable; after the last active job finishes the engine hashes again; changed binary re-execs with same args/env (manifest build must include `bin/niwamon`). Never runs while deploy/rollback/unit job active; job starting before check causes skip. Human approval waiting exists only in Niwari before request is sent, so it does not hold a `niwamon` job lock. Exec/hash failure logs error and keeps old process/listener; later idle transition retries.

## Permission model

### Generic core (Unix socket callers)

`[[caller]]` in `niwamon.toml`: name, token file (0600), capabilities.

| Capability | Meaning |
|---|---|
| `deploy` | `POST /v1/deploy` |
| `rollback` | `POST /v1/rollback` |
| `unit.control` | `POST /v1/unit` (manifest-allowed units/actions only) |
| `jobs.read` | View services/jobs/logs |
| `secrets.admin` | Create/list secrets and change ACLs |
| `secrets.use` | Read/update/delete existing secrets (also requires per-secret ACL) |
| `audit.read` | View audit log |

Examples: `operator` (host CLI) has `deploy`, `rollback`, `unit.control`, `jobs.read`, `secrets.admin`, `secrets.use`, `audit.read`; `niwari` adapter has only `deploy`, `rollback`, `jobs.read` (no secret capabilities or `unit.control`; the Niwari UI exposes only deploy/rollback/approval — unit ops would require extending adapter and granting `unit.control`).

### Secrets

Two layers: global capabilities + per-secret ACL (`principal -> [read, update, delete]`). Create requires `secrets.admin`; omitted `permissions` grants all to creator. Update/read/delete require `secrets.use` + matching ACL; ACL changes require `secrets.admin`. `GET /v1/secrets` returns metadata only. Audit `secret_create`/`secret_update`/`secret_read`/`secret_delete`/`secret_list` with denials as `denied`, recording caller/time/secret name/result only; **values never logged**. Job/audit logs replace every SecretStore value (longest first) with `***` before writing. AES-256-GCM (`master.key` 0600), no plaintext in `secrets.dat`. Injection happens only before deploy restart, only manifest `[[secret]]` entries, atomically to `env_file` 0600; never passed to build environment. Secret API not exposed to Niwari adapter.

Niwari adapter behavior/screens/approvals/audit: [docs/deploy.md](../../docs/deploy.md#overview); RBAC: [docs/security.md](../../docs/security.md#mapping-to-the-deployment-integration).

## Tests

Host-only; no real services/units/secrets (temporary git repos, fake `systemctl`, `httptest`, fake Unix socket server).

- Generic core (`internal/deployer`, `internal/deployer/client`, `cmd/niwamon`): manifest validation (unit/units/operations allow-lists), branch validation, env parse/render/0600; ff merge, non-ff merge commit with job/generation history and rollback, conflict rejection unchanged clean HEAD + conflicted file names, test gate ordering/failure restore, restore after build failure, automatic rollback on restart/health failure; idle self-update re-exec only after job finishes, active jobs block, exec failure keeps old process, manifest example builds all three binaries; concurrent lock exclusion, jobs continuing across server restart, persistence, manual rollback/history; fixed unit ops (`restart`/`start`/`stop`/`status`, disallowed rejection, missing `unit.control` rejection, status exit 3 normal, audit); secret encryption/ACLs/audit/redaction/injection, socket/auth/ capabilities, client protocol.
- Niwari adapter (`internal/deploy`, `internal/server`, `internal/store`, `internal/config`): deploy config disabled/validation, client Unix protocol, token-file modes, `deploy_requests` lifecycle; member request → admin approval → job screen/API/logs/direct deploy/rollback/reject/CSRF/permission boundaries/audit, return to pending on approval failure, 404 when disabled, example manifests load.
- Commands: `go vet ./...`, `go test ./...`, `go test -race ./...`, `make lint`.

## Known limitations

- **Single host/single Unix user**: no remote agents/multi-host distribution; peer-UID check + caller tokens split same-user apps by capability.
- **Niwari UI unit operations**: core implements `restart`/`start`/`stop`/ `status` + allow-lists, but Niwari adapter screens/APIs expose only deploy/rollback/approval; generic ops are host CLI/core API (using from Niwari requires extending adapter + granting `unit.control`).
- **Builds/tests run with host user privileges**: no sandbox; repository scripts invoked by manifest `test`/`build` run agent-edited code as host user; prefer direct toolchain argv.
- **No commit signing/review verification**: any local branch merging cleanly is eligible; conflicts abort without changing `target_branch`; admin approval and branch workflow are the review boundary.
- **Secret-store key on same host**: `master.key` file 0600, no HSM/KMS/OS secret service; host-user compromise decrypts all secrets.
- **Secret exposure paths**: host CLI with `read` ACL displays values; `rendered/*.env` is 0600/readable by service+host user; updates/deletes do not rewrite rendered files until next deploy; no secret history/versioning/ rotation.
- **Secret log redaction is line-level current-value replacement**: unknown secrets, old values during rotation, or other sensitive build/service output are unprotected.
- **Rollback restores only previous successful git generation**: up to 10 generations; build artifacts, external images, DB migrations, old injected secret values cannot be restored. `latest` images cannot roll back to an old digest via `podman pull`; pin tag/digest.
- **Restarting Niwari vs niwamon**: restarting Niwari doesn't affect jobs, but restarting `niwamon` during execution marks the job `interrupted` (no auto-resume/rollback). Idle self-update avoids this while active; it cannot see Niwari-side requests awaiting human approval.
- **Logs**: job logs have no size limit; audit logs no rotation/signing.
- **Approval UI polls/reloads**: no automatic update/notification (email etc.).
- **Full `gateway.env` migration requires updating `otari-model-sync.py`** to write the `niwamon` secret store (or change target); container env in `services.toml` and secrets inside Otari's volume are outside the store.
- **Tailscale ACLs are deployment-specific**: restricting agents to Niwari must be configured in your tailnet.
