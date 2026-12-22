# Deployment integration (`unitgate`)

This guide covers installing and operating the optional host-side deployment
integration, migrating an existing `gateway.env` into the `unitgate` secret
store, and migrating from the previous `unitdeploy` agent. The generic
`unitgate` core reference (architecture, Unix socket API, manifest schema,
deploy flow, generic permissions, tests, and known limitations) is in
[`deploy/unitgate/README.md`](../deploy/unitgate/README.md). The threat model
is in [security.md](security.md#unitgate-threat-model).

## Overview

This repository contains both **`unitgate`**, a generic host-side agent that
performs limited operations on systemd user units, and the **Niwari
integration adapter** that uses it. Setting `NIWARI_DEPLOY_SOCKET` and
`NIWARI_DEPLOY_TOKEN_FILE` enables the deployment integration screens at
`/niwari/home/deploy` (members) and `/niwari/admin/deploy` (administrators).

- **Generic core (independent of Niwari)**: `cmd/unitgate` +
  `internal/deployer` (client in `internal/deployer/client`). It listens only
  on a Unix socket and executes only units and operations allowed by
  manifests through a fixed menu (`deploy(service, branch)` / `status(job)` /
  `logs(job)` / `rollback(service)` / `restart` / `start` / `stop` /
  `status` on allowed units / secret management and injection). It does not
  accept arbitrary commands or arbitrary systemctl arguments.
- **Niwari adapter**: `internal/deploy` (unitgate client),
  `internal/server/deploy.go` + `templates/deploy.html`, and
  `deploy_requests` in `internal/store` provide authentication, roles, CSRF,
  approval flow, screens, and Niwari-side audit logs. Niwari is one client
  of the generic core.
- **Administrators (`admin`)**: At `/niwari/admin/deploy`, start direct
  deployments, roll back, approve/reject requests, and view job status and
  logs. Form endpoints: `POST /niwari/admin/deploy`,
  `POST /niwari/admin/deploy/rollback`,
  `POST /niwari/admin/deploy/requests/{id}/approve`,
  `POST /niwari/admin/deploy/requests/{id}/reject` (state changes require
  CSRF). The existing JSON API paths under `/niwari/deploy/api/*` are
  unchanged: `GET /niwari/deploy/api/jobs/{id}` and
  `GET /niwari/deploy/api/jobs/{id}/logs`.
- **Members/agents**: Submit requests with
  `POST /niwari/home/deploy/requests` and see their own requests/job details
  at `/niwari/home/deploy` (CSRF required).
  `GET /niwari/deploy/api/requests` and
  `GET /niwari/deploy/api/requests/{id}` show their own requests and linked
  job status. Direct deploy, approve, reject, rollback, and viewing other
  users' requests or logs return 403/404.
- **Approval boundary**: Member requests are stored as `pending` in the
  `deploy_requests` table, and only when an administrator approves does
  Niwari send `deploy` to unitgate. Approval atomically transitions to
  `approving` in the database and returns to `pending` if the unitgate call
  fails.
- **Jobs surviving Niwari restarts**: Jobs run asynchronously on the unitgate
  side, and job state and logs are persisted on the host. Niwari stores only
  the job ID, so even if deploying Niwari itself restarts Niwari, once it
  comes back the results are available in the `/niwari/home/deploy` list (own
  requests) and `/niwari/admin/deploy` list (all jobs) and details.
- **Secrets**: The Niwari adapter's caller is not given `unitgate`'s
  `secrets.admin` / `secrets.use` capabilities. Secret values never appear in
  Niwari screens, APIs, audit logs, or job logs.
- **Audit log**: Records `deploy_start` / `deploy_start_failed` /
  `deploy_rollback` / `deploy_rollback_failed` /
  `deploy_request_create` / `deploy_request_approve` /
  `deploy_request_approve_failed` / `deploy_request_reject` in Niwari's
  audit log.
- **When disabled**: If the environment variables are unset, each route
  returns 404 and no deployment links appear in the home page or navigation.

Permission mapping for these screens and APIs is in
[security.md](security.md#mapping-to-the-deployment-integration).

## Installing unitgate on the host

The following steps are performed on the host by the operator. See
[setup.md](setup.md#requirements) for the shared host prerequisites: rootless
Podman, Tailscale, Python 3, and a systemd user manager with lingering
enabled. The unit example assumes the repository is at `~/src/niwari`; adjust
`ExecStart` if your checkout differs.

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

The `build =` command in `deploy/unitgate/services/niwari.toml.example` runs
`go build` directly through unitgate and bypasses the Makefile, so it must set
`CGO_ENABLED=0` itself. The example builds all three commands into `bin/`
using `["env","CGO_ENABLED=0","go","build","-o","bin/","./cmd/niwari","./cmd/unitgate","./cmd/niwac"]`
so that `bin/unitgate` is refreshed and can self-update after the idle deploy
candidate completes.

The example also sets `test = ["go", "test", "./..."]`. `test` is optional and
uses the same fixed argv format as `build`; it runs after the branch merge and
before `build`. If a test fails, unitgate resets the target branch to the
previous commit and stops the deploy without restarting the service. Omit
`test` to skip the test gate.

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

- Adjust `repo`, `unit`, `health_url`, `test`, `build`, `units`, and
  `operations` to your host's actual values (the examples assume the
  repository is at `~/src/niwari` and the gateway user's home is
  `/home/you`). A deploy fast-forwards `target_branch` when possible,
  otherwise it creates a merge commit with `git merge --no-edit`; a conflict
  aborts the merge and fails the job without changing or restarting the
  service.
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
  [Known limitations](../deploy/unitgate/README.md#known-limitations)).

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

The default socket in the examples is
`/run/user/1000/unitgate/unitgate.sock`; replace `1000` with `id -u` if your
UID differs.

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

To grant permissions to other principals:
`secret set --grant alice=read,bob=update ... <name>` (the creator is
`operator`; when permissions are specified, that ACL is set. Include
`operator` in the grants yourself if needed, for example
`--grant operator=read,update,delete`).

### 6. Configure the Niwari adapter integration

1. Make sure the running `bin/niwari` includes the deployment integration,
   then restart Niwari normally. (The deployment integration is part of this
   repository; if you use unitgate to deploy Niwari itself, follow the staged
   procedure below.)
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

## Existing credential locations and staged migration

Existing storage locations (a deployment survey; **values are not shown or
changed**):

| Location | Mode | Contents |
|---|---|---|
| `~/.config/niwari/gateway.env` | 0600 | `EnvironmentFile` for `niwari.service`. Holds `NIWARI_LLM_API_KEY`, `NIWARI_OTARI_MASTER_KEY`, `NIWARI_OTARI_SIGNIN_PASSWORD` and other secrets together with DB/BaseURL settings. `deploy/otari-model-sync.py` also reads it |
| `~/.config/niwari/services.toml` | 0600 | Container service definitions. `env` may hold service secrets; proxy `password_env` references a variable name in `gateway.env` |
| `~/.config/niwari/niwari-admin.txt`, `otari-admin.txt` | 0600 | Initial admin/operator records (not read by the service) |
| `~/.config/niwari/niwac.toml` | 0644 | `niwac` secret-proxy route/passthrough configuration (hosts, paths, methods, secret names, optional passthrough allow-list; never secret values) |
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
   Niwari, check `/niwari/admin/deploy` (global view) or
   `/niwari/home/deploy` for running or pending approved requests and list
   host jobs with:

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
   - Leave `repo`, `target_branch`, `unit`, `health_url`, `operations`, and
     the secret names unchanged unless the host itself changed.

5. Update Niwari's environment in `~/.config/niwari/gateway.env`:

   ```dotenv
   NIWARI_DEPLOY_SOCKET=/run/user/1000/unitgate/unitgate.sock
   NIWARI_DEPLOY_TOKEN_FILE=/home/you/.config/unitgate/niwari.token
   ```

   Replace `/home/you` and UID `1000` with the host values. If a drop-in uses
   rendered environment
   (`~/.config/systemd/user/niwari.service.d/10-deployer-env.conf`), update
   its `EnvironmentFile` to `%h/.local/share/unitgate/rendered/niwari.env`. If
   this migration is not moving `gateway.env` to the rendered drop-in, leave
   the existing `EnvironmentFile=%h/.config/niwari/gateway.env` in place.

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
   - Old `~/.config/unitdeploy`, `~/.local/share/unitdeploy`, and
     `bin/unitdeploy` are still present (or archived in the backup) until this
     verification is complete.

Only after verification should the old `unitdeploy.service` symlink and old
runtime socket directory be cleaned up. Keep the backup directory and the old
state directory until the host has been stable and no rollback is expected.

### Rollback

If unitgate, Niwari, socket authentication, or job history fails
verification, roll back before starting any new deployments:

1. Stop the new services so two agents cannot run concurrently:

   ```bash
   systemctl --user stop niwari.service
   systemctl --user disable --now unitgate.service
   ```

2. Restore the old Niwari binary, `gateway.env`, and drop-in from `$backup`.
   The old `~/.config/unitdeploy/`, `~/.local/share/unitdeploy/`, tokens, and
   state are still in place because the migration copied rather than moved
   them. Restore the old unit file if needed; the backed-up symlink may refer
   to the old repository path, which is removed by the new revision, so
   install the backed-up unit file content instead:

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

   Verify `/healthz`, `/niwari/admin/deploy` (and `/niwari/home/deploy`), and
   that the old socket and job history work. Remove the `unitgate.service`
   user unit only after the rollback has been verified. New jobs started
   under unitgate after cutover are recorded only in the new state directory
   and will not appear in the restored old history.
