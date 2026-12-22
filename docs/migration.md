# Host migration runbook

Deployment-agent renames are a clean break: there is no legacy environment variable, path, socket, or header fallback. Switch the agent and Niwari together; the old and new agents must not run concurrently.

## Migrating from `unitgate` to `niwamon`

The current rename changes the binary/command, `cmd/` and `deploy/` paths, systemd unit name, default config/state/socket paths, and caller headers. `NIWAMON_CONFIG` replaces `UNITGATE_CONFIG`. Niwari's `NIWARI_DEPLOY_SOCKET`, `NIWARI_DEPLOY_TOKEN_FILE`, `NIWARI_DEPLOY_CALLER`, and `NIWARI_DEPLOY_TIMEOUT` names are unchanged; only socket and token values move. Manifest TOML field names are unchanged; update `env_file`, `[env]` paths, and the build command (`./cmd/niwamon` → `bin/niwamon`) as below.

| Old (`unitgate`) | New (`niwamon`) |
|---|---|
| `bin/unitgate` | `bin/niwamon` |
| `cmd/unitgate`, `deploy/unitgate/` | `cmd/niwamon`, `deploy/niwamon/` |
| `~/.config/unitgate/unitgate.toml` | `~/.config/niwamon/niwamon.toml` |
| `~/.config/unitgate/services/*.toml` | `~/.config/niwamon/services/*.toml` |
| `~/.config/unitgate/{operator,niwari}.token` | `~/.config/niwamon/{operator,niwari}.token` |
| `~/.local/share/unitgate/` | `~/.local/share/niwamon/` |
| `/run/user/1000/unitgate/unitgate.sock` | `/run/user/1000/niwamon/niwamon.sock` |
| `~/.config/systemd/user/unitgate.service` | `~/.config/systemd/user/niwamon.service` |
| `X-Unitgate-Caller` / `X-Unitgate-Token` | `X-Niwamon-Caller` / `X-Niwamon-Token` |
| `UNITGATE_CONFIG` | `NIWAMON_CONFIG` |

Replace UID `1000` with `id -u` where it differs.

### Host migration steps

1. Stop new deploy requests, wait for active jobs to finish, then stop Niwari and the old agent:
   ```bash
   ./bin/unitgate jobs --config ~/.config/unitgate/unitgate.toml
   systemctl --user stop niwari.service
   systemctl --user disable --now unitgate.service
   ```
2. Back up configuration, tokens, state, manifests, drop-ins, `gateway.env`, and both binaries in a `0700` directory outside the repository; keep it until the new service has been verified (copy, do not move, so rollback remains possible):
   ```bash
   umask 077; backup="$HOME/unitgate-migration-backup-$(date -u +%Y%m%dT%H%M%SZ)"
   mkdir -p "$backup"
   cp -a ~/.config/unitgate ~/.local/share/unitgate ~/.config/niwari/gateway.env \
     ~/src/niwari/bin/niwari ~/src/niwari/bin/unitgate "$backup"/
   cp -a ~/.config/systemd/user/unitgate.service "$backup/"
   [ -d ~/.config/systemd/user/niwari.service.d ] && cp -a ~/.config/systemd/user/niwari.service.d "$backup/"
   ```
3. Copy tokens, manifests, config, and state to the new paths; adjust explicit paths (`socket`, `state_dir`, `services_dir`, `token_file`, `audit_file`) to `niwamon` paths and keep permissions `0600`/`0700`:
   ```bash
   mkdir -p ~/.config/niwamon/services ~/.local/share/niwamon
   cp -a ~/.config/unitgate/{operator,niwari}.token ~/.config/niwamon/
   cp -a ~/.config/unitgate/services/. ~/.config/niwamon/services/
   cp ~/.config/unitgate/unitgate.toml ~/.config/niwamon/niwamon.toml
   cp -a ~/.local/share/unitgate/. ~/.local/share/niwamon/
   chmod 600 ~/.config/niwamon/niwamon.toml ~/.config/niwamon/*.token
   ```
Copying state preserves `master.key`, `secrets.dat`, job records, generations/rollback history, audit log, and `rendered/` env files; never copy `master.key` without the matching `secrets.dat`. To start with fresh state instead, skip the state copy and re-import secrets before starting the service; old history remains only in the old directory.
4. In `~/.config/niwamon/services/*.toml`: change `env_file` to `~/.local/share/niwamon/rendered/<service>.env`; update `NIWARI_DEPLOY_SOCKET` to `/run/user/1000/niwamon/niwamon.sock` and `NIWARI_DEPLOY_TOKEN_FILE` to `~/.config/niwamon/niwari.token` in `[env]`; replace `./cmd/unitgate` with `./cmd/niwamon` in `build`. Leave repo, branch, unit, health URL, operations, and secret names unchanged.
5. In `~/.config/niwari/gateway.env`, set `NIWARI_DEPLOY_SOCKET=/run/user/1000/niwamon/niwamon.sock` and `NIWARI_DEPLOY_TOKEN_FILE=/home/you/.config/niwamon/niwari.token`. If `~/.config/systemd/user/niwari.service.d/10-deployer-env.conf` exists, update its `EnvironmentFile` to `%h/.local/share/niwamon/rendered/niwari.env`.
6. Build and cut over:
   ```bash
   cd ~/src/niwari && make build && ./bin/niwamon --help
   rm -f ~/.config/systemd/user/unitgate.service
   ln -sf ~/src/niwari/deploy/niwamon/niwamon.service ~/.config/systemd/user/niwamon.service
   systemctl --user daemon-reload
   systemctl --user enable --now niwamon.service
   systemctl --user status niwamon.service --no-pager
   ls -l "${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/niwamon/niwamon.sock"
   ./bin/niwamon services --config ~/.config/niwamon/niwamon.toml
   systemctl --user start niwari.service
   ```
The socket must be owned by the gateway user with mode `0600`.
7. Verify `/healthz`; `/niwari/admin/deploy` and `/niwari/home/deploy` listing services; `jobs` showing copied history; no token/socket/auth errors in `journalctl --user -u niwamon.service` or `niwari.service`; `systemctl --user is-active niwamon.service` is `active` and the old unit is not. Only then remove old files, unit symlink, and runtime socket directory, keeping the backup until stable and no rollback is expected.

### Rollback

Stop both services, restore the old binaries, `gateway.env`, `niwari.service.d`, and unit file from `$backup`, then run `systemctl --user daemon-reload`, `enable --now unitgate.service`, and `start niwari.service`. Verify health, deploy screens, and old socket/history. Remove the `niwamon.service` unit only after rollback succeeds. Jobs started under `niwamon` after cutover exist only in the new state directory.

## Migrating from `unitdeploy` (legacy)

Hosts still on the previous `unitdeploy` agent should migrate directly to `niwamon` with the same clean-break rules: binary/command, `cmd/` and `deploy/` paths, config/state/socket/unit paths, config environment variable (`UNITDEPLOY_CONFIG` → `NIWAMON_CONFIG`), and HTTP headers (`X-Unitdeploy-*` → `X-Niwamon-*`) all move together. An old Niwari binary cannot authenticate to `niwamon`, and a new binary cannot authenticate to `unitdeploy`.

| Old (`unitdeploy`) | New (`niwamon`) |
|---|---|
| `bin/unitdeploy` | `bin/niwamon` |
| `cmd/unitdeploy`, `deploy/unitdeploy/` | `cmd/niwamon`, `deploy/niwamon/` |
| `~/.config/unitdeploy/{unitdeploy.toml,services/,*.token}` | `~/.config/niwamon/{niwamon.toml,services/,*.token}` |
| `~/.local/share/unitdeploy/` | `~/.local/share/niwamon/` |
| `/run/user/1000/unitdeploy/unitdeploy.sock` | `/run/user/1000/niwamon/niwamon.sock` |
| `~/.config/systemd/user/unitdeploy.service` | `~/.config/systemd/user/niwamon.service` |

Follow the same freeze/backup/copy/edit/cutover/verify/rollback sequence as above with old paths from this table: copy tokens, manifests, `unitdeploy.toml` (as `niwamon.toml`), and the whole old state directory (preserving `master.key`, `secrets.dat`, jobs, generations, audit, `rendered/`), update all paths and manifest `env_file`/`[env]` values, update Niwari's `NIWARI_DEPLOY_SOCKET`/`NIWARI_DEPLOY_TOKEN_FILE`, rebuild all three binaries, remove the old unit symlink, install and start `niwamon.service`, then start Niwari. Verify the same list as step 7. Rollback restores the old binary, `gateway.env`, drop-in, and `unitdeploy.service` from the backup because the old files were copied, not moved; jobs started under `niwamon` after cutover remain only in the new state directory.
