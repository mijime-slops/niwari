# Security, boundaries, RBAC, and audit

Intended deployment model, trust boundaries, assumptions/limitations, permission/RBAC model, audit behavior, and the `niwamon` threat model. Private reporting: [SECURITY.md](../SECURITY.md). Secret-proxy assumptions: [niwac-secret-proxy.md](niwac-secret-proxy.md#security-assumptions-and-limitations).

## Trust boundaries and assumptions

- **Tailnet + Tailscale Serve** bound clients to the single-host gateway; Niwari listens on `127.0.0.1`. Restrict exposure with Tailscale ACLs; never expose gateway ports to the internet or use Niwari for internet TLS.
- **Host Unix user is inside the trust boundary**: Niwari, Podman, `niwamon`, builds, and helper scripts run as the gateway Unix user. Code execution/file access as that user can read `gateway.env`, `master.key`, `gateway.db`, `niwamon` tokens/state, and repository checkouts.
- **Rootless Podman containers** isolate each user/service from the host home and other users' containers but share the host kernel. For hostile external users consider gVisor, Kata, microVMs, or similar. Keep the Podman API socket off the network; backend containers publish only random `127.0.0.1` ports; never pass the host Podman socket into user containers.
- **Explicit host mounts** escape that isolation: writable `[[service.mount]]` dirs can be modified by the container; `NIWARI_SHARED_DIR` is mounted read-only into every user's containers (never put secrets there). Mounting the same host dir into multiple users/services shares that scope (self-hosting shares a worktree this way).
- **Backend services** (e.g. dsh) are owner-privileged with code execution and network access; authentication and read-only root are not the only boundary. Logout, user disabling, and session expiry disconnect established WebSockets.
- **Basic-auth app entry** uses the same hashed API tokens as the CLI: username selects the Niwari account (optionally suffixed with a root service), password must resolve to an active owner's token, and account passwords never authenticate. The token travels in the `Authorization` header, so the Tailnet/TLS boundary still applies; revocation/expiry/disabled accounts reject the next request and permissions/service roles are resolved per request.
- **Secrets and production changes** are guarded by RBAC, approval, audit, and redaction: values are never shown after registration; deployment is limited to manifest-approved units/operations through the fixed `niwamon` menu and requires human approval for member requests ([Permissions and roles](#permissions-and-roles), [Audit log](#audit-log), [niwac-secret-proxy.md](niwac-secret-proxy.md), [deploy.md](deploy.md)).
- Operational assumptions: use only within a tailnet; restrict access with ACLs; use rootless Podman; only the configured shared dir is mounted read-only; back up `master.key` and `gateway.db`.

## Limitations

- Defaults are OpenCode and DeepSeek Harness; arbitrary basic/token services such as Hermes Agent are added via `services.toml`. `kind = "proxy"` services without containers are supported (Otari dashboard added automatically for backend `otari`).
- Permissions are operation-level. Built-in roles `admin`/`member`; custom roles and per-user `allow`/`deny` overrides (deny wins); per-service `roles` access control for proxy and container services.
- No email delivery, SSO, or SCIM. Single-host SQLite/Podman architecture; disk usage depends on Podman volumes.
- Administrators can start/stop/delete/view all services for all users.
- Setup URLs and dsh launch URLs appear in query strings; be careful with history and logs.
- Deployment-integration limitations: [deploy/niwamon/README.md](../deploy/niwamon/README.md#known-limitations).

## Permissions and roles

Authorization is solely server-side permissions; UI only hides disallowed operations and the same check runs for APIs, proxies, and screens. Default deny; only explicitly permitted operations pass.

Resolution order: (1) combine permissions of default role (`users.role`, `admin`/`member`) and assigned additional roles; (2) per-user `allow` adds one permission; (3) per-user `deny` removes one and wins over roles/allows. Unknown catalog values are ignored so stale rows cannot widen access.

| Permission | Operation |
|---|---|
| `deploy.request` | Submit deployment requests |
| `deploy.approve` | Approve/reject deployments |
| `deploy.execute` | Direct deployment |
| `deploy.rollback` | Rollback |
| `logs.view` | View audit and access logs, deploy jobs, and logs |
| `transfer.list` | List transfer files/open transfer screen |
| `transfer.upload` | Upload transfer files |
| `transfer.download` | Download transfer files |
| `transfer.delete` | Delete transfer files |
| `shell.exec` | Shell execution API |
| `instance.start` | Start instances |
| `instance.stop` | Stop instances |
| `instance.delete` | Delete instances |
| `instance.access` | View another user's container (view-as) |
| `user.read` | View user list/details |
| `user.manage` | Create users, issue setup URLs, enable/disable/delete users, issue/revoke/delete other users' API tokens |
| `role.manage` | Manage roles, assign roles, set per-user overrides |
| `secret.read` | View secret names/metadata/provenance (never values) |
| `secret.update` | Register/overwrite, enable/disable, approve owns secrets; per-user grants self-service |
| `secret.delete` | Delete own secrets |
| `secret.admin` | Admin: manage/disable/enable/delete others' secrets, view/decide all pending approvals; never reveals values |
| `service.open` | Use home service cards and the proxy |

`deploy.*` powers deployment integration. `secret.read`/`update`/`delete` control a user's own secrets at `/niwari/home/secrets`; `secret.admin` lets an admin manage another account's secrets, see/decide all pending approvals at `/niwari/admin/approvals`. Default `member` has no `secret.*`; grant explicitly for member self-service. `/niwari/home/env` is self-service for any authenticated user and needs no `secret.*`. The `niwamon` secret store is separate and never exposed to the Niwari adapter.

API tokens are stored only as SHA-256 hashes; the plaintext is shown once at issuance and never logged. Optional expiry (`30d`/`90d`; default and pre-existing tokens are unlimited) is checked on every authentication, and expired/revoked tokens are rejected like unknown ones. Owners can list, revoke, and delete their own tokens; `user.manage` extends the same operations to other accounts. Issuance records the issuer and whether it was an admin proxy issuance, mirroring secret provenance. Revocation disables a token immediately while keeping the row visible; deletion removes only inactive (revoked or expired) records, so deleting and revoking stay distinct.

### Built-in roles (migration)

Created at startup; existing `users.role` values are unchanged and resolved as default role, so existing permissions neither widen nor narrow. `user_roles` is not backfilled.

| Role | Contents | Editing |
|---|---|---|
| `admin` | All permissions (wildcard `*`) | Cannot change/delete; automatically includes future permissions |
| `member` | `deploy.request`, `transfer.*`, `shell.exec`, `service.open` | Only permissions editable; cannot delete |

`member` matches pre-role abilities (transfer, shell, service use) plus deployment requests (previously allowed for every user), and no admin ops.

### Admin pages

- `/niwari/admin`: summary rows for users (`user.read`/`user.manage`/ `role.manage`), roles (`role.manage`), approvals (`secret.admin`), deploy (`logs.view`/deploy permissions), audit (`logs.view`), access (`logs.view`), each per permission.
- `/niwari/admin/users`: list/create (`user.manage`); `/niwari/admin/users/<id>` for account state, role/per-user overrides, budget overrides, instance actions, passkey-free credential reset via one-time setup URLs, API token issuance/revocation/deletion (`user.manage`), secret/env deletion per permissions.
- `/niwari/admin/audit` (`logs.view`) shows audit rows only; `/niwari/admin/access` (`logs.view`) shows access rows only; `/niwari/admin/approvals` (`secret.admin`; home `/niwari/home/secrets` shows only caller's own pending/decisions even for `secret.admin`).
- `/niwari/admin/roles`: list summary; `/new` create, `/<id>` edit name, description, permissions (searchable collapsible groups), delete custom roles (`role.manage`).
- `/niwari/admin/deploy`: global controls/requests/jobs with job details at `/niwari/admin/deploy/jobs/<id>`; `/niwari/home/deploy` only caller's request form/requests/own job details at `/niwari/home/deploy/jobs/<id>`.
- Built-in `admin` is read-only; `member` only allows editing permissions; custom roles managed by `role.manage`.

Protecting administrative permissions: changes removing the last `role.manage` holder (default role change, role deletion, user disable/delete) are rejected; removing your own `role.manage` is rejected even if another admin exists; instance operations like `instance.start` are self-only unless you have `user.read`.

### Mapping to the deployment integration

| Entry point | Permission |
|---|---|
| `GET /niwari/home/deploy` | `deploy.request` (own requests/jobs only) |
| `POST /niwari/home/deploy/requests` | `deploy.request` |
| `GET /niwari/home/deploy/jobs/{id}` | `deploy.request` + job belongs to caller's request |
| `GET /niwari/admin/deploy`, `/niwari/admin/deploy/jobs/{id}` | `logs.view` / `deploy.approve` / `deploy.execute` / `deploy.rollback` (global) |
| Approve/reject `POST /niwari/admin/deploy/requests/{id}/approve` or `/reject` | `deploy.approve` |
| Direct deploy `POST /niwari/admin/deploy` | `deploy.execute` |
| Rollback `POST /niwari/admin/deploy/rollback` | `deploy.rollback` |
| `GET /niwari/deploy/api/requests`, `/requests/{id}`, `/jobs/{id}`, `/logs` | Existing API permissions (paths unchanged) |

## Audit log

Niwari keeps two append-only logs in `gateway.db`. Both require `logs.view`, render on separate admin pages, and store time, actor/user ID, action, target, resolved target name, and detail metadata.

| Log | Admin page | Contents | Default retention |
|---|---|---|---|
| Audit (`audit_logs`) | `/niwari/admin/audit` | State changes and administrative actions: login success/failure, CSRF rejects, RBAC/user/token/secret management, approval decisions, instance lifecycle/deploy/retention, transfer upload/delete | 180 days (`NIWARI_AUDIT_RETENTION`; nonzero minimum 180 days, `0` keeps indefinitely) |
| Access (`access_logs`) | `/niwari/admin/access` | Request traffic: `basic_auth_access`, `basic_auth_rejected`, `proxy_access`, `proxy_stream_open`, `secret_request`, `secret_proxy_denied`, `secret_proxy_passthrough`, `transfer_download`, `transfer_list` | 72 hours (`NIWARI_ACCESS_RETENTION`; must be positive) |

- **Migration and cleanup**: startup moves legacy rows with the access actions above from `audit_logs` to `access_logs` idempotently (insert-or-ignore, then remove only those migrated actions); existing audit rows are never touched. New traffic writes only to its designated log. The hourly cleanup task purges rows older than each configured retention alongside expired sessions, setup tokens, and WebAuthn ceremonies ([configuration.md](configuration.md)).
- **UI separation**: `/niwari/admin/audit` renders only audit rows and `/niwari/admin/access` only access rows; both pages and their admin-console links require `logs.view`.
- **Permission and role changes** (audit): `role_create`/`role_update`/`role_delete`/`user_permissions_update`; `user_permissions_update` records actor, target, resulting roles, added/removed permissions, and allow/deny in `detail`; role edits record added/removed permissions in `detail`.
- **Authentication** (audit): successful login is `login`; failed password login (invalid credentials or rate limit) is `login_failed` with username, reason, and remote IP, never the password. Passkey events are `passkey_registered`, `passkey_deleted`, `passkey_login`. CSRF failures record username, user ID, IP, path, and `csrf_reject`; the token itself is never recorded.
- **Basic-auth proxy access** (access): successful authenticated requests write `basic_auth_access` with method, path, remote address, result (`allowed`, `forbidden`, `rejected`, `no_default_service`, `service_disabled`), and resolved service; regular Basic requests do not also write `proxy_access`. Failed authentication writes `basic_auth_rejected` with method, path, remote address, and `result=unauthenticated` only — never username, token, Authorization header, or query string — and returns `401`.
- **Session proxy traffic** (access): permitted non-Basic requests write `proxy_access` with method, path, remote address, result (`allowed` or `service_disabled`), and resolved service; opening a WebSocket or SSE stream writes `proxy_stream_open` with stream kind (`websocket`/`sse`), method, path, remote address, and resolved service (including Basic streams). Denied Basic requests are still recorded as `basic_auth_access`; denied non-Basic session requests are not access-logged. Query strings, headers, cookies, and bodies are never recorded.
- **Secrets and approvals** (audit): registration/overwrite/enable/disable/delete and approval decisions are audit rows; `secret_request`, `secret_proxy_denied`, and `secret_proxy_passthrough` are access rows without values ([niwac-secret-proxy.md](niwac-secret-proxy.md#audit)).
- **Initial env changes** (audit): `user_env_update`/`user_env_delete` include key and target, not value.
- **API token lifecycle** (audit): `api_token_create`/`api_token_revoke`/`api_token_delete` record token ID, name, issuer, and target; token values and hashes are never recorded.
- **Instances, deployment, and transfer**: instance lifecycle and retention (`instance_start`, `instance_stop`, `instance_delete`, `instance_retention_delete`), view-as (`admin_instance_access`, `admin_instance_access_end`), deployment (`deploy_start`, `deploy_start_failed`, `deploy_rollback`, `deploy_rollback_failed`, `deploy_request_create`, `deploy_request_approve`, `deploy_request_approve_failed`, `deploy_request_reject`), and transfer `transfer_upload`/`transfer_delete` are audit rows; `transfer_download`/`transfer_list` are access rows.
- **Never recorded in either log**: secret values, injected headers, API tokens, passwords, Authorization/Cookie/request headers, query strings, request or response bodies, and file contents.

## niwamon threat model

Assumptions: agent (e.g. `example`) logs in with a Niwari member account, runs in a container, and can modify only its workspace under `~/src`. Restrict agent reachability with Tailscale ACLs. Host gateway Unix user is inside the trust boundary; the generic core does not depend on a specific client's auth scheme.

| Attack/operation | Result |
|---|---|
| Arbitrary commands or systemd operations via API | Not possible; API accepts only `service`/`branch`/`action`/allowed units fixed by host manifest allow-list |
| start/stop/restart/status of disallowed unit or action | Not possible; units outside `units`/`unit` return 400; actions outside `operations` return 400 |
| Unit operations without capability | Not possible; requires `unit.control` (not granted to Niwari adapter caller by default) |
| Agent deploys/rolls back directly | Not possible (member 403); only submits request requiring human approval |
| Agent reads secret values via APIs/UI/logs | Not possible; no Niwari role has secret-read API and `niwari` caller has no secret capabilities; job/audit logs redact values |
| Agent views other users' requests/jobs/logs | Not possible; own requests/status only, others 404/403 |
| Agent forces merge outside `main` or rewrites history | `niwamon` merges named branch into `target_branch` on clean tree only; fast-forwards when possible else merge commit; conflicts abort leaving target/tree unchanged; dirty trees/other branches fail; rollback only resets to recorded generation; branch names validated by regex + git checks to reject option injection |
| Agent creates restart loop | Concurrent deploys/unit operations mutually exclusive per service/repository; member can still create many requests (see limitations) |
| Agent reads `gateway.env` | Containers must not mount host home; `niwamon` socket/token/state under home invisible |
| Agent reads plaintext secrets on disk | `secrets.dat` encrypted; plaintext remains inside `master.key` and host-user permissions |

Not protected / remaining risks:

- **Host Unix user compromise**: `niwamon`, Niwari, and builds share the user; arbitrary host-user code reads `master.key`, `secrets.dat`, token files, `gateway.env`. Generic core is trusted code outside the container boundary.
- **Arbitrary build/test execution**: manifest is trusted 0600 host config, but repository scripts (e.g. `make`) invoked by `test`/`build` run agent-edited code with host-user privileges; sample calls `go test`/`go build` directly. No sandbox.
- **Approved code contents**: approved local branch is merged, tested, built, deployed as-is; no code review or commit-signature verification in `niwamon`; an agent can commit its edited worktree to a branch; admin approval is the final human gate.
- **Niwari process/admin session compromise**: hijacked admin cookie or Niwari process allows direct deployment; leaking another generic-core caller token allows operations within that token's capabilities.
- **Target service uses secrets**: injected secrets are readable by the target service; Niwari passes per-user LLM keys to its containers (`niwamon` only handles the host unit's EnvironmentFile).
- **Secret value remnants**: `rendered/<service>.env` (0600) keeps old/current values until next deploy; updating a secret does not re-render/restart; after `secret delete`, value remains in file until next deploy (redeploy or delete file manually).
- **Tailscale ACLs**: restricting devices/users reaching Niwari is a deployment duty; until restricted, reachable devices can log in/submit member requests (deploy still needs approval).
- **Audit log integrity**: `audit.jsonl` is append-only without rotation, signing, or WORM; modifiable by host Unix user.
