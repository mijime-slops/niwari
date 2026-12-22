# Security, boundaries, RBAC, and audit

This document describes the intended deployment model, trust boundaries,
security assumptions and limitations, the permission/RBAC model, audit
behavior, and the `unitgate` threat model. For private vulnerability
reporting, see [SECURITY.md](../SECURITY.md). The secret-injecting proxy's
security assumptions are in
[niwac-secret-proxy.md](niwac-secret-proxy.md#security-assumptions-and-limitations).

## Trust boundaries

- **Tailnet and Tailscale Serve** are the boundary between clients and the
  single-host gateway. Niwari listens on `127.0.0.1` and is published through
  Tailscale Serve; Tailscale ACLs restrict which users and devices can reach
  it. Do not expose gateway ports directly to the outside or use Niwari to
  terminate TLS for internet exposure.
- **The host Unix user is inside the trust boundary.** Niwari, Podman,
  `unitgate`, builds, and helper scripts run as the gateway's Unix user. Code
  execution or file access as that user can read `gateway.env`, `master.key`,
  `gateway.db`, `unitgate` tokens/state, and repository checkouts.
- **Rootless Podman containers** isolate each user's service instance from
  the host home directory and from other users' containers, but containers
  share the host kernel. If you handle hostile external users, consider
  gVisor, Kata, microVMs, or similar.
- **Host directories explicitly mounted into containers** are outside that
  isolation: writable `[[service.mount]]` directories can be modified by the
  container, and `NIWARI_SHARED_DIR` is mounted read-only into every user's
  containers (never put secrets there). Mounting the same host directory into
  multiple users or services shares that scope (self-hosting shares a working
  tree this way).
- **Backend services** such as dsh are owner-privileged services with agent
  code execution and network access. Do not treat Niwari's authentication and
  read-only root filesystem as the only boundary. Logout, user disabling, and
  Niwari session expiry also disconnect established WebSockets.
- **Secrets and production changes** are guarded by RBAC, approval, audit,
  and redaction: secret values are never shown after registration; deployment
  is limited to manifest-approved units and operations through the fixed
  `unitgate` menu and requires human approval for member requests. See
  [Permissions and roles](#permissions-and-roles),
  [Audit log](#audit-log), [niwac-secret-proxy.md](niwac-secret-proxy.md),
  and [deploy.md](deploy.md).

## Security assumptions

- Use only within a tailnet
- Restrict exposure with Tailscale ACLs
- Do not expose gateway ports directly to the outside
- Do not expose the Podman API socket to the network
- Backend containers are published only on random `127.0.0.1` ports
- Do not pass the host Docker/Podman socket into user containers
- Only the configured shared directory is mounted read-only from the host
- Use rootless Podman
- Back up `master.key` and `gateway.db`

Rootless Podman is isolated from host root, but containers share the host
kernel. If you handle hostile external users, consider moving to gVisor,
Kata, microVMs, or similar.

dsh is an owner-privileged service with agent code execution and network
access. Do not treat Niwari's authentication and read-only root filesystem as
the only boundary. Logout, user disabling, and Niwari session expiry also
disconnect established WebSockets.

## Limitations

- Built-in defaults are OpenCode and DeepSeek Harness. Add arbitrary
  basic/token services such as Hermes Agent via `services.toml`. Services
  with `kind = "proxy"` and no container can also be defined (the Otari
  dashboard is added automatically when the LLM backend is otari)
- Permissions are operation-level. Built-in roles are `admin` / `member`;
  custom roles and per-user `allow` / `deny` overrides are supported (deny
  wins). Per-service access control via `roles` is also available (both proxy
  and container services)
- Email delivery, SSO, and SCIM are not supported
- Single-host SQLite/Podman architecture
- Container disk usage depends on Podman volumes
- Administrators can start, stop, delete, and view all services for all users
- Setup URLs and dsh launch URLs appear in query strings, so be careful with
  history and logs

Additional deployment-integration limitations are documented in
[deploy/unitgate/README.md](../deploy/unitgate/README.md#known-limitations).

## Permissions and roles

Authorization is decided solely by server-side **permissions**. The UI only
hides operations you cannot perform; the same check runs at every entry
point: API, proxy, and screens. The default is deny, and only explicitly
permitted operations pass.

### Resolution order

1. **Roles** — Combine the permissions of the user's default role
   (`users.role`, `admin` / `member`) and any assigned additional roles
   (multiple allowed)
2. **Per-user allow** — `allow` adds one permission
3. **Per-user deny** — `deny` removes a permission and takes precedence over
   roles and allows

Deny always wins. Unknown values outside the catalog are ignored, so stale
rows can never widen access.

### Permission list

| Permission | Operation |
|---|---|
| `deploy.request` | Submit deployment requests |
| `deploy.approve` | Approve/reject deployments |
| `deploy.execute` | Direct deployment |
| `deploy.rollback` | Rollback |
| `logs.view` | View audit logs, deploy jobs, and logs |
| `transfer.list` | List transfer files and open the transfer screen |
| `transfer.upload` | Upload transfer files |
| `transfer.download` | Download transfer files |
| `transfer.delete` | Delete transfer files |
| `shell.exec` | Shell execution API |
| `instance.start` | Start instances |
| `instance.stop` | Stop instances |
| `instance.delete` | Delete instances |
| `instance.access` | View another user's container on their behalf (view-as) |
| `user.read` | View the user list and details |
| `user.manage` | Create users, issue setup URLs, enable/disable/delete users |
| `role.manage` | Manage roles, assign roles to users, and set per-user overrides |
| `secret.read` | View registered secret names, metadata and provenance (never values) |
| `secret.update` | Register/overwrite, disable/enable, and approve uses of your own registered secrets; with per-user grants, self-service |
| `secret.delete` | Delete your own registered secrets |
| `secret.admin` | Administrator capability: register, disable/enable and delete secrets for another user, and view/decide all pending proxy approvals. Never reveals values |
| `service.open` | Use home service cards and the proxy |

`deploy.*` is used by the deployment integration. `secret.read` /
`secret.update` / `secret.delete` control a user's **own** secrets in the
`/niwari/home/secrets` screen; `secret.admin` lets an administrator manage
secrets on another account's detail page, see all pending approvals at
`/niwari/admin/approvals`, and decide them there. The default `member` role
does not include any `secret.*` permission (keeping existing role semantics),
so an administrator must grant them explicitly before a member can
self-register secrets. The initial environment-variable screen
`/niwari/home/env` is self-service for every authenticated user and needs no
`secret.*` grant. The `unitgate` secret store remains separate and is not
exposed to the Niwari adapter.

### Built-in roles (migration)

Two built-in roles are created at startup. Existing users' `users.role` values
are not changed and are resolved as their default role, so **existing users'
permissions neither widen nor narrow**. `user_roles` is not backfilled.

| Role | Contents | Editing |
|---|---|---|
| `admin` | All permissions (wildcard `*`) | Cannot be changed or deleted. Automatically includes permissions added in the future |
| `member` | `deploy.request`, `transfer.*`, `shell.exec`, `service.open` | Only permissions are editable. Cannot be deleted |

`member`'s initial permissions are exactly what members could do before roles
existed (transfer, shell, service use), plus deployment requests, which the
deployment integration previously allowed for every user. It does not include
administrative operations.

### Admin pages

- `/niwari/admin` — Summary rows for users (`user.read` / `user.manage` /
  `role.manage`), roles (`role.manage`), approvals (`secret.admin`), deploy
  (`logs.view` / deploy permissions), and the audit log (`logs.view`). Each
  section is shown according to permissions
- `/niwari/admin/users` — User list with create form (`user.manage`), opening
  `/niwari/admin/users/<id>` for account state, role and per-user permission
  overrides, budget overrides, instance actions, passkey-free credential reset
  via one-time setup URLs, and user secrets/env deletion according to
  permissions
- `/niwari/admin/audit` — Audit log view (`logs.view`)
- `/niwari/admin/approvals` — All pending secret-proxy approvals with
  approve/reject controls (`secret.admin`). The home screen
  `/niwari/home/secrets` shows only the caller's own pending approvals and
  decisions, even for `secret.admin`
- `/niwari/admin/roles` — Role list summary rows. Create at
  `/niwari/admin/roles/new`, edit name, description, and permissions
  (searchable collapsible groups) at `/niwari/admin/roles/<id>`, and delete
  custom roles
- `/niwari/admin/deploy` — Global deployment controls (start/rollback) and
  every requester's requests and jobs, with job details at
  `/niwari/admin/deploy/jobs/<id>`. `/niwari/home/deploy` only offers the
  caller's own request form, requests, and owned job details at
  `/niwari/home/deploy/jobs/<id>`

The built-in `admin` is read-only, and `member` allows editing permissions
only. Custom roles are managed by users with `role.manage`.

### Protecting administrative permissions

- Changes that remove the last `role.manage` holder (default role change, role
  deletion, user disable/delete) are rejected
- Changes that remove your own `role.manage` are rejected even if another
  administrator exists
- Instance operations such as `instance.start` are limited to your own
  instances unless you have `user.read`

### Mapping to the deployment integration

The deployment screen also authorizes through this mechanism.

| Entry point | Permission |
|---|---|
| `GET /niwari/home/deploy` | `deploy.request` (own requests/jobs only) |
| `POST /niwari/home/deploy/requests` | `deploy.request` |
| `GET /niwari/home/deploy/jobs/{id}` | `deploy.request` and the job must belong to the caller's own request |
| `GET /niwari/admin/deploy` and `GET /niwari/admin/deploy/jobs/{id}` | `logs.view` / `deploy.approve` / `deploy.execute` / `deploy.rollback` (global view) |
| Approve / reject on `/niwari/admin/deploy/requests/{id}/approve` or `/reject` | `deploy.approve` |
| Direct deployment `POST /niwari/admin/deploy` | `deploy.execute` |
| Rollback `POST /niwari/admin/deploy/rollback` | `deploy.rollback` |
| `GET /niwari/deploy/api/requests`, `/niwari/deploy/api/requests/{id}`, `/niwari/deploy/api/jobs/{id}`, `/logs` | Existing API permissions (unchanged paths) |

## Audit log

- Permission changes are recorded as `role_create` / `role_update` /
  `role_delete` / `user_permissions_update`. `user_permissions_update`
  records the actor, target user, resulting roles, added/removed permissions,
  and allow/deny contents in `detail`. Role edits record added/removed
  permissions in `detail`.
- CSRF failures record the username, User ID, IP, and path, and also write
  `csrf_reject` to the audit log. The token itself is never recorded.
- Secret registration, overwrite, enable/disable, deletion, approval
  decisions, and proxied secret requests/denials are audited without secret
  values as described in
  [niwac-secret-proxy.md](niwac-secret-proxy.md#audit).
- Initial environment changes record `user_env_update` / `user_env_delete`
  with the key and target, not the value.
- Other recorded actions include user lifecycle and session/account events,
  passkey events (`passkey_registered`, `passkey_deleted`, `passkey_login`),
  instance lifecycle and retention events (`instance_start`, `instance_stop`,
  `instance_delete`, `instance_retention_delete`), view-as
  (`admin_instance_access`, `admin_instance_access_end`), transfer events
  (`transfer_upload`, `transfer_download`, `transfer_list`,
  `transfer_delete`), and deployment events (`deploy_start`,
  `deploy_start_failed`, `deploy_rollback`, `deploy_rollback_failed`,
  `deploy_request_create`, `deploy_request_approve`,
  `deploy_request_approve_failed`, `deploy_request_reject`).
- Audit records never contain secret values, injected headers, file contents,
  or request bodies.

## unitgate threat model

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
| Agent forces a merge other than into `main` or rewrites history | unitgate only merges the named branch into `target_branch` on a clean working tree. It fast-forwards when possible and otherwise creates a merge commit; conflicts are aborted and leave `target_branch` and the working tree unchanged. Dirty trees or other branches fail. Rollback only resets to a recorded generation. Branch names are validated by regex plus git checks to reject option injection and similar attacks |
| Agent creates a restart loop | Concurrent deploys/unit operations are mutually exclusive per service/repository. However, a member can create many requests (see limitations below) |
| Agent reads `gateway.env` | Containers are assumed not to mount the host home directory (Niwari's existing boundary). unitgate's socket/token/state are also under the home directory and invisible to containers |
| Agent reads plaintext secrets from disk | `secrets.dat` is encrypted. Plaintext secrets remain inside `master.key` and host-user permissions (see below) |

### Not protected / remaining risks

- **Compromise of the host Unix user**: unitgate, Niwari, and builds run as
  the same Unix user. Arbitrary code execution as that user on the host can
  read `master.key`, `secrets.dat`, token files, and `gateway.env`. The
  generic core is trusted code outside the container boundary.
- **Arbitrary build/test execution**: The manifest is trusted 0600 host
  configuration, but if the `test` or `build` command invokes repository
  scripts (such as `make`), agent-edited code runs with host user privileges.
  The sample calls `go test` and `go build` directly. Sandboxing is not
  implemented.
- **Approved code contents**: A local branch approved by an administrator is
  merged (fast-forward or merge commit), tested if configured, built and
  deployed as-is; conflicting branches abort without changing the target.
  There is no code review or commit-signature verification in unitgate. An
  agent can commit an edited worktree directly to a branch; the
  administrator's approval is the final human gate.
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
