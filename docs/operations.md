# Operations and user-facing behavior

Routes/screens of a running Niwari gateway, service switching, features, transfer API, and container idle/retention. Permissions/roles: [security.md](security.md).

## Architecture and routes

```mermaid
flowchart TD
  B[Browser] -->|HTTPS / Tailscale Serve| G["Go Gateway (127.0.0.1:8080)"]
  G --> N["/niwari/* (login/setup/admin/static)"]
  G --> R["/ proxy to default root (OpenCode / Hermes)"]
  G --> D["/dsh/ proxy to DeepSeek Harness"]
  G --> H["/hermes switch default root to Hermes"]
  G --> O["/otari switch default root to Otari dashboard (admin only)"]
  G --> P["proxy services without containers forward to upstream"]
  G --> T["/tool/ arbitrary proxy services from services.toml"]
  P --> RPM["rootless Podman: per-user, per-service container + /data volume"]
  T --> RPM
  RPM --> LLM["Otari / LLM Provider"]
```

| URL | Screen / service |
|---|---|
| `/niwari/home` | Service selection |
| `/niwari/home/settings` | Account settings, initial env/secrets links, passkeys, language, logout |
| `/niwari/home/env` | User's initial environment variables |
| `/niwari/home/secrets` | User's secrets + own pending approvals (`secret.read`/`update`/`delete`/`admin`) |
| `/niwari/home/files` | File transfer (`transfer.list`) |
| `/niwari/home/deploy` | Own deploy requests + job details (`deploy.request` etc.) |
| `/niwari/login`, `/niwari/setup` | Login; one-time password setup (`?token=...`) |
| `/niwari/admin` | Admin summary |
| `/niwari/admin/users` | User list/create (`user.read`/`user.manage`/`role.manage`/`secret.admin`) |
| `/niwari/admin/audit` | Audit log (state changes; `logs.view`) |
| `/niwari/admin/access` | Access log (proxy/Basic/secret-proxy/transfer download/list traffic; `logs.view`) |
| `/niwari/admin/approvals` | All pending secret-proxy approvals (`secret.admin`) |
| `/niwari/admin/roles` | Role list, `/new`, `/<id>` (`role.manage`) |
| `/niwari/admin/deploy` | Global deploy controls, requests, jobs |
| `/` | User's default root service (initially OpenCode) |
| `/opencode` | Make OpenCode default root and open `/` |
| `/dsh/` | DeepSeek Harness (dsh) |
| `/hermes` | Make Hermes Agent default root and open `/` |
| `/otari` | Make Otari dashboard default root and open `/` (admins; auto when LLM backend `otari`) |

Niwari screens live under `/niwari/*`; member screens `/niwari/home/*`, administrator screens `/niwari/admin/*`. Legacy `/login`, `/home`, `/admin`, `/setup?token=...` redirect to `/niwari/*` (issued setup URLs keep working). Retired pre-split `/niwari/` paths return **404** explicitly (no redirect). Preserved endpoints: `/niwari/transfer*`, `/niwari/deploy/api/*`, `/niwari/shell/exec`, `/niwari/passkey/*`, `/niwari/home/secrets`, `/niwari/login`, `/niwari/logout`, `/niwari/setup`, `/niwari/lang`, `/niwari/healthz`, `/niwari/manifest.json`, `/niwari/static/*`. Other authenticated `GET` under `/niwari/` redirect to `/niwari/home`.

- **Logs and retention**: `/niwari/admin/audit` and `/niwari/admin/access` show only their own rows (50 most recent, newest first; store listing is capped at 500) and both require `logs.view`. Audit rows default to 180 days (`NIWARI_AUDIT_RETENTION`; nonzero values below 180 days are rejected, `0` retains indefinitely). Access rows default to 72 hours (`NIWARI_ACCESS_RETENTION`; must be positive). Cleanup runs hourly and also removes expired sessions, setup tokens, and WebAuthn ceremonies. Legacy access-action rows are moved from audit to access at startup.
- **PWA manifest**: public `GET /niwari/manifest.json`; every page includes `<link rel="manifest" href="/niwari/manifest.json">`. Names app `Niwari`, `start_url` `/niwari/home`, `display` `standalone`, icons `niwari-icon-192.png`/`niwari-icon-512.png` from `/niwari/static/` (512 also `maskable`). Niwari registers no root service worker.
- **`/sw.js`**: when a root service is defined, Niwari returns a passthrough worker that intercepts nothing, preventing a root service's worker (scope `/`) from hiding `/niwari/admin` or `/niwari/login`; trade-off: service offline cache disabled, online behavior unchanged.
- **OpenCode v2 API**: grouped under `/api/*`; v1 spellings (`/session`, `/global/health`, `/config`) do not exist in v2 — OpenCode returns SPA shell (GET) or 405 (POST), which still confirms proxying works. Verify after login (same checks as `TestNiwariPodmanIntegration`):

| Purpose | Path | Response |
|---|---|---|
| Server info | `GET /api/info` | JSON |
| Create session | `POST /api/session` | JSON (`"id":"ses_..."`) |
| Event stream | `GET /api/event` | `text/event-stream` (SSE, unbuffered) |
| Config file list | `GET /api/config` | JSON |
| Project list | `GET /api/project` | JSON |

- **Auth responses**: unauthenticated browser navigation redirects to `/niwari/login`; fetch/XHR/curl receives JSON `401` (not HTML). Proxy routes additionally accept [Basic auth with a Niwari username and API token](#app-connection-with-basic-auth); account passwords are never accepted.
- **Root/per-user default**: multiple root services (`path = "/"`) may exist. Opening a root alias (e.g. `/opencode`) records it as default root (`users.default_root_service`); subsequent `/` routes there, falling back to the service with `root_default = true`. One user cannot open two root services concurrently; switching via alias is required (deep links to another app's shell after switching are a known limitation). For Basic-auth clients, a root alias proxies directly to that service without changing the saved default; `user@service`/`user+service` selects explicitly.
- **Header routing**: `X-Niwari-Service: <name>` routes a root-service request to any enabled basic service (path forwarded unchanged, path mounts win, `Vary: X-Niwari-Service, Cookie`, header not forwarded). Browsers cannot set headers on navigation, so UI uses aliases/mounts. Basic-auth clients can use the header as well; an explicit Basic username suffix is used when the header is absent.
- **Isolation**: OpenCode, dsh, and Hermes use separate containers, volumes, and networks; one user's data is invisible to other users/services. dsh uses its own launch token/cookie in addition to Niwari auth (token reused while process lives, Niwari exchanges on user's behalf, cookie Path isolated to `/dsh/`). Hermes is a root service; nginx validates Niwari Basic auth and forwards to loopback dashboard, so Hermes' login screen is hidden; data is isolated per user/service volume.

## App connection with Basic auth

OpenCode mobile/desktop apps and other API clients can connect directly to a user's default service without a browser login or cookie. Send HTTP Basic on the normal proxy routes (`/`, root aliases like `/opencode`, path mounts like `/dsh/`):

- **Username**: the Niwari username (case-insensitive), optionally suffixed with a root service name (`alice@opencode` or `alice+opencode`) to select it explicitly without changing the saved default.
- **Password**: an API token from **Settings → API tokens** (the same token used by `niwari-cli`). Account passwords are rejected, as are other users' tokens, revoked/expired tokens, and disabled accounts.
- **Server URL**: the gateway URL. For an explicit service, use a root alias (e.g. `https://niwari.example.ts.net:8443/opencode`) or path mount (e.g. `.../dsh/`), or the username suffix above.

App-side server/custom-connection example:

```text
Server URL: https://niwari.example.ts.net:8443
Username:   alice                # or alice@opencode / alice+opencode
Password:   <api-token>
```

Equivalent JSON profile for clients that take a configuration object:

```json
{
  "url": "https://niwari.example.ts.net:8443",
  "auth": {
    "type": "basic",
    "username": "alice",
    "password": "<api-token>"
  }
}
```

- **Routing**: path mounts win as usual. Otherwise an explicit `X-Niwari-Service` header, then a username service suffix, selects an enabled `root_capable` root service; suffix errors (unknown, disabled, or non-root) return `400`. Without an explicit service, the user's saved default root is used, falling back to the global `root_default` service. Basic requests through root aliases (`/opencode/...`) strip the alias and proxy straight to that service without changing the saved default.
- **No usable default**: authentication succeeds even when no default is configured/usable, so the response is **`404` JSON** (not `401`): `{"error":"no default service is configured","services":[...]}`. `services` uses the same `service.open` + role + enabled filters as the home service cards and lists `name`, `title`, entry `path`, `root`, and `aliases`; choose one with a username suffix, alias, or path. Wrong/malformed credentials return `401` JSON; role/permission denial returns `403`; an unknown/disabled/non-root username suffix returns `400`; a disabled or unavailable proxy service returns `503`.
- **Streaming, headers, and UI**: SSE (`/api/event`) and WebSocket upgrades pass through unchanged. The client `Authorization` header is removed before forwarding; the gateway injects only the service's own backend credential. Basic requests never receive the injected Niwari control panel and never get HTML login/error redirects. They skip CSRF/cookies, and every authenticated Basic proxy request (including rejected/forbidden/no-default resolutions) is written to the access log as `basic_auth_access` with method, path, remote address, result, and resolved service, never the token; failed authentication writes `basic_auth_rejected` with method, path, remote, and result only (no credentials), and a warning. Permitted non-Basic requests write `proxy_access`; WebSocket/SSE openings write `proxy_stream_open` to the access log. None of these write the audit log.

## Multilingual UI

Niwari screens (login, setup, home, admin, errors, injected control panel) support Japanese and English. First access picks from `Accept-Language` (fallback Japanese when no match); top-right switcher stores `niwari_lang` cookie for one year. Admin completion messages/errors use selected language; recorded data (audit action names, target IDs) is not translated. Language switch: `GET /niwari/lang?lang=en&next=/niwari/admin`; `next` accepts only paths under `/niwari/`.

## Creating users

Password login uses Argon2id hashing; optional passkeys below. Admin screens are separate from member screens. Workflow: (1) administrator opens `/niwari/admin`, creates user with username and permissions; (2) hands over the displayed one-time setup URL; (3) user sets their password; (4) user logs in and opens OpenCode/dsh from `/niwari/home`. There is no email delivery; administrators hand over the setup URL directly.

## Passkey (WebAuthn) login

Password login stays available; passkeys are an additional method. Logged-in users manage only their own passkeys at `/niwari/home` (admin management of others' passkeys is out of scope).

```dotenv
NIWARI_WEBAUTHN_RPID=niwari.example.ts.net
NIWARI_WEBAUTHN_ORIGINS=https://niwari.example.ts.net:8443
```

- `NIWARI_WEBAUTHN_RPID` unset = passkeys completely disabled (`/niwari/passkey/*` 404, no UI on login/home).
- `NIWARI_WEBAUTHN_ORIGINS` unset defaults to `https://` + RPID only; **on ports other than 443 the browser sends the port, so set the origin explicitly** (comma-separated multiple allowed).
- Registration/deletion require re-entering current password; login uses discoverable credentials without username and requires UserVerification.
- Successful login uses the same session issuance as password login and issues `niwari_session`; audit records `passkey_registered`, `passkey_deleted`, `passkey_login`.

## Viewing another user's container (admin)

In admin, open "Details" for a user row and "Open" on an instance to view that user's container in a new tab with the administrator session.

- Authorization, CSRF, and audit stay with the administrator (actor); only the proxy target changes to the target user's container.
- Top screen shows `Viewing <user>'s container as administrator`; "Exit" returns to own view.
- Disabled target users cannot be opened; a stopped container starts on open.
- Start/exit audited as `admin_instance_access` / `admin_instance_access_end`.
- View-as is per session: other tabs in the same browser also view the target user's container — exit before returning to your own work.

## Control panel (injected into proxied HTML)

An icon button is injected top-center of OpenCode and dsh screens (HTML navigations). It opens a menu with "Service selection", "Admin" (administrators), and "Logout" for all users, plus "Exit `<user>`" in view-as. The icon can be dragged; position stored in `localStorage` (shared across services via same origin).

- Targets only `200` responses with `Content-Type: text/html` navigations; API/JSON/SSE/WebSocket pass untouched. Basic-auth proxy requests never get the panel, even for HTML navigations.
- HTML over 4MiB and compressed responses pass without injection.
- Injected pages get `Cache-Control: no-store` because the panel contains the session CSRF token.
- Disable with `NIWARI_CONTROL_PANEL=false`; if a service's CSP forbids inline styles, the panel appears unstyled (links/buttons still work).

## Transfer file API (`/niwari/transfer`)

Exchanges files between an external agent (e.g. `example`) and an instance; only `/data/transfer/` inside your own instance is exposed (created on upload if missing), never the whole workspace. Intended to replace base64 pasting into prompts.

| Endpoint | Method | CSRF | Behavior |
|---|---|---|---|
| `/niwari/transfer/<name>` | PUT | Required | Write raw body directly to file; overwrite same name |
| `/niwari/transfer/<name>` | GET | No | Download raw binary (`application/octet-stream`, Content-Length) |
| `/niwari/transfer` | GET | No | List (JSON) |
| `/niwari/transfer/<name>` | DELETE | Required | Delete; 404 if missing |

- **Auth**: same as shell API (`POST /niwari/shell/exec`); cookie `niwari_session` plus `X-CSRF-Token` header from the `csrf-token` meta tag on `/niwari/home` for PUT/DELETE. Unauthenticated gets 303 to login.
- **Instance resolution**: same as shell API; with multiple instances and none matching default root, pass `?instance_id=` (other user's ID = 404).
- **Size limit**: 100MB per file; Content-Length pre-check and streaming check return 413. Oversize upload writes a temp file/atomic replace, never corrupting an existing file.
- **File names**: single path segment only; empty, `.`, `..`, slashes (including URL-encoded `%2F` rejected after decoding), backslashes, control chars, invalid UTF-8, and >255 bytes rejected with 400.
- **List format**: `{"instance_id":"ins_...","files":[{"name":"report.pdf","size":1234,"modified_at":1734048000}, ...]}` sorted by name. `transfer_upload`/`transfer_delete` write audit rows; `transfer_download`/`transfer_list` write access rows. They record only file name and size, never contents.
- **UI**: `/niwari/home/files` ("File transfer" on home) lists, uploads (select or drag/drop), downloads, and deletes with confirmation via same API.
- Old files are not auto-deleted; clean up manually. Dotfiles (e.g. `.hidden`) can be uploaded/downloaded but do not appear in list.

```bash
BASE=https://niwari.example.ts.net:8443
curl -fsS -c jar -d 'username=example&password=…' "$BASE/niwari/login" -o /dev/null
CSRF=$(curl -fsS -b jar "$BASE/niwari/home" | sed -n 's/.*name="csrf-token" content="\([^"]*\)".*/\1/p')
curl -fsS -b jar -H "X-CSRF-Token: $CSRF" -T report.pdf "$BASE/niwari/transfer/report.pdf"
curl -fsS -b jar -o report.pdf "$BASE/niwari/transfer/report.pdf"
curl -fsS -b jar "$BASE/niwari/transfer"
curl -fsS -b jar -X DELETE -H "X-CSRF-Token: $CSRF" "$BASE/niwari/transfer/report.pdf"
```

## Start and stop on demand

- Accessing a service starts its container using the existing volume; containers stop after 2 hours without access (`NIWARI_IDLE_TIMEOUT`).
- Sessions, settings, workspaces save in the volume; admin can also start/stop/delete; deleting an instance also deletes its volume.
- Stopped containers older than `NIWARI_STOPPED_RETENTION` are deleted with their volume (below). Changing images/models/shared dir recreates on next access, keeping the volume.
- OpenCode's SSE `/api/event` is excluded from idle detection; normal HTTP and active WebSockets delay stopping.

### Stopped container retention

Niwari records when an instance becomes `stopped` (idle timeout, manual/admin stop, forced stop such as disabling a user) and checks every minute. After longer than `NIWARI_STOPPED_RETENTION` (default `168h` = 7 days; `0` disables auto-deletion), it deletes the container and its resources. Running containers and instances with active connections are never deleted.

- **Deleted**: container, Podman network, data volume (`niwari-<service>-<id>-data`, mounted at `/data`), and instance row. All `/data` data is permanently lost: workspaces, `/data/transfer` files, settings, sessions, home/config/state dirs, toolchains installed in the volume. Next access creates a fresh instance/volume/new backend password.
- **Not deleted**: host dirs mounted writable via `[[service.mount]]`, read-only `NIWARI_SHARED_DIR`, gateway DB/audit, user account, LLM gateway credential. Token services also remove gateway-side rendered config dir under the data dir; basic services leave gateway-side rendered config files (no user workspace data).
- Deletion failure logs a warning and retries next minute; the instance row stays until runtime deletion succeeds so container/network/volume is not leaked. Success writes `instance_retention_delete` audit with stop time, retention period, container name, volume name.
