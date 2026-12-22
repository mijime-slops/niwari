# Operations and user-facing behavior

This document covers the routes and screens of a running Niwari gateway, how
service switching works, user-facing features, the transfer API, and
container idle/retention behavior. Permissions and roles are documented in
[security.md](security.md).

## Architecture and routes

```text
Browser
  ↓ HTTPS / Tailscale Serve
Go Gateway (127.0.0.1:8080)
  ├─ /niwari/*  Niwari itself (login / setup / admin / static)
  ├─ /          Proxy to default root (OpenCode / Hermes Agent, etc.)
  ├─ /dsh/      Proxy to DeepSeek Harness
  ├─ /hermes    Switch default root to Hermes Agent
  ├─ /otari     Switch default root to the Otari dashboard (admin only)
  │             ↑ Proxy services without containers forward directly to upstream
  └─ /tool/     Arbitrary proxy services declared in services.toml
                      ↓
              rootless Podman
              Per-user, per-service container + volume
                      ↓
                  Otari / LLM Provider
```

## Service switching

Niwari is a reverse proxy for HTTP, WebSocket, and SSE traffic. Each user has
one persistent instance per service (a container and its `/data` volume),
started on demand. After login, choose a service at `/niwari/home`.

| URL | Service |
|---|---|
| `/niwari/home` | Service selection screen |
| `/niwari/home/settings` | Account settings, initial env/secrets links, passkeys, language, and logout |
| `/niwari/home/env` | The user's initial environment variables |
| `/niwari/home/secrets` | The user's secrets and own pending approvals (`secret.read` / `secret.update` / `secret.delete` / `secret.admin`) |
| `/niwari/home/files` | File transfer (`transfer.list`) |
| `/niwari/home/deploy` | The user's own deploy requests and job details (`deploy.request` and related permissions) |
| `/niwari/login` | Login |
| `/niwari/setup` | One-time password setup (`?token=...`) |
| `/niwari/admin` | Admin screen (administrators only) |
| `/niwari/admin/users` | User list and creation (`user.read` / `user.manage` / `role.manage` / `secret.admin`) |
| `/niwari/admin/audit` | Audit log (`logs.view`) |
| `/niwari/admin/approvals` | All pending secret-proxy approvals (`secret.admin`) |
| `/niwari/admin/roles` | Role list, creation (`/new`), and editing (`/<id>`) (`role.manage`) |
| `/niwari/admin/deploy` | Global deploy controls, requests and jobs (deploy admin permissions) |
| `/` | The user's default root service (OpenCode initially) |
| `/opencode` | Make OpenCode the default root and open `/` |
| `/dsh/` | DeepSeek Harness (dsh) |
| `/hermes` | Make Hermes Agent the default root and open `/` |
| `/otari` | Make the Otari dashboard the default root and open `/` (administrators only; added automatically when the LLM backend is otari) |

Niwari's own screens are grouped under `/niwari/*`; all other paths are
proxied. Member screens live under `/niwari/home/*` and administrator screens
under `/niwari/admin/*`. Legacy paths (`/login`, `/home`, `/admin`,
`/setup?token=...`) redirect to `/niwari/*`, so setup URLs already issued keep
working.

Retired pre-split screen paths under `/niwari/` return **404** explicitly (no
compatibility redirects), so the generic gateway catch-all cannot redirect
them to `/niwari/home`. Documented endpoints keep their paths:
`/niwari/transfer*`, `/niwari/deploy/api/*`, `/niwari/shell/exec`,
`/niwari/passkey/*`, `/niwari/home/secrets`, `/niwari/login`,
`/niwari/logout`, `/niwari/setup`, `/niwari/lang`, `/niwari/healthz`,
`/niwari/manifest.json`, and `/niwari/static/*`. Other authenticated `GET`
requests under `/niwari/` redirect to `/niwari/home`.

**PWA manifest**: `GET /niwari/manifest.json` is served publicly (no login
required) and every gateway page includes
`<link rel="manifest" href="/niwari/manifest.json">`. The manifest names the
app `Niwari`, uses `start_url` `/niwari/home`, `display` `standalone`, and
serves `niwari-icon-192.png` / `niwari-icon-512.png` from `/niwari/static/`
(the 512 icon is also declared `maskable`). Niwari does not register its own
root service worker; the `/sw.js` passthrough below remains.

**Niwari answers `/sw.js`**: root services (such as OpenCode) register a PWA
Service Worker at `/sw.js`. Because the script is at the root, its scope is
`/`; left alone, it would override every navigation with the service's SPA
shell and make `/niwari/admin` and `/niwari/login` unreachable. When a root
service is defined, Niwari returns a passthrough worker at `/sw.js` that
intercepts nothing, replacing the service's worker (the only trade-off is
that the service's offline cache is disabled; online behavior is unchanged).

The OpenCode v2 HTTP API is grouped under `/api/*`. The v1 spellings
(`/session`, `/global/health`, `/config`) do not exist in v2; **OpenCode
itself** returns the SPA shell (GET) or 405 (POST). Seeing these responses
still means the proxy is working normally. Use the following paths to verify
behavior after login (the integration test `TestNiwariPodmanIntegration`
checks the same things):

| Purpose | Path | Response |
|---|---|---|
| Server info | `GET /api/info` | JSON |
| Create session | `POST /api/session` | JSON (`"id":"ses_..."`) |
| Event stream | `GET /api/event` | `text/event-stream` (SSE, unbuffered) |
| Config file list | `GET /api/config` | JSON |
| Project list | `GET /api/project` | JSON |

Unauthenticated access redirects browser navigations to `/niwari/login`, while
fetch/XHR/curl receive a `401` JSON response instead of HTML.

**Shared root and per-user default**: Multiple services with `path = "/"`
(root services) can be defined. When a user opens a root service's alias (for
example `/opencode`), that service is recorded as their default root
(`users.default_root_service`). Subsequent `/` requests route to that user's
default root; users without one fall back to the service with
`root_default = true`. The same user cannot open two root services "at the
same time"; they switch via aliases (deep links opening the shell of a
different app after switching is a known limitation).

**Header routing for APIs/automation**: The `X-Niwari-Service: <name>` header
routes a request to a root service to any enabled basic service (the path is
forwarded unchanged, path mounts always take precedence,
`Vary: X-Niwari-Service, Cookie` is set, and the header is not forwarded to
the backend). Browser navigations cannot attach arbitrary headers, so the UI
uses aliases and mount paths.

OpenCode, dsh, and Hermes Agent use separate containers, volumes, and
networks. One user's data is never visible to another user or another
service.

dsh uses its own launch token and signed cookie in addition to Niwari's login
authentication. The launch token is reused while the dsh process lives, and
Niwari performs the token exchange on the user's behalf. The cookie Path is
isolated to `/dsh/`.

Hermes Agent is added as a root service (its dashboard serves root-absolute
assets). nginx inside the container validates Niwari's Basic auth and
forwards to the loopback Hermes dashboard, so Hermes's own login screen does
not appear. Data is isolated in a per-user, per-service volume like the other
services.

## Multilingual UI

Niwari's own screens (login, setup, home, admin, error pages, and the control
panel injected into proxied HTML) support Japanese and English.

- On first access the language is chosen from the browser's
  `Accept-Language` header, falling back to Japanese when no supported
  language matches.
- Choosing Japanese or English from the top-right switcher stores it for one
  year in the `niwari_lang` cookie.
- Completion messages and errors for admin operations are also shown in the
  selected language.
- Recorded data itself, such as audit-log action names and target IDs, is not
  translated.

The language switch works as
`GET /niwari/lang?lang=en&next=/niwari/admin`; `next` accepts only paths under
`/niwari/`.

## Creating users

Password login uses Argon2id password hashing; optional passkeys (WebAuthn)
are described below. Administrator screens are separate from member screens.

1. Open `/niwari/admin` as an administrator
2. Create a user with a username and permissions
3. Hand the displayed one-time setup URL to the user
4. The user sets their own password
5. After logging in, open OpenCode or dsh from `/niwari/home`

There is no email delivery. The administrator hands over the setup URL
directly.

## Passkey (WebAuthn) login

Password login remains available; passkeys can be used as an additional login
method. Logged-in users manage only their own passkeys from `/niwari/home`
(administrator management of other users' passkeys is out of scope).

```dotenv
NIWARI_WEBAUTHN_RPID=niwari.example.ts.net
# Defaults to "https://" + RPID. Multiple origins are comma-separated.
# You must set this explicitly when publishing on a port other than 443.
NIWARI_WEBAUTHN_ORIGINS=https://niwari.example.ts.net:8443
```

- If `NIWARI_WEBAUTHN_RPID` is unset, passkeys are completely disabled.
  `/niwari/passkey/*` returns 404, and no UI appears on the login or home
  screens
- If `NIWARI_WEBAUTHN_ORIGINS` is unset, `https://` + RPID is the only allowed
  origin. **When deploying on a port other than 443, the browser sends an
  origin containing the port, so you must set that origin explicitly in
  `NIWARI_WEBAUTHN_ORIGINS`**
- Registration and deletion require re-entering the current password. Login
  uses discoverable credentials without entering a username, and
  UserVerification is required
- Successful passkey login goes through the same session issuance path as
  password login and issues the `niwari_session` cookie
- Audit log records `passkey_registered` / `passkey_deleted` /
  `passkey_login`

## Viewing another user's container (admin)

In the admin screen, open "Details" for a user row and press "Open" on an
instance to open that user's container in a new tab with the administrator
session intact.

- Authorization, CSRF, and auditing stay with the administrator (the actor);
  only the proxy target becomes the target user's container
- While viewing, the top of the Niwari screen shows
  `Viewing <user>'s container as administrator`; "Exit" returns to your own
  view
- Disabled target users cannot be opened. A stopped container starts when
  opened
- Start and exit are recorded in the audit log as `admin_instance_access` /
  `admin_instance_access_end`
- View-as is per session. Other tabs in the same browser also view the target
  user's container, so exit before returning to your own work

## Control panel (injected into proxied HTML)

An icon button is injected at the top center of OpenCode and dsh screens
(HTML navigations). Pressing it opens a menu with "Service selection",
"Admin" (administrators only), and "Logout" for all users, plus "Exit
`<user>`" while in view-as. The icon can be dragged, and its position is
stored in `localStorage` (shared across services because the origin is the
same).

- Only `200` responses with `Content-Type: text/html` navigations are
  targeted. API/JSON/SSE/WebSocket traffic passes through untouched
- HTML over 4MiB and compressed responses are passed through without
  injection
- Because the panel contains the session's CSRF token, injected pages get
  `Cache-Control: no-store`
- Disable with `NIWARI_CONTROL_PANEL=false`
- If a service's CSP forbids inline styles, the panel appears unstyled (links
  and buttons still work)

## Transfer file API (/niwari/transfer)

A dedicated transfer API for passing files between an external agent such as
Muse and an instance. Only the `/data/transfer/` directory inside your own
instance is exposed (created on upload if missing); the whole workspace is not
visible through the API. It is intended to replace pasting base64 into
prompts.

| Endpoint | Method | CSRF | Behavior |
|---|---|---|---|
| `/niwari/transfer/<name>` | PUT | Required | Writes the raw request body directly to the file. Overwrites an existing file of the same name |
| `/niwari/transfer/<name>` | GET | Not required | Download as raw binary (`application/octet-stream`, with Content-Length) |
| `/niwari/transfer` | GET | Not required | List (JSON) |
| `/niwari/transfer/<name>` | DELETE | Required | Delete. Returns 404 if missing |

- **Authentication**: Same scheme as the shell API (`POST /niwari/shell/exec`).
  In addition to `niwari_session` cookie session authentication, state-changing
  PUT/DELETE requests pass the CSRF token in the `X-CSRF-Token` header. Get the
  token from the `csrf-token` meta tag in the HTML of `/niwari/home`.
  Unauthenticated requests (like the shell API) get a 303 redirect to the login
  screen
- **Instance resolution**: Same rules as the shell API. Only when you have
  multiple instances and none corresponds to your default root do you specify
  one with the `?instance_id=` query parameter (another user's instance ID is
  404)
- **Size limit**: 100MB per file. Both the Content-Length pre-check and the
  streaming check return 413. An upload over the limit never corrupts an
  existing file (it writes to a temporary file and atomically replaces it
  afterward)
- **File name rules**: A single path segment only. Empty names, `.`, `..`,
  slashes (URL-encoded `%2F` is rejected after decoding too), backslashes,
  control characters, invalid UTF-8, and names over 255 bytes are rejected
  with 400
- **List format**: `{"instance_id":"ins_...","files":[{"name":"report.pdf","size":1234,"modified_at":1734048000}, ...]}` (sorted by name)
- **Browser UI**: Open `/niwari/home/files` from "File transfer" on
  `/niwari/home` after login to list, upload (select or drag and drop),
  download, and delete (with confirmation) using the same API
- **Audit log**: Records `transfer_upload` / `transfer_download` /
  `transfer_list` / `transfer_delete`. `detail` contains only the file name
  and size; **file contents are never recorded**
- Old files are not deleted automatically. Clean up the transfer directory
  yourself
- Names starting with a dot (such as `.hidden`) can be uploaded and downloaded
  but do not appear in the list

```bash
BASE=https://niwari.example.ts.net:8443

# 1. Log in, save the cookie, and extract the CSRF token
curl -fsS -c jar -d 'username=muse&password=…' "$BASE/niwari/login" -o /dev/null
CSRF=$(curl -fsS -b jar "$BASE/niwari/home" | sed -n 's/.*name="csrf-token" content="\([^"]*\)".*/\1/p')

# 2. Upload (raw binary)
curl -fsS -b jar -H "X-CSRF-Token: $CSRF" -T report.pdf "$BASE/niwari/transfer/report.pdf"

# 3. Download
curl -fsS -b jar -o report.pdf "$BASE/niwari/transfer/report.pdf"

# 4. List
curl -fsS -b jar "$BASE/niwari/transfer"

# 5. Delete
curl -fsS -b jar -X DELETE -H "X-CSRF-Token: $CSRF" "$BASE/niwari/transfer/report.pdf"
```

## Start and stop on demand

- Accessing a service starts its container using the existing volume
- Containers stop after 2 hours without access
- Sessions, settings, and workspaces are saved in the volume
- You can also start, stop, and delete from the admin screen
- Deleting an instance also deletes its volume
- Containers left stopped longer than `NIWARI_STOPPED_RETENTION` are deleted
  automatically, including their volume (see below)
- When settings such as images, models, or the shared directory change, the
  container is recreated while keeping the volume

OpenCode's SSE `/api/event` is excluded from idle detection. Normal HTTP
requests and active WebSocket connections delay stopping.

### Stopped container retention

Niwari records when an instance enters the `stopped` state (idle timeout,
manual/admin stop, or forced stop such as disabling a user) and checks stopped
instances every minute. Once an instance has been stopped for longer than
`NIWARI_STOPPED_RETENTION` (default `168h` = 7 days; `0` disables automatic
deletion), it deletes the container and its instance resources. Running
containers and instances with active connections are never deleted.

**What is deleted:** the container, its Podman network, its Podman data volume
(`niwari-<service>-<id>-data`, mounted at `/data`), and the instance row. All
data on `/data` is permanently lost: workspaces, `/data/transfer` files,
settings, sessions, home/config/state directories, and toolchains installed in
the volume. The next access creates a new instance with a fresh volume and a
new backend password.

**What is not deleted:** host directories mounted with writable
`[[service.mount]]`, the read-only `NIWARI_SHARED_DIR`, the gateway database
and audit log, and the user account or LLM gateway credential. For token
services, the gateway-side rendered config directory under the data directory
is removed too; for basic services, the gateway-side rendered config files are
left behind (they contain no user workspace data).

If deletion fails, Niwari logs a warning and retries on the next minute's
check; the instance row stays until runtime deletion succeeds so the remaining
container, network, or volume is not leaked. Each successful automatic
deletion writes an `instance_retention_delete` audit entry with the stop time,
retention period, container name, and volume name.
