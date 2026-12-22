# CLI (`niwari-cli`)

`niwari-cli` (`cmd/niwari-cli`, static `bin/niwari-cli` from `make build`) is a thin HTTP client for humans and agents using a user API token instead of a browser session. Text output is the default; `--json` accepts or emits machine-readable JSON. Successful output goes to stdout; diagnostics go to stderr. Exit codes: `0` success, `1` runtime/server error, `2` usage/config error.

## Token and connection

- **Issue/revoke/delete**: sign in, open Settings (`/niwari/home/settings`) → API tokens → create. Choose an expiry of `30d`, `90d`, or `unlimited` (the default, also used by tokens created before expiry existed). The token value is shown once; only its SHA-256 hash is stored in `api_tokens`. Revoking disables the token on the next request; deleting removes an inactive (revoked or expired) record and active tokens must be revoked first. Owners can revoke/delete their own tokens, including ones an administrator issued for them.
- **Admin token management**: an account with `user.manage` can list, issue (with the same expiry choices), revoke, and delete another user's tokens from `/niwari/admin/users/<id>` or the CLI/API with `--user <username>`. Provenance records who issued the token for whom (`created_by`/`created_by_admin`, shown like admin-registered secrets); the plaintext is shown once at issuance.
- **Scope**: a token has no permissions of its own. Every request resolves the issuing user's current roles, allows/denies and status, so role changes apply immediately and disabling the user rejects the token (`401`). Expired/revoked/unknown tokens return JSON `401`. Admin actions (deploy approve/reject, secret admin) require a token issued by an account currently holding that permission.
- **CSRF**: Bearer requests skip CSRF (the header is not ambient in browsers). Cookie-authenticated mutations on `/niwari/api/*` still require `X-CSRF-Token`/form CSRF. An `Authorization` header selects token auth before the session cookie; cookie/session auth paths are unchanged.
- **Proxy Basic auth entry**: Proxy routes (default root, root aliases, path mounts) also accept HTTP Basic with the Niwari username as username and the same API token as password (never the account password). Use `username@service` or `username+service` to select an enabled root service, or a path alias/mount; with no usable default the gateway returns `404` JSON with an accessible `services` list. Token revocation/expiry, disabled accounts, per-request permissions, and `service.open`/role checks apply exactly as for CLI tokens. See [App connection with Basic auth](operations.md#app-connection-with-basic-auth) for the app-side configuration example and response rules.
- **Environment**: `NIWARI_URL` (default `http://127.0.0.1:8080`), `NIWARI_TOKEN`. Optional `~/.config/niwari/cli.toml` holds `url` and/or `token`; environment wins. Keep config `0600` or prefer `NIWARI_TOKEN`; never commit it.
  ```toml
  url = "https://niwari.example.ts.net:8443"
  token = "…"
  ```
- **Transport**: token-auth APIs back the commands: `GET /niwari/api/status`, `/niwari/api/secrets[/{name}]`, `/niwari/api/env[/{key}]`, `/niwari/api/approvals` (+ approve/reject), `/niwari/api/tokens` (`GET` list, `POST` issue, `POST /{id}/revoke`, `DELETE /{id}`; add `?user=<username>` with `user.manage` to manage another user's tokens), plus existing deploy (`/niwari/home/deploy/requests`, `/niwari/deploy/api/requests…`, `/niwari/admin/deploy/requests/{id}/approve|reject`) and transfer (`/niwari/transfer[/{name}]`) routes with JSON Accept/token auth.

## Commands

| Command | Behavior |
|---|---|
| `status` | Gateway URL, user/roles, auth mode, deploy availability, effective permission IDs |
| `deploy request <service> <branch> [--reason <text>]` | Submit a pending deploy request (members may request) |
| `deploy list` / `deploy show <id>` | List visible requests or show one with job details when approved |
| `deploy approve <id>` / `deploy reject <id>` | Admin decision; approval starts the deploy job |
| `transfer put <file> [--name <remote>]` | Upload raw file (remote name defaults to basename) |
| `transfer get <name> [-o <file>]` | Stream raw bytes to stdout, or save with `-o`. With `--json`: `{name,size,content_base64}` or `{name,size,path}` when saved |
| `transfer list` / `transfer rm <name>` | List or delete `/data/transfer/` files |
| `secret list` / `secret rm <name>` | List metadata (never values) or delete a registered secret |
| `secret set <name>` | Read value from stdin **only** (one trailing newline trimmed); values in argv are rejected. Requires `secret.update` |
| `env list` / `env set <key> <value>` / `env rm <key>` | Manage initial non-secret environment variables (values may start with `-`) |
| `token list [--user <username>]` | List own API tokens (issuer, status, expiry, remaining days), or another user's with `user.manage` |
| `token create [<name>] [--user <username>] [--expiry 30d\|90d\|unlimited]` | Issue a token (plaintext shown once); `--user` requires `user.manage`; default expiry is `unlimited` |
| `token revoke <id> [--user <username>]` | Disable a token (owner-scoped unless `user.manage`); effective on the next request |
| `token rm <id> [--user <username>]` | Delete an inactive (revoked or expired) token record; active tokens return `409` |
| `approvals [list]` | Pending secret-proxy approvals: own with `secret.read`/`secret.update`, all with `secret.admin` |
| `approvals approve <id>` / `approvals reject <id>` | Decide an approval (`secret.admin`, or `secret.update` on own request) |
| `version` / `help` | Build version or usage |

`--json` may appear before or after the command. On success it forwards the gateway's raw JSON response (for API commands) or the synthesized object noted above. On failure with `--json`, stderr is `{"error":"…","status":<http code>}` when the error came from the gateway.

## Examples

```sh
export NIWARI_URL=https://niwari.example.ts.net:8443
export NIWARI_TOKEN=...            # issued once from Settings
niwari-cli status
niwari-cli deploy request niwari feature/fix --reason "retry fix"
niwari-cli deploy list --json
niwari-cli deploy approve drq_...
printf '%s' "$SECRET_VALUE" | niwari-cli secret set api_token
niwari-cli secret list --json
niwari-cli env set LOG_LEVEL debug
niwari-cli token create ci-laptop --expiry 30d
niwari-cli token list --json
niwari-cli token revoke tok_...
niwari-cli token rm tok_...
niwari-cli token create --user alice --expiry 90d laptop   # requires user.manage
niwari-cli transfer put ./report.pdf
niwari-cli transfer get report.bin -o ./report.bin
niwari-cli approvals --json
niwari-cli approvals approve apr_...
```

The CLI never writes secret values to disk or arguments; scripts should use `--json` with exit codes.
