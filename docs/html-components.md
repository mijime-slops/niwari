# HTML components

Shared `html/template` components for the Niwari web screens. They live in
`internal/server/templates/components.html` and are parsed alongside
`base.html`, `perm.html` and each page by `internal/server/server.go`.
`dict` and `list` template helpers build component arguments; `T`/`TF` keep
all existing translation keys and tokens. No routes, permissions, handlers,
IDs, `data-*` hooks, or form semantics changed.

## Template inventory and component mapping

| Template | Before | After | Uses |
|---|---:|---:|---|
| `admin.html` | 38 | 14 | `page-head`, `list-row` |
| `admin_approvals.html` | 44 | 8 | `page-head`, `approvals-table` |
| `admin_audit.html` | 28 | 8 | `page-head`, `audit-table` |
| `admin_roles.html` | 132 | 89 | `page-head`, `section-head`, `action-form`, `button`, `badge`, `identity`, `empty`, `permission_checkboxes` |
| `admin_user.html` | 267 | 136 | `page-head`, `section-head`, `secret-once`, `badge`, `identity`, `action-form`, `button`, `token-table`, `token-form`, `secrets-table`, `secret-form`, `env-table`, `audit-table` |
| `admin_users.html` | 54 | 36 | `page-head`, `secret-once`, `badge`, `empty`, `button` |
| `base.html` | 68 | 68 | `bottom-link` |
| `components.html` | — | 218 | shared definitions |
| `deploy.html` | 145 | 124 | `page-head`, `section-head`, `badge`, `button`, `action-form`, `table-head`, `empty` |
| `env.html` | 45 | 19 | `page-head`, `section-head`, `env-table`, `button` |
| `error.html` | 2 | 2 | `button` |
| `home.html` | 31 | 20 | `service-card`, `empty` |
| `login.html` | 20 | 20 | `button` |
| `perm.html` | 20 | 20 | `icon` |
| `secrets.html` | 92 | 23 | `page-head`, `section-head`, `approvals-table`, `secrets-table`, `secret-form` |
| `settings.html` | 137 | 61 | `page-head`, `section-head`, `list-row`, `list-row-form`, `secret-once`, `token-table`, `token-form`, `badge`, `button`, `empty` |
| `setup.html` | 13 | 13 | `identity` |
| `transfer.html` | 57 | 50 | `page-head`, `button`, `icon`, `empty` |
| **Total HTML** | **1193** | **929** | page templates alone: **711**, components: **218** |

`style.css`: 2410 → 2409 lines (removed the unused `.pill` selector now that
the roles count uses `.count-chip` everywhere). Existing Kaga Gosai and
charcoal colour/design tokens are unchanged.

## Shared components

- `icon`, `bottom-link`, `service-card`: SVG sprite icon, bottom navigation
  item, home service card.
- `button`, `action-form`: link/submit/icon buttons and inline POST forms
  (CSRF, optional hidden `view`, confirm messages and target handling).
- `page-head`, `section-head`: page titles, back links, detail badges,
  count chips, refresh/new actions and card section headings.
- `list-row`, `list-row-form`: tappable navigation/language rows and POST
  row forms (logout).
- `badge`, `identity`, `empty`, `table-head`: status dots/badges, avatar
  identity labels, empty states and table headers.
- `secret-once`: one-time setup URL/API token reveal card.
- `audit-table`, `approvals-table`, `token-table`, `token-form`,
  `secrets-table`, `secret-form`, `env-table`: shared data tables and forms
  for audit, secret approvals, API tokens, secrets and environment variables.

`permission_checkboxes` remains in `perm.html` and is shared by role and user
permission screens.

## 360px screenshots

Viewport captures at 360px width, before (`main`) and after
(`feat/html-components`): [before](screenshots/360/before/) and
[after](screenshots/360/after/).

- `home-admin.png`, `home-member.png`, `admin.png`
- `users.png`, `user-detail.png`
- `roles.png`, `role-edit.png`

## Verification

- `go test ./...`
- `go vet ./...`
- `golangci-lint run ./...`
- `TestTranslationCatalogsAndTemplateKeys` now also scans
  `templates/components.html`.
