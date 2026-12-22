# HTML components

Shared `html/template` components for the Niwari web screens live in
`internal/server/templates/components.html`. They are parsed with
`base.html` and each page by `internal/server/server.go`; `perm.html` was
removed when role and user permission editing moved to the shared
`permission-editor` organism. `dict`, `list` and `serviceOptions`
template helpers build component arguments; `T`/`TF` keep all translation
keys and tokens. No routes, permissions, handlers, IDs, `data-*` hooks or
form semantics changed.

## Atomic layering

Higher levels may reference only lower levels. Page templates may compose any
component below them. `components.html` is ordered atoms → molecules →
organisms.

| Level | Components | Dependency rule |
|---|---|---|
| Atoms | `icon`, `button`, `badge`, `chip`, `input`, `toggle` | Raw markup only |
| Molecules | `identity`, `empty`, `table-head`, `action-form`, `form-row`, `list-row`, `list-row-form`, `bottom-link`, `page-head`, `section-head`, `secret-once`, `service-card` | Atoms only |
| Organisms | `token-table`, `token-form`, `secrets-table`, `secret-form`, `env-table`, `audit-table`, `approvals-table`, `permission-editor`, `service-grid` | Atoms + molecules only |
| Templates/pages | `base.html` and each screen template | Atoms, molecules, organisms and layout markup |

Key shared compositions:

- `toggle` renders both role checkbox chips and user effective-permission
  chips (hidden `override.<id>` input, toggle button and inherit clear button).
  State is carried by colour and shape; explanations are in tooltips
  (`data-tooltip`/`title`, shown on hover, focus and tap).
- `permission-editor` is used by role create/edit and user detail. It groups
  chips, searches by label, counts selected chips per group and keeps the
  effective count current in user mode.
- `secret-once` is the single one-time setup URL/API token card.
- `token-table`, `secrets-table`, `env-table`, `audit-table` and
  `approvals-table` share the same card-wrapped `data-table` row format and
  `action-form` action buttons across home, settings, user detail and admin
  screens. `audit-table` accepts an optional `Empty` message so audit and
  access pages keep separate empty-state translations.

## Template inventory

`Before` is the line count at `feat/ui-unify` baseline `73b25da`; `After`
is the current worktree.

| Template | Before | After | Uses |
|---|---:|---:|---|
| `admin.html` | 14 | 15 | `page-head`, `list-row` |
| `admin_access.html` | 0 | 8 | `page-head`, `audit-table` |
| `admin_approvals.html` | 8 | 8 | `page-head`, `approvals-table` |
| `admin_audit.html` | 8 | 8 | `page-head`, `audit-table` |
| `admin_roles.html` | 89 | 76 | `page-head`, `section-head`, `form-row`, `permission-editor`, `list-row`, `action-form`, `identity`, `empty` |
| `admin_user.html` | 136 | 121 | `page-head`, `section-head`, `secret-once`, `form-row`, `toggle`, `permission-editor`, `action-form`, `badge`, `token-table`, `token-form`, `secrets-table`, `secret-form`, `env-table`, `audit-table`, `identity`, `empty` |
| `admin_users.html` | 36 | 25 | `page-head`, `secret-once`, `list-row`, `form-row`, `button`, `empty` |
| `base.html` | 68 | 68 | `action-form`, `bottom-link` |
| `components.html` | 218 | 268 | shared definitions |
| `deploy.html` | 124 | 108 | `page-head`, `section-head`, `form-row`, `action-form`, `button`, `badge`, `table-head`, `empty` |
| `env.html` | 19 | 19 | `page-head`, `section-head`, `env-table`, `form-row`, `button` |
| `error.html` | 2 | 2 | `button` |
| `home.html` | 20 | 14 | `service-grid` |
| `login.html` | 20 | 20 | `form-row`, `button` |
| `perm.html` | 20 | 0 | removed (replaced by `permission-editor`) |
| `secrets.html` | 23 | 23 | `page-head`, `section-head`, `approvals-table`, `secrets-table`, `secret-form` |
| `settings.html` | 61 | 61 | `page-head`, `section-head`, `list-row`, `list-row-form`, `secret-once`, `token-table`, `token-form`, `form-row`, `button`, `empty` |
| `setup.html` | 13 | 13 | `identity`, `input`, `form-row`, `button` |
| `transfer.html` | 50 | 50 | `page-head`, `input`, `icon`, `button`, `table-head`, `empty` |
| **Total HTML** | **929** | **907** | page templates alone: 639, components: 268 |

`style.css`: 2409 → 1062 lines. `admin.js`: 220 → 219 lines.
`transfer.js`: 366 lines. Total template + static JS/CSS lines:
4295 → 2915. Existing light/dark design tokens and responsive 360px rules are
preserved; tooltip, permission chip state, list-row and shared button/badge/
table rules replace the former per-screen variants.

## Verification

- `go test ./...`
- `go vet ./...`
- `golangci-lint run ./...`
- `TestTranslationCatalogsAndTemplateKeys` scans
  `templates/components.html` and all remaining templates for translation
  keys.
- Non-icon PNGs are blocked by `.gitignore` and the lefthook `png` job;
  `niwari-icon-192.png` and `niwari-icon-512.png` remain allowed.
