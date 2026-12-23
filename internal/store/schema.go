package store

import (
	"fmt"
	"strings"

	"github.com/mijime-slops/niwari/internal/perms"
)

func (db *DB) migrate() error {
	if _, err := db.conn.Exec(schema); err != nil {
		return fmt.Errorf("migrate database: %w", err)
	}
	if err := db.addColumn("users", "default_root_service", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := db.addColumn("user_llm_keys", "budget_usd", "REAL NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := db.addColumn("user_llm_keys", "budget_reset", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := db.addColumn("user_llm_keys", "allowed_models", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := db.addColumn("user_llm_keys", "scopes", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := db.addColumn("sessions", "view_as_user_id", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := db.addColumn("sessions", "view_as_service", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := db.addColumn("instances", "stopped_at", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := db.addColumn("api_tokens", "created_by", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := db.addColumn("api_tokens", "created_by_admin", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	// Existing stopped rows predate stopped_at. Their updated_at is the last
	// state change, so use it as the best available stop timestamp instead of
	// treating the container as never stopped (or as stopped since epoch).
	if _, err := db.conn.Exec(`UPDATE instances SET stopped_at=updated_at WHERE state='stopped' AND stopped_at=0`); err != nil {
		return fmt.Errorf("backfill instance stopped_at: %w", err)
	}
	if err := db.addColumn("audit_logs", "target_name", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := db.backfillAuditTargets(); err != nil {
		return err
	}
	if err := db.migrateAccessLogs(); err != nil {
		return err
	}
	if err := db.seedBuiltinRoles(); err != nil {
		return err
	}
	return nil
}

// seedBuiltinRoles materializes the legacy admin/member distinction as roles.
// It runs on every startup:
//
//   - admin always carries the wildcard permission, because the built-in
//     administrator must never lose access to a permission added later.
//   - member is inserted once with the permissions members had before roles
//     existed. An operator may edit it afterwards; that choice is preserved.
//
// Existing users are left untouched: users.role still names their default
// role, so every account keeps exactly the access it had.
func (db *DB) seedBuiltinRoles() error {
	if _, err := db.conn.Exec(`
INSERT INTO roles(id,name,description,builtin,permissions,created_at,updated_at)
VALUES(?,?,?,?,?,?,?)
ON CONFLICT(name) DO UPDATE SET builtin=1, permissions=excluded.permissions`,
		"role_admin", "admin", "", 1, perms.All, now(), now()); err != nil {
		return fmt.Errorf("seed admin role: %w", err)
	}
	if _, err := db.conn.Exec(`
INSERT INTO roles(id,name,description,builtin,permissions,created_at,updated_at)
VALUES(?,?,?,?,?,?,?)
ON CONFLICT(name) DO NOTHING`,
		"role_member", "member", "", 1, strings.Join(perms.DefaultMember(), ","), now(), now()); err != nil {
		return fmt.Errorf("seed member role: %w", err)
	}
	return nil
}

// backfillAuditTargets labels rows written before audit entries carried a
// display name. Only targets that still exist can be recovered, and existing
// snapshots are never overwritten.
func (db *DB) backfillAuditTargets() error {
	queries := []string{
		`UPDATE audit_logs SET target_name = (SELECT username FROM users WHERE id = audit_logs.target)
		 WHERE target_name = '' AND EXISTS (SELECT 1 FROM users WHERE id = audit_logs.target)`,
		`UPDATE audit_logs SET target_name = (
			SELECT u.username || ' / ' || s.name
			FROM instances i JOIN users u ON u.id = i.user_id JOIN services s ON s.id = i.service_id
			WHERE i.id = audit_logs.target)
		 WHERE target_name = '' AND EXISTS (SELECT 1 FROM instances WHERE id = audit_logs.target)`,
	}
	for _, query := range queries {
		if _, err := db.conn.Exec(query); err != nil {
			return fmt.Errorf("backfill audit targets: %w", err)
		}
	}
	return nil
}

// legacyAccessActions are the audit_logs actions that did not change state
// and belong in the access log. Migration moves them once (and is idempotent
// because the source rows are deleted in the same step); audit state-change
// actions are never touched.
var legacyAccessActions = []string{
	"basic_auth_access",
	"basic_auth_rejected",
	"proxy_access",
	"proxy_stream_open",
	"secret_request",
	"secret_proxy_passthrough",
	"secret_proxy_denied",
	"transfer_download",
	"transfer_list",
}

func (db *DB) migrateAccessLogs() error {
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(legacyAccessActions)), ",")
	args := make([]any, len(legacyAccessActions))
	for i, action := range legacyAccessActions {
		args[i] = action
	}
	if _, err := db.conn.Exec(`
INSERT OR IGNORE INTO access_logs(id,user_id,action,target,target_name,detail,created_at)
SELECT id,user_id,action,target,target_name,detail,created_at
FROM audit_logs WHERE action IN (`+placeholders+`)`, args...); err != nil {
		return fmt.Errorf("migrate legacy access logs: %w", err)
	}
	if _, err := db.conn.Exec(`DELETE FROM audit_logs WHERE action IN (`+placeholders+`)`, args...); err != nil {
		return fmt.Errorf("remove migrated access logs from audit: %w", err)
	}
	return nil
}

// addColumn applies an idempotent ALTER TABLE for databases created before
// the column existed; SQLite fails with "duplicate column name" on re-runs.
func (db *DB) addColumn(table, column, decl string) error {
	_, err := db.conn.Exec(fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", table, column, decl))
	if err != nil {
		if strings.Contains(err.Error(), "duplicate column") {
			return nil
		}
		return fmt.Errorf("add column %s.%s: %w", table, column, err)
	}
	return nil
}

const schema = `
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL DEFAULT '',
  role TEXT NOT NULL CHECK(role IN ('admin','member')),
  status TEXT NOT NULL CHECK(status IN ('invited','active','disabled')),
  must_change_password INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  last_login_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS services (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  image TEXT NOT NULL,
  port INTEGER NOT NULL,
  idle_timeout_seconds INTEGER NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS instances (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  service_id TEXT NOT NULL REFERENCES services(id),
  container_name TEXT NOT NULL UNIQUE,
  volume_name TEXT NOT NULL UNIQUE,
  network_name TEXT NOT NULL UNIQUE,
  backend_password_enc TEXT NOT NULL,
  state TEXT NOT NULL,
  last_activity_at INTEGER NOT NULL DEFAULT 0,
  stopped_at INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE(user_id, service_id)
);

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  csrf_token TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  view_as_user_id TEXT NOT NULL DEFAULT '',
  view_as_service TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS setup_tokens (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  expires_at INTEGER NOT NULL,
  used_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS api_tokens (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  created_at INTEGER NOT NULL,
  last_used_at INTEGER NOT NULL DEFAULT 0,
  revoked_at INTEGER NOT NULL DEFAULT 0,
  expires_at INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL DEFAULT '',
  created_by_admin INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_api_tokens_user ON api_tokens(user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS audit_logs (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',
  target_name TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS access_logs (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',
  target_name TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS user_llm_budgets (
  user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  budget_usd REAL NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS user_llm_keys (
  user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  remote_user_id TEXT NOT NULL,
  remote_key_id TEXT NOT NULL,
  secret_enc TEXT NOT NULL,
  key_prefix TEXT NOT NULL DEFAULT '',
  budget_id TEXT NOT NULL DEFAULT '',
  budget_usd REAL NOT NULL DEFAULT 0,
  budget_reset TEXT NOT NULL DEFAULT '',
  allowed_models TEXT NOT NULL DEFAULT '',
  scopes TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL DEFAULT 'ready',
  created_at INTEGER NOT NULL,
  rotated_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS deploy_requests (
  id TEXT PRIMARY KEY,
  requester_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  service TEXT NOT NULL,
  branch TEXT NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL CHECK(status IN ('pending','approving','approved','rejected')),
  job_id TEXT NOT NULL DEFAULT '',
  decided_by TEXT NOT NULL DEFAULT '',
  decided_at INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS roles (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  description TEXT NOT NULL DEFAULT '',
  builtin INTEGER NOT NULL DEFAULT 0,
  permissions TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS user_roles (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  PRIMARY KEY(user_id, role_id)
);

CREATE TABLE IF NOT EXISTS permission_overrides (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  permission TEXT NOT NULL,
  effect TEXT NOT NULL CHECK(effect IN ('allow','deny')),
  created_at INTEGER NOT NULL,
  PRIMARY KEY(user_id, permission)
);

CREATE TABLE IF NOT EXISTS webauthn_credentials (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  credential_id BLOB NOT NULL UNIQUE,
  public_key BLOB NOT NULL,
  attestation_type TEXT NOT NULL DEFAULT '',
  transports TEXT NOT NULL DEFAULT '',
  flags INTEGER NOT NULL DEFAULT 0,
  sign_count INTEGER NOT NULL DEFAULT 0,
  display_name TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  last_used_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS webauthn_ceremonies (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL,
  session_data BLOB NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS user_secrets (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  kind TEXT NOT NULL,
  value_enc TEXT NOT NULL,
  registered_by TEXT NOT NULL DEFAULT '',
  registered_by_admin INTEGER NOT NULL DEFAULT 0,
  disabled INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE(user_id, name)
);

CREATE TABLE IF NOT EXISTS user_env_vars (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  key TEXT NOT NULL,
  value TEXT NOT NULL,
  updated_by TEXT NOT NULL DEFAULT '',
  updated_at INTEGER NOT NULL,
  PRIMARY KEY(user_id, key)
);

CREATE INDEX IF NOT EXISTS idx_instances_user_service ON instances(user_id, service_id);
CREATE INDEX IF NOT EXISTS idx_instances_state ON instances(state);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_setup_user ON setup_tokens(user_id);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_access_created ON access_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_deploy_requests_created ON deploy_requests(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_deploy_requests_requester ON deploy_requests(requester_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_user_roles_role ON user_roles(role_id);
CREATE INDEX IF NOT EXISTS idx_permission_overrides_user ON permission_overrides(user_id);
CREATE INDEX IF NOT EXISTS idx_webauthn_credentials_user ON webauthn_credentials(user_id);
CREATE INDEX IF NOT EXISTS idx_webauthn_ceremonies_expires ON webauthn_ceremonies(expires_at);
`
