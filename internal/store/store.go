package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"github.com/mijime-slops/niwari/internal/perms"
)

var (
	ErrNotFound       = errors.New("not found")
	ErrConflict       = errors.New("conflict")
	ErrInvalidToken   = errors.New("invalid or expired token")
	ErrSessionExpired = errors.New("session expired")
	// ErrLastAdmin is returned when deleting the account would leave the
	// deployment without any administrator.
	ErrLastAdmin = errors.New("last admin")
	// ErrBuiltinRole is returned when a caller tries to remove a role that
	// the deployment relies on. Built-in roles may be renamed only by code.
	ErrBuiltinRole = errors.New("builtin role")
	// ErrTokenActive is returned when a caller tries to delete an API token
	// that has not been revoked or expired yet. Active tokens are revoked
	// first so a deletion cannot silently retire a live credential.
	ErrTokenActive = errors.New("api token is still active")
)

// DefaultAuditRetention keeps audit entries for 180 days unless configured
// otherwise. Audit rows record state changes, so the default must never be
// shorter than the historical 180-day window.
const DefaultAuditRetention = 180 * 24 * time.Hour

// DefaultAccessRetention bounds the high-volume access log. At roughly one
// row per proxied request, even a steady 1 request/s produces about 86,400
// rows/day (about 260,000 rows over 72 hours), so three days keeps the table
// predictive and self-limiting while still covering a weekend investigation.
const DefaultAccessRetention = 72 * time.Hour

type DB struct {
	conn *sql.DB

	retentionMu     sync.RWMutex
	auditRetention  time.Duration
	accessRetention time.Duration
}

type User struct {
	ID                 string
	Username           string
	PasswordHash       string
	Role               string
	Status             string
	MustChangePassword bool
	DefaultRoot        string
	CreatedAt          int64
	LastLoginAt        int64
}

type Service struct {
	ID                string
	Name              string
	Image             string
	Port              int
	IdleTimeoutSecond int
	Enabled           bool
	CreatedAt         int64
}

type Instance struct {
	ID                 string
	UserID             string
	ServiceID          string
	ContainerName      string
	VolumeName         string
	NetworkName        string
	BackendPasswordEnc string
	State              string
	LastActivityAt     int64
	// StoppedAt is when the instance entered the stopped state; zero while
	// the instance is not stopped. Stopped-container retention uses it to
	// measure how long the container has been stopped.
	StoppedAt int64
	CreatedAt int64
	UpdatedAt int64
}

type Session struct {
	ID         string
	UserID     string
	TokenHash  string
	CSRFToken  string
	CreatedAt  int64
	ExpiresAt  int64
	LastSeenAt int64
	User       User

	// ViewAsUserID and ViewAsService record that an admin session is
	// viewing another user's containers; ViewAsService pins the root
	// service that was opened. ViewAsUser is resolved per request by the
	// server and is never stored.
	ViewAsUserID  string
	ViewAsService string
	ViewAsUser    *User

	// RoleNames, Permissions and PermissionsResolved are resolved by the
	// server on every request so a role edit takes effect immediately. They
	// are never stored. A false PermissionsResolved means resolution failed;
	// callers must then deny everything rather than fall back to a role.
	RoleNames           []string
	Permissions         map[string]bool
	PermissionsResolved bool

	// AuthViaToken marks a request authenticated by an API token rather
	// than the browser session cookie. Such requests have no CSRF token and
	// skip CSRF checks; the permission set is still the issuing user's.
	AuthViaToken bool

	// AuthViaBasic marks a proxy request authenticated with HTTP Basic using
	// an API token as the password (username = user, optional @service suffix).
	// It is resolved per request and never stored; the injected control panel
	// is suppressed on this route so mobile/desktop app screens stay intact.
	AuthViaBasic bool
}

// APIToken is one long-lived credential issued from the settings page for
// CLI or automation use. Only the token hash is stored; the plaintext value
// is returned once at issuance. RevokedAt/ExpiresAt are zero while the token
// is active; an expired or revoked row is never accepted.
type APIToken struct {
	ID         string `json:"id"`
	UserID     string `json:"user_id"`
	Name       string `json:"name"`
	TokenHash  string `json:"-"`
	CreatedAt  int64  `json:"created_at"`
	LastUsedAt int64  `json:"last_used_at"`
	RevokedAt  int64  `json:"revoked_at,omitempty"`
	ExpiresAt  int64  `json:"expires_at,omitempty"`
	// CreatedBy records the account that issued the token and
	// CreatedByAdmin marks an administrator issuing it for another user,
	// mirroring secret registration provenance.
	CreatedBy      string `json:"created_by,omitempty"`
	CreatedByAdmin bool   `json:"created_by_admin,omitempty"`
}

type SetupToken struct {
	ID        string
	UserID    string
	TokenHash string
	ExpiresAt int64
	UsedAt    int64
	Username  string
}

// AuditLog records one administrative action. Target holds an ID for user and
// instance actions and free text (a username, service or path) otherwise;
// TargetName snapshots the human-readable label so the entry stays readable
// after the target is gone. ActorName is filled by ListAudit from the users
// table and is not stored.
type AuditLog struct {
	ID         string
	UserID     string
	ActorName  string
	Action     string
	Target     string
	TargetName string
	Detail     string
	CreatedAt  int64
}

// AccessLog records a request that reached or attempted to reach a service
// through the gateway (proxy, Basic auth, secret proxy, transfer reads, or a
// WebSocket/SSE stream start). It is kept separately from AuditLog so
// high-volume traffic never displaces state-change history.
type AccessLog struct {
	ID         string
	UserID     string
	ActorName  string
	Action     string
	Target     string
	TargetName string
	Detail     string
	CreatedAt  int64
}

// DeployRequest is an agent/member deployment application waiting for an
// administrator's approval. RequesterName and DecidedByName are joined for
// display and are not stored columns.
type DeployRequest struct {
	ID            string `json:"id"`
	RequesterID   string `json:"requester_id"`
	RequesterName string `json:"requester_name,omitempty"`
	Service       string `json:"service"`
	Branch        string `json:"branch"`
	Reason        string `json:"reason,omitempty"`
	Status        string `json:"status"`
	JobID         string `json:"job_id,omitempty"`
	DecidedBy     string `json:"decided_by,omitempty"`
	DecidedByName string `json:"decided_by_name,omitempty"`
	DecidedAt     int64  `json:"decided_at,omitempty"`
	CreatedAt     int64  `json:"created_at"`
}

// WebAuthnCredential is one registered passkey. CredentialID and PublicKey are
// stored as raw bytes; Transports is the authenticator's transport list.
type WebAuthnCredential struct {
	ID              string
	UserID          string
	CredentialID    []byte
	PublicKey       []byte
	AttestationType string
	Transports      []string
	Flags           uint32
	SignCount       uint32
	DisplayName     string
	CreatedAt       int64
	LastUsedAt      int64
}

// WebAuthnCeremony is one in-flight WebAuthn begin/finish exchange. TokenHash
// is the hash of the random token carried in an HttpOnly cookie; SessionData is
// the library's serialized ceremony state. Kind is "register" or "login".
type WebAuthnCeremony struct {
	TokenHash   string
	UserID      string
	Kind        string
	SessionData []byte
	CreatedAt   int64
	ExpiresAt   int64
}

// UserSecret is one secret registered for a user by the niwac secret proxy.
// ValueEnc is AES-256-GCM ciphertext under the gateway master key; it is only
// read internally to inject a header and must never be returned by a UI or API.
// RegisteredByAdmin records that somebody other than the target user
// registered (or last overwrote) the entry.
type UserSecret struct {
	ID                string
	UserID            string
	Name              string
	Kind              string
	ValueEnc          string `json:"-"`
	RegisteredBy      string
	RegisteredByAdmin bool
	Disabled          bool
	CreatedAt         int64
	UpdatedAt         int64
}

// UserEnvVar is one non-secret initial environment variable for a user. It is
// injected into every instance of that user at container start.
type UserEnvVar struct {
	UserID    string
	Key       string
	Value     string
	UpdatedBy string
	UpdatedAt int64
}

// UserLLMKey is the per-user gateway credential Niwari minted for a user.
// SecretEnc holds the API key encrypted with the gateway master key.
type UserLLMKey struct {
	UserID       string
	RemoteUserID string
	RemoteKeyID  string
	SecretEnc    string
	KeyPrefix    string
	BudgetID     string
	BudgetUSD    float64
	BudgetReset  string
	// AllowedModels is the comma-joined model allow-list Niwari last applied
	// to the remote user and key; empty means none was applied.
	AllowedModels string
	// Scopes is the comma-joined scope set Niwari last applied to the key.
	Scopes    string
	State     string
	CreatedAt int64
	RotatedAt int64
}

// Role is a named permission set. Builtin roles back the legacy admin/member
// column and cannot be deleted; the admin one is immutable and always carries
// the wildcard permission. Permissions are stored normalized in catalog order.
type Role struct {
	ID          string
	Name        string
	Description string
	Builtin     bool
	Permissions []string
	CreatedAt   int64
	UpdatedAt   int64
}

// RoleAssignment links a user to an additional role. The default role of a
// user is not stored here: it stays in users.role so existing accounts keep
// their exact meaning.
type RoleAssignment struct {
	UserID    string
	RoleID    string
	CreatedAt int64
}

// PermissionOverride is one per-user allow or deny. Effect is "allow" or
// "deny"; deny wins over every role and allow.
type PermissionOverride struct {
	UserID     string
	Permission string
	Effect     string
	CreatedAt  int64
}

func Open(path string) (*DB, error) {
	if path == "" {
		return nil, fmt.Errorf("database path is empty")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create data directory: %w", err)
	}
	conn, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	conn.SetMaxOpenConns(1)
	conn.SetMaxIdleConns(1)
	for _, pragma := range []string{
		"PRAGMA journal_mode=WAL",
		"PRAGMA foreign_keys=ON",
		"PRAGMA busy_timeout=5000",
	} {
		if _, err := conn.Exec(pragma); err != nil {
			conn.Close()
			return nil, fmt.Errorf("apply %s: %w", pragma, err)
		}
	}
	if err := os.Chmod(path, 0o600); err != nil {
		conn.Close()
		return nil, fmt.Errorf("secure database permissions: %w", err)
	}
	db := &DB{
		conn:            conn,
		auditRetention:  DefaultAuditRetention,
		accessRetention: DefaultAccessRetention,
	}
	if err := db.migrate(); err != nil {
		conn.Close()
		return nil, err
	}
	return db, nil
}

func (db *DB) Close() error { return db.conn.Close() }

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

func (db *DB) SeedService(ctx context.Context, service Service) error {
	if service.ID == "" || service.Name == "" || service.Image == "" || service.Port <= 0 || service.IdleTimeoutSecond <= 0 {
		return fmt.Errorf("invalid service")
	}
	_, err := db.conn.ExecContext(ctx, `
INSERT INTO services(id, name, image, port, idle_timeout_seconds, enabled, created_at)
VALUES(?,?,?,?,?,?,?)
ON CONFLICT(name) DO UPDATE SET
  image=excluded.image,
  port=excluded.port,
  idle_timeout_seconds=excluded.idle_timeout_seconds,
  enabled=excluded.enabled`,
		service.ID, service.Name, service.Image, service.Port, service.IdleTimeoutSecond, boolInt(service.Enabled), now())
	if err != nil {
		return fmt.Errorf("seed service: %w", err)
	}
	return nil
}

func (db *DB) GetServiceByName(ctx context.Context, name string) (Service, error) {
	var s Service
	var enabled int
	err := db.conn.QueryRowContext(ctx, `SELECT id,name,image,port,idle_timeout_seconds,enabled,created_at FROM services WHERE name=?`, name).
		Scan(&s.ID, &s.Name, &s.Image, &s.Port, &s.IdleTimeoutSecond, &enabled, &s.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return s, ErrNotFound
	}
	if err != nil {
		return s, err
	}
	s.Enabled = enabled == 1
	return s, nil
}

func (db *DB) GetService(ctx context.Context, id string) (Service, error) {
	var s Service
	var enabled int
	err := db.conn.QueryRowContext(ctx, `SELECT id,name,image,port,idle_timeout_seconds,enabled,created_at FROM services WHERE id=?`, id).
		Scan(&s.ID, &s.Name, &s.Image, &s.Port, &s.IdleTimeoutSecond, &enabled, &s.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return s, ErrNotFound
	}
	if err != nil {
		return s, err
	}
	s.Enabled = enabled == 1
	return s, nil
}

func (db *DB) CreateUser(ctx context.Context, user User) (User, error) {
	if user.ID == "" || user.Username == "" {
		return user, fmt.Errorf("user id and username are required")
	}
	if user.Role == "" {
		user.Role = "member"
	}
	if user.Status == "" {
		user.Status = "invited"
	}
	if user.CreatedAt == 0 {
		user.CreatedAt = now()
	}
	_, err := db.conn.ExecContext(ctx, `INSERT INTO users(id,username,password_hash,role,status,must_change_password,created_at,last_login_at) VALUES(?,?,?,?,?,?,?,?)`,
		user.ID, user.Username, user.PasswordHash, user.Role, user.Status, boolInt(user.MustChangePassword), user.CreatedAt, user.LastLoginAt)
	if isUnique(err) {
		return user, ErrConflict
	}
	if err != nil {
		return user, fmt.Errorf("create user: %w", err)
	}
	return user, nil
}

func (db *DB) GetUser(ctx context.Context, id string) (User, error) {
	return db.scanUser(db.conn.QueryRowContext(ctx, `SELECT id,username,password_hash,role,status,must_change_password,COALESCE(default_root_service,''),created_at,last_login_at FROM users WHERE id=?`, id))
}

func (db *DB) GetUserByUsername(ctx context.Context, username string) (User, error) {
	return db.scanUser(db.conn.QueryRowContext(ctx, `SELECT id,username,password_hash,role,status,must_change_password,COALESCE(default_root_service,''),created_at,last_login_at FROM users WHERE username=? COLLATE NOCASE`, username))
}

// SetUserDefaultRoot records the root service a user is routed to at "/".
func (db *DB) SetUserDefaultRoot(ctx context.Context, userID, service string) error {
	result, err := db.conn.ExecContext(ctx, `UPDATE users SET default_root_service=? WHERE id=?`, service, userID)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

type rowScanner interface{ Scan(...any) error }

func (db *DB) scanUser(row rowScanner) (User, error) {
	var u User
	var mustChange int
	err := row.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.Status, &mustChange, &u.DefaultRoot, &u.CreatedAt, &u.LastLoginAt)
	if errors.Is(err, sql.ErrNoRows) {
		return u, ErrNotFound
	}
	if err != nil {
		return u, err
	}
	u.MustChangePassword = mustChange == 1
	return u, nil
}

func (db *DB) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := db.conn.QueryContext(ctx, `SELECT id,username,password_hash,role,status,must_change_password,COALESCE(default_root_service,''),created_at,last_login_at FROM users ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var users []User
	for rows.Next() {
		u, err := db.scanUser(rows)
		if err != nil {
			return nil, err
		}
		users = append(users, u)
	}
	return users, rows.Err()
}

func (db *DB) CountUsers(ctx context.Context) (int, error) {
	var count int
	err := db.conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&count)
	return count, err
}

// CountAdminsExcluding reports how many administrator accounts other than
// userID remain. Account deletion uses it before touching external resources,
// so the last administrator is never torn down.
func (db *DB) CountAdminsExcluding(ctx context.Context, userID string) (int, error) {
	var count int
	err := db.conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE role='admin' AND id<>?`, userID).Scan(&count)
	return count, err
}

// ---------- Roles and permission overrides ----------

func splitPermissionList(value string) []string {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	return perms.Sort(strings.Split(value, ","))
}

func joinPermissionList(list []string) string {
	return strings.Join(perms.Sort(list), ",")
}

// dedupeIDs removes duplicates and sorts arbitrary row IDs (role IDs, which
// are not permissions and must not pass through perms.Sort).
func dedupeIDs(ids []string) []string {
	seen := make(map[string]bool, len(ids))
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

const roleSelect = `SELECT id,name,description,builtin,permissions,created_at,updated_at FROM roles`

func scanRole(row rowScanner) (Role, error) {
	var role Role
	var builtin int
	var permissions string
	err := row.Scan(&role.ID, &role.Name, &role.Description, &builtin, &permissions, &role.CreatedAt, &role.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return role, ErrNotFound
	}
	if err != nil {
		return role, err
	}
	role.Builtin = builtin == 1
	role.Permissions = splitPermissionList(permissions)
	return role, nil
}

// ListRoles returns every role: the built-in admin/member pair first, then
// custom roles in creation order.
func (db *DB) ListRoles(ctx context.Context) ([]Role, error) {
	rows, err := db.conn.QueryContext(ctx, roleSelect+` ORDER BY builtin DESC, name COLLATE NOCASE ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var roles []Role
	for rows.Next() {
		role, err := scanRole(rows)
		if err != nil {
			return nil, err
		}
		roles = append(roles, role)
	}
	return roles, rows.Err()
}

// GetRole loads one role by its row ID.
func (db *DB) GetRole(ctx context.Context, id string) (Role, error) {
	return scanRole(db.conn.QueryRowContext(ctx, roleSelect+` WHERE id=?`, id))
}

// GetRoleByName loads one role by its unique, case-insensitive name.
func (db *DB) GetRoleByName(ctx context.Context, name string) (Role, error) {
	return scanRole(db.conn.QueryRowContext(ctx, roleSelect+` WHERE name=? COLLATE NOCASE`, name))
}

// CreateRole stores a custom role. Built-in roles are seeded by migrate.
func (db *DB) CreateRole(ctx context.Context, role Role) (Role, error) {
	if role.ID == "" || strings.TrimSpace(role.Name) == "" {
		return role, fmt.Errorf("role id and name are required")
	}
	if role.CreatedAt == 0 {
		role.CreatedAt = now()
	}
	role.UpdatedAt = role.CreatedAt
	role.Builtin = false
	role.Permissions = perms.Sort(role.Permissions)
	_, err := db.conn.ExecContext(ctx, `
INSERT INTO roles(id,name,description,builtin,permissions,created_at,updated_at)
VALUES(?,?,?,0,?,?,?)`,
		role.ID, role.Name, role.Description, joinPermissionList(role.Permissions), role.CreatedAt, role.UpdatedAt)
	if isUnique(err) {
		return role, ErrConflict
	}
	if err != nil {
		return role, fmt.Errorf("create role: %w", err)
	}
	return role, nil
}

// UpdateRole rewrites a role's name, description and permissions. Deletion is
// separate so a caller can distinguish an edit from removing assignments.
func (db *DB) UpdateRole(ctx context.Context, role Role) (Role, error) {
	if role.ID == "" || strings.TrimSpace(role.Name) == "" {
		return role, fmt.Errorf("role id and name are required")
	}
	role.Permissions = perms.Sort(role.Permissions)
	res, err := db.conn.ExecContext(ctx, `
UPDATE roles SET name=?,description=?,permissions=?,updated_at=? WHERE id=?`,
		role.Name, role.Description, joinPermissionList(role.Permissions), now(), role.ID)
	if isUnique(err) {
		return role, ErrConflict
	}
	if err != nil {
		return role, fmt.Errorf("update role: %w", err)
	}
	if err := requireAffected(res); err != nil {
		return role, err
	}
	return db.GetRole(ctx, role.ID)
}

// DeleteRole removes a custom role and every assignment of it in one
// transaction. Built-in roles are refused here as a last line of defence.
func (db *DB) DeleteRole(ctx context.Context, id string) error {
	tx, err := db.conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var builtin int
	if err := tx.QueryRowContext(ctx, `SELECT builtin FROM roles WHERE id=?`, id).Scan(&builtin); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if builtin == 1 {
		return ErrBuiltinRole
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_roles WHERE role_id=?`, id); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM roles WHERE id=?`, id)
	if err != nil {
		return err
	}
	if err := requireAffected(res); err != nil {
		return err
	}
	return tx.Commit()
}

// ListRoleAssignments returns every user-to-role assignment.
func (db *DB) ListRoleAssignments(ctx context.Context) ([]RoleAssignment, error) {
	rows, err := db.conn.QueryContext(ctx, `SELECT user_id,role_id,created_at FROM user_roles ORDER BY user_id,role_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var assignments []RoleAssignment
	for rows.Next() {
		var a RoleAssignment
		if err := rows.Scan(&a.UserID, &a.RoleID, &a.CreatedAt); err != nil {
			return nil, err
		}
		assignments = append(assignments, a)
	}
	return assignments, rows.Err()
}

// ListPermissionOverrides returns every per-user allow/deny.
func (db *DB) ListPermissionOverrides(ctx context.Context) ([]PermissionOverride, error) {
	rows, err := db.conn.QueryContext(ctx, `SELECT user_id,permission,effect,created_at FROM permission_overrides ORDER BY user_id,permission`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var overrides []PermissionOverride
	for rows.Next() {
		var o PermissionOverride
		if err := rows.Scan(&o.UserID, &o.Permission, &o.Effect, &o.CreatedAt); err != nil {
			return nil, err
		}
		overrides = append(overrides, o)
	}
	return overrides, rows.Err()
}

// SetUserRole changes a user's default role. Only the legacy pair is valid:
// custom roles are additive and never replace the default.
func (db *DB) SetUserRole(ctx context.Context, userID, role string) error {
	if role != "admin" && role != "member" {
		return fmt.Errorf("invalid default role %q", role)
	}
	res, err := db.conn.ExecContext(ctx, `UPDATE users SET role=? WHERE id=?`, role, userID)
	if err != nil {
		return err
	}
	return requireAffected(res)
}

// SaveUserAccess replaces a user's default role, additional role assignments
// and per-user overrides atomically. The caller is responsible for the
// "last manager" guards; this method only validates the shape of the data.
func (db *DB) SaveUserAccess(ctx context.Context, userID, defaultRole string, roleIDs []string, overrides map[string]string) error {
	if defaultRole != "admin" && defaultRole != "member" {
		return fmt.Errorf("invalid default role %q", defaultRole)
	}
	for permission, effect := range overrides {
		if !perms.Valid(permission) {
			return fmt.Errorf("unknown permission %q", permission)
		}
		if effect != "allow" && effect != "deny" {
			return fmt.Errorf("invalid override effect %q", effect)
		}
	}
	tx, err := db.conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE users SET role=? WHERE id=?`, defaultRole, userID)
	if err != nil {
		return err
	}
	if err := requireAffected(res); err != nil {
		return err
	}
	for _, roleID := range dedupeIDs(roleIDs) {
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT 1 FROM roles WHERE id=?`, roleID).Scan(&exists); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_roles WHERE user_id=?`, userID); err != nil {
		return err
	}
	for _, roleID := range dedupeIDs(roleIDs) {
		if _, err := tx.ExecContext(ctx, `INSERT INTO user_roles(user_id,role_id,created_at) VALUES(?,?,?)`, userID, roleID, now()); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM permission_overrides WHERE user_id=?`, userID); err != nil {
		return err
	}
	for permission, effect := range overrides {
		if _, err := tx.ExecContext(ctx, `INSERT INTO permission_overrides(user_id,permission,effect,created_at) VALUES(?,?,?,?)`, userID, permission, effect, now()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (db *DB) SetUserStatus(ctx context.Context, userID, status string) error {
	res, err := db.conn.ExecContext(ctx, `UPDATE users SET status=? WHERE id=?`, status, userID)
	if err != nil {
		return err
	}
	return requireAffected(res)
}

func (db *DB) TouchLogin(ctx context.Context, userID string) error {
	_, err := db.conn.ExecContext(ctx, `UPDATE users SET last_login_at=? WHERE id=?`, now(), userID)
	return err
}

func (db *DB) CreateSession(ctx context.Context, session Session) error {
	_, err := db.conn.ExecContext(ctx, `INSERT INTO sessions(id,user_id,token_hash,csrf_token,created_at,expires_at,last_seen_at) VALUES(?,?,?,?,?,?,?)`,
		session.ID, session.UserID, session.TokenHash, session.CSRFToken, session.CreatedAt, session.ExpiresAt, session.LastSeenAt)
	return err
}

func (db *DB) GetSessionByTokenHash(ctx context.Context, tokenHash string) (Session, error) {
	var s Session
	var mustChange int
	err := db.conn.QueryRowContext(ctx, `
SELECT s.id,s.user_id,s.token_hash,s.csrf_token,s.created_at,s.expires_at,s.last_seen_at,
       COALESCE(s.view_as_user_id,''),COALESCE(s.view_as_service,''),
       u.id,u.username,u.password_hash,u.role,u.status,u.must_change_password,COALESCE(u.default_root_service,''),u.created_at,u.last_login_at
FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?`, tokenHash).
		Scan(&s.ID, &s.UserID, &s.TokenHash, &s.CSRFToken, &s.CreatedAt, &s.ExpiresAt, &s.LastSeenAt,
			&s.ViewAsUserID, &s.ViewAsService,
			&s.User.ID, &s.User.Username, &s.User.PasswordHash, &s.User.Role, &s.User.Status, &mustChange, &s.User.DefaultRoot, &s.User.CreatedAt, &s.User.LastLoginAt)
	if errors.Is(err, sql.ErrNoRows) {
		return s, ErrNotFound
	}
	if err != nil {
		return s, err
	}
	s.User.MustChangePassword = mustChange == 1
	if s.ExpiresAt <= now() {
		return s, ErrSessionExpired
	}
	return s, nil
}

func (db *DB) DeleteSession(ctx context.Context, id string) error {
	_, err := db.conn.ExecContext(ctx, `DELETE FROM sessions WHERE id=?`, id)
	return err
}

// SetSessionViewAs records the user and root service an admin session is
// viewing. Passing empty values stops viewing.
func (db *DB) SetSessionViewAs(ctx context.Context, sessionID, userID, service string) error {
	_, err := db.conn.ExecContext(ctx, `UPDATE sessions SET view_as_user_id=?, view_as_service=? WHERE id=?`, userID, service, sessionID)
	return err
}

func (db *DB) DeleteUserSessions(ctx context.Context, userID string) error {
	_, err := db.conn.ExecContext(ctx, `DELETE FROM sessions WHERE user_id=?`, userID)
	return err
}

func (db *DB) Cleanup(ctx context.Context) error {
	nowTS := now()
	if _, err := db.conn.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at<=?`, nowTS); err != nil {
		return err
	}
	if _, err := db.conn.ExecContext(ctx, `DELETE FROM setup_tokens WHERE expires_at<=? OR used_at>0`, nowTS); err != nil {
		return err
	}
	if _, err := db.conn.ExecContext(ctx, `DELETE FROM webauthn_ceremonies WHERE expires_at<=?`, nowTS); err != nil {
		return err
	}
	// Expired API tokens stay listed as inactive rows until the owner or an
	// administrator explicitly deletes them; authentication already rejects
	// them in GetAPITokenByTokenHash.
	db.retentionMu.RLock()
	auditRetention, accessRetention := db.auditRetention, db.accessRetention
	db.retentionMu.RUnlock()
	if auditRetention > 0 {
		if _, err := db.conn.ExecContext(ctx, `DELETE FROM audit_logs WHERE created_at<?`,
			nowTS-int64(auditRetention/time.Second)); err != nil {
			return err
		}
	}
	if accessRetention > 0 {
		if _, err := db.conn.ExecContext(ctx, `DELETE FROM access_logs WHERE created_at<?`,
			nowTS-int64(accessRetention/time.Second)); err != nil {
			return err
		}
	}
	return nil
}

// SetRetention overrides the automatic-deletion windows used by Cleanup.
// A zero audit duration disables audit expiry (retain indefinitely); a
// non-positive access duration falls back to the default so access rows are
// always bounded. Config validates these values before calling this.
func (db *DB) SetRetention(audit, access time.Duration) {
	if access <= 0 {
		access = DefaultAccessRetention
	}
	db.retentionMu.Lock()
	db.auditRetention = audit
	db.accessRetention = access
	db.retentionMu.Unlock()
}

// CreateAPIToken stores a newly issued token hash. The caller generates the
// plaintext token and passes only its hash; the store never sees the value.
func (db *DB) CreateAPIToken(ctx context.Context, token APIToken) error {
	if token.ID == "" || token.UserID == "" || strings.TrimSpace(token.Name) == "" || token.TokenHash == "" {
		return fmt.Errorf("invalid api token")
	}
	if token.CreatedAt == 0 {
		token.CreatedAt = now()
	}
	_, err := db.conn.ExecContext(ctx, `
INSERT INTO api_tokens(id,user_id,name,token_hash,created_at,last_used_at,revoked_at,expires_at,created_by,created_by_admin)
VALUES(?,?,?,?,?,?,?,?,?,?)`,
		token.ID, token.UserID, token.Name, token.TokenHash, token.CreatedAt, token.LastUsedAt, token.RevokedAt, token.ExpiresAt, token.CreatedBy, token.CreatedByAdmin)
	if isUnique(err) {
		return ErrConflict
	}
	return err
}

// ListAPITokensByUser returns a user's tokens, newest first, including
// revoked and expired rows so either the owner or an administrator can see
// their state and delete inactive records. Hashes are not selected.
func (db *DB) ListAPITokensByUser(ctx context.Context, userID string) ([]APIToken, error) {
	rows, err := db.conn.QueryContext(ctx, `
SELECT id,user_id,name,created_at,last_used_at,revoked_at,expires_at,created_by,created_by_admin
FROM api_tokens WHERE user_id=? ORDER BY created_at DESC, id ASC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var tokens []APIToken
	for rows.Next() {
		var token APIToken
		if err := rows.Scan(&token.ID, &token.UserID, &token.Name, &token.CreatedAt, &token.LastUsedAt, &token.RevokedAt, &token.ExpiresAt, &token.CreatedBy, &token.CreatedByAdmin); err != nil {
			return nil, err
		}
		tokens = append(tokens, token)
	}
	return tokens, rows.Err()
}

// GetAPIToken returns one token owned by userID. Foreign and missing IDs are
// both ErrNotFound.
func (db *DB) GetAPIToken(ctx context.Context, userID, id string) (APIToken, error) {
	var token APIToken
	err := db.conn.QueryRowContext(ctx, `
SELECT id,user_id,name,created_at,last_used_at,revoked_at,expires_at,created_by,created_by_admin
FROM api_tokens WHERE id=? AND user_id=?`, id, userID).
		Scan(&token.ID, &token.UserID, &token.Name, &token.CreatedAt, &token.LastUsedAt, &token.RevokedAt, &token.ExpiresAt, &token.CreatedBy, &token.CreatedByAdmin)
	if errors.Is(err, sql.ErrNoRows) {
		return token, ErrNotFound
	}
	if err != nil {
		return token, err
	}
	return token, nil
}

// GetAPITokenByTokenHash resolves a presented token. Revoked or expired rows
// are returned as ErrInvalidToken, matching an unknown token.
func (db *DB) GetAPITokenByTokenHash(ctx context.Context, tokenHash string) (APIToken, error) {
	var token APIToken
	err := db.conn.QueryRowContext(ctx, `
SELECT id,user_id,name,token_hash,created_at,last_used_at,revoked_at,expires_at,created_by,created_by_admin
FROM api_tokens WHERE token_hash=?`, tokenHash).
		Scan(&token.ID, &token.UserID, &token.Name, &token.TokenHash, &token.CreatedAt, &token.LastUsedAt, &token.RevokedAt, &token.ExpiresAt, &token.CreatedBy, &token.CreatedByAdmin)
	if errors.Is(err, sql.ErrNoRows) {
		return token, ErrNotFound
	}
	if err != nil {
		return token, err
	}
	if token.RevokedAt != 0 || (token.ExpiresAt > 0 && token.ExpiresAt <= now()) {
		return APIToken{}, ErrInvalidToken
	}
	return token, nil
}

// RevokeAPIToken marks one of a user's tokens revoked. Tokens are owner
// scoped: a caller cannot revoke somebody else's row. Revocation is the
// disable action; the record stays visible until deleted.
func (db *DB) RevokeAPIToken(ctx context.Context, userID, id string) error {
	res, err := db.conn.ExecContext(ctx, `UPDATE api_tokens SET revoked_at=? WHERE id=? AND user_id=? AND revoked_at=0`, now(), id, userID)
	if err != nil {
		return err
	}
	return requireAffected(res)
}

// DeleteAPIToken removes an inactive (revoked or expired) token record for
// its owner. Deleting an active token is refused with ErrTokenActive so the
// caller must revoke it first; foreign and missing rows are ErrNotFound.
func (db *DB) DeleteAPIToken(ctx context.Context, userID, id string) error {
	nowTS := now()
	res, err := db.conn.ExecContext(ctx, `
DELETE FROM api_tokens
WHERE id=? AND user_id=? AND (revoked_at>0 OR (expires_at>0 AND expires_at<=?))`, id, userID, nowTS)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	var revokedAt, expiresAt int64
	err = db.conn.QueryRowContext(ctx, `SELECT revoked_at, expires_at FROM api_tokens WHERE id=? AND user_id=?`, id, userID).Scan(&revokedAt, &expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	return ErrTokenActive
}

// TouchAPIToken records the last use of a token. Callers may throttle writes;
// a failure to record usage must not reject the request.
func (db *DB) TouchAPIToken(ctx context.Context, id string, at int64) error {
	if at == 0 {
		at = now()
	}
	_, err := db.conn.ExecContext(ctx, `UPDATE api_tokens SET last_used_at=? WHERE id=?`, at, id)
	return err
}

func (db *DB) CreateSetupToken(ctx context.Context, token SetupToken) error {
	if token.ID == "" || token.UserID == "" || token.TokenHash == "" || token.ExpiresAt == 0 {
		return fmt.Errorf("invalid setup token")
	}
	tx, err := db.conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var status string
	if err := tx.QueryRowContext(ctx, `SELECT status FROM users WHERE id=?`, token.UserID).Scan(&status); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if status == "disabled" {
		return ErrInvalidToken
	}
	if _, err := tx.ExecContext(ctx, `UPDATE setup_tokens SET used_at=? WHERE user_id=? AND used_at=0`, now(), token.UserID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO setup_tokens(id,user_id,token_hash,expires_at,used_at) VALUES(?,?,?,?,0)`,
		token.ID, token.UserID, token.TokenHash, token.ExpiresAt); err != nil {
		return err
	}
	return tx.Commit()
}

func (db *DB) DisableUser(ctx context.Context, userID string) error {
	tx, err := db.conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE users SET status='disabled' WHERE id=? AND status!='disabled'`, userID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		var status string
		if err := tx.QueryRowContext(ctx, `SELECT status FROM users WHERE id=?`, userID).Scan(&status); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if status != "disabled" {
			return ErrNotFound
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE setup_tokens SET used_at=? WHERE user_id=? AND used_at=0`, now(), userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id=?`, userID); err != nil {
		return err
	}
	return tx.Commit()
}

// DeleteUser removes a user and every row owned by it. External resources
// (containers, volumes, gateway credentials) must be removed by the caller
// first: this only commits once those steps have succeeded, so a failure
// leaves the account intact and retryable. The last administrator is refused
// even if a caller reaches this method without checking first.
func (db *DB) DeleteUser(ctx context.Context, userID string) error {
	tx, err := db.conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var role string
	if err := tx.QueryRowContext(ctx, `SELECT role FROM users WHERE id=?`, userID).Scan(&role); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if role == "admin" {
		var others int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE role='admin' AND id<>?`, userID).Scan(&others); err != nil {
			return err
		}
		if others == 0 {
			return ErrLastAdmin
		}
	}

	// Child rows go first. webauthn_ceremonies has no foreign key, so it is
	// deleted explicitly; the rest are removed explicitly too, which keeps the
	// order deterministic and independent of foreign-key cascade behaviour.
	for _, query := range []string{
		`DELETE FROM webauthn_ceremonies WHERE user_id=?`,
		`DELETE FROM webauthn_credentials WHERE user_id=?`,
		`DELETE FROM sessions WHERE user_id=?`,
		`DELETE FROM setup_tokens WHERE user_id=?`,
		`DELETE FROM api_tokens WHERE user_id=?`,
		`DELETE FROM user_llm_budgets WHERE user_id=?`,
		`DELETE FROM user_llm_keys WHERE user_id=?`,
		`DELETE FROM user_secrets WHERE user_id=?`,
		`DELETE FROM user_env_vars WHERE user_id=?`,
		`DELETE FROM user_roles WHERE user_id=?`,
		`DELETE FROM permission_overrides WHERE user_id=?`,
		`DELETE FROM instances WHERE user_id=?`,
	} {
		if _, err := tx.ExecContext(ctx, query, userID); err != nil {
			return err
		}
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM users WHERE id=?`, userID)
	if err != nil {
		return err
	}
	if err := requireAffected(res); err != nil {
		return err
	}
	return tx.Commit()
}

func (db *DB) GetSetupToken(ctx context.Context, tokenHash string) (SetupToken, error) {
	var t SetupToken
	var status string
	err := db.conn.QueryRowContext(ctx, `
SELECT t.id,t.user_id,t.token_hash,t.expires_at,t.used_at,u.username,u.status
FROM setup_tokens t JOIN users u ON u.id=t.user_id WHERE t.token_hash=?`, tokenHash).
		Scan(&t.ID, &t.UserID, &t.TokenHash, &t.ExpiresAt, &t.UsedAt, &t.Username, &status)
	if errors.Is(err, sql.ErrNoRows) {
		return t, ErrInvalidToken
	}
	if err != nil {
		return t, err
	}
	if status == "disabled" || t.UsedAt != 0 || t.ExpiresAt <= now() {
		return t, ErrInvalidToken
	}
	return t, nil
}

func (db *DB) ConsumeSetupToken(ctx context.Context, tokenHash, passwordHash string) (string, error) {
	tx, err := db.conn.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	nowTS := now()
	res, err := tx.ExecContext(ctx, `UPDATE setup_tokens SET used_at=? WHERE token_hash=? AND used_at=0 AND expires_at>?`, nowTS, tokenHash, nowTS)
	if err != nil {
		return "", err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return "", err
	}
	if n != 1 {
		return "", ErrInvalidToken
	}
	var userID string
	if err := tx.QueryRowContext(ctx, `SELECT user_id FROM setup_tokens WHERE token_hash=?`, tokenHash).Scan(&userID); err != nil {
		return "", err
	}
	userRes, err := tx.ExecContext(ctx, `UPDATE users SET password_hash=?,must_change_password=0,status='active' WHERE id=? AND status!='disabled'`, passwordHash, userID)
	if err != nil {
		return "", err
	}
	n, err = userRes.RowsAffected()
	if err != nil {
		return "", err
	}
	if n != 1 {
		return "", ErrInvalidToken
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id=?`, userID); err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return userID, nil
}

func (db *DB) CreateInstance(ctx context.Context, instance Instance) (Instance, error) {
	if instance.ID == "" || instance.UserID == "" || instance.ServiceID == "" || instance.BackendPasswordEnc == "" {
		return instance, fmt.Errorf("invalid instance")
	}
	if instance.State == "" {
		instance.State = "provisioning"
	}
	if instance.CreatedAt == 0 {
		instance.CreatedAt = now()
	}
	if instance.UpdatedAt == 0 {
		instance.UpdatedAt = instance.CreatedAt
	}
	_, err := db.conn.ExecContext(ctx, `INSERT INTO instances(id,user_id,service_id,container_name,volume_name,network_name,backend_password_enc,state,last_activity_at,stopped_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
		instance.ID, instance.UserID, instance.ServiceID, instance.ContainerName, instance.VolumeName, instance.NetworkName, instance.BackendPasswordEnc, instance.State, instance.LastActivityAt, instance.StoppedAt, instance.CreatedAt, instance.UpdatedAt)
	if isUnique(err) {
		return instance, ErrConflict
	}
	if err != nil {
		return instance, fmt.Errorf("create instance: %w", err)
	}
	return instance, nil
}

func (db *DB) GetInstance(ctx context.Context, id string) (Instance, error) {
	return db.scanInstance(db.conn.QueryRowContext(ctx, instanceSelect+` WHERE id=?`, id))
}

func (db *DB) GetInstanceByUserService(ctx context.Context, userID, serviceID string) (Instance, error) {
	return db.scanInstance(db.conn.QueryRowContext(ctx, instanceSelect+` WHERE user_id=? AND service_id=?`, userID, serviceID))
}

const instanceSelect = `SELECT id,user_id,service_id,container_name,volume_name,network_name,backend_password_enc,state,last_activity_at,stopped_at,created_at,updated_at FROM instances`

func (db *DB) scanInstance(row rowScanner) (Instance, error) {
	var i Instance
	err := row.Scan(&i.ID, &i.UserID, &i.ServiceID, &i.ContainerName, &i.VolumeName, &i.NetworkName, &i.BackendPasswordEnc, &i.State, &i.LastActivityAt, &i.StoppedAt, &i.CreatedAt, &i.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return i, ErrNotFound
	}
	if err != nil {
		return i, err
	}
	return i, nil
}

func (db *DB) ListInstances(ctx context.Context, state string) ([]Instance, error) {
	query := instanceSelect
	args := []any{}
	if state != "" {
		query += ` WHERE state=?`
		args = append(args, state)
	}
	query += ` ORDER BY created_at DESC`
	rows, err := db.conn.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var instances []Instance
	for rows.Next() {
		i, err := db.scanInstance(rows)
		if err != nil {
			return nil, err
		}
		instances = append(instances, i)
	}
	return instances, rows.Err()
}

func (db *DB) ListInstancesByUser(ctx context.Context, userID string) ([]Instance, error) {
	rows, err := db.conn.QueryContext(ctx, instanceSelect+` WHERE user_id=? ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var instances []Instance
	for rows.Next() {
		i, err := db.scanInstance(rows)
		if err != nil {
			return nil, err
		}
		instances = append(instances, i)
	}
	return instances, rows.Err()
}

type InstanceView struct {
	Instance
	Username string
	Service  string
}

const instanceViewSelect = `
SELECT i.id,i.user_id,i.service_id,i.container_name,i.volume_name,i.network_name,i.backend_password_enc,i.state,i.last_activity_at,i.stopped_at,i.created_at,i.updated_at,u.username,s.name
FROM instances i JOIN users u ON u.id=i.user_id JOIN services s ON s.id=i.service_id`

func (db *DB) GetInstanceView(ctx context.Context, id string) (InstanceView, error) {
	var v InstanceView
	err := db.conn.QueryRowContext(ctx, instanceViewSelect+` WHERE i.id=?`, id).
		Scan(&v.ID, &v.UserID, &v.ServiceID, &v.ContainerName, &v.VolumeName, &v.NetworkName, &v.BackendPasswordEnc, &v.State, &v.LastActivityAt, &v.StoppedAt, &v.CreatedAt, &v.UpdatedAt, &v.Username, &v.Service)
	if errors.Is(err, sql.ErrNoRows) {
		return v, ErrNotFound
	}
	if err != nil {
		return v, err
	}
	return v, nil
}

func (db *DB) ListInstanceViews(ctx context.Context) ([]InstanceView, error) {
	return db.listInstanceViews(ctx, "")
}

// ListInstanceViewsByUser returns the instance rows of one user, newest first.
func (db *DB) ListInstanceViewsByUser(ctx context.Context, userID string) ([]InstanceView, error) {
	return db.listInstanceViews(ctx, ` WHERE i.user_id=?`, userID)
}

func (db *DB) listInstanceViews(ctx context.Context, where string, args ...any) ([]InstanceView, error) {
	rows, err := db.conn.QueryContext(ctx, instanceViewSelect+where+` ORDER BY i.created_at DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var views []InstanceView
	for rows.Next() {
		var v InstanceView
		if err := rows.Scan(&v.ID, &v.UserID, &v.ServiceID, &v.ContainerName, &v.VolumeName, &v.NetworkName, &v.BackendPasswordEnc, &v.State, &v.LastActivityAt, &v.StoppedAt, &v.CreatedAt, &v.UpdatedAt, &v.Username, &v.Service); err != nil {
			return nil, err
		}
		views = append(views, v)
	}
	return views, rows.Err()
}

func (db *DB) UpdateInstanceState(ctx context.Context, id, state string) error {
	nowTS := now()
	if state == "stopped" {
		// Preserve the original stop time across repeated stop/reconcile
		// updates; only the transition into stopped starts the clock.
		_, err := db.conn.ExecContext(ctx, `UPDATE instances SET state=?,stopped_at=CASE WHEN stopped_at=0 THEN ? ELSE stopped_at END,updated_at=? WHERE id=?`, state, nowTS, nowTS, id)
		return err
	}
	_, err := db.conn.ExecContext(ctx, `UPDATE instances SET state=?,stopped_at=0,updated_at=? WHERE id=?`, state, nowTS, id)
	return err
}

func (db *DB) TouchInstanceActivity(ctx context.Context, id string, unix int64) error {
	_, err := db.conn.ExecContext(ctx, `UPDATE instances SET last_activity_at=?,updated_at=? WHERE id=?`, unix, now(), id)
	return err
}

func (db *DB) DeleteInstance(ctx context.Context, id string) error {
	res, err := db.conn.ExecContext(ctx, `DELETE FROM instances WHERE id=?`, id)
	if err != nil {
		return err
	}
	return requireAffected(res)
}

// GetUserLLMKey returns the stored credential for a user.
func (db *DB) GetUserLLMKey(ctx context.Context, userID string) (UserLLMKey, error) {
	var k UserLLMKey
	err := db.conn.QueryRowContext(ctx, `
SELECT user_id,remote_user_id,remote_key_id,secret_enc,key_prefix,budget_id,budget_usd,budget_reset,allowed_models,scopes,state,created_at,rotated_at
FROM user_llm_keys WHERE user_id=?`, userID).
		Scan(&k.UserID, &k.RemoteUserID, &k.RemoteKeyID, &k.SecretEnc, &k.KeyPrefix, &k.BudgetID, &k.BudgetUSD, &k.BudgetReset, &k.AllowedModels, &k.Scopes, &k.State, &k.CreatedAt, &k.RotatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return k, ErrNotFound
	}
	if err != nil {
		return k, err
	}
	return k, nil
}

// SaveUserLLMKey inserts or replaces a user's credential.
func (db *DB) SaveUserLLMKey(ctx context.Context, key UserLLMKey) error {
	if key.UserID == "" || key.RemoteUserID == "" || key.RemoteKeyID == "" || key.SecretEnc == "" {
		return fmt.Errorf("invalid user LLM key")
	}
	if key.State == "" {
		key.State = "ready"
	}
	if key.CreatedAt == 0 {
		key.CreatedAt = now()
	}
	_, err := db.conn.ExecContext(ctx, `
INSERT INTO user_llm_keys(user_id,remote_user_id,remote_key_id,secret_enc,key_prefix,budget_id,budget_usd,budget_reset,allowed_models,scopes,state,created_at,rotated_at)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(user_id) DO UPDATE SET
  remote_user_id=excluded.remote_user_id,
  remote_key_id=excluded.remote_key_id,
  secret_enc=excluded.secret_enc,
  key_prefix=excluded.key_prefix,
  budget_id=excluded.budget_id,
  budget_usd=excluded.budget_usd,
  budget_reset=excluded.budget_reset,
  allowed_models=excluded.allowed_models,
  scopes=excluded.scopes,
  state=excluded.state,
  created_at=excluded.created_at,
  rotated_at=excluded.rotated_at`,
		key.UserID, key.RemoteUserID, key.RemoteKeyID, key.SecretEnc, key.KeyPrefix, key.BudgetID, key.BudgetUSD, key.BudgetReset, key.AllowedModels, key.Scopes, key.State, key.CreatedAt, key.RotatedAt)
	if err != nil {
		return fmt.Errorf("save user LLM key: %w", err)
	}
	return nil
}

// DeleteUserLLMKey removes a user's stored credential.
func (db *DB) DeleteUserLLMKey(ctx context.Context, userID string) error {
	_, err := db.conn.ExecContext(ctx, `DELETE FROM user_llm_keys WHERE user_id=?`, userID)
	return err
}

// GetUserLLMBudget returns the user's per-user LLM budget override in USD.
// The bool is false when the user inherits the gateway-wide default.
func (db *DB) GetUserLLMBudget(ctx context.Context, userID string) (float64, bool, error) {
	var budget float64
	err := db.conn.QueryRowContext(ctx, `SELECT budget_usd FROM user_llm_budgets WHERE user_id=?`, userID).Scan(&budget)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return budget, true, nil
}

// SetUserLLMBudget stores a per-user LLM budget override. A nil budget clears
// the override so the user inherits the configured default again.
func (db *DB) SetUserLLMBudget(ctx context.Context, userID string, budgetUSD *float64) error {
	if budgetUSD == nil {
		_, err := db.conn.ExecContext(ctx, `DELETE FROM user_llm_budgets WHERE user_id=?`, userID)
		return err
	}
	if math.IsNaN(*budgetUSD) || math.IsInf(*budgetUSD, 0) || *budgetUSD < 0 {
		return fmt.Errorf("invalid LLM budget")
	}
	_, err := db.conn.ExecContext(ctx, `
INSERT INTO user_llm_budgets(user_id,budget_usd,updated_at) VALUES(?,?,?)
ON CONFLICT(user_id) DO UPDATE SET budget_usd=excluded.budget_usd, updated_at=excluded.updated_at`,
		userID, *budgetUSD, now())
	return err
}

// SetUserLLMKeyState updates the local state marker (ready, disabled, ...).
func (db *DB) SetUserLLMKeyState(ctx context.Context, userID, state string) error {
	res, err := db.conn.ExecContext(ctx, `UPDATE user_llm_keys SET state=? WHERE user_id=?`, state, userID)
	if err != nil {
		return err
	}
	return requireAffected(res)
}

// ListUserLLMKeys returns every stored per-user credential.
func (db *DB) ListUserLLMKeys(ctx context.Context) ([]UserLLMKey, error) {
	rows, err := db.conn.QueryContext(ctx, `
SELECT user_id,remote_user_id,remote_key_id,secret_enc,key_prefix,budget_id,budget_usd,budget_reset,allowed_models,scopes,state,created_at,rotated_at
FROM user_llm_keys ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var keys []UserLLMKey
	for rows.Next() {
		var k UserLLMKey
		if err := rows.Scan(&k.UserID, &k.RemoteUserID, &k.RemoteKeyID, &k.SecretEnc, &k.KeyPrefix, &k.BudgetID, &k.BudgetUSD, &k.BudgetReset, &k.AllowedModels, &k.Scopes, &k.State, &k.CreatedAt, &k.RotatedAt); err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	return keys, rows.Err()
}

const webAuthnCredentialSelect = `SELECT id,user_id,credential_id,public_key,attestation_type,transports,flags,sign_count,display_name,created_at,last_used_at FROM webauthn_credentials`

func scanWebAuthnCredential(row rowScanner) (WebAuthnCredential, error) {
	var c WebAuthnCredential
	var transports string
	err := row.Scan(&c.ID, &c.UserID, &c.CredentialID, &c.PublicKey, &c.AttestationType, &transports, &c.Flags, &c.SignCount, &c.DisplayName, &c.CreatedAt, &c.LastUsedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrNotFound
	}
	if err != nil {
		return c, err
	}
	c.Transports = splitTransportList(transports)
	return c, nil
}

func splitTransportList(value string) []string {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	parts := strings.Split(value, ",")
	transports := make([]string, 0, len(parts))
	for _, part := range parts {
		if part = strings.TrimSpace(part); part != "" {
			transports = append(transports, part)
		}
	}
	return transports
}

// CreateWebAuthnCredential stores a newly registered passkey. Credential IDs
// are globally unique; re-registering the same authenticator returns
// ErrConflict.
func (db *DB) CreateWebAuthnCredential(ctx context.Context, credential WebAuthnCredential) (WebAuthnCredential, error) {
	if credential.ID == "" || credential.UserID == "" || len(credential.CredentialID) == 0 || len(credential.PublicKey) == 0 {
		return credential, fmt.Errorf("invalid WebAuthn credential")
	}
	if credential.CreatedAt == 0 {
		credential.CreatedAt = now()
	}
	_, err := db.conn.ExecContext(ctx, `
INSERT INTO webauthn_credentials(id,user_id,credential_id,public_key,attestation_type,transports,flags,sign_count,display_name,created_at,last_used_at)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		credential.ID, credential.UserID, credential.CredentialID, credential.PublicKey, credential.AttestationType,
		strings.Join(credential.Transports, ","), credential.Flags, credential.SignCount, credential.DisplayName,
		credential.CreatedAt, credential.LastUsedAt)
	if isUnique(err) {
		return credential, ErrConflict
	}
	if err != nil {
		return credential, fmt.Errorf("create WebAuthn credential: %w", err)
	}
	return credential, nil
}

// ListWebAuthnCredentialsByUser returns a user's passkeys, newest first.
func (db *DB) ListWebAuthnCredentialsByUser(ctx context.Context, userID string) ([]WebAuthnCredential, error) {
	rows, err := db.conn.QueryContext(ctx, webAuthnCredentialSelect+` WHERE user_id=? ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var credentials []WebAuthnCredential
	for rows.Next() {
		credential, err := scanWebAuthnCredential(rows)
		if err != nil {
			return nil, err
		}
		credentials = append(credentials, credential)
	}
	return credentials, rows.Err()
}

// GetWebAuthnCredential returns one passkey by its internal row ID.
func (db *DB) GetWebAuthnCredential(ctx context.Context, id string) (WebAuthnCredential, error) {
	return scanWebAuthnCredential(db.conn.QueryRowContext(ctx, webAuthnCredentialSelect+` WHERE id=?`, id))
}

// GetWebAuthnCredentialByCredentialID resolves a passkey during a
// discoverable login, where only the authenticator's credential ID is known.
func (db *DB) GetWebAuthnCredentialByCredentialID(ctx context.Context, credentialID []byte) (WebAuthnCredential, error) {
	return scanWebAuthnCredential(db.conn.QueryRowContext(ctx, webAuthnCredentialSelect+` WHERE credential_id=?`, credentialID))
}

// UpdateWebAuthnCredentialUsage persists the signature counter and flags after
// a successful assertion. The counter is authoritative for clone detection on
// the next login.
func (db *DB) UpdateWebAuthnCredentialUsage(ctx context.Context, credentialID []byte, signCount, flags uint32, usedAt int64) error {
	res, err := db.conn.ExecContext(ctx, `UPDATE webauthn_credentials SET sign_count=?,flags=?,last_used_at=? WHERE credential_id=?`, signCount, flags, usedAt, credentialID)
	if err != nil {
		return err
	}
	return requireAffected(res)
}

// DeleteWebAuthnCredential removes a passkey only when it belongs to userID, so
// a user cannot delete another user's credential by guessing its row ID.
func (db *DB) DeleteWebAuthnCredential(ctx context.Context, id, userID string) error {
	res, err := db.conn.ExecContext(ctx, `DELETE FROM webauthn_credentials WHERE id=? AND user_id=?`, id, userID)
	if err != nil {
		return err
	}
	return requireAffected(res)
}

// CreateWebAuthnCeremony stores the transient state of a begin/finish pair.
func (db *DB) CreateWebAuthnCeremony(ctx context.Context, ceremony WebAuthnCeremony) error {
	if ceremony.TokenHash == "" || ceremony.Kind == "" || len(ceremony.SessionData) == 0 || ceremony.ExpiresAt == 0 {
		return fmt.Errorf("invalid WebAuthn ceremony")
	}
	if ceremony.CreatedAt == 0 {
		ceremony.CreatedAt = now()
	}
	_, err := db.conn.ExecContext(ctx, `
INSERT INTO webauthn_ceremonies(token_hash,user_id,kind,session_data,created_at,expires_at)
VALUES(?,?,?,?,?,?)`,
		ceremony.TokenHash, ceremony.UserID, ceremony.Kind, ceremony.SessionData, ceremony.CreatedAt, ceremony.ExpiresAt)
	if err != nil {
		return fmt.Errorf("create WebAuthn ceremony: %w", err)
	}
	return nil
}

// GetWebAuthnCeremony loads a ceremony by the hash of its cookie token. Expired
// rows are treated as invalid tokens.
func (db *DB) GetWebAuthnCeremony(ctx context.Context, tokenHash string) (WebAuthnCeremony, error) {
	var ceremony WebAuthnCeremony
	err := db.conn.QueryRowContext(ctx, `
SELECT token_hash,user_id,kind,session_data,created_at,expires_at
FROM webauthn_ceremonies WHERE token_hash=?`, tokenHash).
		Scan(&ceremony.TokenHash, &ceremony.UserID, &ceremony.Kind, &ceremony.SessionData, &ceremony.CreatedAt, &ceremony.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ceremony, ErrInvalidToken
	}
	if err != nil {
		return ceremony, err
	}
	if ceremony.ExpiresAt <= now() {
		return ceremony, ErrInvalidToken
	}
	return ceremony, nil
}

// ConsumeWebAuthnCeremony atomically loads and deletes a ceremony. Using one
// transaction makes a challenge single-use even when two finish requests race
// with the same cookie.
func (db *DB) ConsumeWebAuthnCeremony(ctx context.Context, tokenHash string) (WebAuthnCeremony, error) {
	var ceremony WebAuthnCeremony
	tx, err := db.conn.BeginTx(ctx, nil)
	if err != nil {
		return ceremony, err
	}
	defer tx.Rollback()
	err = tx.QueryRowContext(ctx, `
SELECT token_hash,user_id,kind,session_data,created_at,expires_at
FROM webauthn_ceremonies WHERE token_hash=?`, tokenHash).
		Scan(&ceremony.TokenHash, &ceremony.UserID, &ceremony.Kind, &ceremony.SessionData, &ceremony.CreatedAt, &ceremony.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ceremony, ErrInvalidToken
	}
	if err != nil {
		return ceremony, err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM webauthn_ceremonies WHERE token_hash=?`, tokenHash)
	if err != nil {
		return ceremony, err
	}
	// A concurrent finish that lost the race consumed the row first; report
	// the token as invalid instead of replaying the ceremony.
	if affected, err := res.RowsAffected(); err != nil {
		return ceremony, err
	} else if affected == 0 {
		return ceremony, ErrInvalidToken
	}
	if err := tx.Commit(); err != nil {
		return ceremony, err
	}
	if ceremony.ExpiresAt <= now() {
		return ceremony, ErrInvalidToken
	}
	return ceremony, nil
}

// DeleteWebAuthnCeremony consumes a ceremony. It is safe to call for an
// already-deleted token: a finish handler always burns the cookie first.
func (db *DB) DeleteWebAuthnCeremony(ctx context.Context, tokenHash string) error {
	_, err := db.conn.ExecContext(ctx, `DELETE FROM webauthn_ceremonies WHERE token_hash=?`, tokenHash)
	return err
}

func (db *DB) CreateDeployRequest(ctx context.Context, req DeployRequest) (DeployRequest, error) {
	if req.ID == "" || req.RequesterID == "" || req.Service == "" || req.Branch == "" {
		return req, fmt.Errorf("invalid deploy request")
	}
	req.Status = "pending"
	if req.CreatedAt == 0 {
		req.CreatedAt = now()
	}
	_, err := db.conn.ExecContext(ctx, `
INSERT INTO deploy_requests(id,requester_id,service,branch,reason,status,created_at)
VALUES(?,?,?,?,?,'pending',?)`,
		req.ID, req.RequesterID, req.Service, req.Branch, req.Reason, req.CreatedAt)
	if err != nil {
		return req, fmt.Errorf("create deploy request: %w", err)
	}
	return db.GetDeployRequest(ctx, req.ID)
}

func (db *DB) GetDeployRequest(ctx context.Context, id string) (DeployRequest, error) {
	return db.scanDeployRequest(db.conn.QueryRowContext(ctx, `
SELECT r.id,r.requester_id,COALESCE(u.username,''),r.service,r.branch,r.reason,r.status,r.job_id,
       r.decided_by,COALESCE(d.username,''),r.decided_at,r.created_at
FROM deploy_requests r
LEFT JOIN users u ON u.id=r.requester_id
LEFT JOIN users d ON d.id=r.decided_by
WHERE r.id=?`, id))
}

func (db *DB) ListDeployRequests(ctx context.Context, requesterID string, limit int) ([]DeployRequest, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	query := `
SELECT r.id,r.requester_id,COALESCE(u.username,''),r.service,r.branch,r.reason,r.status,r.job_id,
       r.decided_by,COALESCE(d.username,''),r.decided_at,r.created_at
FROM deploy_requests r
LEFT JOIN users u ON u.id=r.requester_id
LEFT JOIN users d ON d.id=r.decided_by`
	var args []any
	if requesterID != "" {
		query += " WHERE r.requester_id=?"
		args = append(args, requesterID)
	}
	query += " ORDER BY r.created_at DESC LIMIT ?"
	args = append(args, limit)
	rows, err := db.conn.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var requests []DeployRequest
	for rows.Next() {
		req, err := db.scanDeployRequest(rows)
		if err != nil {
			return nil, err
		}
		requests = append(requests, req)
	}
	return requests, rows.Err()
}

func (db *DB) scanDeployRequest(row rowScanner) (DeployRequest, error) {
	var req DeployRequest
	err := row.Scan(&req.ID, &req.RequesterID, &req.RequesterName, &req.Service, &req.Branch,
		&req.Reason, &req.Status, &req.JobID, &req.DecidedBy, &req.DecidedByName, &req.DecidedAt, &req.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return req, ErrNotFound
	}
	if err != nil {
		return req, err
	}
	return req, nil
}

// ClaimDeployRequest atomically moves a pending request to approving before
// the gateway calls the deploy agent, so two administrators cannot both
// approve the same request.
func (db *DB) ClaimDeployRequest(ctx context.Context, id, decidedBy string) (DeployRequest, error) {
	res, err := db.conn.ExecContext(ctx, `
UPDATE deploy_requests SET status='approving', decided_by=?, decided_at=?
WHERE id=? AND status='pending'`, decidedBy, now(), id)
	if err != nil {
		return DeployRequest{}, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return DeployRequest{}, err
	}
	if affected == 0 {
		if _, err := db.GetDeployRequest(ctx, id); err != nil {
			return DeployRequest{}, err
		}
		return DeployRequest{}, ErrConflict
	}
	return db.GetDeployRequest(ctx, id)
}

func (db *DB) CompleteDeployRequest(ctx context.Context, id, jobID string) error {
	if jobID == "" {
		return fmt.Errorf("job id is empty")
	}
	res, err := db.conn.ExecContext(ctx, `
UPDATE deploy_requests SET status='approved', job_id=? WHERE id=? AND status='approving'`, jobID, id)
	if err != nil {
		return err
	}
	return requireAffected(res)
}

func (db *DB) ReleaseDeployRequest(ctx context.Context, id string) error {
	_, err := db.conn.ExecContext(ctx, `
UPDATE deploy_requests SET status='pending', decided_by='', decided_at=0 WHERE id=? AND status='approving'`, id)
	return err
}

func (db *DB) RejectDeployRequest(ctx context.Context, id, decidedBy string) (DeployRequest, error) {
	res, err := db.conn.ExecContext(ctx, `
UPDATE deploy_requests SET status='rejected', decided_by=?, decided_at=?
WHERE id=? AND status='pending'`, decidedBy, now(), id)
	if err != nil {
		return DeployRequest{}, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return DeployRequest{}, err
	}
	if affected == 0 {
		if _, err := db.GetDeployRequest(ctx, id); err != nil {
			return DeployRequest{}, err
		}
		return DeployRequest{}, ErrConflict
	}
	return db.GetDeployRequest(ctx, id)
}

// AddAudit records an administrative or security-relevant action.
func (db *DB) AddAudit(ctx context.Context, log AuditLog) error {
	if log.ID == "" || log.Action == "" {
		return fmt.Errorf("invalid audit log")
	}
	if log.CreatedAt == 0 {
		log.CreatedAt = now()
	}
	_, err := db.conn.ExecContext(ctx, `INSERT INTO audit_logs(id,user_id,action,target,target_name,detail,created_at) VALUES(?,?,?,?,?,?,?)`,
		log.ID, log.UserID, log.Action, log.Target, log.TargetName, log.Detail, log.CreatedAt)
	return err
}

func (db *DB) ListAudit(ctx context.Context, limit int) ([]AuditLog, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := db.conn.QueryContext(ctx, `
SELECT a.id,a.user_id,COALESCE(u.username,''),a.action,a.target,a.target_name,a.detail,a.created_at
FROM audit_logs a LEFT JOIN users u ON u.id = a.user_id
ORDER BY a.created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return db.scanAuditRows(rows)
}

// ListAuditByUser returns the entries one account is involved in: actions the
// user performed, admin actions on the account, and actions on the user's
// current instance rows. Instance rows removed with the instance are not
// matched, so the trail is a recent-activity view, not a full history.
func (db *DB) ListAuditByUser(ctx context.Context, userID string, limit int) ([]AuditLog, error) {
	if userID == "" {
		return nil, fmt.Errorf("ListAuditByUser: empty user ID")
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := db.conn.QueryContext(ctx, `
SELECT a.id,a.user_id,COALESCE(u.username,''),a.action,a.target,a.target_name,a.detail,a.created_at
FROM audit_logs a LEFT JOIN users u ON u.id = a.user_id
WHERE a.user_id=?1 OR a.target=?1 OR a.target IN (SELECT id FROM instances WHERE user_id=?1)
ORDER BY a.created_at DESC LIMIT ?2`, userID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return db.scanAuditRows(rows)
}

// AddAccess records a successful or attempted request through the gateway.
func (db *DB) AddAccess(ctx context.Context, log AccessLog) error {
	if log.ID == "" || log.Action == "" {
		return fmt.Errorf("invalid access log")
	}
	if log.CreatedAt == 0 {
		log.CreatedAt = now()
	}
	_, err := db.conn.ExecContext(ctx, `INSERT INTO access_logs(id,user_id,action,target,target_name,detail,created_at) VALUES(?,?,?,?,?,?,?)`,
		log.ID, log.UserID, log.Action, log.Target, log.TargetName, log.Detail, log.CreatedAt)
	return err
}

// ListAccess returns the newest access-log rows. ActorName is resolved from
// the users table at read time; legacy migrated rows keep their stored name.
func (db *DB) ListAccess(ctx context.Context, limit int) ([]AccessLog, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := db.conn.QueryContext(ctx, `
SELECT a.id,a.user_id,COALESCE(u.username,''),a.action,a.target,a.target_name,a.detail,a.created_at
FROM access_logs a LEFT JOIN users u ON u.id = a.user_id
ORDER BY a.created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return db.scanAccessRows(rows)
}

func (db *DB) scanAccessRows(rows *sql.Rows) ([]AccessLog, error) {
	var logs []AccessLog
	for rows.Next() {
		var l AccessLog
		if err := rows.Scan(&l.ID, &l.UserID, &l.ActorName, &l.Action, &l.Target, &l.TargetName, &l.Detail, &l.CreatedAt); err != nil {
			return nil, err
		}
		logs = append(logs, l)
	}
	return logs, rows.Err()
}

func (db *DB) scanAuditRows(rows *sql.Rows) ([]AuditLog, error) {
	var logs []AuditLog
	for rows.Next() {
		var l AuditLog
		if err := rows.Scan(&l.ID, &l.UserID, &l.ActorName, &l.Action, &l.Target, &l.TargetName, &l.Detail, &l.CreatedAt); err != nil {
			return nil, err
		}
		logs = append(logs, l)
	}
	return logs, rows.Err()
}

func requireAffected(res sql.Result) error {
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// PutUserSecret inserts a registered secret or overwrites its encrypted value
// metadata for the same (user, name). Overwriting re-enables the entry and
// updates the registration provenance; created_at is preserved. Callers pass
// ciphertext in ValueEnc.
func (db *DB) PutUserSecret(ctx context.Context, secret UserSecret) (UserSecret, error) {
	if secret.ID == "" || secret.UserID == "" || secret.Name == "" || secret.Kind == "" || secret.ValueEnc == "" {
		return UserSecret{}, fmt.Errorf("invalid user secret")
	}
	ts := now()
	_, err := db.conn.ExecContext(ctx, `
INSERT INTO user_secrets(id,user_id,name,kind,value_enc,registered_by,registered_by_admin,disabled,created_at,updated_at)
VALUES(?,?,?,?,?,?,?,0,?,?)
ON CONFLICT(user_id,name) DO UPDATE SET
  kind=excluded.kind,
  value_enc=excluded.value_enc,
  registered_by=excluded.registered_by,
  registered_by_admin=excluded.registered_by_admin,
  disabled=0,
  updated_at=excluded.updated_at`,
		secret.ID, secret.UserID, secret.Name, secret.Kind, secret.ValueEnc,
		secret.RegisteredBy, boolInt(secret.RegisteredByAdmin), ts, ts)
	if err != nil {
		return UserSecret{}, err
	}
	return db.GetUserSecret(ctx, secret.UserID, secret.Name)
}

// GetUserSecret returns metadata for one registered secret, never the
// encrypted or plaintext value.
func (db *DB) GetUserSecret(ctx context.Context, userID, name string) (UserSecret, error) {
	var s UserSecret
	var admin, disabled int
	err := db.conn.QueryRowContext(ctx, `
SELECT id,user_id,name,kind,registered_by,registered_by_admin,disabled,created_at,updated_at
FROM user_secrets WHERE user_id=? AND name=?`, userID, name).
		Scan(&s.ID, &s.UserID, &s.Name, &s.Kind, &s.RegisteredBy, &admin, &disabled, &s.CreatedAt, &s.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return s, ErrNotFound
	}
	if err != nil {
		return s, err
	}
	s.RegisteredByAdmin = admin != 0
	s.Disabled = disabled != 0
	return s, nil
}

// GetUserSecretValue returns the stored ciphertext for injection. Only the
// secret proxy should call this; UI and API handlers must use the metadata
// methods instead.
func (db *DB) GetUserSecretValue(ctx context.Context, userID, name string) (UserSecret, error) {
	s, err := db.GetUserSecret(ctx, userID, name)
	if err != nil {
		return s, err
	}
	if err := db.conn.QueryRowContext(ctx, `SELECT value_enc FROM user_secrets WHERE user_id=? AND name=?`, userID, name).Scan(&s.ValueEnc); err != nil {
		return s, err
	}
	return s, nil
}

// ListUserSecrets returns all secret metadata of a user, ordered by name. The
// encrypted values are not selected.
func (db *DB) ListUserSecrets(ctx context.Context, userID string) ([]UserSecret, error) {
	rows, err := db.conn.QueryContext(ctx, `
SELECT id,user_id,name,kind,registered_by,registered_by_admin,disabled,created_at,updated_at
FROM user_secrets WHERE user_id=? ORDER BY name`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var secrets []UserSecret
	for rows.Next() {
		var s UserSecret
		var admin, disabled int
		if err := rows.Scan(&s.ID, &s.UserID, &s.Name, &s.Kind, &s.RegisteredBy, &admin, &disabled, &s.CreatedAt, &s.UpdatedAt); err != nil {
			return nil, err
		}
		s.RegisteredByAdmin = admin != 0
		s.Disabled = disabled != 0
		secrets = append(secrets, s)
	}
	return secrets, rows.Err()
}

// SetUserSecretDisabled toggles a secret without touching its value.
func (db *DB) SetUserSecretDisabled(ctx context.Context, userID, name string, disabled bool) error {
	res, err := db.conn.ExecContext(ctx, `UPDATE user_secrets SET disabled=?, updated_at=? WHERE user_id=? AND name=?`,
		boolInt(disabled), now(), userID, name)
	if err != nil {
		return err
	}
	return requireAffected(res)
}

// DeleteUserSecret removes one registered secret permanently.
func (db *DB) DeleteUserSecret(ctx context.Context, userID, name string) error {
	res, err := db.conn.ExecContext(ctx, `DELETE FROM user_secrets WHERE user_id=? AND name=?`, userID, name)
	if err != nil {
		return err
	}
	return requireAffected(res)
}

// ListUserEnvVars returns a user's initial environment variables sorted by key.
func (db *DB) ListUserEnvVars(ctx context.Context, userID string) ([]UserEnvVar, error) {
	rows, err := db.conn.QueryContext(ctx, `SELECT user_id,key,value,updated_by,updated_at FROM user_env_vars WHERE user_id=? ORDER BY key`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var vars []UserEnvVar
	for rows.Next() {
		var v UserEnvVar
		if err := rows.Scan(&v.UserID, &v.Key, &v.Value, &v.UpdatedBy, &v.UpdatedAt); err != nil {
			return nil, err
		}
		vars = append(vars, v)
	}
	return vars, rows.Err()
}

// PutUserEnvVar adds or replaces one non-secret initial environment variable.
func (db *DB) PutUserEnvVar(ctx context.Context, v UserEnvVar) error {
	if v.UserID == "" || v.Key == "" {
		return fmt.Errorf("invalid env var")
	}
	_, err := db.conn.ExecContext(ctx, `
INSERT INTO user_env_vars(user_id,key,value,updated_by,updated_at) VALUES(?,?,?,?,?)
ON CONFLICT(user_id,key) DO UPDATE SET value=excluded.value, updated_by=excluded.updated_by, updated_at=excluded.updated_at`,
		v.UserID, v.Key, v.Value, v.UpdatedBy, now())
	return err
}

// DeleteUserEnvVar removes one initial environment variable.
func (db *DB) DeleteUserEnvVar(ctx context.Context, userID, key string) error {
	res, err := db.conn.ExecContext(ctx, `DELETE FROM user_env_vars WHERE user_id=? AND key=?`, userID, key)
	if err != nil {
		return err
	}
	return requireAffected(res)
}

func isUnique(err error) bool {
	return err != nil && (strings.Contains(err.Error(), "UNIQUE constraint failed") || strings.Contains(err.Error(), "constraint failed"))
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func now() int64 { return time.Now().Unix() }
