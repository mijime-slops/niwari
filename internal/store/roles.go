package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/mijime-slops/niwari/internal/perms"
)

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
	var builtin int
	var permissions string
	role, err := scanOne(row, func(role *Role) []any {
		return []any{&role.ID, &role.Name, &role.Description, &builtin, &permissions, &role.CreatedAt, &role.UpdatedAt}
	})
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

func validateUserAccess(defaultRole string, overrides map[string]string) error {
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
	return nil
}

func ensureRolesExist(ctx context.Context, tx *sql.Tx, roleIDs []string) error {
	for _, roleID := range roleIDs {
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT 1 FROM roles WHERE id=?`, roleID).Scan(&exists); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
	}
	return nil
}

func replaceUserRoles(ctx context.Context, tx *sql.Tx, userID string, roleIDs []string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_roles WHERE user_id=?`, userID); err != nil {
		return err
	}
	for _, roleID := range roleIDs {
		if _, err := tx.ExecContext(ctx, `INSERT INTO user_roles(user_id,role_id,created_at) VALUES(?,?,?)`, userID, roleID, now()); err != nil {
			return err
		}
	}
	return nil
}

func replacePermissionOverrides(ctx context.Context, tx *sql.Tx, userID string, overrides map[string]string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM permission_overrides WHERE user_id=?`, userID); err != nil {
		return err
	}
	for permission, effect := range overrides {
		if _, err := tx.ExecContext(ctx, `INSERT INTO permission_overrides(user_id,permission,effect,created_at) VALUES(?,?,?,?)`, userID, permission, effect, now()); err != nil {
			return err
		}
	}
	return nil
}

// SaveUserAccess replaces a user's default role, additional role assignments
// and per-user overrides atomically. The caller is responsible for the
// "last manager" guards; this method only validates the shape of the data.
func (db *DB) SaveUserAccess(ctx context.Context, userID, defaultRole string, roleIDs []string, overrides map[string]string) error {
	if err := validateUserAccess(defaultRole, overrides); err != nil {
		return err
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
	roleIDs = dedupeIDs(roleIDs)
	if err := ensureRolesExist(ctx, tx, roleIDs); err != nil {
		return err
	}
	if err := replaceUserRoles(ctx, tx, userID, roleIDs); err != nil {
		return err
	}
	if err := replacePermissionOverrides(ctx, tx, userID, overrides); err != nil {
		return err
	}
	return tx.Commit()
}
