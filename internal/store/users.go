package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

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
