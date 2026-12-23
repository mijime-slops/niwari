package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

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
