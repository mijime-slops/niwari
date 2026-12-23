package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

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
