package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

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
