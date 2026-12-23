package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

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
