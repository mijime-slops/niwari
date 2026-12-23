package store

import (
	"context"
	"time"
)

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
