package store

import (
	"context"
	"database/sql"
	"fmt"
)

const auditSelect = `
SELECT a.id,a.user_id,COALESCE(u.username,''),a.action,a.target,a.target_name,a.detail,a.created_at
FROM audit_logs a LEFT JOIN users u ON u.id = a.user_id`

const accessSelect = `
SELECT a.id,a.user_id,COALESCE(u.username,''),a.action,a.target,a.target_name,a.detail,a.created_at
FROM access_logs a LEFT JOIN users u ON u.id = a.user_id`

func normalizeLimit(limit int) int {
	if limit <= 0 || limit > 500 {
		return 100
	}
	return limit
}

// AddAudit records an administrative or security-relevant action.
func (db *DB) AddAudit(ctx context.Context, log AuditLog) error {
	return db.insertLog(ctx, "audit", "audit_logs", log.ID, log.UserID, log.Action, log.Target, log.TargetName, log.Detail, log.CreatedAt)
}

func queryLogRows[T any](ctx context.Context, db *DB, query string, scan func(*sql.Rows) ([]T, error), args ...any) ([]T, error) {
	rows, err := db.conn.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scan(rows)
}

func (db *DB) ListAudit(ctx context.Context, limit int) ([]AuditLog, error) {
	return queryLogRows(ctx, db, auditSelect+` ORDER BY a.created_at DESC LIMIT ?`, db.scanAuditRows, normalizeLimit(limit))
}

// ListAuditByUser returns the entries one account is involved in: actions the
// user performed, admin actions on the account, and actions on the user's
// current instance rows. Instance rows removed with the instance are not
// matched, so the trail is a recent-activity view, not a full history.
func (db *DB) ListAuditByUser(ctx context.Context, userID string, limit int) ([]AuditLog, error) {
	if userID == "" {
		return nil, fmt.Errorf("ListAuditByUser: empty user ID")
	}
	return queryLogRows(ctx, db, auditSelect+`
WHERE a.user_id=?1 OR a.target=?1 OR a.target IN (SELECT id FROM instances WHERE user_id=?1)
ORDER BY a.created_at DESC LIMIT ?2`, db.scanAuditRows, userID, normalizeLimit(limit))
}

// AddAccess records a successful or attempted request through the gateway.
func (db *DB) AddAccess(ctx context.Context, log AccessLog) error {
	return db.insertLog(ctx, "access", "access_logs", log.ID, log.UserID, log.Action, log.Target, log.TargetName, log.Detail, log.CreatedAt)
}

// ListAccess returns the newest access-log rows. ActorName is resolved from
// the users table at read time; legacy migrated rows keep their stored name.
func (db *DB) ListAccess(ctx context.Context, limit int) ([]AccessLog, error) {
	return queryLogRows(ctx, db, accessSelect+` ORDER BY a.created_at DESC LIMIT ?`, db.scanAccessRows, normalizeLimit(limit))
}

func (db *DB) insertLog(ctx context.Context, kind, table, id, userID, action, target, targetName, detail string, createdAt int64) error {
	if id == "" || action == "" {
		return fmt.Errorf("invalid %s log", kind)
	}
	if createdAt == 0 {
		createdAt = now()
	}
	_, err := db.conn.ExecContext(ctx, `INSERT INTO `+table+`(id,user_id,action,target,target_name,detail,created_at) VALUES(?,?,?,?,?,?,?)`,
		id, userID, action, target, targetName, detail, createdAt)
	return err
}

func scanLogRows[T any](rows *sql.Rows, dest func(*T) []any) ([]T, error) {
	var logs []T
	for rows.Next() {
		var item T
		if err := rows.Scan(dest(&item)...); err != nil {
			return nil, err
		}
		logs = append(logs, item)
	}
	return logs, rows.Err()
}

func (db *DB) scanAccessRows(rows *sql.Rows) ([]AccessLog, error) {
	return scanLogRows(rows, func(l *AccessLog) []any {
		return []any{&l.ID, &l.UserID, &l.ActorName, &l.Action, &l.Target, &l.TargetName, &l.Detail, &l.CreatedAt}
	})
}

func (db *DB) scanAuditRows(rows *sql.Rows) ([]AuditLog, error) {
	return scanLogRows(rows, func(l *AuditLog) []any {
		return []any{&l.ID, &l.UserID, &l.ActorName, &l.Action, &l.Target, &l.TargetName, &l.Detail, &l.CreatedAt}
	})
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
