package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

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
	limit = normalizeLimit(limit)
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
func (db *DB) decideDeployRequest(ctx context.Context, id, decidedBy, status string) (DeployRequest, error) {
	res, err := db.conn.ExecContext(ctx, `
UPDATE deploy_requests SET status=?, decided_by=?, decided_at=?
WHERE id=? AND status='pending'`, status, decidedBy, now(), id)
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

func (db *DB) ClaimDeployRequest(ctx context.Context, id, decidedBy string) (DeployRequest, error) {
	return db.decideDeployRequest(ctx, id, decidedBy, "approving")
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
	return db.decideDeployRequest(ctx, id, decidedBy, "rejected")
}
