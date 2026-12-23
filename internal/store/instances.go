package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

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

const instanceViewSelect = `
SELECT i.id,i.user_id,i.service_id,i.container_name,i.volume_name,i.network_name,i.backend_password_enc,i.state,i.last_activity_at,i.stopped_at,i.created_at,i.updated_at,u.username,s.name
FROM instances i JOIN users u ON u.id=i.user_id JOIN services s ON s.id=i.service_id`

func (db *DB) GetInstanceView(ctx context.Context, id string) (InstanceView, error) {
	return scanInstanceView(db.conn.QueryRowContext(ctx, instanceViewSelect+` WHERE i.id=?`, id))
}

func scanInstanceView(row rowScanner) (InstanceView, error) {
	var v InstanceView
	err := row.Scan(&v.ID, &v.UserID, &v.ServiceID, &v.ContainerName, &v.VolumeName, &v.NetworkName, &v.BackendPasswordEnc, &v.State, &v.LastActivityAt, &v.StoppedAt, &v.CreatedAt, &v.UpdatedAt, &v.Username, &v.Service)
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
		v, err := scanInstanceView(rows)
		if err != nil {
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
