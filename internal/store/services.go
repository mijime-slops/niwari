package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

func (db *DB) SeedService(ctx context.Context, service Service) error {
	if service.ID == "" || service.Name == "" || service.Image == "" || service.Port <= 0 || service.IdleTimeoutSecond <= 0 {
		return fmt.Errorf("invalid service")
	}
	_, err := db.conn.ExecContext(ctx, `
INSERT INTO services(id, name, image, port, idle_timeout_seconds, enabled, created_at)
VALUES(?,?,?,?,?,?,?)
ON CONFLICT(name) DO UPDATE SET
  image=excluded.image,
  port=excluded.port,
  idle_timeout_seconds=excluded.idle_timeout_seconds,
  enabled=excluded.enabled`,
		service.ID, service.Name, service.Image, service.Port, service.IdleTimeoutSecond, boolInt(service.Enabled), now())
	if err != nil {
		return fmt.Errorf("seed service: %w", err)
	}
	return nil
}

const serviceSelect = `SELECT id,name,image,port,idle_timeout_seconds,enabled,created_at FROM services`

func (db *DB) GetServiceByName(ctx context.Context, name string) (Service, error) {
	return scanService(db.conn.QueryRowContext(ctx, serviceSelect+` WHERE name=?`, name))
}

func (db *DB) GetService(ctx context.Context, id string) (Service, error) {
	return scanService(db.conn.QueryRowContext(ctx, serviceSelect+` WHERE id=?`, id))
}

func scanService(row rowScanner) (Service, error) {
	var s Service
	var enabled int
	err := row.Scan(&s.ID, &s.Name, &s.Image, &s.Port, &s.IdleTimeoutSecond, &enabled, &s.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return s, ErrNotFound
	}
	if err != nil {
		return s, err
	}
	s.Enabled = enabled == 1
	return s, nil
}
