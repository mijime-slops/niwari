package store

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

var (
	ErrNotFound       = errors.New("not found")
	ErrConflict       = errors.New("conflict")
	ErrInvalidToken   = errors.New("invalid or expired token")
	ErrSessionExpired = errors.New("session expired")
	// ErrLastAdmin is returned when deleting the account would leave the
	// deployment without any administrator.
	ErrLastAdmin = errors.New("last admin")
	// ErrBuiltinRole is returned when a caller tries to remove a role that
	// the deployment relies on. Built-in roles may be renamed only by code.
	ErrBuiltinRole = errors.New("builtin role")
	// ErrTokenActive is returned when a caller tries to delete an API token
	// that has not been revoked or expired yet. Active tokens are revoked
	// first so a deletion cannot silently retire a live credential.
	ErrTokenActive = errors.New("api token is still active")
)

// DefaultAuditRetention keeps audit entries for 180 days unless configured
// otherwise. Audit rows record state changes, so the default must never be
// shorter than the historical 180-day window.
const DefaultAuditRetention = 180 * 24 * time.Hour

// DefaultAccessRetention bounds the high-volume access log. At roughly one
// row per proxied request, even a steady 1 request/s produces about 86,400
// rows/day (about 260,000 rows over 72 hours), so three days keeps the table
// predictive and self-limiting while still covering a weekend investigation.
const DefaultAccessRetention = 72 * time.Hour

type DB struct {
	conn *sql.DB

	retentionMu     sync.RWMutex
	auditRetention  time.Duration
	accessRetention time.Duration
}

func Open(path string) (*DB, error) {
	if path == "" {
		return nil, fmt.Errorf("database path is empty")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create data directory: %w", err)
	}
	conn, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	conn.SetMaxOpenConns(1)
	conn.SetMaxIdleConns(1)
	for _, pragma := range []string{
		"PRAGMA journal_mode=WAL",
		"PRAGMA foreign_keys=ON",
		"PRAGMA busy_timeout=5000",
	} {
		if _, err := conn.Exec(pragma); err != nil {
			conn.Close()
			return nil, fmt.Errorf("apply %s: %w", pragma, err)
		}
	}
	if err := os.Chmod(path, 0o600); err != nil {
		conn.Close()
		return nil, fmt.Errorf("secure database permissions: %w", err)
	}
	db := &DB{
		conn:            conn,
		auditRetention:  DefaultAuditRetention,
		accessRetention: DefaultAccessRetention,
	}
	if err := db.migrate(); err != nil {
		conn.Close()
		return nil, err
	}
	return db, nil
}

func (db *DB) Close() error { return db.conn.Close() }

type rowScanner interface{ Scan(...any) error }

// scanOne scans a single row into T and translates sql.ErrNoRows to
// ErrNotFound, returning the zero value with any error.
func scanOne[T any](row rowScanner, dest func(*T) []any) (T, error) {
	var item T
	if err := row.Scan(dest(&item)...); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return item, ErrNotFound
		}
		return item, err
	}
	return item, nil
}

func isUnique(err error) bool {
	return err != nil && (strings.Contains(err.Error(), "UNIQUE constraint failed") || strings.Contains(err.Error(), "constraint failed"))
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func now() int64 { return time.Now().Unix() }
