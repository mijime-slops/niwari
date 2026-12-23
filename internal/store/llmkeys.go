package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
)

// GetUserLLMKey returns the stored credential for a user.
func (db *DB) GetUserLLMKey(ctx context.Context, userID string) (UserLLMKey, error) {
	var k UserLLMKey
	err := db.conn.QueryRowContext(ctx, `
SELECT user_id,remote_user_id,remote_key_id,secret_enc,key_prefix,budget_id,budget_usd,budget_reset,allowed_models,scopes,state,created_at,rotated_at
FROM user_llm_keys WHERE user_id=?`, userID).
		Scan(&k.UserID, &k.RemoteUserID, &k.RemoteKeyID, &k.SecretEnc, &k.KeyPrefix, &k.BudgetID, &k.BudgetUSD, &k.BudgetReset, &k.AllowedModels, &k.Scopes, &k.State, &k.CreatedAt, &k.RotatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return k, ErrNotFound
	}
	if err != nil {
		return k, err
	}
	return k, nil
}

// SaveUserLLMKey inserts or replaces a user's credential.
func (db *DB) SaveUserLLMKey(ctx context.Context, key UserLLMKey) error {
	if key.UserID == "" || key.RemoteUserID == "" || key.RemoteKeyID == "" || key.SecretEnc == "" {
		return fmt.Errorf("invalid user LLM key")
	}
	if key.State == "" {
		key.State = "ready"
	}
	if key.CreatedAt == 0 {
		key.CreatedAt = now()
	}
	_, err := db.conn.ExecContext(ctx, `
INSERT INTO user_llm_keys(user_id,remote_user_id,remote_key_id,secret_enc,key_prefix,budget_id,budget_usd,budget_reset,allowed_models,scopes,state,created_at,rotated_at)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(user_id) DO UPDATE SET
  remote_user_id=excluded.remote_user_id,
  remote_key_id=excluded.remote_key_id,
  secret_enc=excluded.secret_enc,
  key_prefix=excluded.key_prefix,
  budget_id=excluded.budget_id,
  budget_usd=excluded.budget_usd,
  budget_reset=excluded.budget_reset,
  allowed_models=excluded.allowed_models,
  scopes=excluded.scopes,
  state=excluded.state,
  created_at=excluded.created_at,
  rotated_at=excluded.rotated_at`,
		key.UserID, key.RemoteUserID, key.RemoteKeyID, key.SecretEnc, key.KeyPrefix, key.BudgetID, key.BudgetUSD, key.BudgetReset, key.AllowedModels, key.Scopes, key.State, key.CreatedAt, key.RotatedAt)
	if err != nil {
		return fmt.Errorf("save user LLM key: %w", err)
	}
	return nil
}

// DeleteUserLLMKey removes a user's stored credential.
func (db *DB) DeleteUserLLMKey(ctx context.Context, userID string) error {
	_, err := db.conn.ExecContext(ctx, `DELETE FROM user_llm_keys WHERE user_id=?`, userID)
	return err
}

// GetUserLLMBudget returns the user's per-user LLM budget override in USD.
// The bool is false when the user inherits the gateway-wide default.
func (db *DB) GetUserLLMBudget(ctx context.Context, userID string) (float64, bool, error) {
	var budget float64
	err := db.conn.QueryRowContext(ctx, `SELECT budget_usd FROM user_llm_budgets WHERE user_id=?`, userID).Scan(&budget)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return budget, true, nil
}

// SetUserLLMBudget stores a per-user LLM budget override. A nil budget clears
// the override so the user inherits the configured default again.
func (db *DB) SetUserLLMBudget(ctx context.Context, userID string, budgetUSD *float64) error {
	if budgetUSD == nil {
		_, err := db.conn.ExecContext(ctx, `DELETE FROM user_llm_budgets WHERE user_id=?`, userID)
		return err
	}
	if math.IsNaN(*budgetUSD) || math.IsInf(*budgetUSD, 0) || *budgetUSD < 0 {
		return fmt.Errorf("invalid LLM budget")
	}
	_, err := db.conn.ExecContext(ctx, `
INSERT INTO user_llm_budgets(user_id,budget_usd,updated_at) VALUES(?,?,?)
ON CONFLICT(user_id) DO UPDATE SET budget_usd=excluded.budget_usd, updated_at=excluded.updated_at`,
		userID, *budgetUSD, now())
	return err
}

// SetUserLLMKeyState updates the local state marker (ready, disabled, ...).
func (db *DB) SetUserLLMKeyState(ctx context.Context, userID, state string) error {
	res, err := db.conn.ExecContext(ctx, `UPDATE user_llm_keys SET state=? WHERE user_id=?`, state, userID)
	if err != nil {
		return err
	}
	return requireAffected(res)
}

// ListUserLLMKeys returns every stored per-user credential.
func (db *DB) ListUserLLMKeys(ctx context.Context) ([]UserLLMKey, error) {
	rows, err := db.conn.QueryContext(ctx, `
SELECT user_id,remote_user_id,remote_key_id,secret_enc,key_prefix,budget_id,budget_usd,budget_reset,allowed_models,scopes,state,created_at,rotated_at
FROM user_llm_keys ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var keys []UserLLMKey
	for rows.Next() {
		var k UserLLMKey
		if err := rows.Scan(&k.UserID, &k.RemoteUserID, &k.RemoteKeyID, &k.SecretEnc, &k.KeyPrefix, &k.BudgetID, &k.BudgetUSD, &k.BudgetReset, &k.AllowedModels, &k.Scopes, &k.State, &k.CreatedAt, &k.RotatedAt); err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	return keys, rows.Err()
}
