// Package llmkey resolves the LLM gateway credential handed to a user's
// containers. Shared returns one configured key for every user; Otari mints
// and stores a distinct key per Niwari user.
package llmkey

import (
	"context"
	"log/slog"
)

// Provider supplies the LLM gateway API key for a Niwari user and manages its
// lifecycle when the user is disabled, enabled or deleted.
type Provider interface {
	KeyForUser(ctx context.Context, userID string) (string, error)
	DisableUser(ctx context.Context, userID string) error
	EnableUser(ctx context.Context, userID string) error
	DeleteUser(ctx context.Context, userID string) error
}

// Shared returns the same gateway key for every user. It is the historical
// behaviour and remains the implementation for LLMKeyMode=shared.
type Shared struct {
	Key string
}

func (s Shared) KeyForUser(context.Context, string) (string, error) { return s.Key, nil }
func (s Shared) DisableUser(context.Context, string) error          { return nil }
func (s Shared) EnableUser(context.Context, string) error           { return nil }
func (s Shared) DeleteUser(context.Context, string) error           { return nil }

// Fallback tries Primary first and uses Fallback when provisioning fails. It
// only applies when the operator explicitly opts into shared fallback.
type Fallback struct {
	Primary  Provider
	Fallback Provider
	Logger   *slog.Logger
}

func (f Fallback) KeyForUser(ctx context.Context, userID string) (string, error) {
	key, err := f.Primary.KeyForUser(ctx, userID)
	if err == nil {
		return key, nil
	}
	if f.Logger != nil {
		f.Logger.Warn("per-user LLM key unavailable; falling back to the shared key", "user", userID, "error", err)
	}
	return f.Fallback.KeyForUser(ctx, userID)
}

func (f Fallback) DisableUser(ctx context.Context, userID string) error {
	return f.Primary.DisableUser(ctx, userID)
}

func (f Fallback) EnableUser(ctx context.Context, userID string) error {
	return f.Primary.EnableUser(ctx, userID)
}

func (f Fallback) DeleteUser(ctx context.Context, userID string) error {
	return f.Primary.DeleteUser(ctx, userID)
}
