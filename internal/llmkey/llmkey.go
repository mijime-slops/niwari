// Package llmkey resolves the LLM gateway credential handed to a user's
// containers. Shared returns one configured key for every user; Otari mints
// and stores a distinct key per Niwari user.
package llmkey

import (
	"context"
	"fmt"
	"log/slog"
	"time"
)

// Provider supplies the LLM gateway API key for a Niwari user and manages its
// lifecycle when the user is disabled, enabled or deleted.
type Provider interface {
	KeyForUser(ctx context.Context, userID string) (string, error)
	DisableUser(ctx context.Context, userID string) error
	EnableUser(ctx context.Context, userID string) error
	DeleteUser(ctx context.Context, userID string) error
}

// KeyBudget is what a user's own LLM key may still spend this period, as the
// gateway that enforces it reports.
type KeyBudget struct {
	Enforced     bool
	RemainingUSD float64
	Limits       []BudgetLimit
}

// BudgetLimit is one spend ceiling that applies to the key's requests. The
// user-scope entry is the per-user budget Niwari provisions.
type BudgetLimit struct {
	Scope        string
	LimitUSD     float64
	UsedUSD      float64
	RemainingUSD float64
	ResetsAt     time.Time
}

// BudgetProvider is implemented by providers that can report a user's own
// budget through their credential.
type BudgetProvider interface {
	Provider
	KeyBudget(ctx context.Context, userID string) (KeyBudget, error)
}

// Dashboard is the backend's own administration UI, when it has one. Addr is
// the optional listener Niwari exposes it on; empty means no dashboard.
type Dashboard struct {
	Addr   string
	Origin string
}

// DashboardProvider is implemented by providers that expose an administration
// dashboard Niwari can proxy behind its own administrator gate.
type DashboardProvider interface {
	Provider
	DashboardConfig() (Dashboard, error)
	DashboardCredential() map[string]any
}

// Shared returns the same gateway key for every user. It is the historical
// behavior and remains the implementation for LLMKeyMode=shared.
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

// KeyBudget forwards to the primary provider so budget visibility keeps
// working when the operator enabled the shared fallback.
func (f Fallback) KeyBudget(ctx context.Context, userID string) (KeyBudget, error) {
	if bp, ok := f.Primary.(BudgetProvider); ok {
		return bp.KeyBudget(ctx, userID)
	}
	return KeyBudget{}, fmt.Errorf("primary provider does not report budgets")
}

// DashboardConfig forwards to the primary provider so the dashboard proxy
// keeps working when the operator enabled the shared fallback.
func (f Fallback) DashboardConfig() (Dashboard, error) {
	if dp, ok := f.Primary.(DashboardProvider); ok {
		return dp.DashboardConfig()
	}
	return Dashboard{}, fmt.Errorf("primary provider does not expose a dashboard")
}

// DashboardCredential forwards to the primary provider, matching the budget
// delegation above.
func (f Fallback) DashboardCredential() map[string]any {
	if dp, ok := f.Primary.(DashboardProvider); ok {
		return dp.DashboardCredential()
	}
	return nil
}
