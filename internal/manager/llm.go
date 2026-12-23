package manager

import (
	"context"

	"github.com/mijime-slops/niwari/internal/llmkey"
)

// DisableLLMKey switches the user's gateway credential off.
func (m *Manager) DisableLLMKey(ctx context.Context, userID string) error {
	return m.keys.DisableUser(ctx, userID)
}

// DeleteLLMKey permanently revokes the user's gateway credential. Providers
// that share one key for everybody (Shared) treat this as a no-op, so callers
// can run the same deletion flow in every mode.
func (m *Manager) DeleteLLMKey(ctx context.Context, userID string) error {
	return m.keys.DeleteUser(ctx, userID)
}

// EnableLLMKey switches the user's gateway credential back on.
func (m *Manager) EnableLLMKey(ctx context.Context, userID string) error {
	return m.keys.EnableUser(ctx, userID)
}

// SyncLLMUserBudget applies a per-user budget change to the gateway backend
// immediately when the provider supports it. Providers without a management
// API no-op; Otari also retries lazily on the user's next key lookup.
func (m *Manager) SyncLLMUserBudget(ctx context.Context, userID string) error {
	provider, ok := m.keys.(llmkey.BudgetSyncProvider)
	if !ok {
		return nil
	}
	return provider.SyncBudget(ctx, userID)
}

// UserBudget reports what the user's own LLM credential may still spend this
// period, when the provider supports it. Shared-mode deployments report
// nothing and the caller omits the display.
func (m *Manager) UserBudget(ctx context.Context, userID string) (llmkey.KeyBudget, bool) {
	provider, ok := m.keys.(llmkey.BudgetProvider)
	if !ok || m.cfg.LLMBaseURL == "" {
		return llmkey.KeyBudget{}, false
	}
	budget, err := provider.KeyBudget(ctx, userID)
	if err != nil {
		m.log.Warn("read user LLM budget failed", "user", userID, "error", err)
		return llmkey.KeyBudget{}, false
	}
	return budget, true
}

// DashboardCredential returns the backend sign-in credential used for the
// Otari dashboard service's invisible operator sign-in.
func (m *Manager) DashboardCredential() map[string]any {
	provider, ok := m.keys.(llmkey.CredentialProvider)
	if !ok {
		return nil
	}
	return provider.DashboardCredential()
}

func (m *Manager) llmKeyForUser(ctx context.Context, userID string) (string, error) {
	if m.cfg.LLMBaseURL == "" {
		return "", nil
	}
	return m.keys.KeyForUser(ctx, userID)
}
