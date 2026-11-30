package server

import (
	"slices"
	"testing"

	"github.com/mijime-slops/niwari/internal/config"
	"github.com/mijime-slops/niwari/internal/manager"
)

func TestResponseSecretsIncludesThePerUserKey(t *testing.T) {
	s := &Server{}
	def := config.ServiceDef{
		Name:      "dsh",
		Env:       map[string]string{"NIWARI_LLM_API_KEY": "tk-shared-legacy"},
		SecretEnv: []string{"NIWARI_LLM_API_KEY"},
	}
	lease := &manager.Lease{Password: "backend-password-123", LLMAPIKey: "tk-user-specific-secret"}
	secrets := s.responseSecrets(def, lease)
	if !slices.Contains(secrets, "tk-user-specific-secret") {
		t.Fatalf("per-user key missing from %v", secrets)
	}
	if !slices.Contains(secrets, "backend-password-123") {
		t.Fatalf("backend password missing from %v", secrets)
	}
}
