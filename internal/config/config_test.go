package config

import (
	"net/url"
	"testing"
	"time"

	"pgregory.net/rapid"
)

func TestBaseURLValidation(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		scheme := rapid.SampledFrom([]string{"http", "https", "ftp", "javascript", ""}).Draw(t, "scheme")
		host := rapid.SampledFrom([]string{"example.com", "127.0.0.1:8080", "", "bad host"}).Draw(t, "host")
		suffix := rapid.SampledFrom([]string{"", "?token=x", "#fragment"}).Draw(t, "suffix")
		cfg := Default()
		cfg.BaseURL = scheme + "://" + host + suffix
		err := cfg.Validate()
		parsed, parseErr := url.Parse(cfg.BaseURL)
		valid := parseErr == nil && parsed.Host != "" && (scheme == "http" || scheme == "https") && parsed.RawQuery == "" && parsed.Fragment == ""
		if valid && err != nil {
			t.Fatalf("valid URL %q rejected: %v", cfg.BaseURL, err)
		}
		if !valid && err == nil {
			t.Fatalf("invalid URL %q accepted", cfg.BaseURL)
		}
	})
}

func TestLLMValidation(t *testing.T) {
	t.Setenv("NIWARI_LLM_KEY_MODE", "shared")
	cfg := Default()
	cfg.LLMBaseURL = "http://127.0.0.1:8000/api/v1"
	cfg.LLMAPIKey = "tk-test"
	cfg.LLMModel = "longcat-2.5"
	cfg.LLMModels = []string{"longcat-2.5"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid LLM config rejected: %v", err)
	}
	cfg.LLMAPIKey = ""
	if err := cfg.Validate(); err == nil {
		t.Fatal("missing LLM API key accepted")
	}
	cfg.LLMAPIKey = "tk-test"
	cfg.LLMBaseURL = "ftp://example.com/api/v1"
	if err := cfg.Validate(); err == nil {
		t.Fatal("invalid LLM base URL accepted")
	}
	cfg.LLMBaseURL = "http://127.0.0.1:8000/api/v1"
	cfg.LLMModels = []string{"glm-5.3-flash"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("default model missing from model list accepted")
	}
}

func TestModelListAndSharedDirValidation(t *testing.T) {
	t.Setenv("NIWARI_LLM_MODELS", " deepseek-v4.1-flash, glm-5.3-flash,deepseek-v4.1-flash ")
	cfg := Default()
	if len(cfg.LLMModels) != 2 || cfg.LLMModels[0] != "deepseek-v4.1-flash" || cfg.LLMModels[1] != "glm-5.3-flash" {
		t.Fatalf("models = %v", cfg.LLMModels)
	}
	cfg.SharedDir = "relative/path"
	if err := cfg.Validate(); err == nil {
		t.Fatal("relative shared directory accepted")
	}
	cfg.SharedDir = "/srv/niwari-shared"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("absolute shared directory rejected: %v", err)
	}
}

func TestTimeoutValidation(t *testing.T) {
	cfg := Default()
	cfg.IdleTimeout = 30 * time.Second
	if err := cfg.Validate(); err == nil {
		t.Fatal("idle timeout below one minute accepted")
	}
	cfg = Default()
	cfg.SessionTTL = 30 * time.Minute
	if err := cfg.Validate(); err == nil {
		t.Fatal("session TTL below one hour accepted")
	}
	cfg = Default()
	cfg.SetupTTL = 25 * time.Hour
	if err := cfg.Validate(); err == nil {
		t.Fatal("setup TTL above 24 hours accepted")
	}
}

func TestPerUserKeyConfigDefaultsAndValidation(t *testing.T) {
	t.Setenv("NIWARI_LLM_BASE_URL", "http://127.0.0.1:8000/api/v1")
	t.Setenv("NIWARI_LLM_MODEL", "deepseek-v4.1-flash")
	t.Setenv("NIWARI_LLM_MODELS", "deepseek-v4.1-flash")
	t.Setenv("NIWARI_OTARI_MASTER_KEY", "mk-test")
	cfg := Default()
	if cfg.LLMKeyMode != "per-user" {
		t.Fatalf("mode = %q, want per-user (auto with a master key)", cfg.LLMKeyMode)
	}
	if cfg.LLMUserBudgetUSD != 5 {
		t.Fatalf("budget = %v, want 5", cfg.LLMUserBudgetUSD)
	}
	if cfg.LLMUserBudgetReset != "calendar_month" {
		t.Fatalf("reset = %q", cfg.LLMUserBudgetReset)
	}
	cfg.LLMAPIKey = ""
	if err := cfg.Validate(); err != nil {
		t.Fatalf("per-user config without a shared key rejected: %v", err)
	}

	cfg.LLMUserBudgetReset = "weekly"
	if err := cfg.Validate(); err == nil {
		t.Fatal("invalid budget reset accepted")
	}
	cfg.LLMUserBudgetReset = "calendar_month"

	cfg.OtariTenant = "bad tenant"
	if err := cfg.Validate(); err == nil {
		t.Fatal("invalid tenant accepted")
	}
	cfg.OtariTenant = "niwari"

	cfg.OtariMasterKey = ""
	if err := cfg.Validate(); err == nil {
		t.Fatal("per-user mode without a master key accepted")
	}
}

func TestSharedKeyModeStillRequiresAKey(t *testing.T) {
	t.Setenv("NIWARI_LLM_BASE_URL", "http://127.0.0.1:8000/api/v1")
	t.Setenv("NIWARI_LLM_MODEL", "deepseek-v4.1-flash")
	t.Setenv("NIWARI_LLM_MODELS", "deepseek-v4.1-flash")
	t.Setenv("NIWARI_LLM_KEY_MODE", "shared")
	t.Setenv("NIWARI_LLM_API_KEY", "")
	cfg := Default()
	if cfg.LLMKeyMode != "shared" {
		t.Fatalf("mode = %q", cfg.LLMKeyMode)
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("shared mode without a key accepted")
	}
}
