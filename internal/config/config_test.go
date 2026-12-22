package config

import (
	"net/url"
	"strings"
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

func TestLLMNetworkConfig(t *testing.T) {
	t.Setenv("NIWARI_LLM_NETWORK", "niwari-llm")
	cfg := Default()
	if cfg.LLMNetwork != "niwari-llm" {
		t.Fatalf("LLM network = %q, want niwari-llm", cfg.LLMNetwork)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid LLM network rejected: %v", err)
	}

	for _, invalid := range []string{"-bad", "has space", "net/../../x"} {
		cfg.LLMNetwork = invalid
		if err := cfg.Validate(); err == nil {
			t.Fatalf("invalid LLM network %q accepted", invalid)
		}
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
	cfg = Default()
	if cfg.ShellTimeout != 60*time.Second {
		t.Fatalf("shell timeout default = %v, want 60s", cfg.ShellTimeout)
	}
	cfg.ShellTimeout = 0
	if err := cfg.Validate(); err == nil {
		t.Fatal("non-positive shell timeout accepted")
	}
}

func TestStoppedRetentionDefaultsAndValidation(t *testing.T) {
	t.Setenv("NIWARI_STOPPED_RETENTION", "")
	cfg := Default()
	if cfg.StoppedRetention != 7*24*time.Hour {
		t.Fatalf("stopped retention default = %v, want 168h", cfg.StoppedRetention)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default stopped retention rejected: %v", err)
	}

	t.Setenv("NIWARI_STOPPED_RETENTION", "48h")
	cfg = Default()
	if cfg.StoppedRetention != 48*time.Hour {
		t.Fatalf("stopped retention env = %v, want 48h", cfg.StoppedRetention)
	}

	t.Setenv("NIWARI_STOPPED_RETENTION", "0")
	cfg = Default()
	if cfg.StoppedRetention != 0 {
		t.Fatalf("disabled stopped retention = %v, want 0", cfg.StoppedRetention)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("disabled stopped retention rejected: %v", err)
	}

	cfg.StoppedRetention = -time.Second
	if err := cfg.Validate(); err == nil {
		t.Fatal("negative stopped retention accepted")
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

func TestOtariOriginDerivation(t *testing.T) {
	cfg := Default()
	cfg.LLMBaseURL = "http://203.0.113.10:8000/api/v1"
	if got := cfg.EffectiveOtariAdminURL(); got != "http://203.0.113.10:8000/api/v1" {
		t.Fatalf("admin URL = %q", got)
	}
	origin, err := cfg.EffectiveOtariOriginURL()
	if err != nil {
		t.Fatalf("origin derivation failed: %v", err)
	}
	if origin != "http://203.0.113.10:8000" {
		t.Fatalf("origin = %q, want the management base without its path", origin)
	}
	cfg.OtariAdminURL = "https://otari.example.com/api"
	origin, err = cfg.EffectiveOtariOriginURL()
	if err != nil {
		t.Fatalf("origin derivation failed: %v", err)
	}
	if origin != "https://otari.example.com" {
		t.Fatalf("origin = %q, want an explicit admin URL to win over the LLM base", origin)
	}
	cfg.OtariAdminURL = ""
	cfg.LLMBaseURL = ""
	if _, err := cfg.EffectiveOtariOriginURL(); err == nil {
		t.Fatal("missing LLM gateway URL accepted")
	}
}

func TestOtariSigninValidation(t *testing.T) {
	cfg := Default()
	cfg.LLMBackend = "otari"
	cfg.LLMKeyMode = "per-user"
	cfg.OtariMasterKey = "mk-test"
	cfg.LLMAPIKey = "tk-test"
	cfg.LLMBaseURL = "http://127.0.0.1:8000/api/v1"

	cfg.OtariSigninEmail = "operator@example.com"
	if err := cfg.Validate(); err == nil {
		t.Fatal("sign-in email without a password accepted")
	}
	cfg.OtariSigninEmail = ""
	cfg.OtariSigninPass = "secret"
	if err := cfg.Validate(); err == nil {
		t.Fatal("sign-in password without an email accepted")
	}
	cfg.OtariSigninEmail = "operator@example.com"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("sign-in pair rejected: %v", err)
	}
}

func TestLLMBackendDefaults(t *testing.T) {
	t.Setenv("NIWARI_LLM_BACKEND", "")
	t.Setenv("NIWARI_LLM_KEY_MODE", "shared")
	cfg := Default()
	if cfg.LLMBackend != "shared" || cfg.LLMProviderName() != "LLM" {
		t.Fatalf("backend = %q provider = %q", cfg.LLMBackend, cfg.LLMProviderName())
	}

	t.Setenv("NIWARI_LLM_KEY_MODE", "per-user")
	t.Setenv("NIWARI_LLM_BASE_URL", "http://127.0.0.1:8000/api/v1")
	t.Setenv("NIWARI_LLM_MODEL", "deepseek-v4.1-flash")
	t.Setenv("NIWARI_LLM_MODELS", "deepseek-v4.1-flash")
	t.Setenv("NIWARI_OTARI_MASTER_KEY", "mk-test")
	cfg = Default()
	if cfg.LLMBackend != "otari" || cfg.LLMProviderName() != "Otari" {
		t.Fatalf("backend = %q provider = %q", cfg.LLMBackend, cfg.LLMProviderName())
	}
}

func TestOpenCodeGoDefaultsAndValidation(t *testing.T) {
	t.Setenv("NIWARI_LLM_BACKEND", "opencode-go")
	t.Setenv("NIWARI_LLM_KEY_MODE", "shared")
	t.Setenv("NIWARI_LLM_BASE_URL", "")
	t.Setenv("NIWARI_LLM_MODEL", "")
	t.Setenv("NIWARI_LLM_MODELS", "")
	t.Setenv("NIWARI_LLM_API_KEY", "tk-test")
	cfg := Default()
	if cfg.LLMBaseURL != "https://opencode.ai/zen/go/v1" {
		t.Fatalf("base URL = %q", cfg.LLMBaseURL)
	}
	if cfg.LLMModel != "" || len(cfg.LLMModels) != 0 {
		t.Fatalf("models = %q %v", cfg.LLMModel, cfg.LLMModels)
	}
	if cfg.LLMProviderName() != "OpenCode Go" {
		t.Fatalf("provider = %q", cfg.LLMProviderName())
	}
	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "NIWARI_LLM_MODEL") {
		t.Fatalf("missing models error = %v", err)
	}

	t.Setenv("NIWARI_LLM_MODEL", "deepseek-v4.1-flash")
	t.Setenv("NIWARI_LLM_MODELS", "deepseek-v4.1-flash,glm-5.3")
	cfg = Default()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid opencode-go config rejected: %v", err)
	}
}

func TestOpenCodeGoEnablesDefaultDSHService(t *testing.T) {
	t.Setenv("NIWARI_LLM_BACKEND", "opencode-go")
	t.Setenv("NIWARI_LLM_KEY_MODE", "shared")
	t.Setenv("NIWARI_LLM_BASE_URL", "")
	t.Setenv("NIWARI_DSH_IMAGE", "localhost/dsh-web:local")
	cfg := Default()
	if cfg.LLMBaseURL != "https://opencode.ai/zen/go/v1" {
		t.Fatalf("base URL = %q", cfg.LLMBaseURL)
	}
	dsh, ok := cfg.ServiceByName("dsh")
	if !ok || !dsh.Enabled {
		t.Fatalf("dsh = %+v ok=%v, want enabled with the default OpenCode Go URL", dsh, ok)
	}
}

func TestLLMBackendValidation(t *testing.T) {
	t.Setenv("NIWARI_LLM_BACKEND", "")
	t.Setenv("NIWARI_LLM_KEY_MODE", "shared")
	cfg := Default()
	cfg.LLMBackend = "bogus"
	if err := cfg.Validate(); err == nil {
		t.Fatal("unknown LLM backend accepted")
	}

	cfg = Default()
	cfg.LLMBackend = "otari"
	cfg.LLMKeyMode = "shared"
	if err := cfg.Validate(); err == nil {
		t.Fatal("otari backend with shared keys accepted")
	}
}

func TestWebAuthnDisabledWithoutRPID(t *testing.T) {
	t.Setenv("NIWARI_WEBAUTHN_RPID", "")
	t.Setenv("NIWARI_WEBAUTHN_ORIGINS", "")
	cfg := Default()
	if cfg.WebAuthnEnabled() {
		t.Fatal("WebAuthn enabled without NIWARI_WEBAUTHN_RPID")
	}
	if len(cfg.WebAuthnOrigins) != 0 {
		t.Fatalf("origins = %v, want none", cfg.WebAuthnOrigins)
	}
	if err := validateWebAuthn(cfg); err != nil {
		t.Fatalf("disabled WebAuthn rejected: %v", err)
	}
}

func TestOpenCodeDisableTerminalConfig(t *testing.T) {
	t.Setenv("NIWARI_OPENCODE_DISABLE_TERMINAL", "")
	if cfg := Default(); cfg.OpenCodeDisableTerminal {
		t.Fatal("terminal disable enabled by default")
	}
	for _, value := range []string{"1", "true", "yes", "on"} {
		t.Setenv("NIWARI_OPENCODE_DISABLE_TERMINAL", value)
		if cfg := Default(); !cfg.OpenCodeDisableTerminal {
			t.Fatalf("value %q did not enable terminal disable", value)
		}
	}
	for _, value := range []string{"0", "false", "no", "off"} {
		t.Setenv("NIWARI_OPENCODE_DISABLE_TERMINAL", value)
		if cfg := Default(); cfg.OpenCodeDisableTerminal {
			t.Fatalf("value %q did not disable terminal disable", value)
		}
	}
}

func TestWebAuthnOriginDefaultsToHTTPS(t *testing.T) {
	t.Setenv("NIWARI_WEBAUTHN_RPID", "niwari.example.ts.net")
	t.Setenv("NIWARI_WEBAUTHN_ORIGINS", "")
	cfg := Default()
	if !cfg.WebAuthnEnabled() {
		t.Fatal("WebAuthn not enabled with RP ID set")
	}
	if len(cfg.WebAuthnOrigins) != 1 || cfg.WebAuthnOrigins[0] != "https://niwari.example.ts.net" {
		t.Fatalf("origins = %v", cfg.WebAuthnOrigins)
	}
	if err := validateWebAuthn(cfg); err != nil {
		t.Fatalf("valid WebAuthn config rejected: %v", err)
	}
}

func TestWebAuthnExplicitOriginsAndValidation(t *testing.T) {
	t.Setenv("NIWARI_WEBAUTHN_RPID", "niwari.example.ts.net")
	t.Setenv("NIWARI_WEBAUTHN_ORIGINS", " https://niwari.example.ts.net:8443 , https://app.niwari.example.ts.net ")
	cfg := Default()
	if len(cfg.WebAuthnOrigins) != 2 {
		t.Fatalf("origins = %v", cfg.WebAuthnOrigins)
	}
	if err := validateWebAuthn(cfg); err != nil {
		t.Fatalf("valid origins rejected: %v", err)
	}

	cfg.WebAuthnOrigins = []string{"https://niwari.example.ts.net/path"}
	if err := validateWebAuthn(cfg); err == nil {
		t.Fatal("origin with a path accepted")
	}
	cfg.WebAuthnOrigins = []string{"https://elsewhere.example"}
	if err := validateWebAuthn(cfg); err == nil {
		t.Fatal("origin outside the RP ID accepted")
	}
	cfg.WebAuthnOrigins = []string{"https://niwari.example.ts.net"}
	cfg.WebAuthnRPID = "https://niwari.example.ts.net"
	if err := validateWebAuthn(cfg); err == nil {
		t.Fatal("RP ID with a scheme accepted")
	}
}

func TestAuditAccessRetentionDefaultsAndValidation(t *testing.T) {
	t.Setenv("NIWARI_AUDIT_RETENTION", "")
	t.Setenv("NIWARI_ACCESS_RETENTION", "")
	cfg := Default()
	if cfg.AuditRetention != 180*24*time.Hour {
		t.Fatalf("audit retention default = %v, want 4320h", cfg.AuditRetention)
	}
	if cfg.AccessRetention != 72*time.Hour {
		t.Fatalf("access retention default = %v, want 72h", cfg.AccessRetention)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default log retention rejected: %v", err)
	}

	// Audit retention may be extended or disabled, but never shortened below
	// the historical 180-day audit window.
	t.Setenv("NIWARI_AUDIT_RETENTION", "4320h")
	if cfg := Default(); cfg.AuditRetention != 180*24*time.Hour {
		t.Fatalf("audit retention env = %v, want 4320h", cfg.AuditRetention)
	}
	t.Setenv("NIWARI_AUDIT_RETENTION", "2160h")
	cfg = Default()
	if cfg.AuditRetention != 90*24*time.Hour {
		t.Fatalf("audit retention env = %v, want 2160h", cfg.AuditRetention)
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("audit retention shorter than 180 days accepted")
	}
	t.Setenv("NIWARI_AUDIT_RETENTION", "-1h")
	cfg = Default()
	if cfg.AuditRetention != -time.Hour {
		t.Fatalf("negative audit retention parsed as %v", cfg.AuditRetention)
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("negative audit retention accepted")
	}
	t.Setenv("NIWARI_AUDIT_RETENTION", "0")
	cfg = Default()
	if cfg.AuditRetention != 0 {
		t.Fatalf("disabled audit retention = %v, want 0", cfg.AuditRetention)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("disabled audit retention rejected: %v", err)
	}

	// Access retention must stay positive and is configurable independently.
	t.Setenv("NIWARI_AUDIT_RETENTION", "")
	t.Setenv("NIWARI_ACCESS_RETENTION", "168h")
	cfg = Default()
	if cfg.AccessRetention != 7*24*time.Hour {
		t.Fatalf("access retention env = %v, want 168h", cfg.AccessRetention)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("configured access retention rejected: %v", err)
	}
	for _, value := range []string{"0", "-1h"} {
		t.Setenv("NIWARI_ACCESS_RETENTION", value)
		cfg = Default()
		if err := cfg.Validate(); err == nil {
			t.Fatalf("access retention %q accepted", value)
		}
	}
}
