package config

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Config struct {
	ListenAddr    string
	DBPath        string
	MasterKeyPath string
	PodmanBin     string
	BaseURL       string
	OpenCodeImage string
	LLMBaseURL    string
	LLMAPIKey     string
	LLMModel      string
	IdleTimeout   time.Duration
	SessionTTL    time.Duration
	SetupTTL      time.Duration
	CookieSecure  bool
	Memory        string
	CPUs          string
	PIDs          int
}

func Default() Config {
	dataDir := DataDir()
	return Config{
		ListenAddr:    env("NIWARI_LISTEN_ADDR", "127.0.0.1:8080"),
		DBPath:        env("NIWARI_DB", filepath.Join(dataDir, "gateway.db")),
		MasterKeyPath: env("NIWARI_MASTER_KEY", filepath.Join(dataDir, "master.key")),
		PodmanBin:     env("NIWARI_PODMAN", "podman"),
		BaseURL:       env("NIWARI_BASE_URL", "http://127.0.0.1:8080"),
		OpenCodeImage: env("NIWARI_OPENCODE_IMAGE", "ghcr.io/anomalyco/opencode:2.4.2"),
		LLMBaseURL:    env("NIWARI_LLM_BASE_URL", ""),
		LLMAPIKey:     env("NIWARI_LLM_API_KEY", ""),
		LLMModel:      env("NIWARI_LLM_MODEL", "longcat-2.5"),
		IdleTimeout:   durationEnv("NIWARI_IDLE_TIMEOUT", 30*time.Minute),
		SessionTTL:    durationEnv("NIWARI_SESSION_TTL", 7*24*time.Hour),
		SetupTTL:      durationEnv("NIWARI_SETUP_TTL", 15*time.Minute),
		CookieSecure:  boolEnv("NIWARI_COOKIE_SECURE", true),
		Memory:        env("NIWARI_MEMORY", "4g"),
		CPUs:          env("NIWARI_CPUS", "2"),
		PIDs:          intEnv("NIWARI_PIDS", 512),
	}
}

func DataDir() string {
	if v := strings.TrimSpace(os.Getenv("XDG_DATA_HOME")); v != "" {
		return filepath.Join(v, "niwari")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "share", "niwari")
}

func (c Config) Validate() error {
	if c.ListenAddr == "" {
		return fmt.Errorf("listen address is empty")
	}
	if c.DBPath == "" || c.MasterKeyPath == "" {
		return fmt.Errorf("database and master key paths are required")
	}
	if c.BaseURL == "" {
		return fmt.Errorf("base URL is required")
	}
	parsed, err := url.Parse(c.BaseURL)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return fmt.Errorf("base URL must be an absolute http or https URL")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return fmt.Errorf("base URL must not contain a query or fragment")
	}
	if c.LLMBaseURL != "" {
		llmURL, err := url.Parse(c.LLMBaseURL)
		if err != nil || llmURL.Host == "" || (llmURL.Scheme != "http" && llmURL.Scheme != "https") {
			return fmt.Errorf("LLM base URL must be an absolute http or https URL")
		}
		if llmURL.RawQuery != "" || llmURL.Fragment != "" {
			return fmt.Errorf("LLM base URL must not contain a query or fragment")
		}
		if strings.TrimSpace(c.LLMAPIKey) == "" || strings.ContainsAny(c.LLMAPIKey, "\r\n") {
			return fmt.Errorf("LLM API key is required when LLM base URL is set")
		}
		if strings.TrimSpace(c.LLMModel) == "" || strings.ContainsAny(c.LLMModel, "\r\n") {
			return fmt.Errorf("LLM model is required when LLM base URL is set")
		}
	}
	if c.IdleTimeout < time.Minute {
		return fmt.Errorf("idle timeout must be at least one minute")
	}
	if c.SessionTTL < time.Hour {
		return fmt.Errorf("session TTL must be at least one hour")
	}
	if c.SetupTTL < time.Minute || c.SetupTTL > 24*time.Hour {
		return fmt.Errorf("setup TTL must be between one minute and 24 hours")
	}
	if c.PIDs < 32 {
		return fmt.Errorf("PID limit must be at least 32")
	}
	if strings.TrimSpace(c.Memory) == "" || strings.TrimSpace(c.CPUs) == "" {
		return fmt.Errorf("memory and CPU limits are required")
	}
	return nil
}

func env(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func durationEnv(key string, fallback time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return fallback
	}
	return d
}

func boolEnv(key string, fallback bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	switch strings.ToLower(v) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return fallback
	}
}

func intEnv(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	var n int
	if _, err := fmt.Sscan(v, &n); err != nil {
		return fallback
	}
	return n
}
