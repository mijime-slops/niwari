package deployer

import (
	"crypto/subtle"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	toml "github.com/pelletier/go-toml/v2"
)

type CallerConfig struct {
	Name         string   `toml:"name"`
	TokenFile    string   `toml:"token_file"`
	Capabilities []string `toml:"capabilities"`
	token        string
}

type Config struct {
	Socket       string         `toml:"socket"`
	StateDir     string         `toml:"state_dir"`
	ServicesDir  string         `toml:"services_dir"`
	AuditFile    string         `toml:"audit_file"`
	SystemctlBin string         `toml:"systemctl_bin"`
	Callers      []CallerConfig `toml:"caller"`

	ConfigPath string `toml:"-"`
}

var (
	callerNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	knownCapabilities = map[string]bool{
		CapDeploy:       true,
		CapRollback:     true,
		CapJobsRead:     true,
		CapUnitControl:  true,
		CapSecretsAdmin: true,
		CapSecretsUse:   true,
		CapAuditRead:    true,
	}
)

func expandHome(path string) string {
	if path == "~" || strings.HasPrefix(path, "~/") {
		home, err := os.UserHomeDir()
		if err == nil {
			if path == "~" {
				return home
			}
			return filepath.Join(home, path[2:])
		}
	}
	return path
}

func defaultRuntimeDir() string {
	if v := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR")); v != "" {
		return v
	}
	return fmt.Sprintf("/run/user/%d", os.Getuid())
}

func defaultDataDir() string {
	if v := strings.TrimSpace(os.Getenv("XDG_DATA_HOME")); v != "" {
		return filepath.Join(v, "niwamon")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "share", "niwamon")
}

func defaultConfigDir() string {
	if v := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); v != "" {
		return filepath.Join(v, "niwamon")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "niwamon")
}

// DefaultConfig returns the built-in paths for the host user.
func DefaultConfig() Config {
	return Config{
		Socket:       filepath.Join(defaultRuntimeDir(), "niwamon", "niwamon.sock"),
		StateDir:     defaultDataDir(),
		ServicesDir:  filepath.Join(defaultConfigDir(), "services"),
		SystemctlBin: "systemctl",
	}
}

func defaultConfigPath() string {
	if v := strings.TrimSpace(os.Getenv("NIWAMON_CONFIG")); v != "" {
		return expandHome(v)
	}
	return filepath.Join(defaultConfigDir(), "niwamon.toml")
}

// ConfigPathOrDefault returns the config path a CLI invocation should use.
func ConfigPathOrDefault(path string) string {
	if strings.TrimSpace(path) != "" {
		return expandHome(path)
	}
	return defaultConfigPath()
}

// LoadConfig loads niwamon.toml, resolves defaults, validates callers and
// reads their token files (0600 or stricter). Token values are never logged.
func LoadConfig(path string) (Config, error) {
	cfg := DefaultConfig()
	path = expandHome(path)
	raw, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("read config %s: %w", path, err)
	}
	if err := toml.Unmarshal(raw, &cfg); err != nil {
		return cfg, fmt.Errorf("parse config %s: %w", path, err)
	}
	cfg.ConfigPath = path
	cfg.Socket = expandHome(cfg.Socket)
	cfg.StateDir = expandHome(cfg.StateDir)
	cfg.ServicesDir = expandHome(cfg.ServicesDir)
	if cfg.AuditFile != "" {
		cfg.AuditFile = expandHome(cfg.AuditFile)
	}
	if cfg.StateDir == "" {
		return cfg, fmt.Errorf("state_dir is empty")
	}
	if cfg.SystemctlBin == "" {
		cfg.SystemctlBin = "systemctl"
	}
	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func (c *Config) AuditPath() string {
	if c.AuditFile != "" {
		return c.AuditFile
	}
	return filepath.Join(c.StateDir, "audit.jsonl")
}

func validateConfigPath(name, path string, optional bool) error {
	if optional && path == "" {
		return nil
	}
	if path == "" || !filepath.IsAbs(path) {
		return fmt.Errorf("%s must be an absolute path", name)
	}
	return nil
}

func (c *Config) Validate() error {
	if err := validateConfigPath("socket", c.Socket, false); err != nil {
		return err
	}
	if err := validateConfigPath("state_dir", c.StateDir, false); err != nil {
		return err
	}
	if err := validateConfigPath("services_dir", c.ServicesDir, false); err != nil {
		return err
	}
	if err := validateConfigPath("audit_file", c.AuditFile, true); err != nil {
		return err
	}
	if len(c.Callers) == 0 {
		return fmt.Errorf("at least one [[caller]] is required")
	}
	seen := make(map[string]bool)
	seenTokens := make(map[string]string)
	for i := range c.Callers {
		if err := validateCaller(&c.Callers[i], seen, seenTokens); err != nil {
			return err
		}
	}
	return nil
}

func validateCaller(caller *CallerConfig, seen map[string]bool, seenTokens map[string]string) error {
	if !callerNamePattern.MatchString(caller.Name) {
		return fmt.Errorf("caller name %q is invalid", caller.Name)
	}
	if seen[caller.Name] {
		return fmt.Errorf("duplicate caller %q", caller.Name)
	}
	seen[caller.Name] = true
	if caller.TokenFile == "" {
		return fmt.Errorf("caller %s has no token_file", caller.Name)
	}
	tokenPath := expandHome(caller.TokenFile)
	info, err := os.Stat(tokenPath)
	if err != nil {
		return fmt.Errorf("caller %s token_file: %w", caller.Name, err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("caller %s token_file %s must be mode 0600 (got %04o)", caller.Name, tokenPath, info.Mode().Perm())
	}
	raw, err := os.ReadFile(tokenPath)
	if err != nil {
		return fmt.Errorf("caller %s token_file: %w", caller.Name, err)
	}
	token := strings.TrimSpace(string(raw))
	if len(token) < 16 {
		return fmt.Errorf("caller %s token must be at least 16 characters", caller.Name)
	}
	if prev, ok := seenTokens[token]; ok {
		return fmt.Errorf("callers %s and %s share a token", prev, caller.Name)
	}
	seenTokens[token] = caller.Name
	caller.token = token
	for _, cap := range caller.Capabilities {
		if !knownCapabilities[cap] {
			return fmt.Errorf("caller %s has unknown capability %q", caller.Name, cap)
		}
	}
	return nil
}

// FindCaller authenticates a caller name and token in constant time.
func (c Config) FindCaller(name, token string) (*CallerConfig, bool) {
	for i := range c.Callers {
		caller := &c.Callers[i]
		if caller.Name != name {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(caller.token), []byte(token)) == 1 {
			return caller, true
		}
		return nil, false
	}
	return nil, false
}

func (c CallerConfig) Has(capability string) bool {
	for _, cap := range c.Capabilities {
		if cap == capability {
			return true
		}
	}
	return false
}

// Token returns the caller token loaded from TokenFile.
func (c CallerConfig) Token() string { return c.token }

// ClientCaller returns the named caller's token for CLI use.
func (c Config) ClientCaller(name string) (CallerConfig, error) {
	for _, caller := range c.Callers {
		if caller.Name == name {
			return caller, nil
		}
	}
	return CallerConfig{}, fmt.Errorf("caller %q is not configured", name)
}

// SortedCapabilities is a helper for tests and docs.
func (c CallerConfig) SortedCapabilities() []string {
	out := append([]string(nil), c.Capabilities...)
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

// DefaultClientTimeout is the default client timeout used by the CLI.
const DefaultClientTimeout = 15 * time.Second
