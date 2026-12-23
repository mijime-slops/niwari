package config

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var (
	tenantPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	networkNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
)

type Config struct {
	ListenAddr    string
	DBPath        string
	MasterKeyPath string
	PodmanBin     string
	BaseURL       string
	OpenCodeImage string
	DSHImage      string
	SharedDir     string
	LLMBaseURL    string
	LLMAPIKey     string
	LLMModel      string
	LLMModels     []string
	// LLMNetwork is an optional existing Podman network attached to every
	// service container (alongside its per-instance network), letting the
	// container reach the LLM gateway by container DNS name.
	LLMNetwork string
	// LLMBackend selects the LLM gateway integration: "otari" (per-user
	// provisioning and budget), "shared" (one configured key) or
	// "opencode-go" (OpenAI-compatible endpoint with the shared key).
	LLMBackend string

	// Per-user Otari credentials. LLMKeyMode is "shared" (one key from
	// LLMAPIKey for every container), "per-user" (one key per Niwari user,
	// minted through the Otari management API) or "auto" (per-user when
	// OtariMasterKey is set, shared otherwise).
	LLMKeyMode              string
	LLMKeyFallback          string   // "fail" (default) or "shared"
	LLMUserBudgetUSD        float64  // spend ceiling per user, 0 disables the cap
	LLMUserBudgetReset      string   // calendar_day, calendar_week or calendar_month
	OtariAdminURL           string   // management API base; defaults to LLMBaseURL
	OtariMasterKey          string   // Otari master key; never handed to containers
	OtariTenant             string   // prefixes remote user/budget ids
	OtariSigninEmail        string   // operator account for the dashboard proxy's auto sign-in
	OtariSigninPass         string   // operator password for the dashboard proxy's auto sign-in
	OtariAllowedModels      []string // optional per-key model allow-list pushed to Otari verbatim
	OpenCodeWorktreeDir     string   // worktree.directory injected into the OpenCode config
	OpenCodeDisableTerminal bool     // deny the agent shell tool; HTTP shell/PTY routes stay reachable

	IdleTimeout time.Duration
	// StoppedRetention is how long a stopped container and its resources are
	// kept before deletion. Zero disables automatic deletion.
	StoppedRetention time.Duration
	ShellTimeout     time.Duration // per-command limit for the shell API
	SessionTTL       time.Duration
	SetupTTL         time.Duration
	// AuditRetention keeps state-change audit rows for at least 180 days
	// unless set to 0 (retain indefinitely). It can never be shorter than
	// the historical 180-day window.
	AuditRetention time.Duration
	// AccessRetention bounds high-volume access rows. It must be positive
	// so automatic deletion always exists; 72h keeps about three days at
	// one proxied request per second under the 500-row listing limit.
	AccessRetention time.Duration
	CookieSecure    bool
	ControlPanel    bool // inject a Niwari panel into proxied HTML pages

	// TrustedProxies lists CIDRs (or bare IPs) whose X-Forwarded-For
	// headers the server may trust when resolving the client address.
	// Empty means loopback only: the local TLS terminator.
	TrustedProxies []string
	Memory         string
	CPUs           string
	PIDs           int

	// WebAuthnRPID enables passkey authentication when non-empty. It is the
	// relying party ID (an effective domain without a scheme or port).
	// WebAuthnOrigins lists the origins a ceremony may come from; it defaults
	// to "https://" + WebAuthnRPID when unset.
	WebAuthnRPID    string
	WebAuthnOrigins []string

	ServicesFile string
	Services     []ServiceDef

	// niwac secret proxy. ConfigPath is the TOML route definition (contains no
	// secret values), StateDir holds the generated CA (0600 key), ListenAddr
	// is the host loopback listener, AdvertiseHost is the host name containers
	// use to reach it (Podman maps host.containers.internal to the host), and
	// Bin is the optional host path of the niwac CLI mounted read-only into
	// containers at /usr/local/bin/niwac.
	NiwacConfigPath    string
	NiwacStateDir      string
	NiwacListenAddr    string
	NiwacAdvertiseHost string
	NiwacBin           string

	// Deploy agent integration. Empty DeploySocket keeps the feature
	// completely disabled so existing deployments need no change.
	DeploySocket    string
	DeployTokenFile string
	DeployCaller    string
	DeployTimeout   time.Duration
}

func Default() Config {
	dataDir := DataDir()
	cfg := Config{
		ListenAddr:              env("NIWARI_LISTEN_ADDR", "127.0.0.1:8080"),
		DBPath:                  env("NIWARI_DB", filepath.Join(dataDir, "gateway.db")),
		MasterKeyPath:           env("NIWARI_MASTER_KEY", filepath.Join(dataDir, "master.key")),
		PodmanBin:               env("NIWARI_PODMAN", "podman"),
		BaseURL:                 env("NIWARI_BASE_URL", "http://127.0.0.1:8080"),
		OpenCodeImage:           env("NIWARI_OPENCODE_IMAGE", "ghcr.io/anomalyco/opencode:2.4.2"),
		DSHImage:                env("NIWARI_DSH_IMAGE", "localhost/dsh-web:local"),
		SharedDir:               env("NIWARI_SHARED_DIR", ""),
		LLMBaseURL:              env("NIWARI_LLM_BASE_URL", ""),
		LLMAPIKey:               env("NIWARI_LLM_API_KEY", ""),
		LLMModel:                env("NIWARI_LLM_MODEL", "deepseek-v4.1-flash"),
		LLMModels:               splitEnv("NIWARI_LLM_MODELS", "deepseek-v4.1-flash,glm-5.3-flash,glm-5.3"),
		LLMNetwork:              env("NIWARI_LLM_NETWORK", ""),
		LLMBackend:              env("NIWARI_LLM_BACKEND", ""),
		LLMKeyMode:              env("NIWARI_LLM_KEY_MODE", "auto"),
		LLMKeyFallback:          env("NIWARI_LLM_KEY_FALLBACK", "fail"),
		LLMUserBudgetUSD:        floatEnv("NIWARI_LLM_USER_BUDGET_USD", 5),
		LLMUserBudgetReset:      env("NIWARI_LLM_USER_BUDGET_RESET", "calendar_month"),
		OtariAdminURL:           env("NIWARI_OTARI_ADMIN_URL", ""),
		OtariMasterKey:          env("NIWARI_OTARI_MASTER_KEY", ""),
		OtariTenant:             env("NIWARI_OTARI_TENANT", "niwari"),
		OtariSigninEmail:        env("NIWARI_OTARI_SIGNIN_EMAIL", ""),
		OtariSigninPass:         env("NIWARI_OTARI_SIGNIN_PASSWORD", ""),
		OtariAllowedModels:      splitEnv("NIWARI_OTARI_ALLOWED_MODELS", ""),
		OpenCodeWorktreeDir:     env("NIWARI_OPENCODE_WORKTREE_DIR", ""),
		OpenCodeDisableTerminal: boolEnv("NIWARI_OPENCODE_DISABLE_TERMINAL", false),
		IdleTimeout:             durationEnv("NIWARI_IDLE_TIMEOUT", 2*time.Hour),
		StoppedRetention:        durationEnv("NIWARI_STOPPED_RETENTION", 7*24*time.Hour),
		ShellTimeout:            durationEnv("NIWARI_SHELL_TIMEOUT", 60*time.Second),
		SessionTTL:              durationEnv("NIWARI_SESSION_TTL", 7*24*time.Hour),
		SetupTTL:                durationEnv("NIWARI_SETUP_TTL", 15*time.Minute),
		AuditRetention:          durationEnv("NIWARI_AUDIT_RETENTION", 180*24*time.Hour),
		AccessRetention:         durationEnv("NIWARI_ACCESS_RETENTION", 72*time.Hour),
		CookieSecure:            boolEnv("NIWARI_COOKIE_SECURE", true),
		ControlPanel:            boolEnv("NIWARI_CONTROL_PANEL", true),
		TrustedProxies:          splitEnv("NIWARI_TRUSTED_PROXIES", ""),
		Memory:                  env("NIWARI_MEMORY", "4g"),
		CPUs:                    env("NIWARI_CPUS", "2"),
		PIDs:                    intEnv("NIWARI_PIDS", 512),
		DeploySocket:            env("NIWARI_DEPLOY_SOCKET", ""),
		DeployTokenFile:         env("NIWARI_DEPLOY_TOKEN_FILE", ""),
		DeployCaller:            env("NIWARI_DEPLOY_CALLER", "niwari"),
		DeployTimeout:           durationEnv("NIWARI_DEPLOY_TIMEOUT", 15*time.Second),
	}
	cfg.WebAuthnRPID = env("NIWARI_WEBAUTHN_RPID", "")
	cfg.WebAuthnOrigins = splitEnv("NIWARI_WEBAUTHN_ORIGINS", "")
	if cfg.WebAuthnRPID != "" && len(cfg.WebAuthnOrigins) == 0 {
		cfg.WebAuthnOrigins = []string{"https://" + cfg.WebAuthnRPID}
	}
	cfg.LLMKeyMode = NormalizeKeyMode(cfg.LLMKeyMode, cfg.OtariMasterKey)
	cfg.LLMBackend = NormalizeBackend(cfg.LLMBackend, cfg.LLMKeyMode)
	if cfg.LLMBackend == "opencode-go" {
		if strings.TrimSpace(cfg.LLMBaseURL) == "" {
			cfg.LLMBaseURL = "https://opencode.ai/zen/go/v1"
		}
		// OpenCode Go has no built-in model catalog defaults here: require
		// the operator to name the models explicitly.
		if strings.TrimSpace(os.Getenv("NIWARI_LLM_MODEL")) == "" {
			cfg.LLMModel = ""
		}
		if strings.TrimSpace(os.Getenv("NIWARI_LLM_MODELS")) == "" {
			cfg.LLMModels = nil
		}
	}
	// Default services depend on the resolved backend defaults (dsh is
	// enabled only when an LLM base URL is configured), so build them last.
	cfg.ServicesFile = env("NIWARI_SERVICES_FILE", filepath.Join(ConfigDir(), "services.toml"))
	cfg.Services = DefaultServices(cfg)
	cfg.NiwacConfigPath = env("NIWARI_NIWAC_CONFIG", filepath.Join(ConfigDir(), "niwac.toml"))
	cfg.NiwacStateDir = env("NIWARI_NIWAC_STATE_DIR", filepath.Join(dataDir, "niwac"))
	cfg.NiwacListenAddr = env("NIWARI_NIWAC_LISTEN", "0.0.0.0:38127")
	cfg.NiwacAdvertiseHost = env("NIWARI_NIWAC_ADVERTISE_HOST", "host.containers.internal")
	cfg.NiwacBin = env("NIWARI_NIWAC_BIN", "")
	return cfg
}

// NormalizeBackend resolves an unset backend from the key mode: per-user keys
// imply Otari, everything else uses the shared gateway. An unknown value is
// returned unchanged so Validate can reject it.
func NormalizeBackend(backend, keyMode string) string {
	backend = strings.ToLower(strings.TrimSpace(backend))
	if backend != "" {
		return backend
	}
	if keyMode == "per-user" {
		return "otari"
	}
	return "shared"
}

// LLMProviderName is the human-readable backend name injected into generated
// service configuration.
func (c Config) LLMProviderName() string {
	switch c.LLMBackend {
	case "otari":
		return "Otari"
	case "opencode-go":
		return "OpenCode Go"
	default:
		return "LLM"
	}
}

// NormalizeKeyMode resolves "auto" into a concrete mode and lowercases the
// value. An unknown value is returned unchanged so Validate can reject it.
func NormalizeKeyMode(mode, masterKey string) string {
	mode = strings.ToLower(strings.TrimSpace(mode))
	switch mode {
	case "auto":
		if strings.TrimSpace(masterKey) != "" {
			return "per-user"
		}
		return "shared"
	default:
		return mode
	}
}

// EffectiveOtariAdminURL is the management API base the per-user
// provisioner talks to. Otari serves inference and management under the same
// /api/v1 base, so LLMBaseURL is the natural default.
func (c Config) EffectiveOtariAdminURL() string {
	if strings.TrimSpace(c.OtariAdminURL) != "" {
		return strings.TrimRight(strings.TrimSpace(c.OtariAdminURL), "/")
	}
	return strings.TrimRight(strings.TrimSpace(c.LLMBaseURL), "/")
}

// EffectiveOtariOriginURL is where the Otari dashboard itself is served: the
// scheme and host of the management URL with no path. The dashboard is a SPA
// that fetches /assets and /api/v1 as same-origin absolute paths, so it can
// only ever be proxied at the root of its own origin, never under a sub-path.
func (c Config) EffectiveOtariOriginURL() (string, error) {
	raw := c.EffectiveOtariAdminURL()
	if raw == "" {
		return "", fmt.Errorf("Otari admin URL is not configured")
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return "", fmt.Errorf("Otari admin URL must be an absolute http or https URL")
	}
	return parsed.Scheme + "://" + parsed.Host, nil
}

// WebAuthnEnabled reports whether passkey support is configured. Passkeys
// stay completely off until NIWARI_WEBAUTHN_RPID is set.
func (c Config) WebAuthnEnabled() bool {
	return strings.TrimSpace(c.WebAuthnRPID) != ""
}

func DataDir() string {
	if v := strings.TrimSpace(os.Getenv("XDG_DATA_HOME")); v != "" {
		return filepath.Join(v, "niwari")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "share", "niwari")
}

func (c Config) Validate() error {
	if err := validateCorePaths(c); err != nil {
		return err
	}
	if err := validateLLM(c); err != nil {
		return err
	}
	if err := validateOtari(c); err != nil {
		return err
	}
	if err := validateRuntimeLimits(c); err != nil {
		return err
	}
	if err := validateDeploy(c); err != nil {
		return err
	}
	if err := validateWebAuthn(c); err != nil {
		return err
	}
	return validateServices(c.Services)
}

func validateCorePaths(c Config) error {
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
	if c.SharedDir != "" {
		if !filepath.IsAbs(c.SharedDir) || strings.ContainsAny(c.SharedDir, "\r\n") {
			return fmt.Errorf("shared directory must be an absolute path without line breaks")
		}
	}
	return nil
}

func validateLLM(c Config) error {
	if err := validateLLMInputs(c); err != nil {
		return err
	}
	if err := validateLLMKeySettings(c); err != nil {
		return err
	}
	return validateLLMBudget(c)
}

func validateLLMInputs(c Config) error {
	if c.LLMBackend == "opencode-go" && (strings.TrimSpace(c.LLMModel) == "" || len(c.LLMModels) == 0) {
		return fmt.Errorf("LLM backend \"opencode-go\" requires explicit models; set NIWARI_LLM_MODEL and NIWARI_LLM_MODELS")
	}
	if c.LLMNetwork != "" && !networkNamePattern.MatchString(c.LLMNetwork) {
		return fmt.Errorf("LLM network name must match %s", networkNamePattern.String())
	}
	if c.LLMBaseURL != "" {
		if err := validateLLMBaseURL(c); err != nil {
			return err
		}
	}
	return nil
}

func validateLLMKeySettings(c Config) error {
	switch c.LLMKeyMode {
	case "shared", "per-user":
	default:
		return fmt.Errorf("LLM key mode must be \"shared\" or \"per-user\"")
	}
	switch c.LLMBackend {
	case "otari":
		if c.LLMKeyMode != "per-user" {
			return fmt.Errorf("LLM backend \"otari\" requires LLM key mode \"per-user\"")
		}
	case "shared", "opencode-go":
		if c.LLMKeyMode != "shared" {
			return fmt.Errorf("LLM backend %q requires LLM key mode \"shared\"", c.LLMBackend)
		}
	default:
		return fmt.Errorf("LLM backend must be \"otari\", \"shared\" or \"opencode-go\"")
	}
	return nil
}

func validateLLMBudget(c Config) error {
	switch c.LLMKeyFallback {
	case "fail", "shared":
	default:
		return fmt.Errorf("LLM key fallback must be \"fail\" or \"shared\"")
	}
	if c.LLMUserBudgetUSD < 0 {
		return fmt.Errorf("LLM user budget must not be negative")
	}
	switch c.LLMUserBudgetReset {
	case "calendar_day", "calendar_week", "calendar_month":
	default:
		return fmt.Errorf("LLM user budget reset must be calendar_day, calendar_week or calendar_month")
	}
	return nil
}

func validateLLMBaseURL(c Config) error {
	llmURL, err := url.Parse(c.LLMBaseURL)
	if err != nil || llmURL.Host == "" || (llmURL.Scheme != "http" && llmURL.Scheme != "https") {
		return fmt.Errorf("LLM base URL must be an absolute http or https URL")
	}
	if llmURL.RawQuery != "" || llmURL.Fragment != "" {
		return fmt.Errorf("LLM base URL must not contain a query or fragment")
	}
	if err := validateLLMKeyAndModel(c); err != nil {
		return err
	}
	return validateLLMModelList(c)
}

func validateLLMKeyAndModel(c Config) error {
	if c.LLMKeyMode == "shared" && strings.TrimSpace(c.LLMAPIKey) == "" {
		return fmt.Errorf("LLM API key is required when LLM base URL is set in shared mode")
	}
	if strings.ContainsAny(c.LLMAPIKey, "\r\n") {
		return fmt.Errorf("LLM API key must not contain line breaks")
	}
	if strings.TrimSpace(c.LLMModel) == "" || strings.ContainsAny(c.LLMModel, "\r\n") {
		return fmt.Errorf("LLM model is required when LLM base URL is set")
	}
	if len(c.LLMModels) == 0 {
		return fmt.Errorf("at least one LLM model is required when LLM base URL is set")
	}
	return nil
}

func validateLLMModelList(c Config) error {
	defaultIncluded := false
	for _, model := range c.LLMModels {
		if strings.TrimSpace(model) == "" || strings.ContainsAny(model, "\r\n") {
			return fmt.Errorf("LLM model list contains an invalid model")
		}
		if model == c.LLMModel {
			defaultIncluded = true
		}
	}
	if !defaultIncluded {
		return fmt.Errorf("default LLM model must be included in LLM model list")
	}
	return nil
}

func validateOtari(c Config) error {
	if c.LLMBackend != "otari" {
		return nil
	}
	if !tenantPattern.MatchString(c.OtariTenant) {
		return fmt.Errorf("Otari tenant must match %s", tenantPattern.String())
	}
	if c.LLMKeyMode == "per-user" {
		if err := validateOtariPerUser(c); err != nil {
			return err
		}
	}
	if err := validateOtariSignin(c); err != nil {
		return err
	}
	return validateOtariAllowedModels(c.OtariAllowedModels)
}

func validateOtariPerUser(c Config) error {
	if c.LLMBaseURL == "" {
		return fmt.Errorf("LLM base URL is required for per-user keys")
	}
	if strings.TrimSpace(c.OtariMasterKey) == "" || strings.ContainsAny(c.OtariMasterKey, "\r\n") {
		return fmt.Errorf("Otari master key is required for per-user keys")
	}
	adminURL, err := url.Parse(c.EffectiveOtariAdminURL())
	if err != nil || adminURL.Host == "" || (adminURL.Scheme != "http" && adminURL.Scheme != "https") {
		return fmt.Errorf("Otari admin URL must be an absolute http or https URL")
	}
	if adminURL.RawQuery != "" || adminURL.Fragment != "" {
		return fmt.Errorf("Otari admin URL must not contain a query or fragment")
	}
	return nil
}

func validateOtariSignin(c Config) error {
	if (strings.TrimSpace(c.OtariSigninEmail) == "") != (strings.TrimSpace(c.OtariSigninPass) == "") {
		return fmt.Errorf("Otari sign-in email and password must be set together")
	}
	if strings.ContainsAny(c.OtariSigninEmail, "\r\n") || strings.ContainsAny(c.OtariSigninPass, "\r\n") {
		return fmt.Errorf("Otari sign-in credentials must not contain line breaks")
	}
	return nil
}

func validateOtariAllowedModels(models []string) error {
	for _, model := range models {
		if strings.ContainsAny(model, "\r\n") {
			return fmt.Errorf("Otari allowed model list contains an invalid entry")
		}
	}
	return nil
}

func validateRuntimeLimits(c Config) error {
	if strings.ContainsAny(c.OpenCodeWorktreeDir, "\r\n") {
		return fmt.Errorf("OpenCode worktree directory must not contain line breaks")
	}
	if c.IdleTimeout < time.Minute {
		return fmt.Errorf("idle timeout must be at least one minute")
	}
	if c.StoppedRetention < 0 {
		return fmt.Errorf("stopped container retention must not be negative")
	}
	if c.ShellTimeout <= 0 {
		return fmt.Errorf("shell timeout must be positive")
	}
	if c.SessionTTL < time.Hour {
		return fmt.Errorf("session TTL must be at least one hour")
	}
	if c.SetupTTL < time.Minute || c.SetupTTL > 24*time.Hour {
		return fmt.Errorf("setup TTL must be between one minute and 24 hours")
	}
	if c.AuditRetention < 0 {
		return fmt.Errorf("audit log retention must not be negative")
	}
	if c.AuditRetention > 0 && c.AuditRetention < 180*24*time.Hour {
		return fmt.Errorf("audit log retention must be at least 180 days or 0 (retain indefinitely)")
	}
	if c.AccessRetention <= 0 {
		return fmt.Errorf("access log retention must be positive")
	}
	if c.PIDs < 32 {
		return fmt.Errorf("PID limit must be at least 32")
	}
	if strings.TrimSpace(c.Memory) == "" || strings.TrimSpace(c.CPUs) == "" {
		return fmt.Errorf("memory and CPU limits are required")
	}
	return nil
}

// DeployEnabled reports whether the host deploy agent integration is configured.
func (c Config) DeployEnabled() bool { return strings.TrimSpace(c.DeploySocket) != "" }

func validateDeploy(c Config) error {
	if !c.DeployEnabled() {
		if strings.TrimSpace(c.DeployTokenFile) != "" {
			return fmt.Errorf("NIWARI_DEPLOY_TOKEN_FILE requires NIWARI_DEPLOY_SOCKET")
		}
		return nil
	}
	if !filepath.IsAbs(c.DeploySocket) || strings.ContainsAny(c.DeploySocket, "\r\n") {
		return fmt.Errorf("deploy socket must be an absolute path")
	}
	if strings.TrimSpace(c.DeployTokenFile) == "" || !filepath.IsAbs(c.DeployTokenFile) || strings.ContainsAny(c.DeployTokenFile, "\r\n") {
		return fmt.Errorf("deploy token file must be an absolute path when deploy socket is set")
	}
	if strings.TrimSpace(c.DeployCaller) == "" || strings.ContainsAny(c.DeployCaller, "\r\n") {
		return fmt.Errorf("deploy caller name is required")
	}
	if c.DeployTimeout <= 0 {
		return fmt.Errorf("deploy timeout must be positive")
	}
	return nil
}

// validateWebAuthn checks the optional passkey settings. An empty RP ID means
// passkeys are disabled, so nothing else needs to be set.
func validateWebAuthn(c Config) error {
	rpid := strings.TrimSpace(c.WebAuthnRPID)
	if rpid == "" {
		return nil
	}
	if strings.ContainsAny(rpid, "/:\\ \t\r\n") || rpid != c.WebAuthnRPID {
		return fmt.Errorf("WebAuthn RP ID must be a bare hostname without a scheme, port or spaces")
	}
	if len(c.WebAuthnOrigins) == 0 {
		return fmt.Errorf("WebAuthn origins are required when the RP ID is set")
	}
	for _, origin := range c.WebAuthnOrigins {
		if err := validateWebAuthnOrigin(origin, rpid); err != nil {
			return err
		}
	}
	return nil
}

func validateWebAuthnOrigin(origin, rpid string) error {
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return fmt.Errorf("WebAuthn origin %q must be an absolute http or https URL", origin)
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return fmt.Errorf("WebAuthn origin %q must not contain a path, query or fragment", origin)
	}
	if strings.ContainsAny(origin, "\r\n") {
		return fmt.Errorf("WebAuthn origin must not contain line breaks")
	}
	host := strings.ToLower(parsed.Hostname())
	if host != strings.ToLower(rpid) && !strings.HasSuffix(host, "."+strings.ToLower(rpid)) {
		return fmt.Errorf("WebAuthn origin %q is not under RP ID %q", origin, rpid)
	}
	return nil
}

func env(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func splitEnv(key, fallback string) []string {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		value = fallback
	}
	parts := strings.Split(value, ",")
	models := make([]string, 0, len(parts))
	seen := make(map[string]bool)
	for _, part := range parts {
		model := strings.TrimSpace(part)
		if model != "" && !seen[model] {
			models = append(models, model)
			seen[model] = true
		}
	}
	return models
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

func scanEnv[T interface{ ~int | ~float64 }](key string, fallback T) T {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	var n T
	if _, err := fmt.Sscan(v, &n); err != nil {
		return fallback
	}
	return n
}

func intEnv(key string, fallback int) int { return scanEnv(key, fallback) }

func floatEnv(key string, fallback float64) float64 { return scanEnv(key, fallback) }
