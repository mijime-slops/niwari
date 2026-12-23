package config

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"text/template"
	"time"

	toml "github.com/pelletier/go-toml/v2"

	"github.com/mijime-slops/niwari/internal/auth"
)

// Service kinds. A container service owns a per-user Podman instance; a
// proxy service owns no container and forwards to a fixed upstream that
// someone else operates (the Otari dashboard, a shared Hermes, any
// tailnet-only tool).
const (
	ServiceKindContainer = "container"
	ServiceKindProxy     = "proxy"
)

// Auth styles the gateway uses against a service container.
const (
	// ServiceAuthBasic injects HTTP Basic auth on every proxied request
	// (username = service name, password = per-instance secret) and passes
	// OPENCODE_PASSWORD to the container.
	ServiceAuthBasic = "basic"
	// ServiceAuthToken runs the launch-token flow: the gateway reads a
	// launch token from the container logs, exchanges it for the service's
	// own cookie, and keeps that cookie scoped to the mount path.
	ServiceAuthToken = "token"
)

// DefaultTokenPattern is the log pattern every token service can override
// with token_pattern.
const DefaultTokenPattern = `token=([A-Za-z0-9_-]+)`

// ServiceDef is a fully resolved service definition: which container image
// to run, where the service is mounted, and how the gateway authenticates
// against it.
type ServiceDef struct {
	Name         string
	Title        string
	Description  string
	Image        string
	Port         int
	Path         string // mount point; "/" or "/prefix/"
	Aliases      []string
	Auth         string
	IdleTimeout  time.Duration
	HealthMethod string
	HealthPath   string
	HealthAuth   bool
	Enabled      bool

	// Kind selects the implementation: ServiceKindContainer (the default,
	// a per-user Podman instance) or ServiceKindProxy (no container, the
	// gateway forwards to Upstream as-is).
	Kind string

	// Proxy services (kind = "proxy"): Upstream is the absolute origin the
	// gateway forwards to. It may carry a base path, which is prepended to
	// the (mount-stripped) request path.
	Upstream *url.URL

	// Roles restricts which users may open the service. Empty means every
	// signed-in user; otherwise each entry must be an auth role. Applies to
	// both kinds.
	Roles []string

	// Proxy services with auth = "basic" inject one fixed credential
	// (username defaults to the service name) instead of the per-instance
	// secret container services use. The password is read from the
	// PasswordEnv environment variable at load time so services.toml never
	// holds it.
	AuthUsername   string
	PasswordEnv    string
	basicPassword  string
	OtariDashboard bool // built-in only: run the invisible operator sign-in

	// Root services (Path == "/") can be picked as a user's default root;
	// RootDefault marks the global fallback for users without a preference.
	// Several root services may coexist; each user routes to their own.
	RootCapable bool
	RootDefault bool

	// Token contract (auth = "token").
	TokenPattern     string
	authCookiePrefix string            // resolved by AuthCookiePrefix()
	Command          []string          // container argv; default: serve --hostname 0.0.0.0 --port N
	Env              map[string]string // extra environment for the container
	Workdir          string            // default /data/workspace
	ConfigFiles      []ConfigFileDef
	// TmpExec mounts /tmp executable. Needed by services that build and run
	// test binaries inside the container (the self-hosted development IDE);
	// left off, /tmp is noexec so dropped payloads cannot be run.
	TmpExec bool

	// SecretEnv names Env keys whose values the gateway must never let a
	// proxied JSON response echo back (they are replaced with "***").
	SecretEnv []string

	// Mounts are writable host directories bind-mounted into the container
	// (development workspaces, shared checkouts). They imply the keep-id
	// user namespace, so edits inside the service appear on the host as the
	// gateway user's own files.
	Mounts []MountDef
}

// MountDef declares a writable host directory mounted into the container.
type MountDef struct {
	Host   string `toml:"host"`   // absolute path on the gateway host
	Target string `toml:"target"` // absolute path inside the container
}

// AuthCookiePrefix is the prefix of the cookies a token service sets after
// the launch-token exchange. Defaults to "<name>-auth-".
func (d ServiceDef) AuthCookiePrefix() string {
	if d.authCookiePrefix != "" {
		return d.authCookiePrefix
	}
	return d.Name + "-auth-"
}

// StripPrefix returns the path prefix (no trailing slash) to remove before
// forwarding a request to the service container.
func (d ServiceDef) StripPrefix() string {
	if d.Path == "/" {
		return ""
	}
	return strings.TrimSuffix(d.Path, "/")
}

// AllowsRole reports whether a user with the given role may open the
// service. An empty Roles list allows every signed-in user.
func (d ServiceDef) AllowsRole(role string) bool {
	if len(d.Roles) == 0 {
		return true
	}
	return slices.Contains(d.Roles, role)
}

// AllowsAnyRole reports whether any of the user's role names may open the
// service. A user's role names are the default role's name plus every assigned
// role, so services.toml can gate on custom roles without extra configuration.
func (d ServiceDef) AllowsAnyRole(roles []string) bool {
	if len(d.Roles) == 0 {
		return true
	}
	for _, role := range roles {
		if slices.Contains(d.Roles, role) {
			return true
		}
	}
	return false
}

// BasicCredential returns the fixed credential the gateway injects into
// every request for a proxy service with auth = "basic". ok is false when
// the service uses no injected credential (container services resolve
// theirs per instance instead).
func (d ServiceDef) BasicCredential() (username, password string, ok bool) {
	if d.Kind != ServiceKindProxy || d.Auth != ServiceAuthBasic || d.basicPassword == "" {
		return "", "", false
	}
	if d.AuthUsername != "" {
		return d.AuthUsername, d.basicPassword, true
	}
	return d.Name, d.basicPassword, true
}

// ConfigFileDef declares a file the gateway renders and mounts into the
// service container. The body is a Go text/template rendered per instance.
type ConfigFileDef struct {
	Target   string `toml:"target"`   // absolute path inside the container
	Template string `toml:"template"` // host file with the template; relative to the services file
	Content  string `toml:"content"`  // inline template; use this or template

	templatePath string // resolved host path
}

// ConfigFileData is the template context for rendered config files.
type ConfigFileData struct {
	InstanceID      string
	LLMBaseURL      string
	LLMAPIKey       string
	LLMModel        string
	LLMModels       []string
	LLMProviderName string
}

// Render evaluates the config file template for one instance.
func (f ConfigFileDef) Render(data ConfigFileData) (string, error) {
	source := f.Content
	if source == "" && f.templatePath != "" {
		raw, err := os.ReadFile(f.templatePath)
		if err != nil {
			return "", fmt.Errorf("read template %s: %w", f.templatePath, err)
		}
		source = string(raw)
	}
	if strings.TrimSpace(source) == "" {
		return "", fmt.Errorf("config file %q has no template", f.Target)
	}
	tmpl, err := template.New(filepath.Base(f.Target)).Parse(source)
	if err != nil {
		return "", fmt.Errorf("parse template for %q: %w", f.Target, err)
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return "", fmt.Errorf("render %q: %w", f.Target, err)
	}
	return buf.String(), nil
}

type ServiceHealth struct {
	Method string `toml:"method"`
	Path   string `toml:"path"`
	Auth   *bool  `toml:"auth"`
}

type serviceEntry struct {
	Name         string            `toml:"name"`
	Title        string            `toml:"title"`
	Description  string            `toml:"description"`
	Kind         string            `toml:"kind"`
	Upstream     string            `toml:"upstream"`
	Image        string            `toml:"image"`
	Port         int               `toml:"port"`
	Path         string            `toml:"path"`
	Aliases      []string          `toml:"aliases"`
	Auth         string            `toml:"auth"`
	Username     string            `toml:"username"`
	PasswordEnv  string            `toml:"password_env"`
	Roles        []string          `toml:"roles"`
	IdleTimeout  string            `toml:"idle_timeout"`
	Health       *ServiceHealth    `toml:"health"`
	Enabled      *bool             `toml:"enabled"`
	RootDefault  *bool             `toml:"root_default"`
	TokenPattern string            `toml:"token_pattern"`
	CookiePrefix string            `toml:"auth_cookie_prefix"`
	Command      []string          `toml:"command"`
	Env          map[string]string `toml:"env"`
	Workdir      string            `toml:"workdir"`
	ConfigFiles  []ConfigFileDef   `toml:"config_file"`
	SecretEnv    []string          `toml:"secret_env"`
	Mounts       []MountDef        `toml:"mount"`
	TmpExec      bool              `toml:"tmp_exec"`
}

type serviceFile struct {
	Service []serviceEntry `toml:"service"`
}

var (
	serviceNamePattern   = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	servicePathPattern   = regexp.MustCompile(`^/[a-z0-9-]+(/[a-z0-9-]+)*/$`)
	serviceAliasPattern  = regexp.MustCompile(`^/[a-z0-9-]+(/[a-z0-9-]+)*$`)
	envNamePattern       = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	cookiePrefixPattern  = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	gatewayReservedPaths = []string{"/niwari", "/healthz", "/login", "/home", "/admin", "/setup", "/static"}
)

// ConfigDir returns the directory holding optional Niwari configuration files.
func ConfigDir() string {
	if v := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); v != "" {
		return filepath.Join(v, "niwari")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "niwari")
}

// dshLaunchScript reproduces the historical dsh container command: prepare
// the writable directories, detect the container IP, and hand dsh its port,
// public URL and trusted host.
const dshLaunchScript = `mkdir -p /data/tmp /data/workspace; cd /data/workspace; ` +
	`ip="$(ip -4 -o addr show scope global | awk '{split($4,a,"/"); print a[1]; exit}')"; ` +
	`[ -n "$ip" ] || exit 1; ` +
	`exec dsh --profile web --patch /config/dsh-provider.patch.yml --no-open ` +
	`--host "$ip" --port "$NIWARI_PORT" --public-url "$NIWARI_PUBLIC_URL" --trusted-host "$NIWARI_TRUSTED_HOST"`

// dshProviderPatch renders the LLM provider patch dsh loads at startup.
const dshProviderPatch = `[
  {
    "id": "llm-pi-ai",
    "config": {
      "providers": {
        "niwari": {
          "displayName": "Niwari / {{ .LLMProviderName }}",
          "api": "openai-completions",
          "baseURL": "{{ .LLMBaseURL }}",
          "apiKeyEnv": "NIWARI_LLM_API_KEY",
          "headers": { "x-opencode-session": "ses_niwari_{{ .InstanceID }}" },
          "models": [
{{- range $i, $m := .LLMModels }}
{{- if $i }},{{ end }}
            { "id": "{{ $m }}", "name": "{{ $m }}", "contextWindow": 200000, "maxTokens": 32768 }
{{- end }}
          ]
        }
      }
    }
  },
  { "id": "agent-default-model", "config": { "provider": "niwari", "model": "{{ .LLMModel }}" } },
  { "id": "subagent-model-selection-settings", "config": { "enabled": true, "allowedModels": [
{{- range $i, $m := .LLMModels }}
{{- if $i }},{{ end }}
    { "provider": "niwari", "model": "{{ $m }}" }
{{- end }}
  ] } }
]
`

// DefaultServices mirrors the built-in deployment: OpenCode as the default
// root service and dsh under /dsh/. They are used verbatim when no services
// file exists, and they are expressed through the same schema user-defined
// services use.
func DefaultServices(cfg Config) []ServiceDef {
	return []ServiceDef{
		{
			Name:         "opencode",
			Title:        "OpenCode",
			Description:  "ブラウザで使うコーディング環境。",
			Image:        cfg.OpenCodeImage,
			Port:         4096,
			Path:         "/",
			Aliases:      []string{"/opencode"},
			Auth:         ServiceAuthBasic,
			Kind:         ServiceKindContainer,
			RootCapable:  true,
			RootDefault:  true,
			IdleTimeout:  cfg.IdleTimeout,
			HealthMethod: "GET",
			HealthPath:   "/api/info",
			HealthAuth:   true,
			Enabled:      true,
		},
		{
			Name:         "dsh",
			Title:        "DeepSeek Harness",
			Description:  "dshのWeb UI。モデルはOtari経由です。",
			Image:        cfg.DSHImage,
			Port:         3080,
			Path:         "/dsh/",
			Auth:         ServiceAuthToken,
			Kind:         ServiceKindContainer,
			IdleTimeout:  cfg.IdleTimeout,
			HealthMethod: "HEAD",
			HealthPath:   "/manifest.webmanifest",
			TokenPattern: DefaultTokenPattern,
			Env: map[string]string{
				"DSH_HOME":           "/data",
				"TMPDIR":             "/data/tmp",
				"NIWARI_LLM_API_KEY": cfg.LLMAPIKey,
			},
			SecretEnv: []string{"NIWARI_LLM_API_KEY"},
			Workdir:   "/data",
			Command:   []string{"/bin/sh", "-c", dshLaunchScript},
			ConfigFiles: []ConfigFileDef{{
				Target:  "/config/dsh-provider.patch.yml",
				Content: dshProviderPatch,
			}},
			Enabled: cfg.LLMBaseURL != "" && cfg.DSHImage != "",
		},
	}
}

// LoadServices replaces cfg.Services with the definitions from cfg.ServicesFile
// when that file exists. Without a file the built-in defaults stay in effect.
// Either way the gateway's own built-in proxy services are appended last.
func LoadServices(cfg *Config) error {
	data, err := os.ReadFile(cfg.ServicesFile)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return AppendBuiltinServices(cfg)
		}
		return fmt.Errorf("read services file: %w", err)
	}
	baseDir := filepath.Dir(cfg.ServicesFile)
	defs, err := ParseServices(data, cfg.IdleTimeout, baseDir)
	if err != nil {
		return fmt.Errorf("%s: %w", cfg.ServicesFile, err)
	}
	cfg.Services = defs
	return AppendBuiltinServices(cfg)
}

// AppendBuiltinServices adds the proxy services the gateway itself fronts.
// The Otari dashboard becomes an admin-only root proxy service whenever the
// LLM backend is Otari, replacing the retired dedicated listener. A
// user-defined service named "otari" suppresses it so operators can
// customize the entry, at the cost of the built-in operator sign-in.
func AppendBuiltinServices(cfg *Config) error {
	if cfg.LLMBackend != "otari" {
		return nil
	}
	for _, def := range cfg.Services {
		if def.Name == "otari" {
			return nil
		}
	}
	origin, err := cfg.EffectiveOtariOriginURL()
	if err != nil {
		return fmt.Errorf("built-in otari service: %w", err)
	}
	upstream, err := url.Parse(origin)
	if err != nil {
		return fmt.Errorf("built-in otari service: parse upstream: %w", err)
	}
	cfg.Services = append(cfg.Services, ServiceDef{
		Name:           "otari",
		Title:          "Otari",
		Description:    "LLMゲートウェイの管理ダッシュボード（共有）。",
		Kind:           ServiceKindProxy,
		Upstream:       upstream,
		Path:           "/",
		Aliases:        []string{"/otari"},
		Roles:          []string{auth.RoleAdmin},
		Enabled:        true,
		RootCapable:    true,
		OtariDashboard: true,
	})
	return nil
}

// ParseServices decodes a services TOML document and applies defaults.
func ParseServices(data []byte, defaultIdle time.Duration, baseDir string) ([]ServiceDef, error) {
	var file serviceFile
	if err := toml.Unmarshal(data, &file); err != nil {
		return nil, fmt.Errorf("decode services: %w", err)
	}
	defs := make([]ServiceDef, 0, len(file.Service))
	for i, entry := range file.Service {
		def, err := normalizeService(entry, defaultIdle, baseDir)
		if err != nil {
			return nil, fmt.Errorf("service #%d: %w", i+1, err)
		}
		defs = append(defs, def)
	}
	return defs, nil
}

func normalizeService(entry serviceEntry, defaultIdle time.Duration, baseDir string) (ServiceDef, error) {
	name, path, kind, roles, err := normalizeServiceIdentity(entry)
	if err != nil {
		return ServiceDef{}, err
	}
	if kind == ServiceKindProxy {
		return normalizeProxyService(entry, name, path, roles)
	}
	auth, idle, err := normalizeContainerAuth(entry, path, defaultIdle)
	if err != nil {
		return ServiceDef{}, err
	}
	health, err := normalizeServiceHealth(entry, auth)
	if err != nil {
		return ServiceDef{}, err
	}
	enabled := true
	if entry.Enabled != nil {
		enabled = *entry.Enabled
	}
	title, tokenPattern, cookiePrefix, err := normalizeServiceDisplay(entry, name, auth)
	if err != nil {
		return ServiceDef{}, err
	}
	if err := validateServiceEnv(entry); err != nil {
		return ServiceDef{}, err
	}
	mounts, err := normalizeMounts(entry.Mounts)
	if err != nil {
		return ServiceDef{}, err
	}
	workdir := strings.TrimSpace(entry.Workdir)
	if workdir != "" && !strings.HasPrefix(workdir, "/") {
		return ServiceDef{}, fmt.Errorf("workdir must be an absolute container path")
	}
	configFiles, err := normalizeConfigFiles(entry.ConfigFiles, baseDir)
	if err != nil {
		return ServiceDef{}, err
	}
	return ServiceDef{
		Name: name, Title: title, Description: strings.TrimSpace(entry.Description),
		Image: strings.TrimSpace(entry.Image), Port: entry.Port, Path: path, Aliases: entry.Aliases,
		Auth: auth, IdleTimeout: idle,
		HealthMethod: health.method, HealthPath: health.path, HealthAuth: health.auth,
		Enabled:          enabled,
		Kind:             ServiceKindContainer,
		Roles:            roles,
		RootCapable:      path == "/",
		RootDefault:      entry.RootDefault != nil && *entry.RootDefault,
		TokenPattern:     tokenPattern,
		authCookiePrefix: cookiePrefix,
		Command:          entry.Command,
		Env:              entry.Env,
		Workdir:          workdir,
		ConfigFiles:      configFiles,
		SecretEnv:        entry.SecretEnv,
		Mounts:           mounts,
		TmpExec:          entry.TmpExec,
	}, nil
}

func normalizeServiceIdentity(entry serviceEntry) (name, path, kind string, roles []string, err error) {
	name = strings.TrimSpace(entry.Name)
	if !serviceNamePattern.MatchString(name) {
		return "", "", "", nil, fmt.Errorf("name %q must match %s", entry.Name, serviceNamePattern.String())
	}
	path = strings.TrimSpace(entry.Path)
	if path == "" {
		return "", "", "", nil, fmt.Errorf("path is required (\"/\" or \"/prefix/\")")
	}
	if path != "/" && !servicePathPattern.MatchString(path) {
		return "", "", "", nil, fmt.Errorf("path %q must be \"/\" or look like \"/prefix/\"", path)
	}
	kind = strings.TrimSpace(entry.Kind)
	if kind == "" {
		kind = ServiceKindContainer
	}
	if kind != ServiceKindContainer && kind != ServiceKindProxy {
		return "", "", "", nil, fmt.Errorf("kind must be %q or %q", ServiceKindContainer, ServiceKindProxy)
	}
	roles, err = normalizeRoles(entry.Roles)
	if err != nil {
		return "", "", "", nil, err
	}
	return name, path, kind, roles, nil
}

func normalizeContainerAuth(entry serviceEntry, path string, defaultIdle time.Duration) (string, time.Duration, error) {
	auth := strings.TrimSpace(entry.Auth)
	if auth == "" {
		auth = ServiceAuthBasic
	}
	if auth != ServiceAuthBasic && auth != ServiceAuthToken {
		return "", 0, fmt.Errorf("auth must be %q or %q", ServiceAuthBasic, ServiceAuthToken)
	}
	if path == "/" && auth != ServiceAuthBasic {
		return "", 0, fmt.Errorf("root services must use auth = %q", ServiceAuthBasic)
	}
	image := strings.TrimSpace(entry.Image)
	if image == "" || strings.ContainsAny(image, " \t\r\n") {
		return "", 0, fmt.Errorf("image is required")
	}
	if entry.Port <= 0 || entry.Port > 65535 {
		return "", 0, fmt.Errorf("port must be between 1 and 65535")
	}
	idle := defaultIdle
	if strings.TrimSpace(entry.IdleTimeout) != "" {
		parsed, err := time.ParseDuration(entry.IdleTimeout)
		if err != nil {
			return "", 0, fmt.Errorf("idle_timeout: %w", err)
		}
		idle = parsed
	}
	return auth, idle, nil
}

type healthSettings struct {
	method string
	path   string
	auth   bool
}

func normalizeServiceHealth(entry serviceEntry, auth string) (healthSettings, error) {
	health := healthSettings{method: "GET", path: "/api/info", auth: true}
	if auth == ServiceAuthToken {
		health = healthSettings{method: "HEAD", path: "/manifest.webmanifest", auth: false}
	}
	if entry.Health != nil {
		if strings.TrimSpace(entry.Health.Path) == "" || !strings.HasPrefix(entry.Health.Path, "/") {
			return healthSettings{}, fmt.Errorf("health.path must start with \"/\"")
		}
		health.path = entry.Health.Path
		if strings.TrimSpace(entry.Health.Method) != "" {
			health.method = strings.ToUpper(strings.TrimSpace(entry.Health.Method))
		}
		if entry.Health.Auth != nil {
			health.auth = *entry.Health.Auth
		}
	} else if auth == ServiceAuthToken {
		return healthSettings{}, fmt.Errorf("token services must declare health (dsh uses HEAD /manifest.webmanifest)")
	}
	switch health.method {
	case "GET", "HEAD", "POST":
	default:
		return healthSettings{}, fmt.Errorf("health.method must be GET, HEAD or POST")
	}
	return health, nil
}

func normalizeServiceDisplay(entry serviceEntry, name, auth string) (title, tokenPattern, cookiePrefix string, err error) {
	title = strings.TrimSpace(entry.Title)
	if title == "" {
		title = name
	}
	tokenPattern = strings.TrimSpace(entry.TokenPattern)
	if tokenPattern == "" {
		tokenPattern = DefaultTokenPattern
	}
	if _, err := regexp.Compile(tokenPattern); err != nil {
		return "", "", "", fmt.Errorf("token_pattern: %w", err)
	}
	if auth != ServiceAuthToken && strings.TrimSpace(entry.TokenPattern) != "" {
		return "", "", "", fmt.Errorf("token_pattern only applies to auth = %q", ServiceAuthToken)
	}
	cookiePrefix = strings.TrimSpace(entry.CookiePrefix)
	if cookiePrefix != "" && !cookiePrefixPattern.MatchString(cookiePrefix) {
		return "", "", "", fmt.Errorf("auth_cookie_prefix %q must match %s", entry.CookiePrefix, cookiePrefixPattern.String())
	}
	return title, tokenPattern, cookiePrefix, nil
}

func validateServiceEnv(entry serviceEntry) error {
	if len(entry.Command) > 0 {
		for _, arg := range entry.Command {
			if strings.TrimSpace(arg) == "" {
				return fmt.Errorf("command must not contain empty arguments")
			}
		}
	}
	for key, value := range entry.Env {
		if !envNamePattern.MatchString(key) {
			return fmt.Errorf("env key %q is not a valid variable name", key)
		}
		if strings.ContainsAny(value, "\r\n") || strings.ContainsAny(key, "\r\n") {
			return fmt.Errorf("env %q must not contain line breaks", key)
		}
	}
	for _, name := range entry.SecretEnv {
		if !envNamePattern.MatchString(name) {
			return fmt.Errorf("secret_env %q is not a valid variable name", name)
		}
		if _, ok := entry.Env[name]; !ok {
			return fmt.Errorf("secret_env %q is not defined in env", name)
		}
	}
	return nil
}

func normalizeMounts(entries []MountDef) ([]MountDef, error) {
	mounts := make([]MountDef, 0, len(entries))
	seenMounts := make(map[string]bool, len(entries))
	for i, mount := range entries {
		host := strings.TrimSpace(mount.Host)
		target := strings.TrimSpace(mount.Target)
		if host == "" || target == "" {
			return nil, fmt.Errorf("mount #%d needs host and target", i+1)
		}
		if !filepath.IsAbs(host) || !filepath.IsAbs(target) {
			return nil, fmt.Errorf("mount #%d host and target must be absolute paths", i+1)
		}
		if target == "/data" || target == "/mnt/shared" {
			return nil, fmt.Errorf("mount #%d target %s is reserved for the instance volume", i+1, target)
		}
		if seenMounts[target] {
			return nil, fmt.Errorf("mount #%d target %s is declared twice", i+1, target)
		}
		info, err := os.Stat(host)
		if err != nil || !info.IsDir() {
			return nil, fmt.Errorf("mount #%d host %s is not an existing directory", i+1, host)
		}
		seenMounts[target] = true
		mounts = append(mounts, MountDef{Host: host, Target: target})
	}
	return mounts, nil
}

func normalizeConfigFiles(entries []ConfigFileDef, baseDir string) ([]ConfigFileDef, error) {
	configFiles := make([]ConfigFileDef, 0, len(entries))
	for i, file := range entries {
		target := strings.TrimSpace(file.Target)
		if !strings.HasPrefix(target, "/") {
			return nil, fmt.Errorf("config_file #%d target must be an absolute container path", i+1)
		}
		hasTemplate := strings.TrimSpace(file.Template) != ""
		hasContent := strings.TrimSpace(file.Content) != ""
		if hasTemplate == hasContent {
			return nil, fmt.Errorf("config_file #%d needs exactly one of template or content", i+1)
		}
		resolved := ConfigFileDef{Target: target, Template: strings.TrimSpace(file.Template), Content: file.Content}
		if hasTemplate {
			p := resolved.Template
			if !filepath.IsAbs(p) {
				p = filepath.Join(baseDir, p)
			}
			if _, err := os.Stat(p); err != nil {
				return nil, fmt.Errorf("config_file #%d template: %w", i+1, err)
			}
			resolved.templatePath = p
		}
		configFiles = append(configFiles, resolved)
	}
	return configFiles, nil
}

// normalizeRoles validates the role list that may open a service. An empty
// list means every signed-in user.
func normalizeRoles(entry []string) ([]string, error) {
	if len(entry) == 0 {
		return nil, nil
	}
	roles := make([]string, 0, len(entry))
	for _, raw := range entry {
		role := strings.ToLower(strings.TrimSpace(raw))
		if role != auth.RoleMember && role != auth.RoleAdmin {
			return nil, fmt.Errorf("roles entry %q must be %q or %q", raw, auth.RoleMember, auth.RoleAdmin)
		}
		if !slices.Contains(roles, role) {
			roles = append(roles, role)
		}
	}
	return roles, nil
}

// parseUpstreamURL validates a proxy service's upstream. It must be an
// absolute http or https URL; a base path is allowed and is prepended to the
// forwarded path. A query or fragment would never be forwarded, so it is
// rejected rather than silently ignored.
func parseUpstreamURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return nil, fmt.Errorf("upstream %q must be an absolute http or https URL", raw)
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, fmt.Errorf("upstream %q must not contain a query or fragment", raw)
	}
	return parsed, nil
}

// normalizeProxyService validates a kind = "proxy" entry. A proxy service
// owns no container, so every container-only field must stay unset: a typo
// like a stray image would otherwise look configured while doing nothing.
func normalizeProxyService(entry serviceEntry, name, path string, roles []string) (ServiceDef, error) {
	if entry.RootDefault != nil && *entry.RootDefault {
		return ServiceDef{}, fmt.Errorf("proxy services cannot set root_default")
	}
	auth := strings.ToLower(strings.TrimSpace(entry.Auth))
	switch auth {
	case "":
	case ServiceAuthBasic:
	default:
		return ServiceDef{}, fmt.Errorf("proxy services must use auth = %q or leave it unset", ServiceAuthBasic)
	}
	if strings.TrimSpace(entry.Image) != "" {
		return ServiceDef{}, fmt.Errorf("proxy services must not set image")
	}
	if entry.Port != 0 {
		return ServiceDef{}, fmt.Errorf("proxy services must not set port")
	}
	if len(entry.Command) > 0 {
		return ServiceDef{}, fmt.Errorf("proxy services must not set command")
	}
	if len(entry.Env) > 0 {
		return ServiceDef{}, fmt.Errorf("proxy services must not set env")
	}
	if len(entry.SecretEnv) > 0 {
		return ServiceDef{}, fmt.Errorf("proxy services must not set secret_env")
	}
	if strings.TrimSpace(entry.Workdir) != "" {
		return ServiceDef{}, fmt.Errorf("proxy services must not set workdir")
	}
	if len(entry.ConfigFiles) > 0 {
		return ServiceDef{}, fmt.Errorf("proxy services must not set config_file")
	}
	if len(entry.Mounts) > 0 {
		return ServiceDef{}, fmt.Errorf("proxy services must not set mount")
	}
	if entry.TmpExec {
		return ServiceDef{}, fmt.Errorf("proxy services must not set tmp_exec")
	}
	if strings.TrimSpace(entry.TokenPattern) != "" {
		return ServiceDef{}, fmt.Errorf("proxy services must not set token_pattern")
	}
	if strings.TrimSpace(entry.CookiePrefix) != "" {
		return ServiceDef{}, fmt.Errorf("proxy services must not set auth_cookie_prefix")
	}
	if entry.Health != nil {
		return ServiceDef{}, fmt.Errorf("proxy services must not set health (there is no container to wait for)")
	}
	if strings.TrimSpace(entry.IdleTimeout) != "" {
		return ServiceDef{}, fmt.Errorf("proxy services must not set idle_timeout (there is no container to stop)")
	}
	upstream, err := parseUpstreamURL(entry.Upstream)
	if err != nil {
		return ServiceDef{}, err
	}
	username := strings.TrimSpace(entry.Username)
	passwordEnv := strings.TrimSpace(entry.PasswordEnv)
	if auth == ServiceAuthBasic {
		if passwordEnv == "" {
			return ServiceDef{}, fmt.Errorf("auth = %q requires password_env", ServiceAuthBasic)
		}
		if !envNamePattern.MatchString(passwordEnv) {
			return ServiceDef{}, fmt.Errorf("password_env %q is not a valid variable name", entry.PasswordEnv)
		}
		password := os.Getenv(passwordEnv)
		if strings.TrimSpace(password) == "" {
			return ServiceDef{}, fmt.Errorf("password_env %s is not set in the gateway environment", passwordEnv)
		}
		return proxyServiceDef(entry, name, path, roles, auth, upstream, username, password), nil
	}
	if passwordEnv != "" {
		return ServiceDef{}, fmt.Errorf("password_env requires auth = %q", ServiceAuthBasic)
	}
	if username != "" {
		return ServiceDef{}, fmt.Errorf("username requires auth = %q", ServiceAuthBasic)
	}
	return proxyServiceDef(entry, name, path, roles, auth, upstream, "", ""), nil
}

func proxyServiceDef(entry serviceEntry, name, path string, roles []string, auth string, upstream *url.URL, username, password string) ServiceDef {
	title := strings.TrimSpace(entry.Title)
	if title == "" {
		title = name
	}
	enabled := true
	if entry.Enabled != nil {
		enabled = *entry.Enabled
	}
	return ServiceDef{
		Name: name, Title: title, Description: strings.TrimSpace(entry.Description),
		Path: path, Aliases: entry.Aliases,
		Auth: auth, Enabled: enabled,
		Kind:          ServiceKindProxy,
		Upstream:      upstream,
		Roles:         roles,
		AuthUsername:  username,
		PasswordEnv:   strings.TrimSpace(entry.PasswordEnv),
		basicPassword: password,
		RootCapable:   path == "/",
		RootDefault:   false,
	}
}

// ServiceByName returns the configured definition for a service.
func (c Config) ServiceByName(name string) (ServiceDef, bool) {
	for _, def := range c.Services {
		if def.Name == name {
			return def, true
		}
	}
	return ServiceDef{}, false
}

// DefaultRoot returns the service users without a preference are routed to.
func (c Config) DefaultRoot() (ServiceDef, bool) {
	for _, def := range c.Services {
		if def.Path == "/" && def.RootDefault {
			return def, true
		}
	}
	return ServiceDef{}, false
}

func validateServices(defs []ServiceDef) error {
	if len(defs) == 0 {
		return fmt.Errorf("at least one service is required")
	}
	defaults := 0
	roots := 0
	names := map[string]bool{}
	paths := map[string]string{}
	aliases := map[string]string{}
	for _, def := range defs {
		if names[def.Name] {
			return fmt.Errorf("duplicate service name %s", def.Name)
		}
		names[def.Name] = true
		if def.Kind == ServiceKindProxy && def.RootDefault {
			return fmt.Errorf("service %s: proxy services cannot set root_default", def.Name)
		}
		if def.Path != "/" && def.RootDefault {
			return fmt.Errorf("service %s: root_default requires path = \"/\"", def.Name)
		}
		if err := validateServicePath(def.Path, def.Name); err != nil {
			return err
		}
		// Proxy services own no container, so there is nothing to stop and
		// no idle timeout to bound.
		if def.Kind != ServiceKindProxy && def.IdleTimeout < time.Minute {
			return fmt.Errorf("service %s: idle timeout must be at least one minute", def.Name)
		}
		if other, ok := paths[def.Path]; ok && def.Path != "/" {
			return fmt.Errorf("services %s and %s share path %s", other, def.Name, def.Path)
		}
		if def.Path != "/" {
			paths[def.Path] = def.Name
			for existing, owner := range paths {
				if existing != "/" && existing != def.Path && (strings.HasPrefix(existing, def.Path) || strings.HasPrefix(def.Path, existing)) {
					return fmt.Errorf("service paths %s (%s) and %s (%s) overlap", def.Path, def.Name, existing, owner)
				}
			}
		} else {
			roots++
			if def.RootDefault {
				defaults++
			}
			if len(def.Aliases) == 0 {
				return fmt.Errorf("root service %s needs at least one alias as its entry point", def.Name)
			}
		}
		for _, alias := range def.Aliases {
			alias = strings.TrimSpace(alias)
			if !serviceAliasPattern.MatchString(alias) {
				return fmt.Errorf("service %s: alias %q must look like \"/prefix\"", def.Name, alias)
			}
			if err := validateServicePath(alias, def.Name); err != nil {
				return err
			}
			if def.Path != "/" && alias == strings.TrimSuffix(def.Path, "/") {
				return fmt.Errorf("service %s: alias %s is already the mount entry", def.Name, alias)
			}
			if owner, ok := aliases[alias]; ok {
				return fmt.Errorf("services %s and %s share alias %s", owner, def.Name, alias)
			}
			if owner, ok := paths[alias]; ok {
				return fmt.Errorf("alias %s collides with the path of service %s", alias, owner)
			}
			for existing, owner := range paths {
				if existing == "/" || strings.HasPrefix(existing, alias+"/") {
					return fmt.Errorf("alias %s collides with the path %s of service %s", alias, existing, owner)
				}
			}
			aliases[alias] = def.Name
		}
	}
	if defaults != 1 {
		if defaults == 0 {
			return fmt.Errorf("exactly one root service must set root_default = true")
		}
		return fmt.Errorf("only one root service may set root_default = true (found %d)", defaults)
	}
	if roots == 0 {
		return fmt.Errorf("at least one root service (path = \"/\") is required")
	}
	return nil
}

func validateServicePath(path, service string) error {
	for _, reserved := range gatewayReservedPaths {
		if path == reserved || strings.HasPrefix(path, reserved+"/") {
			return fmt.Errorf("service %s: path %s is reserved for the gateway", service, path)
		}
	}
	return nil
}
