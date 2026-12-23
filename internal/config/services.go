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
