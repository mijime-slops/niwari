package config

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/mijime-slops/niwari/internal/auth"
)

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
	auth := strings.ToLower(strings.TrimSpace(entry.Auth))
	if err := validateProxyBaseFields(entry, auth); err != nil {
		return ServiceDef{}, err
	}
	if err := validateProxyUnusedFields(entry); err != nil {
		return ServiceDef{}, err
	}
	upstream, err := parseUpstreamURL(entry.Upstream)
	if err != nil {
		return ServiceDef{}, err
	}
	username := strings.TrimSpace(entry.Username)
	passwordEnv := strings.TrimSpace(entry.PasswordEnv)
	if auth == ServiceAuthBasic {
		password, err := validateProxyBasicAuth(entry, passwordEnv)
		if err != nil {
			return ServiceDef{}, err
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

func validateProxyBaseFields(entry serviceEntry, auth string) error {
	if entry.RootDefault != nil && *entry.RootDefault {
		return fmt.Errorf("proxy services cannot set root_default")
	}
	switch auth {
	case "":
	case ServiceAuthBasic:
	default:
		return fmt.Errorf("proxy services must use auth = %q or leave it unset", ServiceAuthBasic)
	}
	if strings.TrimSpace(entry.Image) != "" {
		return fmt.Errorf("proxy services must not set image")
	}
	if entry.Port != 0 {
		return fmt.Errorf("proxy services must not set port")
	}
	if len(entry.Command) > 0 {
		return fmt.Errorf("proxy services must not set command")
	}
	if len(entry.Env) > 0 {
		return fmt.Errorf("proxy services must not set env")
	}
	if len(entry.SecretEnv) > 0 {
		return fmt.Errorf("proxy services must not set secret_env")
	}
	return nil
}

func validateProxyUnusedFields(entry serviceEntry) error {
	if strings.TrimSpace(entry.Workdir) != "" {
		return fmt.Errorf("proxy services must not set workdir")
	}
	if len(entry.ConfigFiles) > 0 {
		return fmt.Errorf("proxy services must not set config_file")
	}
	if len(entry.Mounts) > 0 {
		return fmt.Errorf("proxy services must not set mount")
	}
	if entry.TmpExec {
		return fmt.Errorf("proxy services must not set tmp_exec")
	}
	if strings.TrimSpace(entry.TokenPattern) != "" {
		return fmt.Errorf("proxy services must not set token_pattern")
	}
	if strings.TrimSpace(entry.CookiePrefix) != "" {
		return fmt.Errorf("proxy services must not set auth_cookie_prefix")
	}
	if entry.Health != nil {
		return fmt.Errorf("proxy services must not set health (there is no container to wait for)")
	}
	if strings.TrimSpace(entry.IdleTimeout) != "" {
		return fmt.Errorf("proxy services must not set idle_timeout (there is no container to stop)")
	}
	return nil
}

func validateProxyBasicAuth(entry serviceEntry, passwordEnv string) (string, error) {
	if passwordEnv == "" {
		return "", fmt.Errorf("auth = %q requires password_env", ServiceAuthBasic)
	}
	if !envNamePattern.MatchString(passwordEnv) {
		return "", fmt.Errorf("password_env %q is not a valid variable name", entry.PasswordEnv)
	}
	password := os.Getenv(passwordEnv)
	if strings.TrimSpace(password) == "" {
		return "", fmt.Errorf("password_env %s is not set in the gateway environment", passwordEnv)
	}
	return password, nil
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
