// Package secretproxy implements niwac, the host-side HTTPS intercepting proxy
// that injects Niwari-managed secrets into requests from a user's containers.
//
// Requests matching a configured route are intercepted (TLS terminated) so
// secrets can be injected after route, path and method checks. Non-route hosts
// are passed through as opaque CONNECT tunnels (optionally restricted by a
// host-pattern allow-list). Each user authenticates with an opaque proxy token
// and can only use secrets registered for that same user.
package secretproxy

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"text/template"
	"time"

	toml "github.com/pelletier/go-toml/v2"
)

const (
	DefaultApprovalTimeout = 60 * time.Second
	DefaultApprovalWindow  = 15 * time.Minute
	DefaultSecretKind      = "bearer"
	DefaultInjectHeader    = "Authorization"
	DefaultInjectFormat    = "Bearer {secret}"
	// Passthrough connections are audited by host and user by default; the
	// tunnel is never decrypted, so only host-level metadata is available.
	DefaultPassthroughAudit = PassthroughAuditHost
	PassthroughAuditHost    = "host"
	PassthroughAuditNone    = "none"
	CAFileName              = "ca.pem"
	CAKeyFileName           = "ca-key.pem"
	tokenKeyFileName        = "token.key"
	CAContainerPath         = "/etc/niwac-ca.pem"
	BinContainerPath        = "/usr/local/bin/niwac"
)

var (
	secretNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	headerNamePattern = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+.^_` + "`" + `|~-]+$`)
	methodPattern     = regexp.MustCompile(`^[A-Z]+$`)
)

// Config is the parsed niwac.toml route configuration. It never contains
// secret values: only secret names/kinds and route rules.
type Config struct {
	ApprovalTimeout time.Duration
	ApprovalWindow  time.Duration
	// Passthrough holds normalized host patterns allowed to tunnel without
	// interception when PassthroughConfigured is true. An unconfigured list
	// allows every non-route host to pass through.
	Passthrough           []string
	PassthroughConfigured bool
	// PassthroughAudit is "host" (default) or "none". Passthrough tunnels are
	// never decrypted, so only the target host and user can be audited.
	PassthroughAudit string
	Secrets          []SecretDef
	Routes           []Route
}

// SecretDef declares a secret name and kind a route may reference. Values are
// registered through the web UI and stored encrypted in the database.
type SecretDef struct {
	Name string
	Kind string
}

// Inject describes the header added to matched upstream requests. Format is
// a text/template (evaluated with only .Secret and the basic/b64 helpers);
// legacy {secret} formats are accepted and normalized internally.
type Inject struct {
	Header string
	Format string
	tmpl   *template.Template
}

// Route is one validated allow-list rule.
type Route struct {
	Name     string
	Secret   string
	Host     string
	Paths    []string
	Methods  []string
	Inject   Inject
	Approval string // none, once or always
	Audit    bool

	pathPatterns []*regexp.Regexp
}

type fileConfig struct {
	ApprovalTimeout  string       `toml:"approval_timeout"`
	ApprovalWindow   string       `toml:"approval_window"`
	Passthrough      []string     `toml:"passthrough"`
	PassthroughAudit string       `toml:"passthrough_audit"`
	Secrets          []fileSecret `toml:"secrets"`
	Routes           []fileRoute  `toml:"routes"`
}

type fileSecret struct {
	Name string `toml:"name"`
	Kind string `toml:"kind"`
}

type fileInject struct {
	Header string `toml:"header"`
	Format string `toml:"format"`
}

type fileRoute struct {
	Name     string     `toml:"name"`
	Secret   string     `toml:"secret"`
	Host     string     `toml:"host"`
	Paths    []string   `toml:"paths"`
	Methods  []string   `toml:"methods"`
	Inject   fileInject `toml:"inject"`
	Approval string     `toml:"approval"`
	Audit    *bool      `toml:"audit"`
}

// LoadConfig reads a niwac configuration file. A missing file is not an error:
// it yields an empty configuration with default timeouts, no secret-injecting
// routes, and unrestricted (host-audited) passthrough for non-route hosts.
func LoadConfig(path string) (Config, error) {
	if strings.TrimSpace(path) == "" {
		return DefaultConfig(), nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return DefaultConfig(), nil
		}
		return Config{}, fmt.Errorf("read niwac config: %w", err)
	}
	cfg, err := ParseConfig(data)
	if err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

// DefaultConfig has no secret-injecting routes. Non-route hosts pass through
// by default because PassthroughConfigured is false, and each tunnel is
// audited with its host and user.
func DefaultConfig() Config {
	return Config{
		ApprovalTimeout:  DefaultApprovalTimeout,
		ApprovalWindow:   DefaultApprovalWindow,
		PassthroughAudit: DefaultPassthroughAudit,
	}
}

// ParseConfig decodes and strictly validates a niwac TOML document.
func ParseConfig(data []byte) (Config, error) {
	var file fileConfig
	dec := toml.NewDecoder(bytes.NewReader(data))
	// A typo in a route or secret key must fail closed instead of silently
	// changing the allow-list.
	dec.DisallowUnknownFields()
	if err := dec.Decode(&file); err != nil {
		return Config{}, fmt.Errorf("decode niwac config: %w", err)
	}
	cfg := DefaultConfig()
	if strings.TrimSpace(file.ApprovalTimeout) != "" {
		timeout, err := parsePositiveDuration(file.ApprovalTimeout, "approval_timeout")
		if err != nil {
			return Config{}, err
		}
		cfg.ApprovalTimeout = timeout
	}
	if strings.TrimSpace(file.ApprovalWindow) != "" {
		window, err := parsePositiveDuration(file.ApprovalWindow, "approval_window")
		if err != nil {
			return Config{}, err
		}
		cfg.ApprovalWindow = window
	}
	if file.Passthrough != nil {
		patterns, err := normalizePassthrough(file.Passthrough)
		if err != nil {
			return Config{}, err
		}
		cfg.PassthroughConfigured = true
		cfg.Passthrough = patterns
	}
	audit, err := parsePassthroughAudit(file.PassthroughAudit)
	if err != nil {
		return Config{}, err
	}
	cfg.PassthroughAudit = audit
	secrets, declared, err := parseSecrets(file.Secrets)
	if err != nil {
		return Config{}, err
	}
	cfg.Secrets = secrets
	routes, err := normalizeRoutes(file.Routes, declared)
	if err != nil {
		return Config{}, err
	}
	cfg.Routes = routes
	return cfg, nil
}

func parsePositiveDuration(raw, field string) (time.Duration, error) {
	d, err := time.ParseDuration(strings.TrimSpace(raw))
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%s must be a positive duration", field)
	}
	return d, nil
}

func normalizePassthrough(raw []string) ([]string, error) {
	patterns := make([]string, 0, len(raw))
	for i, value := range raw {
		pattern, err := normalizePassthroughPattern(value)
		if err != nil {
			return nil, fmt.Errorf("passthrough #%d: %w", i+1, err)
		}
		patterns = append(patterns, pattern)
	}
	return patterns, nil
}

func parsePassthroughAudit(raw string) (string, error) {
	auditMode := strings.ToLower(strings.TrimSpace(raw))
	if auditMode == "" {
		auditMode = DefaultPassthroughAudit
	}
	switch auditMode {
	case PassthroughAuditHost, PassthroughAuditNone:
		return auditMode, nil
	default:
		return "", fmt.Errorf("passthrough_audit must be %q or %q", PassthroughAuditHost, PassthroughAuditNone)
	}
}

func parseSecrets(entries []fileSecret) ([]SecretDef, map[string]string, error) {
	declared := make(map[string]string, len(entries))
	var secrets []SecretDef
	for i, entry := range entries {
		name := strings.TrimSpace(entry.Name)
		if !secretNamePattern.MatchString(name) {
			return nil, nil, fmt.Errorf("secret #%d: invalid name %q", i+1, entry.Name)
		}
		if _, exists := declared[name]; exists {
			return nil, nil, fmt.Errorf("secret #%d: duplicate name %q", i+1, name)
		}
		kind := strings.TrimSpace(entry.Kind)
		if kind == "" {
			kind = DefaultSecretKind
		}
		if kind != DefaultSecretKind {
			return nil, nil, fmt.Errorf("secret %q: unsupported kind %q", name, entry.Kind)
		}
		declared[name] = kind
		secrets = append(secrets, SecretDef{Name: name, Kind: kind})
	}
	return secrets, declared, nil
}

func normalizeRoutes(entries []fileRoute, declared map[string]string) ([]Route, error) {
	var routes []Route
	for i, entry := range entries {
		route, err := normalizeRoute(entry, declared)
		if err != nil {
			return nil, fmt.Errorf("route #%d: %w", i+1, err)
		}
		routes = append(routes, route)
	}
	return routes, nil
}

func normalizeRoute(entry fileRoute, declared map[string]string) (Route, error) {
	secret := strings.TrimSpace(entry.Secret)
	if secret == "" {
		return Route{}, fmt.Errorf("secret is required")
	}
	if _, ok := declared[secret]; !ok {
		return Route{}, fmt.Errorf("secret %q is not declared in [[secrets]]", secret)
	}
	host := strings.ToLower(strings.TrimSpace(entry.Host))
	if err := validateRouteHost(host); err != nil {
		return Route{}, fmt.Errorf("host %q: %w", entry.Host, err)
	}
	paths, patterns, err := normalizeRoutePaths(entry.Paths)
	if err != nil {
		return Route{}, err
	}
	methods, err := normalizeRouteMethods(entry.Methods)
	if err != nil {
		return Route{}, err
	}
	inject, err := normalizeRouteInject(entry.Inject)
	if err != nil {
		return Route{}, err
	}
	approval, err := normalizeRouteApproval(entry.Approval)
	if err != nil {
		return Route{}, err
	}
	// Auditing is mandatory: every proxied request is recorded, so the field
	// is accepted as documentation but cannot turn auditing off.
	if entry.Audit != nil && !*entry.Audit {
		return Route{}, fmt.Errorf("audit cannot be disabled: every proxied request is audited")
	}
	audit := true
	name := strings.TrimSpace(entry.Name)
	if name == "" {
		name = secret + "@" + host
	}
	if len(name) > 100 || strings.ContainsAny(name, "\r\n\x00") {
		return Route{}, fmt.Errorf("invalid route name")
	}
	return Route{
		Name: name, Secret: secret, Host: host, Paths: paths, Methods: methods,
		Inject: inject, Approval: approval, Audit: audit,
		pathPatterns: patterns,
	}, nil
}

func normalizeRoutePaths(rawPaths []string) ([]string, []*regexp.Regexp, error) {
	if len(rawPaths) == 0 {
		return nil, nil, fmt.Errorf("paths must list at least one pattern")
	}
	paths := make([]string, 0, len(rawPaths))
	patterns := make([]*regexp.Regexp, 0, len(rawPaths))
	for _, raw := range rawPaths {
		pattern := strings.TrimSpace(raw)
		if pattern == "" {
			return nil, nil, fmt.Errorf("path pattern %q must be \"*\" or a path", raw)
		}
		if pattern != "*" && !strings.HasPrefix(pattern, "/") {
			pattern = "/" + pattern
		}
		re, err := compilePathPattern(pattern)
		if err != nil {
			return nil, nil, fmt.Errorf("path pattern %q: %w", raw, err)
		}
		paths = append(paths, pattern)
		patterns = append(patterns, re)
	}
	return paths, patterns, nil
}

func normalizeRouteMethods(rawMethods []string) ([]string, error) {
	if len(rawMethods) == 0 {
		return nil, fmt.Errorf("methods must list at least one HTTP method")
	}
	methods := make([]string, 0, len(rawMethods))
	seenMethods := make(map[string]bool, len(rawMethods))
	for _, raw := range rawMethods {
		method := strings.ToUpper(strings.TrimSpace(raw))
		if !methodPattern.MatchString(method) {
			return nil, fmt.Errorf("invalid method %q", raw)
		}
		if !seenMethods[method] {
			seenMethods[method] = true
			methods = append(methods, method)
		}
	}
	return methods, nil
}

func normalizeRouteInject(in fileInject) (Inject, error) {
	header := strings.TrimSpace(in.Header)
	if header == "" {
		header = DefaultInjectHeader
	}
	if !headerNamePattern.MatchString(header) {
		return Inject{}, fmt.Errorf("invalid inject header %q", in.Header)
	}
	format := in.Format
	if strings.TrimSpace(format) == "" {
		format = DefaultInjectFormat
	}
	injectTmpl, err := compileInjectTemplate(format)
	if err != nil {
		return Inject{}, err
	}
	return Inject{Header: header, Format: format, tmpl: injectTmpl}, nil
}

func normalizeRouteApproval(raw string) (string, error) {
	approval := strings.ToLower(strings.TrimSpace(raw))
	if approval == "" {
		approval = "none"
	}
	switch approval {
	case "none", "once", "always":
		return approval, nil
	default:
		return "", fmt.Errorf("approval must be none, once or always")
	}
}

// normalizePassthroughPattern validates a host pattern for the passthrough
// allow-list. Patterns match the CONNECT target hostname (ports are ignored):
// "*" matches any sequence, so "*.opencode.ai" matches subdomains but not the
// apex "opencode.ai". IPv4/IPv6 literals (optionally bracketed for IPv6) match
// exactly.
func normalizePassthroughPattern(raw string) (string, error) {
	pattern := strings.ToLower(strings.TrimSpace(raw))
	if pattern == "" {
		return "", fmt.Errorf("host pattern must not be empty")
	}
	if strings.Contains(pattern, "://") || strings.ContainsAny(pattern, "/\\ \t\r\n\x00?#@") {
		return "", fmt.Errorf("host pattern %q must not contain a scheme, path, port, or whitespace", raw)
	}
	if strings.HasPrefix(pattern, "[") && strings.HasSuffix(pattern, "]") {
		return normalizeBracketedHostPattern(pattern, raw)
	}
	if strings.Contains(pattern, ":") {
		if net.ParseIP(pattern) == nil {
			return "", fmt.Errorf("host pattern %q must not include a port", raw)
		}
		return pattern, nil
	}
	if err := validateHostPatternChars(pattern, raw); err != nil {
		return "", err
	}
	return pattern, nil
}

func normalizeBracketedHostPattern(pattern, raw string) (string, error) {
	inner := strings.TrimSuffix(strings.TrimPrefix(pattern, "["), "]")
	ip := net.ParseIP(inner)
	if ip == nil || ip.To4() != nil {
		return "", fmt.Errorf("bracketed host pattern %q must be an IPv6 literal", raw)
	}
	return inner, nil
}

func validateHostPatternChars(pattern, raw string) error {
	for _, r := range pattern {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' || r == '*' {
			continue
		}
		return fmt.Errorf("invalid character %q in host pattern %q", r, raw)
	}
	return nil
}

// AllowsPassthrough reports whether host may be tunneled without TLS
// interception. When no passthrough list was configured, every non-route host
// is allowed.
func (c Config) AllowsPassthrough(host string) bool {
	if !c.PassthroughConfigured {
		return true
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	for _, pattern := range c.Passthrough {
		if matchHostPattern(pattern, host) {
			return true
		}
	}
	return false
}

// matchHostPattern matches a lowercased host against a validated pattern where
// "*" matches any sequence of characters (including dots).
func matchHostPattern(pattern, host string) bool {
	if !strings.Contains(pattern, "*") {
		return pattern == host
	}
	parts := strings.Split(pattern, "*")
	if !strings.HasPrefix(pattern, "*") {
		if !strings.HasPrefix(host, parts[0]) {
			return false
		}
		host = host[len(parts[0]):]
		parts = parts[1:]
	} else {
		parts = parts[1:]
	}
	if !strings.HasSuffix(pattern, "*") {
		last := parts[len(parts)-1]
		if !strings.HasSuffix(host, last) {
			return false
		}
		host = host[:len(host)-len(last)]
		parts = parts[:len(parts)-1]
	}
	for _, part := range parts {
		idx := strings.Index(host, part)
		if idx < 0 {
			return false
		}
		host = host[idx+len(part):]
	}
	return true
}

// validateRouteHost accepts a hostname or IP literal with an optional port.
// IPv6 literals must be bracketed so host:port splitting is unambiguous.
func validateRouteHost(host string) error {
	if host == "" || strings.Contains(host, "://") || strings.ContainsAny(host, "/ \t\r\n\x00") {
		return fmt.Errorf("must be a hostname with optional port")
	}
	if strings.HasPrefix(host, "[") {
		h, p, err := net.SplitHostPort(host)
		if err != nil {
			if !strings.HasSuffix(host, "]") {
				return fmt.Errorf("invalid bracketed IPv6 host")
			}
			h = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
			p = ""
		}
		if ip := net.ParseIP(h); ip == nil || ip.To4() != nil {
			return fmt.Errorf("bracketed host must be an IPv6 literal")
		}
		if p != "" {
			return validateRoutePort(p)
		}
		return nil
	}
	if h, p, err := net.SplitHostPort(host); err == nil {
		if h == "" {
			return fmt.Errorf("hostname is required")
		}
		if ip := net.ParseIP(h); ip != nil && ip.To4() == nil {
			return fmt.Errorf("IPv6 hosts must be bracketed")
		}
		return validateRoutePort(p)
	}
	if strings.Contains(host, ":") {
		return fmt.Errorf("invalid host or port")
	}
	return nil
}

func validateRoutePort(port string) error {
	n, err := strconv.Atoi(port)
	if err != nil || n <= 0 || n > 65535 {
		return fmt.Errorf("port must be between 1 and 65535")
	}
	return nil
}

func compilePathPattern(pattern string) (*regexp.Regexp, error) {
	var b strings.Builder
	b.WriteString("^")
	if pattern == "*" {
		b.WriteString(".*")
	} else {
		for _, r := range pattern {
			if r == '*' {
				b.WriteString(".*")
				continue
			}
			b.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	b.WriteString("$")
	return regexp.Compile(b.String())
}

// MatchPath reports whether path matches one of the route's path patterns.
func (r Route) MatchPath(path string) bool {
	if path == "" {
		path = "/"
	}
	for _, re := range r.pathPatterns {
		if re.MatchString(path) {
			return true
		}
	}
	return false
}

// MatchMethod reports whether method is allowed by the route.
func (r Route) MatchMethod(method string) bool {
	method = strings.ToUpper(strings.TrimSpace(method))
	for _, allowed := range r.Methods {
		if allowed == method {
			return true
		}
	}
	return false
}

// MatchHost reports whether the CONNECT authority host:port matches the route.
// A route host without a port matches the hostname on any port; a route host
// with an explicit port must match that port too.
func (r Route) MatchHost(host, port string) bool {
	routeHost := strings.ToLower(r.Host)
	host = strings.ToLower(host)
	if strings.HasPrefix(routeHost, "[") {
		if strings.HasSuffix(routeHost, "]") {
			return routeHost == "["+host+"]"
		}
		return routeHost == "["+host+"]:"+port
	}
	if h, p, err := net.SplitHostPort(routeHost); err == nil {
		return h == host && p == port
	}
	return routeHost == host
}

// RouteKey uniquely identifies a route for approval grants.
func (r Route) RouteKey() string {
	return r.Secret + "\x00" + r.Host + "\x00" + strings.Join(r.Paths, ",") + "\x00" + strings.Join(r.Methods, ",")
}

// HTTPHeader returns the configured injection header name.
func (r Route) HTTPHeader() string { return r.Inject.Header }
