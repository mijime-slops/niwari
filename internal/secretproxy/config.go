// Package secretproxy implements niwac, the host-side HTTPS intercepting proxy
// that injects Niwari-managed secrets into requests from a user's containers.
//
// The proxy is an explicit allow-list, not a general egress proxy: every
// requested host, path and method must match a configured route, otherwise
// the request is denied. Each user authenticates with an opaque proxy token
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
	CAFileName             = "ca.pem"
	CAKeyFileName          = "ca-key.pem"
	tokenKeyFileName       = "token.key"
	CAContainerPath        = "/etc/niwac-ca.pem"
	BinContainerPath       = "/usr/local/bin/niwac"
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
	Secrets         []SecretDef
	Routes          []Route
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
	ApprovalTimeout string       `toml:"approval_timeout"`
	ApprovalWindow  string       `toml:"approval_window"`
	Secrets         []fileSecret `toml:"secrets"`
	Routes          []fileRoute  `toml:"routes"`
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
// it yields an empty configuration with default timeouts, which denies every
// proxied request.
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

// DefaultConfig is the empty deny-all configuration.
func DefaultConfig() Config {
	return Config{ApprovalTimeout: DefaultApprovalTimeout, ApprovalWindow: DefaultApprovalWindow}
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
	var err error
	if strings.TrimSpace(file.ApprovalTimeout) != "" {
		cfg.ApprovalTimeout, err = time.ParseDuration(strings.TrimSpace(file.ApprovalTimeout))
		if err != nil || cfg.ApprovalTimeout <= 0 {
			return Config{}, fmt.Errorf("approval_timeout must be a positive duration")
		}
	}
	if strings.TrimSpace(file.ApprovalWindow) != "" {
		cfg.ApprovalWindow, err = time.ParseDuration(strings.TrimSpace(file.ApprovalWindow))
		if err != nil || cfg.ApprovalWindow <= 0 {
			return Config{}, fmt.Errorf("approval_window must be a positive duration")
		}
	}
	declared := make(map[string]string, len(file.Secrets))
	for i, entry := range file.Secrets {
		name := strings.TrimSpace(entry.Name)
		if !secretNamePattern.MatchString(name) {
			return Config{}, fmt.Errorf("secret #%d: invalid name %q", i+1, entry.Name)
		}
		if _, exists := declared[name]; exists {
			return Config{}, fmt.Errorf("secret #%d: duplicate name %q", i+1, name)
		}
		kind := strings.TrimSpace(entry.Kind)
		if kind == "" {
			kind = DefaultSecretKind
		}
		if kind != DefaultSecretKind {
			return Config{}, fmt.Errorf("secret %q: unsupported kind %q", name, entry.Kind)
		}
		declared[name] = kind
		cfg.Secrets = append(cfg.Secrets, SecretDef{Name: name, Kind: kind})
	}
	for i, entry := range file.Routes {
		route, err := normalizeRoute(entry, declared)
		if err != nil {
			return Config{}, fmt.Errorf("route #%d: %w", i+1, err)
		}
		cfg.Routes = append(cfg.Routes, route)
	}
	return cfg, nil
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
	if len(entry.Paths) == 0 {
		return Route{}, fmt.Errorf("paths must list at least one pattern")
	}
	paths := make([]string, 0, len(entry.Paths))
	patterns := make([]*regexp.Regexp, 0, len(entry.Paths))
	for _, raw := range entry.Paths {
		pattern := strings.TrimSpace(raw)
		if pattern == "" {
			return Route{}, fmt.Errorf("path pattern %q must be \"*\" or a path", raw)
		}
		if pattern != "*" && !strings.HasPrefix(pattern, "/") {
			pattern = "/" + pattern
		}
		re, err := compilePathPattern(pattern)
		if err != nil {
			return Route{}, fmt.Errorf("path pattern %q: %w", raw, err)
		}
		paths = append(paths, pattern)
		patterns = append(patterns, re)
	}
	if len(entry.Methods) == 0 {
		return Route{}, fmt.Errorf("methods must list at least one HTTP method")
	}
	methods := make([]string, 0, len(entry.Methods))
	seenMethods := make(map[string]bool, len(entry.Methods))
	for _, raw := range entry.Methods {
		method := strings.ToUpper(strings.TrimSpace(raw))
		if !methodPattern.MatchString(method) {
			return Route{}, fmt.Errorf("invalid method %q", raw)
		}
		if !seenMethods[method] {
			seenMethods[method] = true
			methods = append(methods, method)
		}
	}
	header := strings.TrimSpace(entry.Inject.Header)
	if header == "" {
		header = DefaultInjectHeader
	}
	if !headerNamePattern.MatchString(header) {
		return Route{}, fmt.Errorf("invalid inject header %q", entry.Inject.Header)
	}
	format := entry.Inject.Format
	if strings.TrimSpace(format) == "" {
		format = DefaultInjectFormat
	}
	injectTmpl, err := compileInjectTemplate(format)
	if err != nil {
		return Route{}, err
	}
	approval := strings.ToLower(strings.TrimSpace(entry.Approval))
	if approval == "" {
		approval = "none"
	}
	switch approval {
	case "none", "once", "always":
	default:
		return Route{}, fmt.Errorf("approval must be none, once or always")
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
		Inject: Inject{Header: header, Format: format, tmpl: injectTmpl}, Approval: approval, Audit: audit,
		pathPatterns: patterns,
	}, nil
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
