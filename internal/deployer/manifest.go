package deployer

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	toml "github.com/pelletier/go-toml/v2"
)

type SecretRef struct {
	Env  string `toml:"env"`
	Name string `toml:"name"`
}

type rawManifest struct {
	Name           string            `toml:"name"`
	Description    string            `toml:"description"`
	Repo           string            `toml:"repo"`
	TargetBranch   string            `toml:"target_branch"`
	Build          []string          `toml:"build"`
	Test           []string          `toml:"test"`
	Unit           string            `toml:"unit"`
	Units          []string          `toml:"units"`
	Operations     []string          `toml:"operations"`
	DaemonReload   bool              `toml:"daemon_reload"`
	HealthURL      string            `toml:"health_url"`
	HealthMethod   string            `toml:"health_method"`
	HealthTimeout  string            `toml:"health_timeout"`
	HealthInterval string            `toml:"health_interval"`
	BuildTimeout   string            `toml:"build_timeout"`
	RestartTimeout string            `toml:"restart_timeout"`
	Rollback       string            `toml:"rollback"`
	EnvFile        string            `toml:"env_file"`
	Env            map[string]string `toml:"env"`
	Secrets        []SecretRef       `toml:"secret"`
}

// Manifest is a validated host-side service deployment description. It is
// the only place commands, unit names and secret references come from; API
// callers can only name a service and a branch.
type Manifest struct {
	Name           string
	Description    string
	Repo           string
	TargetBranch   string
	Build          []string
	Test           []string
	Unit           string
	Units          []string
	Operations     []string
	DaemonReload   bool
	HealthURL      string
	HealthMethod   string
	HealthTimeout  time.Duration
	HealthInterval time.Duration
	BuildTimeout   time.Duration
	RestartTimeout time.Duration
	Rollback       string
	EnvFile        string
	Env            map[string]string
	Secrets        []SecretRef
}

var (
	serviceNamePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	unitPattern        = regexp.MustCompile(`^[A-Za-z0-9_.@:-]+\.service$`)
	envNamePattern     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	secretNamePattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$`)
	branchPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$`)
)

func parseDuration(name, raw string, def time.Duration) (time.Duration, error) {
	if strings.TrimSpace(raw) == "" {
		return def, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", name, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("%s must be positive", name)
	}
	return d, nil
}

func LoadManifestFile(path string) (*Manifest, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rf rawManifest
	if err := toml.Unmarshal(raw, &rf); err != nil {
		return nil, fmt.Errorf("parse manifest %s: %w", path, err)
	}
	m, err := rf.toManifest()
	if err != nil {
		return nil, fmt.Errorf("manifest %s: %w", path, err)
	}
	if base := filepath.Base(path); base != m.Name+".toml" {
		return nil, fmt.Errorf("manifest %s: file name must be %s.toml", path, m.Name)
	}
	return m, nil
}

func (rf rawManifest) toManifest() (*Manifest, error) {
	m := &Manifest{
		Name:         strings.TrimSpace(rf.Name),
		Description:  strings.TrimSpace(rf.Description),
		Repo:         expandHome(strings.TrimSpace(rf.Repo)),
		TargetBranch: strings.TrimSpace(rf.TargetBranch),
		Build:        append([]string(nil), rf.Build...),
		Test:         append([]string(nil), rf.Test...),
		Unit:         strings.TrimSpace(rf.Unit),
		Units:        cleanStringList(rf.Units),
		Operations:   cleanStringList(rf.Operations),
		DaemonReload: rf.DaemonReload,
		HealthURL:    strings.TrimSpace(rf.HealthURL),
		HealthMethod: strings.ToUpper(strings.TrimSpace(rf.HealthMethod)),
		Rollback:     strings.TrimSpace(rf.Rollback),
		EnvFile:      expandHome(strings.TrimSpace(rf.EnvFile)),
		Env:          rf.Env,
		Secrets:      append([]SecretRef(nil), rf.Secrets...),
	}
	var err error
	if m.HealthTimeout, err = parseDuration("health_timeout", rf.HealthTimeout, 30*time.Second); err != nil {
		return nil, err
	}
	if m.HealthInterval, err = parseDuration("health_interval", rf.HealthInterval, 500*time.Millisecond); err != nil {
		return nil, err
	}
	if m.BuildTimeout, err = parseDuration("build_timeout", rf.BuildTimeout, 10*time.Minute); err != nil {
		return nil, err
	}
	if m.RestartTimeout, err = parseDuration("restart_timeout", rf.RestartTimeout, 60*time.Second); err != nil {
		return nil, err
	}
	if m.HealthMethod == "" {
		m.HealthMethod = "GET"
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *Manifest) Validate() error {
	if err := m.validateBase(); err != nil {
		return err
	}
	if err := m.validateCommandsAndUnits(); err != nil {
		return err
	}
	if err := m.validateRollbackAndHealth(); err != nil {
		return err
	}
	if err := m.validateEnv(); err != nil {
		return err
	}
	if err := m.validateSecrets(); err != nil {
		return err
	}
	return m.validateEnvFile()
}

func (m *Manifest) validateBase() error {
	if !serviceNamePattern.MatchString(m.Name) {
		return fmt.Errorf("name %q must match %s", m.Name, serviceNamePattern.String())
	}
	if m.Repo == "" || !filepath.IsAbs(m.Repo) || strings.ContainsAny(m.Repo, "\r\n\x00") {
		return fmt.Errorf("repo must be an absolute path")
	}
	if m.TargetBranch == "" {
		return fmt.Errorf("target_branch is required")
	}
	if !ValidBranchSyntax(m.TargetBranch) {
		return fmt.Errorf("target_branch %q is not a valid branch name", m.TargetBranch)
	}
	return nil
}

func (m *Manifest) validateCommandsAndUnits() error {
	if len(m.Build) == 0 {
		return fmt.Errorf("build command is required")
	}
	for i, arg := range m.Build {
		if arg == "" || strings.ContainsRune(arg, '\x00') {
			return fmt.Errorf("build argv[%d] is invalid", i)
		}
	}
	for i, arg := range m.Test {
		if arg == "" || strings.ContainsRune(arg, '\x00') {
			return fmt.Errorf("test argv[%d] is invalid", i)
		}
	}
	if !unitPattern.MatchString(m.Unit) {
		return fmt.Errorf("unit %q must be a systemd .service unit name", m.Unit)
	}
	for _, unit := range m.Units {
		if !unitPattern.MatchString(unit) {
			return fmt.Errorf("unit %q must be a systemd .service unit name", unit)
		}
	}
	for _, action := range m.Operations {
		if !ValidUnitAction(action) {
			return fmt.Errorf("operation %q must be restart, start, stop or status", action)
		}
	}
	return nil
}

func (m *Manifest) validateRollbackAndHealth() error {
	if m.Rollback != "git" {
		return fmt.Errorf("rollback must be \"git\"")
	}
	if err := validateHealthURL(m.HealthURL); err != nil {
		return err
	}
	if m.HealthMethod != "GET" && m.HealthMethod != "HEAD" {
		return fmt.Errorf("health_method must be GET or HEAD")
	}
	if m.HealthInterval > m.HealthTimeout {
		return fmt.Errorf("health_interval must not exceed health_timeout")
	}
	if m.BuildTimeout > 2*time.Hour {
		return fmt.Errorf("build_timeout is too long")
	}
	if m.RestartTimeout > 10*time.Minute {
		return fmt.Errorf("restart_timeout is too long")
	}
	return nil
}

func validateHealthURL(raw string) error {
	if raw == "" {
		return fmt.Errorf("health_url is required")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("health_url must be an absolute http or https URL")
	}
	if u.User != nil {
		return fmt.Errorf("health_url must not contain credentials")
	}
	if strings.ContainsAny(raw, "\r\n") {
		return fmt.Errorf("health_url is invalid")
	}
	return nil
}

func (m *Manifest) validateEnv() error {
	for key, value := range m.Env {
		if !envNamePattern.MatchString(key) {
			return fmt.Errorf("env key %q is invalid", key)
		}
		if strings.ContainsAny(value, "\r\n\x00") {
			return fmt.Errorf("env value for %s must be a single line", key)
		}
	}
	return nil
}

func (m *Manifest) validateSecrets() error {
	seenEnv := make(map[string]bool)
	for _, ref := range m.Secrets {
		if !envNamePattern.MatchString(ref.Env) {
			return fmt.Errorf("secret env %q is invalid", ref.Env)
		}
		if !secretNamePattern.MatchString(ref.Name) {
			return fmt.Errorf("secret name %q is invalid", ref.Name)
		}
		if seenEnv[ref.Env] {
			return fmt.Errorf("secret env %s is duplicated", ref.Env)
		}
		if _, dup := m.Env[ref.Env]; dup {
			return fmt.Errorf("env %s is defined both as static and secret", ref.Env)
		}
		seenEnv[ref.Env] = true
	}
	return nil
}

func (m *Manifest) validateEnvFile() error {
	if len(m.Secrets) > 0 && m.EnvFile == "" {
		return fmt.Errorf("env_file is required when secret references are declared")
	}
	if m.EnvFile != "" && (!filepath.IsAbs(m.EnvFile) || strings.ContainsAny(m.EnvFile, "\r\n\x00")) {
		return fmt.Errorf("env_file must be an absolute path")
	}
	return nil
}

// ValidBranchSyntax checks a branch name without consulting git. The engine
// additionally runs git check-ref-format and verifies the branch exists.
func ValidBranchSyntax(branch string) bool {
	if branch == "" || len(branch) > 200 || !branchPattern.MatchString(branch) {
		return false
	}
	if strings.HasPrefix(branch, "-") || strings.HasSuffix(branch, "/") || strings.HasSuffix(branch, ".") || strings.HasSuffix(branch, ".lock") {
		return false
	}
	if strings.Contains(branch, "..") || strings.Contains(branch, "//") || strings.Contains(branch, "@{") || strings.Contains(branch, "\\") {
		return false
	}
	return true
}

// LoadManifests reads every *.toml file under dir. Each file is one service.
func LoadManifests(dir string) (map[string]*Manifest, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read services_dir %s: %w", dir, err)
	}
	out := make(map[string]*Manifest)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".toml") {
			continue
		}
		m, err := LoadManifestFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, err
		}
		if _, dup := out[m.Name]; dup {
			return nil, fmt.Errorf("duplicate service manifest %q", m.Name)
		}
		out[m.Name] = m
	}
	return out, nil
}

func cleanStringList(values []string) []string {
	seen := make(map[string]bool)
	out := make([]string, 0, len(values))
	for _, raw := range values {
		value := strings.TrimSpace(raw)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}

// AllowedUnits returns every systemd user unit this manifest permits direct
// operations on, with the deploy target unit first.
func (m *Manifest) AllowedUnits() []string {
	return cleanStringList(append([]string{m.Unit}, m.Units...))
}

func (m *Manifest) AllowsUnit(unit string) bool {
	for _, allowed := range m.AllowedUnits() {
		if allowed == unit {
			return true
		}
	}
	return false
}

func (m *Manifest) AllowsOperation(action string) bool {
	for _, allowed := range m.Operations {
		if allowed == action {
			return true
		}
	}
	return false
}

// ServiceInfos returns sorted non-secret metadata for all manifests.
func ServiceInfos(manifests map[string]*Manifest) []ServiceInfo {
	infos := make([]ServiceInfo, 0, len(manifests))
	for _, m := range manifests {
		infos = append(infos, ServiceInfo{
			Name:         m.Name,
			Description:  m.Description,
			TargetBranch: m.TargetBranch,
			Unit:         m.Unit,
			Units:        m.AllowedUnits(),
			Operations:   append([]string(nil), m.Operations...),
			Rollback:     m.Rollback,
		})
	}
	sort.Slice(infos, func(i, j int) bool { return infos[i].Name < infos[j].Name })
	return infos
}
