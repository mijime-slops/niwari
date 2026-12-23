package imageupdate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	defaultEnvFile     = "~/.config/niwari/image-update.env"
	defaultStateDir    = "~/.local/state/niwari-image-update"
	otariStable        = "docker.io/mzdotai/otari:latest"
	otariDefaultHealth = "http://127.0.0.1:8000/api/v1/health"
	openCodeStable     = "localhost/opencode-dev:local"
	dshStable          = "localhost/dsh-web:local"
	defaultDshRepo     = "https://github.com/shiguredo/deepseek-harness.git"
	defaultDshCommit   = "75539d934ed5330a946b964264b77f323f5f5695"
	openCodeRepoAPI    = "https://api.github.com/repos/anomalyco/opencode/releases/latest"
	openCodeBasePrefix = "ghcr.io/anomalyco/opencode:"
)

var managedTagPrefixes = []string{
	"localhost/otari-release:",
	"localhost/opencode-dev:release-",
	"localhost/opencode-dev:candidate-",
	"localhost/dsh-web:release-",
	"localhost/dsh-web:candidate-",
}

const dshPreflightPatch = `[
  {
    "id": "llm-pi-ai",
    "config": {
      "providers": {
        "niwari": {
          "displayName": "Niwari / Otari",
          "api": "openai-completions",
          "baseURL": "http://127.0.0.1:1/v1",
          "apiKeyEnv": "NIWARI_LLM_API_KEY",
          "headers": { "x-opencode-session": "ses_niwari_preflight" },
          "models": [
            { "id": "preflight-model", "name": "preflight-model", "contextWindow": 200000, "maxTokens": 32768 }
          ]
        }
      }
    }
  },
  { "id": "agent-default-model", "config": { "provider": "niwari", "model": "preflight-model" } }
]
`

const dshLaunch = `mkdir -p /data/tmp /data/workspace; cd /data/workspace; ` +
	`ip="$(ip -4 -o addr show scope global | awk '{split($4,a,"/"); print a[1]; exit}')"; ` +
	`[ -n "$ip" ] || exit 1; ` +
	`exec dsh --profile web --patch /config/dsh-provider.patch.yml --no-open ` +
	`--host "$ip" --port "$NIWARI_PORT" --public-url "$NIWARI_PUBLIC_URL" ` +
	`--trusted-host "$NIWARI_TRUSTED_HOST"`

// Command describes one external command invocation.
type Command struct {
	Name    string
	Args    []string
	Dir     string
	Env     []string
	Timeout time.Duration
	Stdout  io.Writer
	Stderr  io.Writer
}

// CommandResult is the captured output and exit status of a command.
type CommandResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

// Executor runs external commands; tests can substitute a fake.
type Executor interface {
	Run(Command) (CommandResult, error)
}

type systemExecutor struct{}

func (systemExecutor) Run(c Command) (CommandResult, error) {
	ctx := context.Background()
	var cancel context.CancelFunc
	if c.Timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, c.Timeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, c.Name, c.Args...)
	cmd.Dir = c.Dir
	if c.Env != nil {
		cmd.Env = c.Env
	}
	var stdout, stderr bytes.Buffer
	if c.Stdout != nil {
		cmd.Stdout = c.Stdout
	} else {
		cmd.Stdout = &stdout
	}
	if c.Stderr != nil {
		cmd.Stderr = c.Stderr
	} else {
		cmd.Stderr = &stderr
	}
	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return CommandResult{}, context.DeadlineExceeded
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return CommandResult{Stdout: stdout.String(), Stderr: stderr.String(), ExitCode: exitErr.ExitCode()}, nil
		}
		return CommandResult{}, err
	}
	return CommandResult{Stdout: stdout.String(), Stderr: stderr.String()}, nil
}

// Options carries process dependencies; zero values use the real process.
type Options struct {
	Stdout        io.Writer
	Stderr        io.Writer
	Getenv        func(string) string
	LookupEnv     func(string) (string, bool)
	UserHomeDir   func() (string, error)
	UID           func() int
	Now           func() time.Time
	Executor      Executor
	HTTPTransport http.RoundTripper
	RepoRoot      string
	OpenCodeURL   string
}

func (o Options) withDefaults() Options {
	if o.Stdout == nil {
		o.Stdout = os.Stdout
	}
	if o.Stderr == nil {
		o.Stderr = os.Stderr
	}
	if o.Getenv == nil {
		o.Getenv = os.Getenv
	}
	if o.LookupEnv == nil {
		o.LookupEnv = os.LookupEnv
	}
	if o.UserHomeDir == nil {
		o.UserHomeDir = os.UserHomeDir
	}
	if o.UID == nil {
		o.UID = os.Getuid
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Executor == nil {
		o.Executor = systemExecutor{}
	}
	if o.OpenCodeURL == "" {
		o.OpenCodeURL = openCodeRepoAPI
	}
	return o
}

type updateError struct {
	message    string
	rolledBack bool
}

func (e *updateError) Error() string { return e.message }

func newUpdateError(message string) error { return &updateError{message: message} }

func isUpdateError(err error) bool {
	var target *updateError
	return errors.As(err, &target)
}

func isRolledBack(err error) bool {
	var target *updateError
	return errors.As(err, &target) && target.rolledBack
}

type field struct {
	Key   string
	Value any
}

type outcome struct {
	status string
	fields []field
}

type logRecord struct {
	Time    string
	Service string
	Status  string
	Message string
	Extra   []field
}

// jsonObjectWriter assembles a JSON object without HTML escaping and without
// sorting keys, preserving field order for log and state records.
type jsonObjectWriter struct {
	buf   bytes.Buffer
	first bool
}

func newJSONObjectWriter() *jsonObjectWriter {
	w := &jsonObjectWriter{first: true}
	w.buf.WriteByte('{')
	return w
}

func (w *jsonObjectWriter) write(key string, value any) error {
	if !w.first {
		w.buf.WriteByte(',')
	}
	w.first = false
	keyBytes, _ := json.Marshal(key)
	w.buf.Write(keyBytes)
	w.buf.WriteByte(':')
	valueBytes, err := marshalNoEscape(value)
	if err != nil {
		return err
	}
	w.buf.Write(valueBytes)
	return nil
}

func (w *jsonObjectWriter) finish() []byte {
	w.buf.WriteByte('}')
	return w.buf.Bytes()
}

func (r logRecord) MarshalJSON() ([]byte, error) {
	w := newJSONObjectWriter()
	if err := w.write("time", r.Time); err != nil {
		return nil, err
	}
	if err := w.write("service", r.Service); err != nil {
		return nil, err
	}
	if err := w.write("status", r.Status); err != nil {
		return nil, err
	}
	if err := w.write("message", r.Message); err != nil {
		return nil, err
	}
	for _, extra := range r.Extra {
		if err := w.write(extra.Key, extra.Value); err != nil {
			return nil, err
		}
	}
	return w.finish(), nil
}

type summary struct {
	Time    string      `json:"time"`
	OK      bool        `json:"ok"`
	Results []logRecord `json:"results"`
}

type imageState struct {
	ImageID   string `json:"image_id"`
	Version   string `json:"version"`
	Source    string `json:"source"`
	Tag       string `json:"tag"`
	UpdatedAt string `json:"updated_at"`
}

type serviceState struct {
	Current      *imageState `json:"current,omitempty"`
	Previous     *imageState `json:"previous,omitempty"`
	RetainedTags []string    `json:"retained_tags,omitempty"`
}

func (s *serviceState) MarshalJSON() ([]byte, error) {
	w := newJSONObjectWriter()
	if s.Current != nil {
		if err := w.write("current", s.Current); err != nil {
			return nil, err
		}
	}
	if s.Previous != nil {
		if err := w.write("previous", s.Previous); err != nil {
			return nil, err
		}
	}
	if s.RetainedTags != nil {
		if err := w.write("retained_tags", s.RetainedTags); err != nil {
			return nil, err
		}
	}
	return w.finish(), nil
}

type state struct {
	Version  int                      `json:"version"`
	Services map[string]*serviceState `json:"services"`
}

type runner struct {
	app       *app
	stateDir  string
	dryRun    bool
	logPath   string
	runsPath  string
	statePath string
	records   []logRecord
	logReady  bool
}

type config struct {
	app    *app
	values map[string]string
}

type buildArg struct {
	key   string
	value string
}

type buildSpec struct {
	file    string
	args    []buildArg
	context string
}

func marshalNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func marshalIndentNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func expandUser(path string, opts Options) string {
	if path == "~" || strings.HasPrefix(path, "~/") {
		home, err := opts.UserHomeDir()
		if err == nil {
			if path == "~" {
				return home
			}
			return filepath.Join(home, path[2:])
		}
	}
	return path
}

func parseEnvFile(path string, opts Options) (map[string]string, error) {
	values := make(map[string]string)
	data, err := os.ReadFile(expandUser(path, opts))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return values, nil
		}
		return nil, err
	}
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || !strings.Contains(line, "=") {
			continue
		}
		key, value, _ := strings.Cut(line, "=")
		value = strings.TrimSpace(value)
		if len(value) >= 2 && value[0] == value[len(value)-1] && (value[0] == '"' || value[0] == '\'') {
			value = value[1 : len(value)-1]
		}
		values[strings.TrimSpace(key)] = value
	}
	return values, nil
}

func newConfig(a *app, envFile string) (*config, error) {
	values, err := parseEnvFile(envFile, a.opts)
	if err != nil {
		return nil, err
	}
	return &config{app: a, values: values}, nil
}

func (c *config) get(name, fallback string) string {
	if value := c.app.opts.Getenv(name); value != "" {
		return value
	}
	if value, ok := c.values[name]; ok {
		return value
	}
	return fallback
}

func (c *config) intValue(name, fallback string) (int, error) {
	raw := c.get(name, fallback)
	value, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0, errors.New("invalid literal for int() with base 10: '" + raw + "'")
	}
	return value, nil
}

func (c *config) podman() string    { return c.get("PODMAN_BIN", "podman") }
func (c *config) systemctl() string { return c.get("SYSTEMCTL_BIN", "systemctl") }
func (c *config) otariHealth() string {
	return c.get("OTARI_HEALTH_URL", otariDefaultHealth)
}
func (c *config) healthTimeout() (int, error) {
	return c.intValue("IMAGE_UPDATE_HEALTH_TIMEOUT", "60")
}
func (c *config) buildTimeout() (int, error) {
	return c.intValue("IMAGE_UPDATE_BUILD_TIMEOUT", "3600")
}
func (c *config) pullTimeout() (int, error) {
	return c.intValue("IMAGE_UPDATE_PULL_TIMEOUT", "1800")
}
func (c *config) dshRepo() string {
	return c.get("DSH_FORK_REPO", defaultDshRepo)
}

func newRunner(a *app, stateDir string, dryRun bool) *runner {
	dir := expandUser(stateDir, a.opts)
	if dir == "" {
		dir = "."
	}
	return &runner{
		app:       a,
		stateDir:  dir,
		dryRun:    dryRun,
		logPath:   filepath.Join(dir, "updates.log"),
		runsPath:  filepath.Join(dir, "runs.jsonl"),
		statePath: filepath.Join(dir, "state.json"),
	}
}

func (r *runner) ensureDir() {
	if r.dryRun || r.logReady {
		return
	}
	if err := os.MkdirAll(r.stateDir, 0o700); err == nil {
		_ = os.Chmod(r.stateDir, 0o700)
		r.logReady = true
	}
}

func appendFile(path, data string, mode os.FileMode) {
	fh, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o666)
	if err != nil {
		return
	}
	_, _ = io.WriteString(fh, data)
	_ = fh.Close()
	_ = os.Chmod(path, mode)
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	if err := os.WriteFile(path, data, 0o666); err != nil {
		return err
	}
	if err := os.Chmod(path, mode); err != nil {
		return err
	}
	return nil
}

func (r *runner) nowISO() string {
	return r.app.now().Format("2006-01-02T15:04:05-07:00")
}

func (r *runner) log(level, message, service string) {
	line := r.nowISO() + " [" + level + "]"
	if service != "" {
		line += " [" + service + "]"
	}
	line += " " + message
	_, _ = io.WriteString(r.app.opts.Stdout, line+"\n")
	if r.dryRun {
		return
	}
	r.ensureDir()
	appendFile(r.logPath, line+"\n", 0o600)
}

func (r *runner) info(message, service string)  { r.log("INFO", message, service) }
func (r *runner) warn(message, service string)  { r.log("WARN", message, service) }
func (r *runner) error(message, service string) { r.log("ERROR", message, service) }

func (r *runner) record(service, status, message string, extras ...field) {
	r.records = append(r.records, logRecord{
		Time:    r.nowISO(),
		Service: service,
		Status:  status,
		Message: message,
		Extra:   append([]field(nil), extras...),
	})
}

func (r *runner) finish() {
	if r.dryRun {
		return
	}
	r.ensureDir()
	failed := false
	for _, rec := range r.records {
		if rec.Status == "failed" || rec.Status == "rolled_back" {
			failed = true
			break
		}
	}
	sum := summary{Time: r.nowISO(), OK: !failed, Results: r.records}
	if line, err := marshalNoEscape(sum); err == nil {
		appendFile(r.runsPath, string(line)+"\n", 0o600)
	}
	data, err := marshalIndentNoEscape(sum)
	if err != nil {
		return
	}
	tmp := r.statePath + ".tmp"
	if err := writeFileAtomic(tmp, data, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, filepath.Join(r.stateDir, "last-run.json"))
}

func loadState(r *runner) (*state, error) {
	raw, err := os.ReadFile(r.statePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &state{Version: 1, Services: map[string]*serviceState{}}, nil
		}
		return nil, newUpdateError("cannot read state file " + r.statePath + ": " + err.Error())
	}
	var generic any
	if err := json.Unmarshal(raw, &generic); err != nil {
		return nil, newUpdateError("cannot read state file " + r.statePath + ": " + err.Error())
	}
	object, ok := generic.(map[string]any)
	if !ok {
		return nil, newUpdateError("unexpected state file format: " + r.statePath)
	}
	services, ok := object["services"].(map[string]any)
	if !ok || services == nil {
		return nil, newUpdateError("unexpected state file format: " + r.statePath)
	}
	var out state
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, newUpdateError("cannot read state file " + r.statePath + ": " + err.Error())
	}
	if out.Services == nil {
		out.Services = map[string]*serviceState{}
	}
	return &out, nil
}

func saveState(r *runner, st *state) error {
	if r.dryRun {
		return nil
	}
	r.ensureDir()
	data, err := marshalIndentNoEscape(st)
	if err != nil {
		return err
	}
	tmp := r.statePath + ".tmp"
	if err := writeFileAtomic(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, r.statePath)
}

func getService(st *state, name string) *serviceState {
	if st == nil || st.Services == nil {
		return nil
	}
	return st.Services[name]
}

func ensureService(st *state, name string) *serviceState {
	if st.Services == nil {
		st.Services = map[string]*serviceState{}
	}
	entry := st.Services[name]
	if entry == nil {
		entry = &serviceState{}
		st.Services[name] = entry
	}
	return entry
}

func stateKeepTags(entry *serviceState) []string {
	if entry == nil {
		return nil
	}
	var tags []string
	seen := map[string]bool{}
	for _, item := range []*imageState{entry.Current, entry.Previous} {
		if item != nil && item.Tag != "" && !seen[item.Tag] {
			seen[item.Tag] = true
			tags = append(tags, item.Tag)
		}
	}
	return tags
}

func (a *app) now() time.Time { return a.opts.Now() }

func (a *app) nowISO() string {
	return a.now().Format("2006-01-02T15:04:05-07:00")
}

func (a *app) buildPrevious(current *imageState, oldID, fallbackSource, oldTag string) *imageState {
	if oldID == "" {
		return nil
	}
	if current != nil && current.ImageID == oldID {
		previous := *current
		previous.Tag = oldTag
		return &previous
	}
	version := "previous"
	source := fallbackSource
	updated := ""
	if current != nil {
		version = current.Version
		source = current.Source
		updated = current.UpdatedAt
	}
	if current == nil {
		updated = a.nowISO()
	}
	return &imageState{
		ImageID:   oldID,
		Version:   version,
		Source:    source,
		Tag:       oldTag,
		UpdatedAt: updated,
	}
}

func (a *app) repoRoot() string {
	if a.opts.RepoRoot != "" {
		return a.opts.RepoRoot
	}
	if exe, err := os.Executable(); err == nil {
		if resolved, err := filepath.EvalSymlinks(exe); err == nil {
			exe = resolved
		}
		root := filepath.Dir(filepath.Dir(exe))
		if info, err := os.Stat(filepath.Join(root, "deploy")); err == nil && info.IsDir() {
			return root
		}
	}
	if cwd, err := os.Getwd(); err == nil {
		if info, err := os.Stat(filepath.Join(cwd, "deploy")); err == nil && info.IsDir() {
			return cwd
		}
		return cwd
	}
	return "."
}

func isNotExist(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist)
}

var _ = defaultDshCommit
