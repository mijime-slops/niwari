// Package modelsync implements the daily OpenCode Go contributor-model sync.
//
// It reads gateway.env (or --env-file), queries the Otari hosted provider
// roster, enables contributor models while filling only missing prices,
// switches off explicitly excluded models, rewrites NIWARI_LLM_MODELS when
// needed, and restarts niwari.service only after changing the model list.
package modelsync

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
)

const (
	defaultProvider = "OpenCode Go"
	managedPattern  = "contributor"
	freePriceInput  = 0.0
	freePriceOutput = 0.0
	paidPriceInput  = 0.10
	paidPriceOutput = 0.20
	httpTimeout     = 30 * time.Second
)

var managedRe = regexp.MustCompile(managedPattern)

// CommandResult is the captured result of running one external command.
type CommandResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

// Options carries the process dependencies; zero values use the real process.
type Options struct {
	Stdout      io.Writer
	Stderr      io.Writer
	Getenv      func(string) string
	UserHomeDir func() (string, error)
	RunCommand  func(name string, args []string, env []string) (CommandResult, error)
	HTTPClient  *http.Client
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
	if o.UserHomeDir == nil {
		o.UserHomeDir = os.UserHomeDir
	}
	if o.RunCommand == nil {
		o.RunCommand = runRealCommand
	}
	if o.HTTPClient == nil {
		o.HTTPClient = &http.Client{}
	}
	return o
}

func runRealCommand(name string, args []string, env []string) (CommandResult, error) {
	cmd := exec.Command(name, args...)
	if env != nil {
		cmd.Env = env
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return CommandResult{Stdout: stdout.String(), Stderr: stderr.String(), ExitCode: exitErr.ExitCode()}, nil
		}
		return CommandResult{}, err
	}
	return CommandResult{Stdout: stdout.String(), Stderr: stderr.String()}, nil
}

type app struct {
	opts Options
}

type row map[string]any

type price struct {
	input  float64
	output float64
}

type action struct {
	name  string
	row   row
	price *price
}

type apiBody struct {
	Enabled     bool     `json:"enabled"`
	InputPrice  *float64 `json:"input_price_per_million,omitempty"`
	OutputPrice *float64 `json:"output_price_per_million,omitempty"`
}

type failure struct {
	message string
}

func (f *failure) Error() string { return f.message }

// Run executes one model-sync invocation and returns the process exit code.
func Run(args []string, opts Options) int {
	opts = opts.withDefaults()
	a := &app{opts: opts}

	fs := flag.NewFlagSet("otari-model-sync", flag.ContinueOnError)
	var usage bytes.Buffer
	fs.SetOutput(&usage)
	fs.Usage = func() { printUsage(&usage, opts) }
	home, _ := opts.UserHomeDir()
	defaultEnvFile := filepath.Join(home, ".config", "niwari", "gateway.env")
	envFile := fs.String("env-file", defaultEnvFile, "gateway env file")
	dryRun := fs.Bool("dry-run", false, "print the plan without writing anything")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, _ = fmt.Fprint(opts.Stdout, usage.String())
			return 0
		}
		_, _ = fmt.Fprint(opts.Stderr, usage.String())
		return 2
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintf(opts.Stderr, "usage: otari-model-sync [-h] [--env-file ENV_FILE] [--dry-run]\n")
		return 2
	}

	if err := a.run(*envFile, *dryRun); err != nil {
		_, _ = fmt.Fprintln(opts.Stderr, "model sync: error: "+err.Error())
		return 1
	}
	return 0
}

func printUsage(w io.Writer, opts Options) {
	home, _ := opts.UserHomeDir()
	envFile := filepath.Join(home, ".config", "niwari", "gateway.env")
	_, _ = fmt.Fprintln(w, "usage: otari-model-sync [-h] [--env-file ENV_FILE] [--dry-run]")
	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintln(w, "Sync OpenCode Go contributor models into Otari and gateway.env.")
	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintln(w, "options:")
	_, _ = fmt.Fprintln(w, "  -h, --help           show this help message and exit")
	_, _ = fmt.Fprintf(w, "  --env-file ENV_FILE  gateway env file (default: %s)\n", envFile)
	_, _ = fmt.Fprintln(w, "  --dry-run            print the plan without writing anything")
}

type syncConfig struct {
	envFile      string
	base         string
	master       string
	provider     string
	exclude      []string
	current      []string
	defaultModel string
}

func (a *app) loadSyncConfig(envFile string) (syncConfig, error) {
	fromFile, err := parseEnvFile(envFile)
	if err != nil {
		return syncConfig{}, err
	}
	cfg := func(name, fallback string) string {
		if value := a.opts.Getenv(name); value != "" {
			return value
		}
		if value, ok := fromFile[name]; ok {
			return value
		}
		return fallback
	}
	conf := syncConfig{
		envFile:      envFile,
		base:         cfg("NIWARI_OTARI_ADMIN_URL", ""),
		master:       cfg("NIWARI_OTARI_MASTER_KEY", ""),
		provider:     cfg("NIWARI_MODEL_SYNC_PROVIDER", defaultProvider),
		exclude:      splitList(cfg("NIWARI_MODEL_SYNC_EXCLUDE", "")),
		current:      splitList(cfg("NIWARI_LLM_MODELS", "")),
		defaultModel: cfg("NIWARI_LLM_MODEL", ""),
	}
	if conf.base == "" {
		conf.base = cfg("NIWARI_LLM_BASE_URL", "")
	}
	if conf.base == "" {
		return syncConfig{}, errors.New("NIWARI_OTARI_ADMIN_URL (or NIWARI_LLM_BASE_URL) is not set")
	}
	if conf.master == "" {
		return syncConfig{}, errors.New("NIWARI_OTARI_MASTER_KEY is not set")
	}
	return conf, nil
}

func (a *app) fetchRosterRows(conf syncConfig) ([]row, error) {
	roster, err := a.api(conf.base, conf.master, http.MethodGet,
		"/hosted-providers/"+pythonQuote(conf.provider)+"/models", nil)
	if err != nil {
		return nil, err
	}
	rows, ok := roster["data"].([]any)
	if !ok {
		encoded, _ := json.Marshal(roster)
		return nil, fmt.Errorf("unexpected roster response from otari: %s", firstRunes(string(encoded), 200))
	}
	parsedRows := make([]row, 0, len(rows))
	for _, item := range rows {
		r, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("unexpected roster row from otari: %v", item)
		}
		if _, ok := r["model"].(string); !ok {
			return nil, fmt.Errorf("unexpected roster row from otari: %v", r)
		}
		parsedRows = append(parsedRows, row(r))
	}
	return parsedRows, nil
}

func managedRosterRows(parsedRows []row, excluded map[string]bool) ([]row, []string) {
	var managedRows []row
	for _, r := range parsedRows {
		name := modelName(r)
		if isManaged(name) && !excluded[name] {
			managedRows = append(managedRows, r)
		}
	}
	sort.SliceStable(managedRows, func(i, j int) bool {
		return modelName(managedRows[i]) < modelName(managedRows[j])
	})
	managedIDs := make([]string, 0, len(managedRows))
	for _, r := range managedRows {
		managedIDs = append(managedIDs, modelName(r))
	}
	return managedRows, managedIDs
}

func buildModelSyncPlan(parsedRows, managedRows []row, excluded map[string]bool) []action {
	var plan []action
	for _, r := range managedRows {
		if truthy(r["enabled"]) {
			continue
		}
		var p *price
		if value, exists := r["input_price_per_million"]; !exists || value == nil {
			name := modelName(r)
			if strings.HasSuffix(name, "-free") {
				p = &price{input: freePriceInput, output: freePriceOutput}
			} else {
				p = &price{input: paidPriceInput, output: paidPriceOutput}
			}
		}
		plan = append(plan, action{name: "enable", row: r, price: p})
	}
	for _, r := range parsedRows {
		name := modelName(r)
		if isManaged(name) && excluded[name] && truthy(r["enabled"]) {
			plan = append(plan, action{name: "disable", row: r})
		}
	}
	return plan
}

func nextModelList(current, managedIDs []string) []string {
	newList := make([]string, 0, len(current)+len(managedIDs))
	for _, name := range current {
		if !isManaged(name) {
			newList = append(newList, name)
		}
	}
	return append(newList, managedIDs...)
}

func (a *app) applyModelSyncPlan(conf syncConfig, plan []action, dryRun bool) error {
	for _, entry := range plan {
		body := apiBody{Enabled: entry.name == "enable"}
		note := ""
		if entry.price != nil {
			in, out := entry.price.input, entry.price.output
			body.InputPrice = &in
			body.OutputPrice = &out
			note = fmt.Sprintf(" (price $%.2f/$%.2f)", in, out)
		}
		prefix := ""
		if dryRun {
			prefix = "[dry-run] "
		}
		_, _ = fmt.Fprintf(a.opts.Stdout, "model sync: %s%s %s on %s%s\n",
			prefix, entry.name, modelName(entry.row), conf.provider, note)
		if dryRun {
			continue
		}
		path := "/hosted-providers/" + pythonQuote(conf.provider) + "/models/" + modelID(entry.row)
		if _, err := a.api(conf.base, conf.master, http.MethodPatch, path, body); err != nil {
			return err
		}
	}
	return nil
}

func (a *app) run(envFile string, dryRun bool) error {
	conf, err := a.loadSyncConfig(envFile)
	if err != nil {
		return err
	}
	parsedRows, err := a.fetchRosterRows(conf)
	if err != nil {
		return err
	}
	excluded := make(map[string]bool, len(conf.exclude))
	for _, name := range conf.exclude {
		excluded[name] = true
	}
	managedRows, managedIDs := managedRosterRows(parsedRows, excluded)
	plan := buildModelSyncPlan(parsedRows, managedRows, excluded)
	newList := nextModelList(conf.current, managedIDs)
	envChanged := !equalStrings(newList, conf.current)

	if envChanged && conf.defaultModel != "" && !containsString(newList, conf.defaultModel) {
		return fmt.Errorf("refusing to drop the default model %s from NIWARI_LLM_MODELS", conf.defaultModel)
	}
	if len(plan) == 0 && !envChanged {
		_, _ = fmt.Fprintf(a.opts.Stdout, "model sync: no changes (managed: %s, excluded: %s)\n",
			orNone(strings.Join(managedIDs, ", ")), orNone(strings.Join(conf.exclude, ", ")))
		return nil
	}
	if err := a.applyModelSyncPlan(conf, plan, dryRun); err != nil {
		return err
	}
	if !envChanged {
		if !dryRun {
			_, _ = fmt.Fprintln(a.opts.Stdout, "model sync: roster updated, gateway.env unchanged")
		}
		return nil
	}

	value := strings.Join(newList, ",")
	prefix := ""
	if dryRun {
		prefix = "[dry-run] "
	}
	_, _ = fmt.Fprintf(a.opts.Stdout, "model sync: %sNIWARI_LLM_MODELS -> %s\n", prefix, value)
	if dryRun {
		return nil
	}
	if err := rewriteEnvLine(conf.envFile, "NIWARI_LLM_MODELS", value); err != nil {
		return err
	}
	return a.restartNiwari()
}

func parseEnvFile(path string) (map[string]string, error) {
	values := make(map[string]string)
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("env file not found: %s", path)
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

func (a *app) api(base, key, method, path string, body any) (map[string]any, error) {
	endpoint := strings.TrimRight(base, "/") + path
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(data)
	}
	ctx, cancel := context.WithTimeout(context.Background(), httpTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return nil, &failure{message: fmt.Sprintf("otari %s %s: %v", method, endpoint, err)}
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.opts.HTTPClient.Do(req)
	if err != nil {
		return nil, &failure{message: fmt.Sprintf("otari %s %s: %v", method, endpoint, unwrapURLError(err))}
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		payload, _ := io.ReadAll(resp.Body)
		detail := firstRunes(strings.ToValidUTF8(string(payload), "\uFFFD"), 300)
		return nil, &failure{message: fmt.Sprintf("otari %s %s -> %d: %s", method, endpoint, resp.StatusCode, detail)}
	}
	payload, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, &failure{message: fmt.Sprintf("otari %s %s: %v", method, endpoint, err)}
	}
	if len(payload) == 0 {
		return map[string]any{}, nil
	}
	var out map[string]any
	if err := json.Unmarshal(payload, &out); err != nil {
		return nil, err
	}
	if out == nil {
		out = map[string]any{}
	}
	return out, nil
}

func unwrapURLError(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		return urlErr.Err
	}
	return err
}

func splitList(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

func isManaged(name string) bool {
	return managedRe.MatchString(name)
}

func modelName(r row) string {
	value, _ := r["model"].(string)
	return value
}

func modelID(r row) string {
	if value, ok := r["id"].(string); ok {
		return value
	}
	if value, ok := r["id"]; ok && value != nil {
		return fmt.Sprint(value)
	}
	return ""
}

func truthy(value any) bool {
	switch v := value.(type) {
	case nil:
		return false
	case bool:
		return v
	case string:
		return v != ""
	case float64:
		return v != 0
	case []any:
		return len(v) > 0
	case map[string]any:
		return len(v) > 0
	default:
		return true
	}
}

func pythonQuote(value string) string {
	// urllib.parse.quote's default safe set is "/" plus RFC 3986 unreserved.
	const hex = "0123456789ABCDEF"
	var out strings.Builder
	for i := 0; i < len(value); i++ {
		ch := value[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
			ch == '_' || ch == '.' || ch == '-' || ch == '~' || ch == '/' {
			out.WriteByte(ch)
			continue
		}
		out.WriteByte('%')
		out.WriteByte(hex[ch>>4])
		out.WriteByte(hex[ch&0x0f])
	}
	return out.String()
}

func orNone(value string) string {
	if value == "" {
		return "none"
	}
	return value
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func containsString(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

func firstRunes(s string, n int) string {
	runes := []rune(s)
	if len(runes) <= n {
		return s
	}
	return string(runes[:n])
}

func rewriteEnvLine(path, key, value string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var out strings.Builder
	replaced := false
	remaining := strings.ReplaceAll(strings.ReplaceAll(string(data), "\r\n", "\n"), "\r", "\n")
	for len(remaining) > 0 {
		idx := strings.IndexByte(remaining, '\n')
		var line string
		if idx < 0 {
			line = remaining
			remaining = ""
		} else {
			line = remaining[:idx+1]
			remaining = remaining[idx+1:]
		}
		if !strings.HasPrefix(strings.TrimLeftFunc(line, unicode.IsSpace), "#") &&
			strings.HasPrefix(strings.TrimSpace(line), key+"=") {
			out.WriteString(key + "=" + value + "\n")
			replaced = true
		} else {
			out.WriteString(line)
		}
	}
	if !replaced {
		out.WriteString(key + "=" + value + "\n")
	}
	tmp := path + ".tmp"
	fh, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o666)
	if err != nil {
		return err
	}
	if _, err := io.WriteString(fh, out.String()); err != nil {
		_ = fh.Close()
		return err
	}
	if err := fh.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp, info.Mode().Perm()); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (a *app) restartNiwari() error {
	env := os.Environ()
	if _, ok := lookupEnv(env, "DBUS_SESSION_BUS_ADDRESS"); !ok {
		env = append(env, fmt.Sprintf("DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/%d/bus", os.Getuid()))
	}
	result, err := a.opts.RunCommand("systemctl", []string{"--user", "restart", "niwari.service"}, env)
	if err != nil {
		return fmt.Errorf("systemctl restart niwari.service failed: %w", err)
	}
	if result.ExitCode != 0 {
		return fmt.Errorf("systemctl restart niwari.service failed: %s", strings.TrimSpace(result.Stderr))
	}
	_, _ = fmt.Fprintln(a.opts.Stdout, "model sync: restarted niwari.service")
	return nil
}

func lookupEnv(env []string, key string) (string, bool) {
	prefix := key + "="
	for _, entry := range env {
		if strings.HasPrefix(entry, prefix) {
			return strings.TrimPrefix(entry, prefix), true
		}
	}
	return "", false
}
