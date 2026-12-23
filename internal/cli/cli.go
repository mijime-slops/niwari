// Package cli implements the niwari-cli command-line client. The client is a
// thin HTTP wrapper around the gateway's token-authenticated APIs; it keeps no
// state of its own beyond an optional ~/.config/niwari/cli.toml default URL and
// token. All output goes to the writer pair passed in Options so tests can
// drive the same code path as the binary.
package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	toml "github.com/pelletier/go-toml/v2"
)

// Version is the CLI build version; release builds can override it with
// -ldflags "-X github.com/mijime-slops/niwari/internal/cli.Version=...".
var Version = "dev"

const (
	exitOK    = 0
	exitError = 1
	exitUsage = 2

	defaultURL = "http://127.0.0.1:8080"
)

// Options carries the process dependencies of the CLI. Zero values fall back
// to the real process environment in Run.
type Options struct {
	Stdin       io.Reader
	Stdout      io.Writer
	Stderr      io.Writer
	Getenv      func(string) string
	UserHomeDir func() (string, error)
}

func (o Options) withDefaults() Options {
	if o.Stdin == nil {
		o.Stdin = os.Stdin
	}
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
	return o
}

// Main runs the CLI with process defaults and returns the process exit code.
func Main(args []string) int {
	return Run(args, Options{})
}

// Run executes one CLI invocation and returns 0 on success, 1 for runtime or
// server errors, and 2 for usage or configuration errors. Diagnostics always
// go to Stderr; successful command output goes to Stdout.
func Run(args []string, opts Options) int {
	opts = opts.withDefaults()
	jsonMode, args := extractJSONFlag(args)

	if len(args) == 0 {
		return reportError(opts.Stderr, jsonMode, &usageError{message: "missing command"}, true)
	}
	for _, arg := range args {
		if arg == "-h" || arg == "--help" {
			printUsage(opts.Stdout)
			return exitOK
		}
	}
	switch args[0] {
	case "help":
		printUsage(opts.Stdout)
		return exitOK
	case "version":
		if jsonMode {
			if err := writeJSONValue(opts.Stdout, map[string]string{"version": Version}); err != nil {
				return reportError(opts.Stderr, jsonMode, err, false)
			}
			return exitOK
		}
		if err := writeString(opts.Stdout, "niwari-cli "+Version+"\n"); err != nil {
			return reportError(opts.Stderr, jsonMode, err, false)
		}
		return exitOK
	}

	cfg, err := loadConfig(opts)
	if err != nil {
		return reportError(opts.Stderr, jsonMode, err, true)
	}
	client := &apiClient{
		baseURL: cfg.URL,
		token:   cfg.Token,
		http:    &http.Client{},
	}
	if err := dispatch(client, opts, jsonMode, args); err != nil {
		var usageErr *usageError
		usage := errors.As(err, &usageErr)
		return reportError(opts.Stderr, jsonMode, err, usage)
	}
	return exitOK
}

// extractJSONFlag removes --json wherever it appears on the command line so
// both "niwari-cli --json status" and "niwari-cli status --json" work.
func extractJSONFlag(args []string) (bool, []string) {
	filtered := make([]string, 0, len(args))
	jsonMode := false
	for _, arg := range args {
		if arg == "--json" {
			jsonMode = true
			continue
		}
		filtered = append(filtered, arg)
	}
	return jsonMode, filtered
}

type usageError struct {
	message string
}

func (e *usageError) Error() string { return e.message }

type apiError struct {
	Status  int
	Message string
}

func (e *apiError) Error() string { return e.Message }

func reportError(stderr io.Writer, jsonMode bool, err error, usage bool) int {
	var apiErr *apiError
	isAPI := errors.As(err, &apiErr)
	if jsonMode {
		payload := map[string]any{"error": err.Error()}
		if isAPI {
			payload["status"] = apiErr.Status
		}
		data, _ := json.Marshal(payload)
		_, _ = stderr.Write(append(data, '\n'))
	} else {
		if isAPI {
			_, _ = fmt.Fprintf(stderr, "niwari-cli: %s (HTTP %d)\n", apiErr.Message, apiErr.Status)
		} else {
			_, _ = fmt.Fprintf(stderr, "niwari-cli: %s\n", err.Error())
		}
	}
	if usage {
		return exitUsage
	}
	return exitError
}

// ---------- Configuration ----------

type config struct {
	URL   string
	Token string
}

type fileConfig struct {
	URL   string `toml:"url"`
	Token string `toml:"token"`
}

// loadConfig resolves the gateway URL and token. Environment variables win
// over ~/.config/niwari/cli.toml, which wins over the gateway default URL.
func loadConfig(opts Options) (config, error) {
	var fromFile fileConfig
	if home, err := opts.UserHomeDir(); err == nil && home != "" {
		path := filepath.Join(home, ".config", "niwari", "cli.toml")
		data, readErr := os.ReadFile(path)
		switch {
		case readErr == nil:
			if err := toml.Unmarshal(data, &fromFile); err != nil {
				return config{}, &usageError{message: fmt.Sprintf("parse %s: %v", path, err)}
			}
		case errors.Is(readErr, os.ErrNotExist):
		default:
			return config{}, &usageError{message: fmt.Sprintf("read %s: %v", path, readErr)}
		}
	}
	gatewayURL := strings.TrimSpace(opts.Getenv("NIWARI_URL"))
	if gatewayURL == "" {
		gatewayURL = strings.TrimSpace(fromFile.URL)
	}
	if gatewayURL == "" {
		gatewayURL = defaultURL
	}
	gatewayURL = strings.TrimRight(gatewayURL, "/")
	if err := validateURL(gatewayURL); err != nil {
		return config{}, err
	}
	token := strings.TrimSpace(opts.Getenv("NIWARI_TOKEN"))
	if token == "" {
		token = strings.TrimSpace(fromFile.Token)
	}
	if token == "" {
		return config{}, &usageError{message: "missing API token: set NIWARI_TOKEN or token in ~/.config/niwari/cli.toml"}
	}
	return config{URL: gatewayURL, Token: token}, nil
}

func validateURL(raw string) error {
	if raw == "" {
		return &usageError{message: "missing gateway URL"}
	}
	lower := strings.ToLower(raw)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		return &usageError{message: fmt.Sprintf("invalid gateway URL %q: must start with http:// or https://", raw)}
	}
	rest := raw[strings.Index(raw, "://")+3:]
	if rest == "" || strings.HasPrefix(rest, "/") {
		return &usageError{message: fmt.Sprintf("invalid gateway URL %q: missing host", raw)}
	}
	if strings.ContainsAny(raw, " \t\r\n") {
		return &usageError{message: fmt.Sprintf("invalid gateway URL %q", raw)}
	}
	return nil
}

// ---------- HTTP client ----------

type apiClient struct {
	baseURL string
	token   string
	http    *http.Client
}

func (c *apiClient) do(method, path string, body io.Reader, contentType string) (*http.Response, error) {
	req, err := http.NewRequest(method, c.baseURL+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	return resp, nil
}

// checkResponse turns a non-2xx response into an apiError carrying the
// gateway's JSON error message when there is one, or the raw status/plain
// body for routes that answer 404 directly.
// callJSON performs a JSON API request. It reports done when --json already
// streamed the raw response, otherwise it checks the status and decodes into out.
func (c *apiClient) callJSON(opts Options, jsonMode bool, method, path string, body io.Reader, contentType string, out any) (done bool, err error) {
	resp, err := c.do(method, path, body, contentType)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if jsonMode {
		return true, emitRawJSON(opts.Stdout, resp)
	}
	if err := checkResponse(resp); err != nil {
		return false, err
	}
	return false, decodeResponse(resp, out)
}

func checkResponse(resp *http.Response) error {
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	message := ""
	var payload struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(raw, &payload) == nil && payload.Error != "" {
		message = payload.Error
	} else {
		text := strings.TrimSpace(string(raw))
		if text != "" && !strings.HasPrefix(text, "<") && len(text) <= 300 {
			message = text
		}
	}
	if message == "" {
		message = resp.Status
	}
	return &apiError{Status: resp.StatusCode, Message: message}
}

func decodeResponse(resp *http.Response, out any) error {
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return fmt.Errorf("decode server response: %w", err)
	}
	return nil
}

func writeJSONValue(w io.Writer, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return writeBytes(w, append(data, '\n'))
}

func writeString(w io.Writer, s string) error {
	_, err := io.WriteString(w, s)
	return err
}

func writeBytes(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

// emitRawJSON validates and forwards a server JSON body verbatim in --json
// mode so scripts see the exact gateway response.
func emitRawJSON(w io.Writer, resp *http.Response) error {
	if err := checkResponse(resp); err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	trimmed := bytes.TrimSpace(raw)
	if !json.Valid(trimmed) {
		return fmt.Errorf("server returned a non-JSON response")
	}
	if err := writeBytes(w, trimmed); err != nil {
		return err
	}
	return writeString(w, "\n")
}

// ---------- Argument parsing ----------

// parseCommandArgs splits positionals from a small set of value flags. Flags
// may appear anywhere, and "--" stops flag parsing. aliases maps every accepted
// spelling (e.g. "-o" and "--output") to its canonical key.
func parseCommandArgs(args []string, aliases map[string]string) ([]string, map[string]string, error) {
	positionals := make([]string, 0, len(args))
	flags := make(map[string]string)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positionals = append(positionals, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			positionals = append(positionals, arg)
			continue
		}
		name, value, hasValue := strings.Cut(arg, "=")
		canonical, ok := aliases[name]
		if !ok {
			return nil, nil, &usageError{message: fmt.Sprintf("unknown flag %q", name)}
		}
		if !hasValue {
			if i+1 >= len(args) {
				return nil, nil, &usageError{message: fmt.Sprintf("flag %s needs a value", name)}
			}
			i++
			value = args[i]
		}
		flags[canonical] = value
	}
	return positionals, flags, nil
}

func wantPositionals(args []string, count int, cmd string) ([]string, error) {
	positionals, _, err := parseCommandArgs(args, nil)
	if err != nil {
		return nil, err
	}
	if len(positionals) != count {
		return nil, &usageError{message: fmt.Sprintf("%s expects %d argument(s), got %d", cmd, count, len(positionals))}
	}
	return positionals, nil
}

func printUsage(w io.Writer) {
	_, _ = io.WriteString(w, usageText)
}

const usageText = `niwari-cli - command-line client for Niwari

Usage:
  niwari-cli [--json] <command> [args]

Connection:
  NIWARI_URL    gateway base URL (default http://127.0.0.1:8080)
  NIWARI_TOKEN  API token issued from Settings -> API tokens
  ~/.config/niwari/cli.toml may set url and token; environment wins.

Commands:
  status
  deploy request <service> <branch> [--reason <text>]
  deploy list
  deploy show <id>
  deploy approve <id>
  deploy reject <id>
  transfer put <file> [--name <remote>]
  transfer get <name> [-o <file>]
  transfer list
  transfer rm <name>
  secret list
  secret set <name>                (value read from stdin only)
  secret rm <name>
  env list
  env set <key> <value>
  env rm <key>
  token list [--user <username>]
  token create [<name>] [--user <username>] [--expiry 30d|90d|unlimited]
  token revoke <id> [--user <username>]
  token rm <id> [--user <username>]
  approvals [list]
  approvals approve <id>
  approvals reject <id>
  version
  help

Global options:
  --json    print machine-readable JSON output (errors as JSON on stderr)
`

// dispatch routes validated arguments to one command implementation.
func dispatch(client *apiClient, opts Options, jsonMode bool, args []string) error {
	switch args[0] {
	case "status":
		return cmdStatus(client, opts, jsonMode, args[1:])
	case "deploy":
		return cmdDeploy(client, opts, jsonMode, args[1:])
	case "transfer":
		return cmdTransfer(client, opts, jsonMode, args[1:])
	case "secret":
		return cmdSecret(client, opts, jsonMode, args[1:])
	case "env":
		return cmdEnv(client, opts, jsonMode, args[1:])
	case "token":
		return cmdToken(client, opts, jsonMode, args[1:])
	case "approvals":
		return cmdApprovals(client, opts, jsonMode, args[1:])
	default:
		return &usageError{message: fmt.Sprintf("unknown command %q", args[0])}
	}
}
