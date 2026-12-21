// Command niwac is the small container-side companion of Niwari's secret
// proxy. It reports whether the host proxy is reachable and its CA is
// installed, and can print shell export lines for the proxy environment.
//
// The binary never reads secret values: the control API only returns route
// metadata, CA fingerprints and non-secret initial environment variables.
package main

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
)

const (
	controlHost     = "niwac.internal"
	defaultCAPath   = "/etc/niwac-ca.pem"
	controlTimeout  = 10 * time.Second
	statusProxyFail = "unreachable"
)

type statusResponse struct {
	OK            bool          `json:"ok"`
	CAFingerprint string        `json:"ca_sha256"`
	Routes        []routeStatus `json:"routes"`
	EnvKeys       []string      `json:"env_keys"`
}

type routeStatus struct {
	Name     string   `json:"name"`
	Secret   string   `json:"secret"`
	Host     string   `json:"host"`
	Paths    []string `json:"paths"`
	Methods  []string `json:"methods"`
	Approval string   `json:"approval"`
}

type envResponse struct {
	Vars []envVar `json:"vars"`
}

type envVar struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func usage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "usage: niwac status | niwac env")
	_, _ = fmt.Fprintln(w, "  status  check the secret proxy, CA and visible routes")
	_, _ = fmt.Fprintln(w, "  env     print shell export lines for the proxy environment")
}

func run(args []string, stdout, stderr io.Writer) int {
	command := "status"
	if len(args) > 0 {
		command = args[0]
	}
	switch command {
	case "status":
		if err := runStatus(stdout); err != nil {
			_, _ = fmt.Fprintln(stderr, "niwac:", err)
			return 1
		}
		return 0
	case "env":
		if err := runEnv(stdout); err != nil {
			_, _ = fmt.Fprintln(stderr, "niwac:", err)
			return 1
		}
		return 0
	case "-h", "--help", "help":
		usage(stdout)
		return 0
	default:
		usage(stderr)
		return 2
	}
}

func envValue(keys ...string) string {
	for _, key := range keys {
		if value := strings.TrimSpace(os.Getenv(key)); value != "" {
			return value
		}
	}
	return ""
}

func configuredProxyURL() (*url.URL, error) {
	raw := envValue("https_proxy", "HTTPS_PROXY")
	if raw == "" {
		return nil, fmt.Errorf("https_proxy is not set")
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return nil, fmt.Errorf("https_proxy is not a valid proxy URL")
	}
	return parsed, nil
}

func configuredCAPath() string {
	if path := envValue("NIWAC_CA_FILE", "GIT_SSL_CAINFO", "SSL_CERT_FILE"); path != "" {
		return path
	}
	return defaultCAPath
}

func proxyClient(proxyURL *url.URL) *http.Client {
	return &http.Client{
		Timeout: controlTimeout,
		Transport: &http.Transport{
			Proxy:               http.ProxyURL(proxyURL),
			ForceAttemptHTTP2:   false,
			MaxIdleConns:        2,
			IdleConnTimeout:     30 * time.Second,
			TLSHandshakeTimeout: controlTimeout,
		},
	}
}

func getControlJSON(client *http.Client, path string, out any) error {
	req, err := http.NewRequest(http.MethodGet, "http://"+controlHost+path, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("secret proxy is %s: %w", statusProxyFail, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		message := strings.TrimSpace(string(body))
		if message == "" {
			message = resp.Status
		}
		return fmt.Errorf("control request failed (%d): %s", resp.StatusCode, message)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out); err != nil {
		return fmt.Errorf("decode control response: %w", err)
	}
	return nil
}

func fingerprintPEM(data []byte) (string, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", fmt.Errorf("no certificate PEM block")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:]), nil
}

type caState struct {
	installed bool
	matches   bool
	detail    string
}

func inspectCA(path, expected string) caState {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return caState{detail: "missing: " + path}
		}
		return caState{detail: "unreadable: " + path}
	}
	fingerprint, err := fingerprintPEM(data)
	if err != nil {
		return caState{detail: "invalid PEM: " + path}
	}
	if expected == "" {
		return caState{installed: true, detail: "installed: " + path}
	}
	if !strings.EqualFold(fingerprint, expected) {
		return caState{installed: true, detail: "mismatch: " + path}
	}
	return caState{installed: true, matches: true, detail: "installed and matches proxy: " + path}
}

func runStatus(stdout io.Writer) error {
	proxyURL, err := configuredProxyURL()
	if err != nil {
		_, _ = fmt.Fprintln(stdout, "proxy:", statusProxyFail, "("+err.Error()+")")
		return err
	}
	client := proxyClient(proxyURL)
	var status statusResponse
	if err := getControlJSON(client, "/status", &status); err != nil {
		_, _ = fmt.Fprintln(stdout, "proxy:", statusProxyFail, "("+proxyURL.Host+")")
		return err
	}
	_, _ = fmt.Fprintln(stdout, "proxy: reachable ("+proxyURL.Host+")")

	capath := configuredCAPath()
	ca := inspectCA(capath, status.CAFingerprint)
	_, _ = fmt.Fprintln(stdout, "ca:", ca.detail)

	_, _ = fmt.Fprintln(stdout, "routes:")
	if len(status.Routes) == 0 {
		_, _ = fmt.Fprintln(stdout, "  (none configured)")
	}
	for _, route := range status.Routes {
		parts := []string{}
		if len(route.Methods) > 0 {
			parts = append(parts, "methods="+strings.Join(route.Methods, ","))
		}
		if len(route.Paths) > 0 {
			parts = append(parts, "paths="+strings.Join(route.Paths, ","))
		}
		if route.Approval != "" {
			parts = append(parts, "approval="+route.Approval)
		}
		suffix := ""
		if len(parts) > 0 {
			suffix = " [" + strings.Join(parts, " ") + "]"
		}
		_, _ = fmt.Fprintf(stdout, "  - %s host=%s secret=%s%s\n", route.Name, route.Host, route.Secret, suffix)
	}

	keys := append([]string(nil), status.EnvKeys...)
	sort.Strings(keys)
	if len(keys) == 0 {
		_, _ = fmt.Fprintln(stdout, "env keys: (none)")
	} else {
		_, _ = fmt.Fprintln(stdout, "env keys:", strings.Join(keys, ", "))
	}

	if !ca.installed || !ca.matches {
		return fmt.Errorf("CA is not installed correctly at %s (%s)", capath, ca.detail)
	}
	return nil
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}

func exportLine(key, value string) string {
	return "export " + key + "=" + shellQuote(value)
}

func runEnv(stdout io.Writer) error {
	proxyURL, err := configuredProxyURL()
	if err != nil {
		return err
	}
	capath := configuredCAPath()
	rawProxy := proxyURL.String()

	// Fetch metadata before printing anything so a failed lookup produces no
	// partial shell output.
	var env envResponse
	if err := getControlJSON(proxyClient(proxyURL), "/env", &env); err != nil {
		return fmt.Errorf("initial environment unavailable: %w", err)
	}
	printBaseExports(stdout, rawProxy, capath)
	vars := append([]envVar(nil), env.Vars...)
	sort.Slice(vars, func(i, j int) bool { return vars[i].Key < vars[j].Key })
	for _, variable := range vars {
		if variable.Key == "" {
			continue
		}
		_, _ = fmt.Fprintln(stdout, exportLine(variable.Key, variable.Value))
	}
	return nil
}

func printBaseExports(stdout io.Writer, proxyURL, capath string) {
	for _, key := range []string{
		"https_proxy", "HTTPS_PROXY",
		"GIT_SSL_CAINFO", "SSL_CERT_FILE", "CURL_CA_BUNDLE",
		"REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "NIWAC_CA_FILE",
	} {
		value := capath
		if key == "https_proxy" || key == "HTTPS_PROXY" {
			value = proxyURL
		}
		_, _ = fmt.Fprintln(stdout, exportLine(key, value))
	}
}
