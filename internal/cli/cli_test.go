package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type cliResult struct {
	code   int
	stdout string
	stderr string
}

func runCLI(t *testing.T, env map[string]string, home, stdin string, args ...string) cliResult {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := Run(args, Options{
		Stdin:  strings.NewReader(stdin),
		Stdout: &stdout,
		Stderr: &stderr,
		Getenv: func(key string) string { return env[key] },
		UserHomeDir: func() (string, error) {
			return home, nil
		},
	})
	return cliResult{code: code, stdout: stdout.String(), stderr: stderr.String()}
}

func writeCLIConfig(t *testing.T, home, contents string) {
	t.Helper()
	dir := filepath.Join(home, ".config", "niwari")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cli.toml"), []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestCLIConfigEnvOverridesFileAndMissingTokenIsUsageError(t *testing.T) {
	var mu sync.Mutex
	var auths []string
	var requestCount int
	var gotPath string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requestCount++
		auths = append(auths, r.Header.Get("Authorization"))
		gotPath = r.URL.Path
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"url":"http://gateway.test","auth":"token","deploy_enabled":false,"user":{"id":"usr_1","username":"alice","role":"member","roles":["member"]},"permissions":["deploy.request"]}`)
	}))
	t.Cleanup(server.Close)

	home := t.TempDir()
	writeCLIConfig(t, home, fmt.Sprintf("url = %q\ntoken = \"file-token\"\n", server.URL))

	res := runCLI(t, nil, home, "", "status")
	if res.code != 0 {
		t.Fatalf("status code = %d stderr = %s", res.code, res.stderr)
	}
	if !strings.Contains(res.stdout, "alice") || !strings.Contains(res.stdout, "Deploy:      disabled") {
		t.Fatalf("status output = %q", res.stdout)
	}
	mu.Lock()
	if gotPath != "/niwari/api/status" || len(auths) != 1 || auths[0] != "Bearer file-token" {
		t.Fatalf("request path=%q auths=%v", gotPath, auths)
	}
	mu.Unlock()

	// NIWARI_TOKEN wins over the config file token.
	res = runCLI(t, map[string]string{"NIWARI_TOKEN": "env-token"}, home, "", "status")
	if res.code != 0 {
		t.Fatalf("env token status code = %d stderr = %s", res.code, res.stderr)
	}
	mu.Lock()
	if len(auths) != 2 || auths[1] != "Bearer env-token" {
		t.Fatalf("env token auths = %v", auths)
	}
	requestCountBefore := requestCount
	mu.Unlock()

	// No token from env or file is a usage error with no network call.
	res = runCLI(t, map[string]string{"NIWARI_URL": server.URL}, t.TempDir(), "", "status")
	if res.code != 2 || !strings.Contains(res.stderr, "NIWARI_TOKEN") {
		t.Fatalf("missing token code=%d stderr=%s", res.code, res.stderr)
	}
	mu.Lock()
	if requestCount != requestCountBefore {
		t.Fatalf("missing token made a request: count=%d", requestCount)
	}
	mu.Unlock()

	// Invalid URL is rejected before any request.
	res = runCLI(t, map[string]string{"NIWARI_TOKEN": "t", "NIWARI_URL": "ftp://example.test"}, home, "", "status")
	if res.code != 2 || !strings.Contains(res.stderr, "invalid gateway URL") {
		t.Fatalf("invalid URL code=%d stderr=%s", res.code, res.stderr)
	}
}

type cliRequestRecord struct {
	Method      string
	Path        string
	ContentType string
	Body        []byte
}

func TestCLISecretSetReadsStdinOnlyAndJSONErrors(t *testing.T) {
	var mu sync.Mutex
	var records []cliRequestRecord
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		records = append(records, cliRequestRecord{
			Method: r.Method, Path: r.URL.Path, ContentType: r.Header.Get("Content-Type"), Body: body,
		})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/niwari/api/secrets/foo":
			_, _ = io.WriteString(w, `{"name":"foo","kind":"bearer","overwritten":false}`)
		case r.Method == http.MethodPut && r.URL.Path == "/niwari/api/secrets/bar":
			_, _ = io.WriteString(w, `{"name":"bar","kind":"bearer","overwritten":true}`)
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"error":"permission denied"}`)
		}
	}))
	t.Cleanup(server.Close)

	home := t.TempDir()
	env := map[string]string{"NIWARI_URL": server.URL, "NIWARI_TOKEN": "tok"}

	res := runCLI(t, env, home, "secret-value\n", "secret", "set", "foo")
	if res.code != 0 || res.stdout != "Saved secret foo.\n" {
		t.Fatalf("secret set code=%d stdout=%q stderr=%s", res.code, res.stdout, res.stderr)
	}
	mu.Lock()
	if len(records) != 1 {
		t.Fatalf("records = %+v", records)
	}
	rec := records[0]
	if rec.Method != http.MethodPut || rec.Path != "/niwari/api/secrets/foo" || !strings.HasPrefix(rec.ContentType, "application/json") {
		t.Fatalf("secret set request = %+v", rec)
	}
	var payload map[string]string
	if err := json.Unmarshal(rec.Body, &payload); err != nil || payload["value"] != "secret-value" {
		t.Fatalf("secret set payload = %s err=%v", rec.Body, err)
	}
	mu.Unlock()

	// Passing the value as an argument is rejected before any request.
	res = runCLI(t, env, home, "ignored", "secret", "set", "foo", "leaked-value")
	if res.code != 2 || !strings.Contains(res.stderr, "stdin only") {
		t.Fatalf("secret set with arg code=%d stderr=%q", res.code, res.stderr)
	}
	// A missing name is also rejected.
	res = runCLI(t, env, home, "secret-value", "secret", "set")
	if res.code != 2 {
		t.Fatalf("secret set missing name code=%d stderr=%q", res.code, res.stderr)
	}
	mu.Lock()
	if len(records) != 1 {
		t.Fatalf("rejected secret set sent request: %+v", records)
	}
	mu.Unlock()

	// --json sends the gateway response verbatim, and CRLF stdin is trimmed.
	res = runCLI(t, env, home, "other\r\n", "--json", "secret", "set", "bar")
	if res.code != 0 {
		t.Fatalf("json secret set code=%d stderr=%s", res.code, res.stderr)
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(res.stdout), &raw); err != nil || raw["name"] != "bar" || raw["overwritten"] != true {
		t.Fatalf("json secret set stdout=%q err=%v", res.stdout, err)
	}
	mu.Lock()
	if len(records) != 2 {
		t.Fatalf("records after json set = %+v", records)
	}
	var second map[string]string
	if err := json.Unmarshal(records[1].Body, &second); err != nil || second["value"] != "other" {
		t.Fatalf("second payload = %s err=%v", records[1].Body, err)
	}
	mu.Unlock()

	// Server errors under --json are JSON on stderr, with stdout empty.
	res = runCLI(t, env, home, "", "--json", "secret", "list")
	if res.code != 1 || res.stdout != "" {
		t.Fatalf("json secret list error code=%d stdout=%q", res.code, res.stdout)
	}
	var errPayload map[string]any
	if err := json.Unmarshal([]byte(res.stderr), &errPayload); err != nil {
		t.Fatalf("stderr is not JSON: %q err=%v", res.stderr, err)
	}
	if errPayload["error"] != "permission denied" || errPayload["status"] != float64(http.StatusForbidden) {
		t.Fatalf("error payload = %+v", errPayload)
	}
}

func TestCLITransferEnvApprovalsCommands(t *testing.T) {
	downloadBytes := []byte("\x00binary\npayload")
	var mu sync.Mutex
	var records []cliRequestRecord
	uploadContent := ""
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		records = append(records, cliRequestRecord{Method: r.Method, Path: r.URL.Path, ContentType: r.Header.Get("Content-Type"), Body: body})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/niwari/transfer/blob.bin":
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(downloadBytes)
		case r.Method == http.MethodPut && r.URL.Path == "/niwari/transfer/upload.txt":
			mu.Lock()
			uploadContent = string(body)
			mu.Unlock()
			_, _ = io.WriteString(w, `{"instance_id":"ins_1","name":"upload.txt","size":5}`)
		case r.Method == http.MethodGet && r.URL.Path == "/niwari/transfer":
			_, _ = io.WriteString(w, `{"instance_id":"ins_1","files":[{"name":"blob.bin","size":15,"modified_at":1700000000}]}`)
		case r.Method == http.MethodDelete && r.URL.Path == "/niwari/transfer/blob.bin":
			_, _ = io.WriteString(w, `{"instance_id":"ins_1","name":"blob.bin","size":15}`)
		case r.Method == http.MethodGet && r.URL.Path == "/niwari/api/env":
			_, _ = io.WriteString(w, `{"env":[{"key":"KEY","value":"-value","updated_at":1700000000}]}`)
		case r.Method == http.MethodPut && r.URL.Path == "/niwari/api/env/KEY":
			_, _ = io.WriteString(w, `{"key":"KEY","value":"-value"}`)
		case r.Method == http.MethodDelete && r.URL.Path == "/niwari/api/env/KEY":
			_, _ = io.WriteString(w, `{"key":"KEY","deleted":true}`)
		case r.Method == http.MethodGet && r.URL.Path == "/niwari/api/approvals":
			_, _ = io.WriteString(w, `{"approvals":[{"id":"ap_1","user_id":"usr_1","username":"alice","secret":"api_key","host":"example.test","method":"POST","path":"/v1","kind":"bearer","requested_at":1700000000,"expires_at":1700000600}]}`)
		case r.Method == http.MethodPost && r.URL.Path == "/niwari/api/approvals/ap_1/approve":
			_, _ = io.WriteString(w, `{"id":"ap_1","approved":true}`)
		case r.Method == http.MethodPost && r.URL.Path == "/niwari/api/approvals/ap_2/reject":
			_, _ = io.WriteString(w, `{"id":"ap_2","approved":false}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":"not found"}`)
		}
	}))
	t.Cleanup(server.Close)

	home := t.TempDir()
	env := map[string]string{"NIWARI_URL": server.URL, "NIWARI_TOKEN": "tok"}

	// Raw download to stdout.
	res := runCLI(t, env, home, "", "transfer", "get", "blob.bin")
	if res.code != 0 || res.stdout != string(downloadBytes) {
		t.Fatalf("transfer get raw code=%d stdout=%q stderr=%s", res.code, res.stdout, res.stderr)
	}

	// Download to a file and under --json emit metadata.
	outputPath := filepath.Join(t.TempDir(), "saved.bin")
	res = runCLI(t, env, home, "", "transfer", "get", "blob.bin", "-o", outputPath, "--json")
	if res.code != 0 {
		t.Fatalf("transfer get -o code=%d stderr=%s", res.code, res.stderr)
	}
	saved, err := os.ReadFile(outputPath)
	if err != nil || !bytes.Equal(saved, downloadBytes) {
		t.Fatalf("saved file = %q err=%v", saved, err)
	}
	var meta map[string]any
	if err := json.Unmarshal([]byte(res.stdout), &meta); err != nil || meta["path"] != outputPath || meta["size"] != float64(len(downloadBytes)) {
		t.Fatalf("transfer get metadata = %q err=%v", res.stdout, err)
	}

	// --json without -o emits base64 content.
	res = runCLI(t, env, home, "", "transfer", "get", "blob.bin", "--json")
	if res.code != 0 {
		t.Fatalf("transfer get json code=%d stderr=%s", res.code, res.stderr)
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(res.stdout), &raw); err != nil {
		t.Fatalf("transfer get json = %q err=%v", res.stdout, err)
	}
	decoded, err := base64.StdEncoding.DecodeString(raw["content_base64"].(string))
	if err != nil || !bytes.Equal(decoded, downloadBytes) {
		t.Fatalf("transfer base64 = %q err=%v", decoded, err)
	}

	// Upload a local file with an explicit remote name.
	localPath := filepath.Join(t.TempDir(), "local.txt")
	if err := os.WriteFile(localPath, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	res = runCLI(t, env, home, "", "transfer", "put", localPath, "--name", "upload.txt")
	if res.code != 0 || !strings.Contains(res.stdout, "Uploaded upload.txt (5 bytes)") {
		t.Fatalf("transfer put code=%d stdout=%q stderr=%s", res.code, res.stdout, res.stderr)
	}
	mu.Lock()
	if uploadContent != "hello" {
		t.Fatalf("uploaded content = %q", uploadContent)
	}
	mu.Unlock()

	res = runCLI(t, env, home, "", "transfer", "list")
	if res.code != 0 || !strings.Contains(res.stdout, "blob.bin") || !strings.Contains(res.stdout, "Instance: ins_1") {
		t.Fatalf("transfer list code=%d stdout=%q stderr=%s", res.code, res.stdout, res.stderr)
	}
	res = runCLI(t, env, home, "", "transfer", "rm", "blob.bin")
	if res.code != 0 || res.stdout != "Deleted blob.bin (15 bytes).\n" {
		t.Fatalf("transfer rm code=%d stdout=%q stderr=%s", res.code, res.stdout, res.stderr)
	}

	// env set accepts a value beginning with a dash.
	res = runCLI(t, env, home, "", "env", "set", "KEY", "-value")
	if res.code != 0 || res.stdout != "Set KEY=-value.\n" {
		t.Fatalf("env set code=%d stdout=%q stderr=%s", res.code, res.stdout, res.stderr)
	}
	res = runCLI(t, env, home, "", "env", "list")
	if res.code != 0 || !strings.Contains(res.stdout, "-value") {
		t.Fatalf("env list code=%d stdout=%q stderr=%s", res.code, res.stdout, res.stderr)
	}
	res = runCLI(t, env, home, "", "env", "rm", "KEY")
	if res.code != 0 || !strings.Contains(res.stdout, "KEY") {
		t.Fatalf("env rm code=%d stdout=%q stderr=%s", res.code, res.stdout, res.stderr)
	}

	// approvals defaults to list and supports approve/reject.
	res = runCLI(t, env, home, "", "approvals")
	if res.code != 0 || !strings.Contains(res.stdout, "api_key") || !strings.Contains(res.stdout, "example.test") {
		t.Fatalf("approvals code=%d stdout=%q stderr=%s", res.code, res.stdout, res.stderr)
	}
	res = runCLI(t, env, home, "", "approvals", "approve", "ap_1", "--json")
	if res.code != 0 || !strings.Contains(res.stdout, `"approved":true`) {
		t.Fatalf("approvals approve code=%d stdout=%q stderr=%s", res.code, res.stdout, res.stderr)
	}
	res = runCLI(t, env, home, "", "approvals", "reject", "ap_2")
	if res.code != 0 || res.stdout != "Rejected approval ap_2.\n" {
		t.Fatalf("approvals reject code=%d stdout=%q stderr=%s", res.code, res.stdout, res.stderr)
	}

	// Usage errors and help/version do not touch the network.
	res = runCLI(t, env, home, "", "no-such-command")
	if res.code != 2 {
		t.Fatalf("unknown command code=%d", res.code)
	}
	res = runCLI(t, env, home, "", "help")
	if res.code != 0 || !strings.Contains(res.stdout, "deploy request") {
		t.Fatalf("help code=%d stdout=%q", res.code, res.stdout)
	}
	res = runCLI(t, env, home, "", "version")
	if res.code != 0 || !strings.HasPrefix(res.stdout, "niwari-cli ") {
		t.Fatalf("version code=%d stdout=%q", res.code, res.stdout)
	}
}
