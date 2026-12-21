package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/ids"
	"github.com/mijime-slops/niwari/internal/secretproxy"
	"github.com/mijime-slops/niwari/internal/store"
)

type cliFixture struct {
	svc     *secretproxy.Service
	db      *store.DB
	cipher  *auth.Cipher
	userID  string
	caPath  string
	proxyID string
}

func newCLIFixture(t *testing.T) *cliFixture {
	t.Helper()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "gateway.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	cipher, err := auth.LoadCipher(filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	hash, err := auth.HashPassword("password-123")
	if err != nil {
		t.Fatal(err)
	}
	userID, err := ids.New("usr")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateUser(context.Background(), store.User{
		ID: userID, Username: "alice", PasswordHash: hash, Role: auth.RoleMember, Status: auth.StatusActive,
	}); err != nil {
		t.Fatal(err)
	}
	cfg, err := secretproxy.ParseConfig([]byte(`
[[secrets]]
name = "api_token"
[[routes]]
name = "example-api"
secret = "api_token"
host = "api.example.test"
paths = ["/v1/*"]
methods = ["GET", "POST"]
approval = "once"
`))
	if err != nil {
		t.Fatal(err)
	}
	svc, err := secretproxy.NewService(cfg, secretproxy.Options{
		StateDir: filepath.Join(dir, "niwac"), ListenAddr: "127.0.0.1:0", AdvertiseHost: "127.0.0.1",
	}, db, cipher, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Close(context.Background()) })
	caPath := filepath.Join(dir, "niwac-ca.pem")
	if err := os.WriteFile(caPath, svc.CAPEM(), 0o644); err != nil {
		t.Fatal(err)
	}
	return &cliFixture{svc: svc, db: db, cipher: cipher, userID: userID, caPath: caPath, proxyID: userID}
}

func (f *cliFixture) setEnv(t *testing.T) {
	t.Helper()
	t.Setenv("https_proxy", f.svc.ClientURL(f.userID))
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("NIWAC_CA_FILE", f.caPath)
	t.Setenv("GIT_SSL_CAINFO", "")
	t.Setenv("SSL_CERT_FILE", "")
}

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestStatusReportsProxyCARoutesAndEnvKeysWithoutValues(t *testing.T) {
	f := newCLIFixture(t)
	f.setEnv(t)
	const secretValue = "status-must-never-print-this-secret"
	enc, err := f.cipher.Encrypt(secretValue)
	if err != nil {
		t.Fatal(err)
	}
	secID, _ := ids.New("sec")
	if _, err := f.db.PutUserSecret(context.Background(), store.UserSecret{
		ID: secID, UserID: f.userID, Name: "api_token", Kind: secretproxy.DefaultSecretKind,
		ValueEnc: enc, RegisteredBy: f.userID,
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.db.PutUserEnvVar(context.Background(), store.UserEnvVar{
		UserID: f.userID, Key: "GIT_AUTHOR_NAME", Value: "Alice Example", UpdatedBy: f.userID,
	}); err != nil {
		t.Fatal(err)
	}

	code, stdout, stderr := runCLI(t, "status")
	if code != 0 {
		t.Fatalf("status exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	for _, want := range []string{
		"proxy: reachable (127.0.0.1:",
		"ca: installed and matches proxy: " + f.caPath,
		"- example-api host=api.example.test secret=api_token [methods=GET,POST paths=/v1/* approval=once]",
		"env keys: GIT_AUTHOR_NAME",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("status output missing %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, secretValue) || strings.Contains(stdout, enc) || strings.Contains(stdout, "Alice Example") {
		t.Fatalf("status leaked a value or env value:\n%s", stdout)
	}
	if !strings.Contains(stdout, "proxy: reachable") && strings.TrimSpace(stderr) != "" {
		t.Fatalf("unexpected stderr: %s", stderr)
	}
}

func TestEnvPrintsShellExportsForProxyCAAndInitialEnv(t *testing.T) {
	f := newCLIFixture(t)
	f.setEnv(t)
	const secretValue = "env-must-not-print-this-secret"
	enc, _ := f.cipher.Encrypt(secretValue)
	secID, _ := ids.New("sec")
	if _, err := f.db.PutUserSecret(context.Background(), store.UserSecret{
		ID: secID, UserID: f.userID, Name: "api_token", Kind: secretproxy.DefaultSecretKind,
		ValueEnc: enc, RegisteredBy: f.userID,
	}); err != nil {
		t.Fatal(err)
	}
	for key, value := range map[string]string{
		"GIT_AUTHOR_NAME":  "Alice O'Brien",
		"GIT_AUTHOR_EMAIL": "alice@example.test",
	} {
		if err := f.db.PutUserEnvVar(context.Background(), store.UserEnvVar{
			UserID: f.userID, Key: key, Value: value, UpdatedBy: f.userID,
		}); err != nil {
			t.Fatal(err)
		}
	}

	code, stdout, stderr := runCLI(t, "env")
	if code != 0 {
		t.Fatalf("env exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	proxyURL := f.svc.ClientURL(f.userID)
	for _, want := range []string{
		"export https_proxy='" + proxyURL + "'",
		"export HTTPS_PROXY='" + proxyURL + "'",
		"export GIT_SSL_CAINFO='" + f.caPath + "'",
		"export SSL_CERT_FILE='" + f.caPath + "'",
		"export CURL_CA_BUNDLE='" + f.caPath + "'",
		"export REQUESTS_CA_BUNDLE='" + f.caPath + "'",
		"export NODE_EXTRA_CA_CERTS='" + f.caPath + "'",
		"export NIWAC_CA_FILE='" + f.caPath + "'",
		"export GIT_AUTHOR_NAME='Alice O'\\''Brien'",
		"export GIT_AUTHOR_EMAIL='alice@example.test'",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("env output missing %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, secretValue) || strings.Contains(stdout, enc) {
		t.Fatalf("env output leaked a secret value:\n%s", stdout)
	}
	// Initial variables are printed in sorted key order after the base exports.
	if strings.Index(stdout, "export GIT_AUTHOR_EMAIL") > strings.Index(stdout, "export GIT_AUTHOR_NAME") {
		t.Fatalf("initial env order is not sorted:\n%s", stdout)
	}
}

func TestStatusDetectsCAMismatchOrCorruption(t *testing.T) {
	f := newCLIFixture(t)
	f.setEnv(t)

	// A valid but different CA certificate must be reported as a mismatch.
	otherCfg, err := secretproxy.ParseConfig(nil)
	if err != nil {
		t.Fatal(err)
	}
	other, err := secretproxy.NewService(otherCfg, secretproxy.Options{
		StateDir: t.TempDir(), ListenAddr: "127.0.0.1:0", AdvertiseHost: "host.containers.internal",
	}, f.db, f.cipher, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.caPath, other.CAPEM(), 0o644); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runCLI(t, "status")
	if code == 0 || !strings.Contains(stdout, "mismatch: "+f.caPath) || !strings.Contains(stderr, "CA is not installed correctly") {
		t.Fatalf("mismatched CA: exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}

	if err := os.WriteFile(f.caPath, []byte("not a certificate\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = runCLI(t, "status")
	if code == 0 || !strings.Contains(stdout, "invalid PEM: "+f.caPath) {
		t.Fatalf("corrupt CA: exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}

	if err := os.Remove(f.caPath); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = runCLI(t, "status")
	if code == 0 || !strings.Contains(stdout, "missing: "+f.caPath) || !strings.Contains(stderr, "CA is not installed correctly") {
		t.Fatalf("missing CA: exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
}

func TestStatusAndEnvFailClearlyWhenProxyUnavailableOrEnvMissing(t *testing.T) {
	f := newCLIFixture(t)
	f.setEnv(t)

	// Replace the CA setting to check configuredCAPath priority.
	t.Setenv("NIWAC_CA_FILE", "")
	t.Setenv("GIT_SSL_CAINFO", f.caPath)
	code, stdout, _ := runCLI(t, "status")
	if code != 0 || !strings.Contains(stdout, "ca: installed and matches proxy: "+f.caPath) {
		t.Fatalf("GIT_SSL_CAINFO fallback: exit=%d stdout=%s", code, stdout)
	}

	// An unreachable proxy is reported as such, not hidden.
	t.Setenv("https_proxy", "http://niwac:token@127.0.0.1:1")
	code, stdout, stderr := runCLI(t, "status")
	if code == 0 || !strings.Contains(stdout, "proxy: unreachable") || !strings.Contains(stderr, "secret proxy is unreachable") {
		t.Fatalf("unreachable proxy: exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	code, stdout, stderr = runCLI(t, "env")
	if code == 0 || stdout != "" || !strings.Contains(stderr, "initial environment unavailable") {
		t.Fatalf("unreachable env: exit=%d stdout=%q stderr=%s", code, stdout, stderr)
	}

	// Missing configuration is an error rather than a panic or empty output.
	t.Setenv("https_proxy", "")
	t.Setenv("HTTPS_PROXY", "")
	code, stdout, stderr = runCLI(t, "status")
	if code == 0 || !strings.Contains(stdout, "proxy: unreachable (https_proxy is not set)") || !strings.Contains(stderr, "https_proxy is not set") {
		t.Fatalf("missing proxy env: exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	code, _, stderr = runCLI(t, "env")
	if code == 0 || !strings.Contains(stderr, "https_proxy is not set") {
		t.Fatalf("missing proxy env for env: exit=%d stderr=%s", code, stderr)
	}
}

func TestEnvFailsWhenControlEndpointErrors(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "control down", http.StatusInternalServerError)
	}))
	t.Cleanup(server.Close)
	t.Setenv("https_proxy", server.URL)
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("NIWAC_CA_FILE", "/tmp/does-not-matter.pem")
	code, stdout, stderr := runCLI(t, "env")
	if code == 0 || stdout != "" || !strings.Contains(stderr, "control request failed (500)") {
		t.Fatalf("control error: exit=%d stdout=%q stderr=%s", code, stdout, stderr)
	}
}

func TestUsageAndUnknownCommand(t *testing.T) {
	code, stdout, _ := runCLI(t, "help")
	if code != 0 || !strings.Contains(stdout, "usage: niwac status | niwac env") {
		t.Fatalf("help: exit=%d stdout=%s", code, stdout)
	}
	code, _, stderr := runCLI(t, "bogus")
	if code != 2 || !strings.Contains(stderr, "usage: niwac status | niwac env") {
		t.Fatalf("bogus: exit=%d stderr=%s", code, stderr)
	}
}
