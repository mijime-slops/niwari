package manager

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/ids"
	"github.com/mijime-slops/niwari/internal/runtime"
	"github.com/mijime-slops/niwari/internal/secretproxy"
	"github.com/mijime-slops/niwari/internal/store"
)

func TestSecretProxyAndInitialEnvInjectedIntoSpec(t *testing.T) {
	m, db, rt, _ := newTestManager(t)
	m.cfg.NiwacBin = "/opt/niwari/bin/niwac"
	// Coexist with the shared Podman network used to reach the LLM gateway.
	m.cfg.LLMNetwork = "niwari-llm"

	proxy := startTestSecretProxy(t, m, db)
	ctx := context.Background()
	alice, bob := seedSecretProxyUsers(t, ctx, db)
	seedSecretProxyEnv(t, ctx, db, alice, bob)

	lease, err := m.Acquire(ctx, alice, "opencode", false)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	rt.mu.Lock()
	spec := rt.lastSpec
	rt.mu.Unlock()

	wantURL := proxy.ClientURL(alice)
	assertAliceProxyEnv(t, spec, wantURL)
	assertAliceSpecShape(t, spec, proxy)

	other, err := m.Acquire(ctx, bob, "opencode", false)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Release()
	rt.mu.Lock()
	bobSpec := rt.lastSpec
	rt.mu.Unlock()
	assertBobProxyEnv(t, bobSpec, proxy, bob, wantURL)
}

func startTestSecretProxy(t *testing.T, m *Manager, db *store.DB) *secretproxy.Service {
	t.Helper()
	cfg, err := secretproxy.ParseConfig([]byte(`
[[secrets]]
name = "api_token"
[[routes]]
name = "example"
secret = "api_token"
host = "api.example.test"
paths = ["/v1/*"]
methods = ["GET"]
approval = "once"
`))
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := secretproxy.NewService(cfg, secretproxy.Options{
		StateDir: t.TempDir(), ListenAddr: "127.0.0.1:0", AdvertiseHost: "host.containers.internal",
	}, db, m.cipher, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := proxy.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proxy.Close(context.Background()) })
	m.SetSecretProxy(proxy)
	return proxy
}

func seedSecretProxyUsers(t *testing.T, ctx context.Context, db *store.DB) (string, string) {
	t.Helper()
	alice := createTestUser(t, db)
	bob, _ := ids.New("usr")
	if _, err := db.CreateUser(ctx, store.User{ID: bob, Username: "bob", Role: auth.RoleMember, Status: auth.StatusActive}); err != nil {
		t.Fatal(err)
	}
	return alice, bob
}

func seedSecretProxyEnv(t *testing.T, ctx context.Context, db *store.DB, alice, bob string) {
	t.Helper()
	for _, v := range []store.UserEnvVar{
		{UserID: alice, Key: "GIT_AUTHOR_NAME", Value: "Alice Example", UpdatedBy: alice},
		{UserID: alice, Key: "GIT_AUTHOR_EMAIL", Value: "alice@example.test", UpdatedBy: alice},
		// Bypass the UI validation on purpose: the manager must still skip
		// gateway-owned and malformed names stored by older versions.
		{UserID: alice, Key: "https_proxy", Value: "http://user-tried-to-override.invalid", UpdatedBy: alice},
		{UserID: alice, Key: "NIWARI_LLM_API_KEY", Value: "stolen-key", UpdatedBy: alice},
		{UserID: alice, Key: "1BAD", Value: "x", UpdatedBy: alice},
		{UserID: bob, Key: "BOB_ONLY", Value: "bob-value", UpdatedBy: bob},
	} {
		if err := db.PutUserEnvVar(ctx, v); err != nil {
			t.Fatal(err)
		}
	}
}

func assertAliceProxyEnv(t *testing.T, spec runtime.Spec, wantURL string) {
	t.Helper()
	if wantURL == "" || !strings.Contains(wantURL, "host.containers.internal:") {
		t.Fatalf("proxy URL = %q", wantURL)
	}
	if spec.Env["https_proxy"] != wantURL || spec.Env["HTTPS_PROXY"] != wantURL {
		t.Fatalf("proxy env = %q / %q, want %q", spec.Env["https_proxy"], spec.Env["HTTPS_PROXY"], wantURL)
	}
	for _, key := range []string{"GIT_SSL_CAINFO", "SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "NIWAC_CA_FILE"} {
		if spec.Env[key] != secretproxy.CAContainerPath {
			t.Fatalf("%s = %q, want %q", key, spec.Env[key], secretproxy.CAContainerPath)
		}
	}
	if spec.Env["GIT_AUTHOR_NAME"] != "Alice Example" || spec.Env["GIT_AUTHOR_EMAIL"] != "alice@example.test" {
		t.Fatalf("initial env missing: %v", spec.Env)
	}
	for _, key := range []string{"NIWARI_LLM_API_KEY", "1BAD", "BOB_ONLY"} {
		if _, ok := spec.Env[key]; ok {
			t.Fatalf("forbidden or foreign env %q leaked into spec.Env", key)
		}
	}
	if spec.Env["no_proxy"] == "" || spec.Env["NO_PROXY"] == "" {
		t.Fatal("loopback bypass is not set")
	}
}

func assertAliceSpecShape(t *testing.T, spec runtime.Spec, proxy *secretproxy.Service) {
	t.Helper()
	if spec.NiwacBin != "/opt/niwari/bin/niwac" {
		t.Fatalf("NiwacBin = %q", spec.NiwacBin)
	}
	if spec.LLMNetwork != "niwari-llm" {
		t.Fatalf("LLMNetwork = %q, want niwari-llm", spec.LLMNetwork)
	}
	var caFileFound bool
	for _, file := range spec.ConfigFiles {
		if file.Target != secretproxy.CAContainerPath {
			continue
		}
		caFileFound = true
		if !strings.HasPrefix(file.Content, string(proxy.CAPEM())) {
			t.Fatal("CA config file does not start with the proxy CA")
		}
		fingerprint, err := secretproxy.FingerprintPEM([]byte(file.Content))
		if err != nil {
			t.Fatalf("fingerprint bundled CA file: %v", err)
		}
		if fingerprint != proxy.CAFingerprint() {
			t.Fatalf("CA fingerprint = %q, want %q", fingerprint, proxy.CAFingerprint())
		}
		if file.Mode != 0o644 {
			t.Fatalf("CA config file mode = %#o, want 0644", file.Mode)
		}
	}
	if !caFileFound {
		t.Fatalf("CA config file not present: %+v", spec.ConfigFiles)
	}
}

func assertBobProxyEnv(t *testing.T, bobSpec runtime.Spec, proxy *secretproxy.Service, bob, wantURL string) {
	t.Helper()
	if bobSpec.Env["https_proxy"] == wantURL || bobSpec.Env["https_proxy"] != proxy.ClientURL(bob) {
		t.Fatalf("proxy URLs are not per-user: alice=%q bob=%q", wantURL, bobSpec.Env["https_proxy"])
	}
	if bobSpec.Env["BOB_ONLY"] != "bob-value" {
		t.Fatalf("bob env = %v", bobSpec.Env)
	}
	if _, ok := bobSpec.Env["GIT_AUTHOR_NAME"]; ok {
		t.Fatal("alice's env leaked into bob's spec")
	}
}

func TestContainerCAPEMKeepsNiwacFirstAndAppendsSystemRoots(t *testing.T) {
	oldPaths := systemRootBundlePaths
	t.Cleanup(func() { systemRootBundlePaths = oldPaths })

	dir := t.TempDir()
	rootsPath := filepath.Join(dir, "roots.pem")
	if err := os.WriteFile(rootsPath, []byte("SYSTEM-ROOTS"), 0o600); err != nil {
		t.Fatal(err)
	}
	systemRootBundlePaths = []string{filepath.Join(dir, "missing.pem"), rootsPath}
	got := string(containerCAPEM([]byte("NIWAC-CA")))
	if got != "NIWAC-CA\nSYSTEM-ROOTS\n" {
		t.Fatalf("containerCAPEM = %q", got)
	}

	systemRootBundlePaths = []string{filepath.Join(dir, "missing.pem")}
	got = string(containerCAPEM([]byte("NIWAC-CA\n")))
	if got != "NIWAC-CA\n" {
		t.Fatalf("containerCAPEM without system roots = %q", got)
	}
}

func TestSpecWithoutSecretProxyKeepsExistingShape(t *testing.T) {
	m, db, rt, _ := newTestManager(t)
	userID := createTestUser(t, db)
	ctx := context.Background()
	if err := db.PutUserEnvVar(ctx, store.UserEnvVar{UserID: userID, Key: "GIT_AUTHOR_NAME", Value: "Alice", UpdatedBy: userID}); err != nil {
		t.Fatal(err)
	}
	lease, err := m.Acquire(ctx, userID, "opencode", false)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	rt.mu.Lock()
	spec := rt.lastSpec
	rt.mu.Unlock()
	// Initial environment applies even before a secret proxy is configured,
	// while proxy/CA variables and files stay absent.
	if spec.Env["GIT_AUTHOR_NAME"] != "Alice" {
		t.Fatalf("initial env missing: %v", spec.Env)
	}
	if _, ok := spec.Env["https_proxy"]; ok {
		t.Fatal("proxy env injected without a secret proxy")
	}
	if _, ok := spec.Env["GIT_SSL_CAINFO"]; ok {
		t.Fatal("CA env injected without a secret proxy")
	}
	for _, file := range spec.ConfigFiles {
		if file.Target == secretproxy.CAContainerPath {
			t.Fatal("CA file injected without a secret proxy")
		}
	}
}
