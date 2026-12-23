package runtime

import (
	"context"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/config"
	"github.com/mijime-slops/niwari/internal/ids"
)

func TestDSHPodmanIntegration(t *testing.T) {
	if os.Getenv("NIWARI_DSH_PODMAN_INTEGRATION") != "1" {
		t.Skip("set NIWARI_DSH_PODMAN_INTEGRATION=1 to run the rootless dsh integration test")
	}
	spec := dshIntegrationSpec(t)
	rt := NewPodman("podman", "")
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), time.Minute)
		defer cleanupCancel()
		_ = rt.Delete(cleanupCtx, spec)
	})
	endpoint := ensureDSHContainer(t, ctx, rt, spec)
	verifyDSHHealthTokenAndMount(t, ctx, rt, spec, endpoint)
	verifyDSHMatches(t, ctx, rt, spec)
}

func dshIntegrationSpec(t *testing.T) Spec {
	t.Helper()
	short, err := ids.Short()
	if err != nil {
		t.Fatal(err)
	}
	password, err := auth.RandomToken(32)
	if err != nil {
		t.Fatal(err)
	}
	sharedDir := t.TempDir()
	if err := os.WriteFile(sharedDir+"/shared.txt", []byte("shared"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Build the launch recipe from the built-in dsh definition, the same
	// way the manager does, so this test covers the shipped defaults.
	t.Setenv("NIWARI_LLM_BASE_URL", "http://127.0.0.1:9/v1")
	t.Setenv("NIWARI_LLM_API_KEY", "test-key")
	t.Setenv("NIWARI_LLM_MODEL", "deepseek-v4.1-flash")
	t.Setenv("NIWARI_LLM_MODELS", "deepseek-v4.1-flash,glm-5.3-flash,glm-5.3")
	def, ok := config.Default().ServiceByName("dsh")
	if !ok {
		t.Fatal("built-in dsh definition missing")
	}
	patch, err := def.ConfigFiles[0].Render(config.ConfigFileData{
		InstanceID: "ins_dsh_smoke",
		LLMBaseURL: "http://127.0.0.1:9/v1",
		LLMModel:   "deepseek-v4.1-flash",
		LLMModels:  []string{"deepseek-v4.1-flash", "glm-5.3-flash", "glm-5.3"},
	})
	if err != nil {
		t.Fatal(err)
	}
	spec := Spec{
		InstanceID: "ins_dsh_smoke", UserID: "usr_dsh_smoke", ServiceID: "svc_dsh_smoke", ServiceName: "dsh",
		ContainerName: "niwari-dsh-smoke-" + short, VolumeName: "niwari-dsh-smoke-" + short + "-data", NetworkName: "niwari-dsh-smoke-" + short + "-net",
		Image: os.Getenv("NIWARI_DSH_IMAGE"), Port: 3080, BackendPassword: password,
		ServicePath: "/dsh/", ServiceAuth: ServiceAuthToken,
		HealthMethod: "HEAD", HealthPath: "/manifest.webmanifest",
		TokenPattern: def.TokenPattern, Command: def.Command, Env: def.Env, Workdir: def.Workdir,
		ConfigFiles: []ConfigFile{{Target: def.ConfigFiles[0].Target, Content: patch}},
		BaseURL:     "http://gateway.test", ConfigDir: t.TempDir(), SharedDir: sharedDir,
		LLMBaseURL: "http://127.0.0.1:9/v1", LLMAPIKey: "test-key", LLMModel: "deepseek-v4.1-flash",
		LLMModels: []string{"deepseek-v4.1-flash", "glm-5.3-flash", "glm-5.3"},
		Memory:    "1g", CPUs: "1", PIDs: 128,
	}
	if spec.Image == "" {
		spec.Image = "localhost/dsh-web:local"
	}
	return spec
}

func ensureDSHContainer(t *testing.T, ctx context.Context, rt *Podman, spec Spec) string {
	t.Helper()
	endpoint, err := rt.Ensure(ctx, spec)
	if err != nil {
		logs, logsErr := rt.run(ctx, 30*time.Second, "logs", "--tail", "200", spec.ContainerName)
		if logsErr != nil {
			t.Fatalf("Ensure: %v; logs: %v", err, logsErr)
		}
		t.Fatalf("Ensure: %v\nlogs:\n%s", err, dshStartupURLPattern.ReplaceAllString(string(logs), "dsh web: [REDACTED]"))
	}
	return endpoint
}

func verifyDSHHealthTokenAndMount(t *testing.T, ctx context.Context, rt *Podman, spec Spec, endpoint string) {
	t.Helper()
	if err := CheckHealth(ctx, spec, endpoint); err != nil {
		t.Fatalf("health: %v", err)
	}
	token, err := rt.LaunchToken(ctx, spec)
	if err != nil || token == "" {
		t.Fatalf("LaunchToken: token=%q err=%v", token, err)
	}
	out, err := rt.run(ctx, 30*time.Second, "exec", spec.ContainerName, "cat", "/mnt/shared/shared.txt")
	if err != nil || string(out) != "shared" {
		t.Fatalf("shared mount: out=%q err=%v", out, err)
	}
	if _, err := rt.run(ctx, 30*time.Second, "exec", spec.ContainerName, "sh", "-c", "echo nope > /mnt/shared/shared.txt"); err == nil {
		t.Fatal("shared mount was writable")
	}
}

func verifyDSHMatches(t *testing.T, ctx context.Context, rt *Podman, spec Spec) {
	t.Helper()
	matches, err := rt.Matches(ctx, spec)
	if err != nil || !matches {
		t.Fatalf("Matches: matches=%v err=%v", matches, err)
	}
	spec.Memory = "2g"
	matches, err = rt.Matches(ctx, spec)
	if err != nil || matches {
		t.Fatalf("Matches after spec change: matches=%v err=%v", matches, err)
	}
	if _, err := rt.Ensure(ctx, spec); err != nil {
		t.Fatalf("Ensure after spec change: %v", err)
	}
}

func TestPodmanIntegration(t *testing.T) {
	if os.Getenv("NIWARI_PODMAN_INTEGRATION") != "1" {
		t.Skip("set NIWARI_PODMAN_INTEGRATION=1 to run the rootless Podman integration test")
	}
	spec := podmanIntegrationSpec(t)
	rt := NewPodman("podman", "")
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), time.Minute)
		defer cleanupCancel()
		_ = rt.Delete(cleanupCtx, spec)
	})
	endpoint, err := rt.Ensure(ctx, spec)
	if err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	checkOpenCodeHealth(t, ctx, endpoint, spec.BackendPassword)
	verifyPodmanSharedMount(t, ctx, rt, spec)
	if err := rt.Stop(ctx, spec.ContainerName); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	verifyPodmanStatus(t, ctx, rt, spec, StatusStopped, "status after stop")
	if _, err := rt.Ensure(ctx, spec); err != nil {
		t.Fatalf("Ensure after stop: %v", err)
	}
	checkOpenCodeHealth(t, ctx, endpoint, spec.BackendPassword)
	if err := rt.Delete(ctx, spec); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	verifyPodmanStatus(t, ctx, rt, spec, StatusMissing, "status after delete")
}

func podmanIntegrationSpec(t *testing.T) Spec {
	t.Helper()
	short, err := ids.Short()
	if err != nil {
		t.Fatal(err)
	}
	password, err := auth.RandomToken(32)
	if err != nil {
		t.Fatal(err)
	}
	sharedDir := t.TempDir()
	if err := os.WriteFile(sharedDir+"/shared.txt", []byte("shared"), 0o644); err != nil {
		t.Fatal(err)
	}
	spec := Spec{
		InstanceID: "ins_smoke", UserID: "usr_smoke", ServiceID: "svc_smoke", ServiceName: "opencode",
		ContainerName: "niwari-smoke-" + short, VolumeName: "niwari-smoke-" + short + "-data", NetworkName: "niwari-smoke-" + short + "-net",
		Image: os.Getenv("NIWARI_OPENCODE_IMAGE"), Port: 4096, BackendPassword: password, SharedDir: sharedDir,
		HealthMethod: "GET", HealthPath: "/api/info", HealthAuth: true,
		Memory: "1g", CPUs: "1", PIDs: 128,
	}
	if spec.Image == "" {
		spec.Image = "ghcr.io/anomalyco/opencode:2.4.2"
	}
	return spec
}

func checkOpenCodeHealth(t *testing.T, ctx context.Context, endpoint, password string) {
	t.Helper()
	target := "http://" + endpoint + "/api/info"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth("opencode", password)
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	resp, err := (&http.Client{Timeout: 5 * time.Second, Transport: transport}).Do(req)
	if err != nil {
		t.Fatalf("health check: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("health status = %d", resp.StatusCode)
	}
}

func verifyPodmanSharedMount(t *testing.T, ctx context.Context, rt *Podman, spec Spec) {
	t.Helper()
	out, err := rt.run(ctx, 30*time.Second, "exec", spec.ContainerName, "cat", "/mnt/shared/shared.txt")
	if err != nil || string(out) != "shared" {
		t.Fatalf("shared mount: out=%q err=%v", out, err)
	}
	if _, err := rt.run(ctx, 30*time.Second, "exec", spec.ContainerName, "sh", "-c", "echo nope > /mnt/shared/shared.txt"); err == nil {
		t.Fatal("shared mount was writable")
	}
}

func verifyPodmanStatus(t *testing.T, ctx context.Context, rt *Podman, spec Spec, want Status, label string) {
	t.Helper()
	status, _, err := rt.Inspect(ctx, spec.ContainerName)
	if err != nil {
		t.Fatal(err)
	}
	if status != want {
		t.Fatalf("%s = %q", label, status)
	}
}
