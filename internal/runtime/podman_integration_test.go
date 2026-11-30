package runtime

import (
	"context"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/ids"
)

func TestPodmanIntegration(t *testing.T) {
	if os.Getenv("NIWARI_PODMAN_INTEGRATION") != "1" {
		t.Skip("set NIWARI_PODMAN_INTEGRATION=1 to run the rootless Podman integration test")
	}
	short, err := ids.Short()
	if err != nil {
		t.Fatal(err)
	}
	password, err := auth.RandomToken(32)
	if err != nil {
		t.Fatal(err)
	}
	spec := Spec{
		InstanceID: "ins_smoke", UserID: "usr_smoke", ServiceID: "svc_smoke",
		ContainerName: "niwari-smoke-" + short, VolumeName: "niwari-smoke-" + short + "-data", NetworkName: "niwari-smoke-" + short + "-net",
		Image: os.Getenv("NIWARI_OPENCODE_IMAGE"), Port: 4096, BackendPassword: password,
		Memory: "1g", CPUs: "1", PIDs: 128,
	}
	if spec.Image == "" {
		spec.Image = "ghcr.io/anomalyco/opencode:2.4.2"
	}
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
	checkHealth := func() {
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
	checkHealth()
	if err := rt.Stop(ctx, spec.ContainerName); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	status, _, err := rt.Inspect(ctx, spec.ContainerName)
	if err != nil {
		t.Fatal(err)
	}
	if status != StatusStopped {
		t.Fatalf("status after stop = %q", status)
	}
	if _, err := rt.Ensure(ctx, spec); err != nil {
		t.Fatalf("Ensure after stop: %v", err)
	}
	checkHealth()
	if err := rt.Delete(ctx, spec); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	status, _, err = rt.Inspect(ctx, spec.ContainerName)
	if err != nil {
		t.Fatal(err)
	}
	if status != StatusMissing {
		t.Fatalf("status after delete = %q", status)
	}
}
