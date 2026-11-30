package server

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/config"
	"github.com/mijime-slops/niwari/internal/ids"
	"github.com/mijime-slops/niwari/internal/manager"
	"github.com/mijime-slops/niwari/internal/runtime"
	"github.com/mijime-slops/niwari/internal/store"
)

func TestNiwariPodmanIntegration(t *testing.T) {
	if os.Getenv("NIWARI_PODMAN_INTEGRATION") != "1" {
		t.Skip("set NIWARI_PODMAN_INTEGRATION=1 to run the full gateway/Podman integration test")
	}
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
	serviceID, _ := ids.New("svc")
	image := os.Getenv("NIWARI_OPENCODE_IMAGE")
	if image == "" {
		image = "ghcr.io/anomalyco/opencode:2.4.2"
	}
	if err := db.SeedService(context.Background(), store.Service{ID: serviceID, Name: "opencode", Image: image, Port: 4096, IdleTimeoutSecond: 60, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.BaseURL = "http://gateway.test"
	cfg.CookieSecure = false
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.OpenCodeImage = image
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	m := manager.New(db, runtime.NewPodman("podman", ""), cipher, cfg, logger)
	srv, err := New(cfg, db, m, logger)
	if err != nil {
		t.Fatal(err)
	}
	httpServer := httptest.NewServer(srv.http.Handler)
	t.Cleanup(httpServer.Close)

	password := "correct horse battery staple"
	hash, _ := auth.HashPassword(password)
	adminID, _ := ids.New("usr")
	_, _ = db.CreateUser(context.Background(), store.User{ID: adminID, Username: "admin", PasswordHash: hash, Role: auth.RoleAdmin, Status: auth.StatusActive})
	client := login(t, &testEnv{server: httpServer, db: db, manager: m, admin: adminID, password: password}, "admin", password)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), time.Minute)
		defer cleanupCancel()
		instances, _ := db.ListInstances(cleanupCtx, "")
		for _, instance := range instances {
			_ = m.Delete(cleanupCtx, instance.ID)
		}
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, httpServer.URL+"/api/info", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("proxy status = %d body=%s", resp.StatusCode, body)
	}
	if len(body) == 0 {
		t.Fatal("OpenCode returned an empty response")
	}
	instances, err := db.ListInstances(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(instances) != 1 || instances[0].UserID != adminID {
		t.Fatalf("instances = %+v", instances)
	}
}
