package server

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/config"
	"github.com/mijime-slops/niwari/internal/ids"
	"github.com/mijime-slops/niwari/internal/manager"
	"github.com/mijime-slops/niwari/internal/runtime"
	"github.com/mijime-slops/niwari/internal/store"
)

func TestNiwariDSHPodmanIntegration(t *testing.T) {
	if os.Getenv("NIWARI_DSH_PODMAN_INTEGRATION") != "1" {
		t.Skip("set NIWARI_DSH_PODMAN_INTEGRATION=1 to run the full dsh gateway/Podman integration test")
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
	image := os.Getenv("NIWARI_DSH_IMAGE")
	if image == "" {
		image = "localhost/dsh-web:local"
	}
	if err := db.SeedService(context.Background(), store.Service{ID: serviceID, Name: "dsh", Image: image, Port: 3080, IdleTimeoutSecond: 60, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.BaseURL = "http://gateway.test"
	cfg.CookieSecure = false
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.DSHImage = image
	cfg.LLMBaseURL = "http://127.0.0.1:9/v1"
	cfg.LLMAPIKey = "test-key"
	cfg.LLMModel = "deepseek-v4.1-flash"
	cfg.LLMModels = []string{"deepseek-v4.1-flash"}
	// The dsh default stays disabled without an LLM gateway; this test
	// configures the LLM after Default(), so mirror that here.
	for i := range cfg.Services {
		if cfg.Services[i].Name == "dsh" {
			cfg.Services[i].Enabled = true
		}
	}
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
	resp, _ := doRequest(t, client, http.MethodGet, httpServer.URL+"/dsh/", nil)
	launchLocation := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(launchLocation, "/dsh/?token=") {
		t.Fatalf("launch redirect status=%d has_token=%v", resp.StatusCode, strings.HasPrefix(launchLocation, "/dsh/?token="))
	}
	resp, _ = doRequest(t, client, http.MethodGet, httpServer.URL+launchLocation, nil)
	if resp.StatusCode != http.StatusSeeOther || !strings.Contains(resp.Header.Get("Set-Cookie"), "Path=/dsh/") {
		t.Fatalf("token exchange status=%d cookie_path_rewritten=%v", resp.StatusCode, strings.Contains(resp.Header.Get("Set-Cookie"), "Path=/dsh/"))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, httpServer.URL+"/dsh/", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(body) == 0 {
		t.Fatalf("dsh index status=%d body length=%d", resp.StatusCode, len(body))
	}

	_, homeBody := doRequest(t, client, http.MethodGet, httpServer.URL+"/niwari/home", nil)
	csrf := csrfFrom(t, homeBody)
	cookieURL, err := url.Parse(httpServer.URL + "/dsh/api/remote.mux")
	if err != nil {
		t.Fatal(err)
	}
	cookieParts := make([]string, 0)
	cookieNames := make([]string, 0)
	for _, cookie := range client.Jar.Cookies(cookieURL) {
		cookieParts = append(cookieParts, cookie.Name+"="+cookie.Value)
		cookieNames = append(cookieNames, cookie.Name)
	}
	address := strings.TrimPrefix(httpServer.URL, "http://")
	conn, err := net.DialTimeout("tcp", address, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = fmt.Fprintf(conn,
		"GET /dsh/api/remote.mux HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nOrigin: %s\r\nCookie: %s\r\n\r\n",
		address, httpServer.URL, strings.Join(cookieParts, "; "),
	)
	reader := bufio.NewReader(conn)
	wsResp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	if wsResp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("websocket status = %d cookie_names=%v", wsResp.StatusCode, cookieNames)
	}
	logoutResp, _ := doRequest(t, client, http.MethodPost, httpServer.URL+"/niwari/logout", url.Values{"csrf": {csrf}})
	if logoutResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("logout status = %d", logoutResp.StatusCode)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		_, readErr := reader.ReadByte()
		if readErr == nil {
			continue
		}
		var netErr net.Error
		if errors.As(readErr, &netErr) && netErr.Timeout() {
			t.Fatal("dsh websocket remained open after logout")
		}
		break
	}
}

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
	cfg.LLMBaseURL = "http://127.0.0.1:9/v1"
	cfg.LLMAPIKey = "tk-leakcheck-1234567890abcdef"
	cfg.LLMModel = "leakcheck-model"
	cfg.LLMModels = []string{"leakcheck-model"}
	// The opencode service mounts a host directory into its workspace; edits
	// made inside the IDE must land on the host as the gateway user's files.
	mountHost := t.TempDir()
	cfg.Services[0].Mounts = []config.MountDef{{Host: mountHost, Target: "/data/workspace/niwari"}}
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

	// The v2 API works through the gateway: POST /api/session creates a
	// session (the v1 spelling was POST /session, which no longer exists).
	sessionReq, err := http.NewRequestWithContext(ctx, http.MethodPost, httpServer.URL+"/api/session", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	sessionReq.Header.Set("Content-Type", "application/json")
	sessionResp, err := client.Do(sessionReq)
	if err != nil {
		t.Fatal(err)
	}
	sessionBody, _ := io.ReadAll(sessionResp.Body)
	sessionResp.Body.Close()
	if sessionResp.StatusCode != http.StatusOK || !strings.Contains(string(sessionBody), `"id":"ses_`) {
		t.Fatalf("POST /api/session through gateway: status=%d body=%s", sessionResp.StatusCode, sessionBody)
	}

	// SSE reaches the client as a live stream, not a buffered body.
	eventReq, err := http.NewRequestWithContext(ctx, http.MethodGet, httpServer.URL+"/api/event", nil)
	if err != nil {
		t.Fatal(err)
	}
	eventResp, err := client.Do(eventReq)
	if err != nil {
		t.Fatal(err)
	}
	if ct := eventResp.Header.Get("Content-Type"); ct != "text/event-stream" {
		eventResp.Body.Close()
		t.Fatalf("GET /api/event content-type = %q", ct)
	}
	eventResp.Body.Close()

	// v1 API paths do not exist in v2: OpenCode itself answers them with the
	// SPA shell (GET) and 405 (POST). The gateway forwards those answers
	// verbatim; these assertions document the equivalence.
	for _, path := range []string{"/session", "/global/health", "/config", "/doc"} {
		resp, body := doRequest(t, client, http.MethodGet, httpServer.URL+path, nil)
		if resp.StatusCode != http.StatusOK || !strings.Contains(resp.Header.Get("Content-Type"), "text/html") || !strings.Contains(body, "<!doctype html>") {
			t.Fatalf("GET %s (v1 path, v2 SPA fallback): status=%d content-type=%q", path, resp.StatusCode, resp.Header.Get("Content-Type"))
		}
	}
	postReq, err := http.NewRequestWithContext(ctx, http.MethodPost, httpServer.URL+"/session", nil)
	if err != nil {
		t.Fatal(err)
	}
	postResp, err := client.Do(postReq)
	if err != nil {
		t.Fatal(err)
	}
	postResp.Body.Close()
	if postResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /session (v1 path): status=%d, want 405 from OpenCode itself", postResp.StatusCode)
	}

	// OpenCode's /api/config endpoint resolves {env:NIWARI_LLM_API_KEY} into the
	// literal injected key; the gateway must scrub it before it reaches the
	// client while the container itself still holds the real value.
	configResp, configBody := doRequest(t, client, http.MethodGet, httpServer.URL+"/api/config", nil)
	if configResp.StatusCode != http.StatusOK || strings.Contains(configBody, cfg.LLMAPIKey) || !strings.Contains(configBody, `"***"`) {
		t.Fatalf("GET /api/config: status=%d leaked=%v redacted=%v", configResp.StatusCode, strings.Contains(configBody, cfg.LLMAPIKey), strings.Contains(configBody, `"***"`))
	}

	// A file written inside the container's mounted workspace appears on
	// the host, owned by the user running the gateway (keep-id namespace).
	mountInstances, err := db.ListInstances(ctx, "")
	if err != nil || len(mountInstances) != 1 {
		t.Fatalf("instances for mount probe: %+v err=%v", mountInstances, err)
	}
	execOut, err := exec.Command("podman", "exec", mountInstances[0].ContainerName, "sh", "-c",
		"echo from-container > /data/workspace/niwari/probe.txt").CombinedOutput()
	if err != nil {
		t.Fatalf("podman exec probe: %v output=%s", err, execOut)
	}
	probeBytes, err := os.ReadFile(filepath.Join(mountHost, "probe.txt"))
	if err != nil || string(probeBytes) != "from-container\n" {
		t.Fatalf("mounted probe: err=%v content=%q", err, probeBytes)
	}
	probeInfo, err := os.Stat(filepath.Join(mountHost, "probe.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if stat, ok := probeInfo.Sys().(*syscall.Stat_t); !ok || stat.Uid != uint32(os.Getuid()) {
		t.Fatalf("mounted probe not owned by the gateway user: %+v", probeInfo.Sys())
	}

	// The transfer file API round-trips a binary payload through the real
	// podman exec pipeline (tee/mv/cat/wc/stat/rm) against the container.
	_, homePage := doRequest(t, client, http.MethodGet, httpServer.URL+"/niwari/home", nil)
	csrfMatch := metaCSRFPattern.FindStringSubmatch(homePage)
	if len(csrfMatch) != 2 {
		t.Fatal("CSRF meta tag not found in home page")
	}
	transferCSRF := csrfMatch[1]
	payload := []byte("niwari podman transfer \x00\xff round trip")
	uploadReq, err := http.NewRequestWithContext(ctx, http.MethodPut, httpServer.URL+"/niwari/transfer/probe.bin", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	uploadReq.Header.Set("X-CSRF-Token", transferCSRF)
	uploadResp, err := client.Do(uploadReq)
	if err != nil {
		t.Fatal(err)
	}
	uploadBody, _ := io.ReadAll(uploadResp.Body)
	uploadResp.Body.Close()
	if uploadResp.StatusCode != http.StatusOK {
		t.Fatalf("transfer upload: status=%d body=%s", uploadResp.StatusCode, uploadBody)
	}
	downloadReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, httpServer.URL+"/niwari/transfer/probe.bin", nil)
	downloadResp, err := client.Do(downloadReq)
	if err != nil {
		t.Fatal(err)
	}
	downloadBody, _ := io.ReadAll(downloadResp.Body)
	downloadResp.Body.Close()
	if downloadResp.StatusCode != http.StatusOK || !bytes.Equal(downloadBody, payload) {
		t.Fatalf("transfer download: status=%d body=%q", downloadResp.StatusCode, downloadBody)
	}
	if downloadResp.Header.Get("Content-Length") != strconv.Itoa(len(payload)) {
		t.Fatalf("transfer download content-length = %q", downloadResp.Header.Get("Content-Length"))
	}
	listResp, listBody := doRequest(t, client, http.MethodGet, httpServer.URL+"/niwari/transfer", nil)
	if listResp.StatusCode != http.StatusOK || !strings.Contains(listBody, `"probe.bin"`) || !strings.Contains(listBody, strconv.Itoa(len(payload))) {
		t.Fatalf("transfer list: status=%d body=%s", listResp.StatusCode, listBody)
	}

	// An upload that streams past the cap is refused, and the previous file
	// survives byte-for-byte (the write goes to a temp file that is never
	// renamed over the target). The cap is a package variable, so shrink
	// it for this section and restore it right after.
	originalCap := transferMaxSize
	transferMaxSize = 16
	keepReq, _ := http.NewRequestWithContext(ctx, http.MethodPut, httpServer.URL+"/niwari/transfer/keepme.bin", strings.NewReader("keep"))
	keepReq.Header.Set("X-CSRF-Token", transferCSRF)
	keepResp, err := client.Do(keepReq)
	if err != nil {
		t.Fatal(err)
	}
	keepResp.Body.Close()
	if keepResp.StatusCode != http.StatusOK {
		t.Fatalf("small upload under shrunk cap: status=%d", keepResp.StatusCode)
	}
	bigReq, _ := http.NewRequestWithContext(ctx, http.MethodPut, httpServer.URL+"/niwari/transfer/keepme.bin", &opaqueReader{strings.NewReader(strings.Repeat("x", 32))})
	bigReq.Header.Set("X-CSRF-Token", transferCSRF)
	bigResp, err := client.Do(bigReq)
	if err != nil {
		t.Fatal(err)
	}
	bigBody, _ := io.ReadAll(bigResp.Body)
	bigResp.Body.Close()
	transferMaxSize = originalCap
	if bigResp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized upload: status=%d body=%s", bigResp.StatusCode, bigBody)
	}
	afterReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, httpServer.URL+"/niwari/transfer/keepme.bin", nil)
	afterResp, err := client.Do(afterReq)
	if err != nil {
		t.Fatal(err)
	}
	afterBody, _ := io.ReadAll(afterResp.Body)
	afterResp.Body.Close()
	if afterResp.StatusCode != http.StatusOK || string(afterBody) != "keep" {
		t.Fatalf("file after a failed overwrite: status=%d body=%q", afterResp.StatusCode, afterBody)
	}
	// No temp-part leftovers stay behind in the transfer directory.
	lsOut, err := exec.Command("podman", "exec", mountInstances[0].ContainerName, "ls", "-a", "/data/transfer").CombinedOutput()
	if err != nil {
		t.Fatalf("podman exec ls: %v output=%s", err, lsOut)
	}
	if strings.Contains(string(lsOut), "niwari-part") {
		t.Fatalf("temp parts leaked into the transfer directory: %s", lsOut)
	}

	deleteReq, _ := http.NewRequestWithContext(ctx, http.MethodDelete, httpServer.URL+"/niwari/transfer/probe.bin", nil)
	deleteReq.Header.Set("X-CSRF-Token", transferCSRF)
	deleteResp, err := client.Do(deleteReq)
	if err != nil {
		t.Fatal(err)
	}
	deleteResp.Body.Close()
	if deleteResp.StatusCode != http.StatusOK {
		t.Fatalf("transfer delete: status=%d", deleteResp.StatusCode)
	}
	goneReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, httpServer.URL+"/niwari/transfer/probe.bin", nil)
	goneResp, err := client.Do(goneReq)
	if err != nil {
		t.Fatal(err)
	}
	goneResp.Body.Close()
	if goneResp.StatusCode != http.StatusNotFound {
		t.Fatalf("deleted file still downloadable: status=%d", goneResp.StatusCode)
	}

	instances, err := db.ListInstances(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(instances) != 1 || instances[0].UserID != adminID {
		t.Fatalf("instances = %+v", instances)
	}
}
