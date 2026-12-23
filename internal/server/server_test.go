package server

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/config"
	"github.com/mijime-slops/niwari/internal/ids"
	"github.com/mijime-slops/niwari/internal/llmkey"
	"github.com/mijime-slops/niwari/internal/manager"
	"github.com/mijime-slops/niwari/internal/runtime"
	"github.com/mijime-slops/niwari/internal/store"
)

type stubRuntime struct {
	mu       sync.Mutex
	states   map[string]runtime.Status
	endpoint string
	calls    []string
	execFn   func(context.Context, string, string, int) (runtime.ExecResult, error)
	execArgs []string
	execMax  int
	// files fakes the transfer directory per container, standing in for
	// the podman exec pipe.
	files map[string]map[string]stubFile
	// writeFn, when set, replaces WriteFile's behavior entirely.
	writeFn func(context.Context, string, string, io.Reader) error
}

// stubFile is one fake container file; mod is a fake mtime.
type stubFile struct {
	data []byte
	mod  int64
}

func newStubRuntime(endpoint string) *stubRuntime {
	return &stubRuntime{states: make(map[string]runtime.Status), endpoint: endpoint, files: make(map[string]map[string]stubFile)}
}

// record appends a cleanup call to the shared order log. Callers hold mu.
func (s *stubRuntime) record(call string) {
	s.calls = append(s.calls, call)
}

func (s *stubRuntime) Ensure(_ context.Context, spec runtime.Spec) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.states[spec.ContainerName] = runtime.StatusRunning
	return s.endpoint, nil
}

func (s *stubRuntime) Start(_ context.Context, name string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.states[name] = runtime.StatusRunning
	return s.endpoint, nil
}

func (s *stubRuntime) Stop(_ context.Context, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.states[name] = runtime.StatusStopped
	s.record("stop:" + name)
	return nil
}

func (s *stubRuntime) Inspect(_ context.Context, name string) (runtime.Status, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	status, ok := s.states[name]
	if !ok {
		return runtime.StatusMissing, "", nil
	}
	return status, s.endpoint, nil
}

func (s *stubRuntime) Delete(_ context.Context, spec runtime.Spec) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.states, spec.ContainerName)
	s.record("delete:" + spec.ContainerName)
	return nil
}

func (s *stubRuntime) LaunchToken(context.Context, runtime.Spec) (string, error) {
	return "test-launch-token", nil
}

func (s *stubRuntime) Matches(context.Context, runtime.Spec) (bool, error) {
	return true, nil
}

func (s *stubRuntime) Exec(ctx context.Context, container, command string, maxOutput int) (runtime.ExecResult, error) {
	s.mu.Lock()
	s.record("exec:" + container + ":" + command)
	s.execArgs = []string{container, command}
	s.execMax = maxOutput
	fn := s.execFn
	s.mu.Unlock()
	if fn != nil {
		return fn(ctx, container, command, maxOutput)
	}
	return runtime.ExecResult{Stdout: []byte("ok\n")}, nil
}

func (s *stubRuntime) WriteFile(ctx context.Context, container, path string, r io.Reader) error {
	s.mu.Lock()
	fn := s.writeFn
	s.mu.Unlock()
	if fn != nil {
		return fn(ctx, container, path, r)
	}
	data, err := io.ReadAll(r)
	if err != nil {
		s.mu.Lock()
		s.record("writefail:" + container + ":" + path)
		s.mu.Unlock()
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.files[container] == nil {
		s.files[container] = make(map[string]stubFile)
	}
	s.files[container][path] = stubFile{data: data, mod: time.Now().Unix()}
	s.record("write:" + container + ":" + path + ":" + strconv.Itoa(len(data)))
	return nil
}

func (s *stubRuntime) ReadFile(_ context.Context, container, path string) (io.ReadCloser, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	file, ok := s.files[container][path]
	if !ok {
		return nil, runtime.ErrFileNotFound
	}
	s.record("read:" + container + ":" + path)
	return io.NopCloser(bytes.NewReader(file.data)), nil
}

func (s *stubRuntime) FileSize(_ context.Context, container, path string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	file, ok := s.files[container][path]
	if !ok {
		return 0, runtime.ErrFileNotFound
	}
	return int64(len(file.data)), nil
}

func (s *stubRuntime) ListFiles(_ context.Context, container, dir string) ([]runtime.FileInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prefix := dir + "/"
	files := make([]runtime.FileInfo, 0)
	for path, file := range s.files[container] {
		name := strings.TrimPrefix(path, prefix)
		if path == name || strings.Contains(name, "/") || strings.HasPrefix(name, ".niwari-part-") {
			continue
		}
		files = append(files, runtime.FileInfo{Name: name, Size: int64(len(file.data)), ModTime: file.mod})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
	s.record("list:" + container + ":" + dir)
	return files, nil
}

func (s *stubRuntime) RemoveFile(_ context.Context, container, path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.files[container][path]; !ok {
		return nil // rm -f semantics: a missing file is fine.
	}
	delete(s.files[container], path)
	s.record("remove:" + container + ":" + path)
	return nil
}

type testEnv struct {
	server   *httptest.Server
	gateway  *Server
	db       *store.DB
	manager  *manager.Manager
	runtime  *stubRuntime
	cipher   *auth.Cipher
	admin    string
	password string
}

func newTestEnv(t *testing.T, backend http.HandlerFunc) *testEnv {
	return newTestEnvWith(t, backend, nil)
}

// newTestEnvWith builds a test gateway; mutate may replace cfg.Services (the
// DB is then seeded from the same list so defs and rows stay in sync). An
// optional key provider replaces the default shared key.
func newTestEnvWith(t *testing.T, backend http.HandlerFunc, mutate func(*config.Config), keys ...llmkey.Provider) *testEnv {
	t.Helper()
	backendServer := httptest.NewServer(backend)
	t.Cleanup(backendServer.Close)
	backendURL, _ := url.Parse(backendServer.URL)
	port := 4096
	_, _ = fmt.Sscan(backendURL.Port(), &port)

	dir := t.TempDir()
	db, err := store.Open(dir + "/gateway.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	cipher, err := auth.LoadCipher(dir + "/master.key")
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.BaseURL = "http://gateway.test"
	cfg.CookieSecure = false
	cfg.ControlPanel = true
	cfg.ListenAddr = "127.0.0.1:0"
	// The built-in dsh default stays disabled without an LLM gateway; the
	// test environment seeds the DB service as enabled, so mirror that.
	for i := range cfg.Services {
		if cfg.Services[i].Name == "dsh" {
			cfg.Services[i].Enabled = true
		}
	}
	if mutate != nil {
		mutate(&cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("test services invalid: %v", err)
	}
	for _, def := range cfg.Services {
		// Proxy services own no DB row, mirroring cmd/niwari.
		if def.Kind == config.ServiceKindProxy {
			continue
		}
		serviceID, _ := ids.New("svc")
		if err := db.SeedService(context.Background(), store.Service{ID: serviceID, Name: def.Name, Image: "example/" + def.Name + ":1", Port: port, IdleTimeoutSecond: 60, Enabled: true}); err != nil {
			t.Fatal(err)
		}
	}
	var m *manager.Manager
	rt := newStubRuntime(backendURL.Host)
	if len(keys) > 0 {
		m = manager.NewWithKeys(db, rt, cipher, cfg, keys[0], slog.New(slog.NewTextHandler(io.Discard, nil)))
	} else {
		m = manager.New(db, rt, cipher, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}
	srv, err := New(cfg, db, m, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	httpServer := httptest.NewServer(srv.http.Handler)
	t.Cleanup(httpServer.Close)

	password := "correct horse battery staple"
	hash, _ := auth.HashPassword(password)
	adminID, _ := ids.New("usr")
	_, _ = db.CreateUser(context.Background(), store.User{ID: adminID, Username: "admin", PasswordHash: hash, Role: auth.RoleAdmin, Status: auth.StatusActive})
	return &testEnv{server: httpServer, gateway: srv, db: db, manager: m, runtime: rt, cipher: cipher, admin: adminID, password: password}
}

func (e *testEnv) client(t *testing.T) *http.Client {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}
}

func doRequest(t *testing.T, client *http.Client, method, target string, body url.Values) (*http.Response, string) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		reader = strings.NewReader(body.Encode())
	}
	req, err := http.NewRequest(method, target, reader)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp, string(data)
}

func login(t *testing.T, e *testEnv, username, password string) *http.Client {
	t.Helper()
	client := e.client(t)
	resp, _ := doRequest(t, client, http.MethodPost, e.server.URL+"/niwari/login", url.Values{"username": {username}, "password": {password}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("login status = %d", resp.StatusCode)
	}
	return client
}

var csrfPattern = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func csrfFrom(t *testing.T, body string) string {
	t.Helper()
	match := csrfPattern.FindStringSubmatch(body)
	if len(match) != 2 {
		t.Fatalf("CSRF token not found in body: %s", body)
	}
	return match[1]
}

type setupProxyCapture struct {
	user     string
	password string
	cookie   string
}

func TestSetupLoginAndProxy(t *testing.T) {
	var capture setupProxyCapture
	backend := func(w http.ResponseWriter, r *http.Request) {
		capture.user, capture.password, _ = r.BasicAuth()
		capture.cookie = r.Header.Get("Cookie")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}
	e := newTestEnv(t, backend)
	client := login(t, e, "admin", e.password)
	setupURL := createMemberThroughAdminUI(t, e, client)
	alice := completeMemberSetupAndLogin(t, e, setupURL)
	assertSetupProxyForwardsBackendCredentials(t, e, alice, &capture)
}

func createMemberThroughAdminUI(t *testing.T, e *testEnv, client *http.Client) string {
	t.Helper()
	resp, body := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/admin", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "管理画面") {
		t.Fatalf("admin page status=%d body=%s", resp.StatusCode, body)
	}
	resp, usersPage := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/admin/users", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin users page status=%d body=%s", resp.StatusCode, usersPage)
	}
	createFormCSRF := regexp.MustCompile(`(?s)<form[^>]*action="/niwari/admin/users"[^>]*>.*?name="csrf"`)
	if !createFormCSRF.MatchString(usersPage) {
		t.Fatal("user creation form is missing its CSRF field")
	}
	csrf := csrfFrom(t, usersPage)
	resp, body = doRequest(t, client, http.MethodPost, e.server.URL+"/niwari/admin/users", url.Values{"username": {"alice"}, "role": {"member"}, "csrf": {csrf}})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "/niwari/setup?token=") {
		t.Fatalf("create user status=%d body=%s", resp.StatusCode, body)
	}
	setupURL := regexp.MustCompile(`value="([^"]*/niwari/setup\?token=[^"]+)"`).FindStringSubmatch(body)[1]
	setupURL = e.server.URL + setupURL[strings.Index(setupURL, "/niwari/setup"):]
	return setupURL
}

func completeMemberSetupAndLogin(t *testing.T, e *testEnv, setupURL string) *http.Client {
	t.Helper()
	alice := e.client(t)
	resp, _ := doRequest(t, alice, http.MethodGet, setupURL, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("setup page status = %d", resp.StatusCode)
	}
	token := setupURL[strings.Index(setupURL, "token=")+6:]
	resp, _ = doRequest(t, alice, http.MethodPost, e.server.URL+"/niwari/setup", url.Values{"token": {token}, "password": {"alice password 123"}, "confirm": {"alice password 123"}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("setup post status = %d", resp.StatusCode)
	}
	return login(t, e, "alice", "alice password 123")
}

func assertSetupProxyForwardsBackendCredentials(t *testing.T, e *testEnv, alice *http.Client, capture *setupProxyCapture) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, e.server.URL+"/api/info", nil)
	req.AddCookie(&http.Cookie{Name: "backend_cookie", Value: "keep"})
	resp, err := alice.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("proxy status = %d", resp.StatusCode)
	}
	if capture.user != "opencode" || capture.password == "" {
		t.Fatalf("backend basic auth = %q/%q", capture.user, capture.password)
	}
	if strings.Contains(capture.cookie, "niwari_session") || strings.Contains(capture.cookie, "ocg_session") || !strings.Contains(capture.cookie, "backend_cookie=keep") {
		t.Fatalf("backend cookie = %q", capture.cookie)
	}
}

func TestLegacySessionCookieRemainsAccepted(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	token := "legacy-session-token"
	sessionID, _ := ids.New("ses")
	now := time.Now()
	if err := e.db.CreateSession(context.Background(), store.Session{
		ID: sessionID, UserID: e.admin, TokenHash: auth.HashToken(token), CSRFToken: "csrf",
		CreatedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix(), LastSeenAt: now.Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, e.server.URL+"/niwari/home", nil)
	req.AddCookie(&http.Cookie{Name: "ocg_session", Value: token})
	resp, err := e.client(t).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("legacy session status = %d", resp.StatusCode)
	}
}
