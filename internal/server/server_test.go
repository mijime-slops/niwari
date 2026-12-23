package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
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

func TestSetupLoginAndProxy(t *testing.T) {
	var gotUser, gotPassword, gotCookie string
	backend := func(w http.ResponseWriter, r *http.Request) {
		gotUser, gotPassword, _ = r.BasicAuth()
		gotCookie = r.Header.Get("Cookie")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}
	e := newTestEnv(t, backend)
	client := login(t, e, "admin", e.password)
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
	alice := e.client(t)
	resp, _ = doRequest(t, alice, http.MethodGet, setupURL, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("setup page status = %d", resp.StatusCode)
	}
	token := setupURL[strings.Index(setupURL, "token=")+6:]
	resp, _ = doRequest(t, alice, http.MethodPost, e.server.URL+"/niwari/setup", url.Values{"token": {token}, "password": {"alice password 123"}, "confirm": {"alice password 123"}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("setup post status = %d", resp.StatusCode)
	}
	alice = login(t, e, "alice", "alice password 123")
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
	if gotUser != "opencode" || gotPassword == "" {
		t.Fatalf("backend basic auth = %q/%q", gotUser, gotPassword)
	}
	if strings.Contains(gotCookie, "niwari_session") || strings.Contains(gotCookie, "ocg_session") || !strings.Contains(gotCookie, "backend_cookie=keep") {
		t.Fatalf("backend cookie = %q", gotCookie)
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

func TestAdminCSRFAndAuthorization(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	admin := login(t, e, "admin", e.password)
	resp, _ := doRequest(t, admin, http.MethodPost, e.server.URL+"/niwari/admin/users", url.Values{"username": {"alice"}, "role": {"member"}})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("missing CSRF status = %d", resp.StatusCode)
	}
	// Create a member directly to test the admin boundary.
	hash, _ := auth.HashPassword("member password 123")
	memberID, _ := ids.New("usr")
	_, _ = e.db.CreateUser(context.Background(), store.User{ID: memberID, Username: "member", PasswordHash: hash, Role: auth.RoleMember, Status: auth.StatusActive})
	member := login(t, e, "member", "member password 123")
	resp, _ = doRequest(t, member, http.MethodGet, e.server.URL+"/niwari/admin", nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("member admin status = %d", resp.StatusCode)
	}
}

func TestAdminUserCentricLayout(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	client := login(t, e, "admin", e.password)
	resp, console := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/admin", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if strings.Contains(console, `class="tabs"`) {
		t.Fatal("admin console still has a tab bar")
	}
	for _, want := range []string{
		`href="/niwari/admin/users"`,
		`href="/niwari/admin/roles"`,
		`href="/niwari/admin/audit"`,
		`class="card list-card"`,
	} {
		if !strings.Contains(console, want) {
			t.Fatalf("admin console is missing %q: %s", want, console)
		}
	}
	if strings.Contains(console, `class="summary-row user-row"`) || strings.Contains(console, `class="list-row user-row"`) {
		t.Fatal("admin console should be a destination list, not the account list")
	}

	// The account list stays lean: one summary row per account. Per-user
	// operations live on the detail page only.
	resp, body := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/admin/users", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("users status = %d", resp.StatusCode)
	}
	if !strings.Contains(body, `class="count-chip"`) {
		t.Fatal("admin users page has no count chip")
	}
	if !strings.Contains(body, `class="list-row user-row"`) {
		t.Fatal("admin users page has no user summary row")
	}
	for _, unwanted := range []string{
		`/users/` + e.admin + `/delete"`,
		`/users/` + e.admin + `/disable"`,
		`/users/` + e.admin + `/setup"`,
		`/admin/instances/`,
	} {
		if strings.Contains(body, unwanted) {
			t.Errorf("list page still carries action form %q", unwanted)
		}
	}

	detail := regexp.MustCompile(`href="/niwari/admin/users/(` + e.admin + `)"`).FindString(body)
	if detail == "" {
		t.Fatal("user row has no detail link")
	}

	// The detail page gathers the account's instances, usage, actions, and
	// its own audit trail in one place.
	resp, page := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/admin/users/"+e.admin, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("detail status = %d", resp.StatusCode)
	}
	for _, want := range []string{
		`action="/niwari/admin/users/` + e.admin + `/delete"`,
		`action="/niwari/admin/users/` + e.admin + `/setup"`,
		`name="view" value="user"`,
		"このユーザーの監査ログ",
		`href="/niwari/admin/users"`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("detail page is missing %q", want)
		}
	}

	// A missing account answers with the error page, not a broken render.
	resp, _ = doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/admin/users/usr_nope", nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing user status = %d", resp.StatusCode)
	}
}

func TestAdminAuditShowsResolvedNames(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	client := login(t, e, "admin", e.password)
	_, page := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/admin/users", nil)
	csrf := csrfFrom(t, page)
	resp, _ := doRequest(t, client, http.MethodPost, e.server.URL+"/niwari/admin/users", url.Values{"username": {"alice"}, "role": {"member"}, "csrf": {csrf}})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	_, body := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/admin/audit", nil)
	start := strings.Index(body, `id="audit"`)
	if start < 0 {
		t.Fatal("audit panel is missing")
	}
	panel := body[start:]
	if end := strings.Index(panel, "</section>"); end >= 0 {
		panel = panel[:end]
	}
	for _, want := range []string{"alice", "admin", "ユーザー作成", "ログイン"} {
		if !strings.Contains(panel, want) {
			t.Errorf("audit panel is missing %q", want)
		}
	}
	// Stored IDs must not leak into the rendered log.
	for _, unwanted := range []string{"usr_", "ins_", "aud_"} {
		if strings.Contains(panel, unwanted) {
			t.Errorf("audit panel contains raw ID prefix %q: %s", unwanted, panel)
		}
	}
}

func TestAdminAuditRendersDeletedInstanceTarget(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	if err := e.db.AddAudit(context.Background(), store.AuditLog{ID: "aud_gone", Action: "instance_delete", Target: "ins_gone", TargetName: "alice / opencode", CreatedAt: time.Now().Unix()}); err != nil {
		t.Fatal(err)
	}
	client := login(t, e, "admin", e.password)
	_, body := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/admin/audit", nil)
	start := strings.Index(body, `id="audit"`)
	if start < 0 {
		t.Fatal("audit panel is missing")
	}
	panel := body[start:]
	if end := strings.Index(panel, "</section>"); end >= 0 {
		panel = panel[:end]
	}
	// The instance row is gone, but the name captured at write time remains.
	if !strings.Contains(panel, "alice / opencode") || !strings.Contains(panel, "インスタンス削除") {
		t.Fatalf("deleted instance target is not shown: %s", panel)
	}
	if strings.Contains(panel, "ins_gone") {
		t.Fatalf("raw instance ID leaked into the audit panel: %s", panel)
	}
	if !strings.Contains(panel, `href="#i-instances"`) {
		t.Fatalf("instance target has no icon: %s", panel)
	}
}

func TestAdminCanViewAnotherUsersContainer(t *testing.T) {
	var gotUser, gotPassword string
	backend := func(w http.ResponseWriter, r *http.Request) {
		gotUser, gotPassword, _ = r.BasicAuth()
		_, _ = io.WriteString(w, "ok")
	}
	e := newTestEnv(t, backend)
	ctx := context.Background()
	client := login(t, e, "admin", e.password)

	hash, _ := auth.HashPassword("example password 123")
	memberID, _ := ids.New("usr")
	if _, err := e.db.CreateUser(ctx, store.User{ID: memberID, Username: "example", PasswordHash: hash, Role: auth.RoleMember, Status: auth.StatusActive}); err != nil {
		t.Fatal(err)
	}
	service, err := e.db.GetServiceByName(ctx, "opencode")
	if err != nil {
		t.Fatal(err)
	}
	enc, err := e.cipher.Encrypt("example-container-password")
	if err != nil {
		t.Fatal(err)
	}
	instanceID, _ := ids.New("ins")
	instance, err := e.db.CreateInstance(ctx, store.Instance{
		ID: instanceID, UserID: memberID, ServiceID: service.ID,
		ContainerName: "niwari-opencode-example", VolumeName: "niwari-opencode-example-data",
		NetworkName: "niwari-opencode-example-net", BackendPasswordEnc: enc, State: "stopped",
	})
	if err != nil {
		t.Fatal(err)
	}

	_, adminPage := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/admin/users", nil)
	csrf := csrfFrom(t, adminPage)
	resp, _ := doRequest(t, client, http.MethodPost, e.server.URL+"/niwari/admin/instances/"+instance.ID+"/access", url.Values{"csrf": {csrf}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("access status=%d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// The root proxy now uses example's instance and credentials.
	resp, body := doRequest(t, client, http.MethodGet, e.server.URL+"/", nil)
	if resp.StatusCode != http.StatusOK || body != "ok" {
		t.Fatalf("proxied status=%d body=%s", resp.StatusCode, body)
	}
	if gotUser != "opencode" || gotPassword != "example-container-password" {
		t.Fatalf("proxied as user=%q password=%q", gotUser, gotPassword)
	}
	if _, err := e.db.GetInstanceByUserService(ctx, e.admin, service.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("admin instance was created during view-as: %v", err)
	}

	// The admin page marks the target, and exit restores the admin's context.
	_, adminPage = doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/admin", nil)
	if !strings.Contains(adminPage, "example") || !strings.Contains(adminPage, "表示中") {
		t.Fatalf("admin page does not show the view-as target: %s", adminPage)
	}
	resp, _ = doRequest(t, client, http.MethodPost, e.server.URL+"/niwari/admin/access/exit", url.Values{"csrf": {csrf}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/niwari/admin" {
		t.Fatalf("exit status=%d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
	doRequest(t, client, http.MethodGet, e.server.URL+"/", nil)
	if gotPassword == "example-container-password" {
		t.Fatal("still proxying as the target after exit")
	}
}

func TestMemberCannotViewAnotherUsersContainer(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	hash, _ := auth.HashPassword("example password 123")
	memberID, _ := ids.New("usr")
	_, _ = e.db.CreateUser(context.Background(), store.User{ID: memberID, Username: "example", PasswordHash: hash, Role: auth.RoleMember, Status: auth.StatusActive})
	member := login(t, e, "example", "example password 123")
	resp, _ := doRequest(t, member, http.MethodPost, e.server.URL+"/niwari/admin/instances/ins_anything/access", url.Values{"csrf": {"x"}})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("member access status = %d", resp.StatusCode)
	}
}

func TestDisableRevokesSessionAndSetupToken(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	hash, _ := auth.HashPassword("member password 123")
	memberID, _ := ids.New("usr")
	_, _ = e.db.CreateUser(context.Background(), store.User{ID: memberID, Username: "member", PasswordHash: hash, Role: auth.RoleMember, Status: auth.StatusActive})
	tokenID, _ := ids.New("set")
	_ = e.db.CreateSetupToken(context.Background(), store.SetupToken{ID: tokenID, UserID: memberID, TokenHash: auth.HashToken("member-token"), ExpiresAt: time.Now().Add(time.Hour).Unix()})
	member := login(t, e, "member", "member password 123")
	admin := login(t, e, "admin", e.password)
	_, body := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/admin/users", nil)
	csrf := csrfFrom(t, body)
	resp, _ := doRequest(t, admin, http.MethodPost, e.server.URL+"/niwari/admin/users/"+memberID+"/disable", url.Values{"csrf": {csrf}})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("disable status = %d", resp.StatusCode)
	}
	resp, _ = doRequest(t, member, http.MethodGet, e.server.URL+"/niwari/admin", nil)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("disabled session status = %d", resp.StatusCode)
	}
	if _, err := e.db.GetSetupToken(context.Background(), auth.HashToken("member-token")); err == nil {
		t.Fatal("setup token remained valid after disable")
	}
}

func TestDisabledUserCannotReceiveSetupURL(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	memberID, _ := ids.New("usr")
	_, _ = e.db.CreateUser(context.Background(), store.User{ID: memberID, Username: "member", Role: auth.RoleMember, Status: auth.StatusDisabled})
	admin := login(t, e, "admin", e.password)
	_, body := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/admin/users", nil)
	csrf := csrfFrom(t, body)
	resp, body := doRequest(t, admin, http.MethodPost, e.server.URL+"/niwari/admin/users/"+memberID+"/setup", url.Values{"csrf": {csrf}})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "有効化") {
		t.Fatalf("disabled setup status=%d body=%s", resp.StatusCode, body)
	}
}

func TestServiceSwitcherAndDSHProxy(t *testing.T) {
	var gotPath, gotHost, gotAuth, gotCookie string
	backend := func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotHost = r.URL.Path, r.Host
		gotAuth = r.Header.Get("Authorization")
		gotCookie = r.Header.Get("Cookie")
		if r.URL.Query().Get("token") != "" {
			w.Header().Set("Set-Cookie", "dsh-auth-test=value; Path=/; HttpOnly; SameSite=Strict")
			w.Header().Set("Location", "./")
			w.WriteHeader(http.StatusSeeOther)
			return
		}
		_, _ = io.WriteString(w, "dsh ok")
	}
	e := newTestEnv(t, backend)
	client := login(t, e, "admin", e.password)
	resp, body := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/home", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `href="/dsh/"`) || !strings.Contains(body, `href="/opencode"`) {
		t.Fatalf("home status=%d body=%s", resp.StatusCode, body)
	}
	resp, _ = doRequest(t, client, http.MethodGet, e.server.URL+"/dsh", nil)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/dsh/" {
		t.Fatalf("dsh redirect status=%d location=%s", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, _ = doRequest(t, client, http.MethodGet, e.server.URL+"/dsh/", nil)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/dsh/?token=test-launch-token" {
		t.Fatalf("launch redirect status=%d location=%s", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, _ = doRequest(t, client, http.MethodGet, e.server.URL+"/dsh/?token=test-launch-token", nil)
	if resp.StatusCode != http.StatusSeeOther || gotPath != "/" || gotHost != strings.TrimPrefix(e.server.URL, "http://") {
		t.Fatalf("token exchange status=%d path=%s host=%s", resp.StatusCode, gotPath, gotHost)
	}
	if gotAuth != "" || strings.Contains(gotCookie, "niwari_session") || strings.Contains(gotCookie, "ocg_session") {
		t.Fatalf("dsh auth=%q cookie=%q", gotAuth, gotCookie)
	}
	if !strings.Contains(resp.Header.Get("Set-Cookie"), "Path=/dsh/") {
		t.Fatalf("dsh cookie path was not rewritten: %s", resp.Header.Get("Set-Cookie"))
	}
}

func TestHomeHidesDisabledDSH(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	service, err := e.db.GetServiceByName(context.Background(), "dsh")
	if err != nil {
		t.Fatal(err)
	}
	service.Enabled = false
	if err := e.db.SeedService(context.Background(), service); err != nil {
		t.Fatal(err)
	}
	client := login(t, e, "admin", e.password)
	resp, body := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/home", nil)
	if resp.StatusCode != http.StatusOK || strings.Contains(body, `href="/dsh/"`) {
		t.Fatalf("disabled dsh advertised: status=%d body=%s", resp.StatusCode, body)
	}
}

func TestCookieIsolationAndRewriting(t *testing.T) {
	dsh := config.ServiceDef{Name: "dsh", Path: "/dsh/", Auth: config.ServiceAuthToken}
	opencode := config.ServiceDef{Name: "opencode", Path: "/", Auth: config.ServiceAuthBasic}
	srv := &Server{cfg: config.Config{Services: []config.ServiceDef{opencode, dsh}}}
	header := http.Header{}
	header.Add("Cookie", "niwari_session=gateway; niwari_lang=en; ocg_session=legacy; dsh-auth-test=dsh; backend_cookie=opencode")
	srv.filterCookies(header, dsh)
	if got := header.Get("Cookie"); got != "dsh-auth-test=dsh" {
		t.Fatalf("dsh cookies = %q", got)
	}
	header = http.Header{}
	header.Add("Cookie", "niwari_session=gateway; niwari_lang=en; ocg_session=legacy; dsh-auth-test=dsh; backend_cookie=opencode")
	srv.filterCookies(header, opencode)
	if got := header.Get("Cookie"); got != "backend_cookie=opencode" {
		t.Fatalf("opencode cookies = %q", got)
	}
	setCookie := http.Header{}
	setCookie.Add("Set-Cookie", "dsh-auth-test=value; Path=/; HttpOnly; SameSite=Strict")
	setCookie.Add("Set-Cookie", "niwari_session=attack; Path=/")
	setCookie.Add("Set-Cookie", "niwari_lang=attack; Path=/")
	filterSetCookie(setCookie, dsh, true)
	values := setCookie.Values("Set-Cookie")
	if len(values) != 1 || !strings.Contains(values[0], "Path=/dsh/") || !strings.Contains(values[0], "Secure") {
		t.Fatalf("rewritten cookies = %v", values)
	}

	// A cookie without Path must be scoped to the service it came from, not
	// to /dsh/, so a second token-auth service stays isolated.
	stub := config.ServiceDef{Name: "stub", Path: "/stub/", Auth: config.ServiceAuthToken}
	setCookie = http.Header{}
	setCookie.Add("Set-Cookie", "stub-auth-test=value; HttpOnly; SameSite=Strict")
	filterSetCookie(setCookie, stub, false)
	values = setCookie.Values("Set-Cookie")
	if len(values) != 1 || !strings.Contains(values[0], "Path=/stub/") {
		t.Fatalf("cookie without Path = %v", values)
	}
}

func TestCloseUserConnections(t *testing.T) {
	srv := &Server{connections: make(map[string]map[*connectionTracker]struct{})}
	tracker := srv.trackConnections("usr_1")
	left, right := net.Pipe()
	tracked := &trackedConn{Conn: left, tracker: tracker}
	tracker.add(tracked)
	srv.closeUserConnections("usr_1")
	_ = right.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := right.Read(make([]byte, 1)); err == nil {
		t.Fatal("tracked connection remained open")
	}
	_ = right.Close()
}

func TestSecurityHeaders(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	resp, _ := doRequest(t, e.client(t), http.MethodGet, e.server.URL+"/niwari/login", nil)
	if resp.Header.Get("Content-Security-Policy") == "" {
		t.Fatal("gateway page has no CSP")
	}
	client := login(t, e, "admin", e.password)
	resp, _ = doRequest(t, client, http.MethodGet, e.server.URL+"/api/info", nil)
	if resp.Header.Get("Content-Security-Policy") != "" {
		t.Fatal("gateway CSP leaked to proxied OpenCode response")
	}
}

func TestUnauthenticatedProxyRequests(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("backend must not be reached without a session")
	})
	client := e.client(t)

	// curl-style request without Accept or Sec-Fetch headers: JSON 401.
	resp, body := doRequest(t, client, http.MethodGet, e.server.URL+"/api/session", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("curl status = %d", resp.StatusCode)
	}
	if resp.Header.Get("Content-Type") != "application/json" || !strings.Contains(body, "error") {
		t.Fatalf("curl 401 content-type=%q body=%s", resp.Header.Get("Content-Type"), body)
	}
	if resp.Header.Get("Location") != "" {
		t.Fatalf("curl 401 must not redirect, location=%q", resp.Header.Get("Location"))
	}

	// SPA fetch after session expiry: JSON 401, no redirect.
	req, _ := http.NewRequest(http.MethodGet, e.server.URL+"/api/session", nil)
	req.Header.Set("Sec-Fetch-Mode", "cors")
	req.Header.Set("Accept", "application/json")
	resp, _ = client.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("fetch status = %d", resp.StatusCode)
	}

	// Browser navigation without a session: redirect to the login page.
	req, _ = http.NewRequest(http.MethodGet, e.server.URL+"/", nil)
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*")
	resp, _ = client.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/niwari/login" {
		t.Fatalf("navigation status=%d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// Clients without Sec-Fetch-Mode navigate when they accept HTML.
	req, _ = http.NewRequest(http.MethodGet, e.server.URL+"/", nil)
	req.Header.Set("Accept", "text/html")
	resp, _ = client.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/niwari/login" {
		t.Fatalf("legacy navigation status=%d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func TestLegacyPathRedirects(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	client := e.client(t)
	for _, path := range []string{"/login", "/home", "/admin", "/admin/users", "/setup?token=abc", "/static/style.css"} {
		resp, _ := doRequest(t, client, http.MethodGet, e.server.URL+path, nil)
		want := "/niwari" + path
		if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != want {
			t.Fatalf("%s status=%d location=%q want=%q", path, resp.StatusCode, resp.Header.Get("Location"), want)
		}
	}
	// Old forms keep working through a 307 that preserves method and body.
	resp, _ := doRequest(t, client, http.MethodPost, e.server.URL+"/login", url.Values{"username": {"admin"}, "password": {e.password}})
	if resp.StatusCode != http.StatusTemporaryRedirect || resp.Header.Get("Location") != "/niwari/login" {
		t.Fatalf("legacy post status=%d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func TestRootServiceWorkerIsNeutralized(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "root app shell") })
	// No session: a service worker update check must not land on the login
	// page, or the root service would keep controlling the whole origin.
	resp, body := doRequest(t, e.client(t), http.MethodGet, e.server.URL+"/sw.js", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/javascript") {
		t.Fatalf("content-type = %q", ct)
	}
	if resp.Header.Get("Cache-Control") != "no-cache" {
		t.Fatalf("cache-control = %q", resp.Header.Get("Cache-Control"))
	}
	if body != rootServiceWorker {
		t.Fatalf("body = %q", body)
	}
	if strings.Contains(body, "respondWith") {
		t.Fatalf("stub must not intercept fetches: %s", body)
	}
}

func TestProxyStripsBasicAuthChallenge(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", `Basic realm="Secure Area"`)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"_tag":"UnauthorizedError"}`)
	})
	client := login(t, e, "admin", e.password)
	resp, _ := doRequest(t, client, http.MethodGet, e.server.URL+"/api/info", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if resp.Header.Get("WWW-Authenticate") != "" {
		t.Fatal("WWW-Authenticate leaked to the client")
	}
}

func TestHealthz(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	for _, path := range []string{"/healthz", "/niwari/healthz"} {
		resp, body := doRequest(t, e.client(t), http.MethodGet, e.server.URL+path, nil)
		if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"status":"ok"`) {
			t.Fatalf("%s status=%d body=%s", path, resp.StatusCode, body)
		}
	}
}

// extraBasicRootEnv appends a second root-capable service ("alt") and a
// path-mounted basic service ("mirror") to the built-in defaults.
func extraBasicRootEnv(t *testing.T, backend http.HandlerFunc) *testEnv {
	return newTestEnvWith(t, backend, func(cfg *config.Config) {
		cfg.Services = append(cfg.Services,
			config.ServiceDef{
				Name: "alt", Title: "Alt", Image: "example/alt:1", Port: 5001, Path: "/",
				Aliases: []string{"/alt"}, Auth: config.ServiceAuthBasic, RootCapable: true,
				IdleTimeout: cfg.IdleTimeout, HealthMethod: "GET", HealthPath: "/api/info", HealthAuth: true, Enabled: true,
			},
			config.ServiceDef{
				Name: "mirror", Title: "Mirror", Image: "example/mirror:1", Port: 5002, Path: "/mirror/",
				Aliases: []string{"/m"}, Auth: config.ServiceAuthBasic,
				IdleTimeout: cfg.IdleTimeout, HealthMethod: "GET", HealthPath: "/api/info", HealthAuth: true, Enabled: true,
			},
		)
	})
}

func TestHeaderServiceSwitch(t *testing.T) {
	var gotUser, gotHeader, gotPath string
	backend := func(w http.ResponseWriter, r *http.Request) {
		gotUser, _, _ = r.BasicAuth()
		gotHeader = r.Header.Get("X-Niwari-Service")
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}
	e := extraBasicRootEnv(t, backend)
	client := login(t, e, "admin", e.password)

	// Baseline: root requests work without the header.
	baseResp, _ := doRequest(t, client, http.MethodGet, e.server.URL+"/api/info", nil)
	if baseResp.StatusCode != http.StatusOK || gotUser != "opencode" {
		t.Fatalf("baseline root: status=%d user=%q", baseResp.StatusCode, gotUser)
	}

	// The header reroutes root requests to another basic service, with the
	// path forwarded unchanged and the header stripped before forwarding.
	req, _ := http.NewRequest(http.MethodGet, e.server.URL+"/api/info", nil)
	req.Header.Set("X-Niwari-Service", "mirror")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	respBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || gotUser != "mirror" || gotPath != "/api/info" {
		t.Fatalf("header switch: status=%d user=%q path=%q body=%.200s", resp.StatusCode, gotUser, gotPath, respBody)
	}
	if gotHeader != "" {
		t.Fatalf("X-Niwari-Service leaked to the backend")
	}
	vary := strings.Join(resp.Header.Values("Vary"), ", ")
	if !strings.Contains(vary, serviceHeader) || !strings.Contains(vary, "Cookie") {
		t.Fatalf("vary = %q", vary)
	}

	// Unknown, disabled and token services are explicit errors.
	for name, want := range map[string]string{
		"nope": "unknown service",
		"dsh":  "does not support header routing",
	} {
		req, _ := http.NewRequest(http.MethodGet, e.server.URL+"/api/info", nil)
		req.Header.Set("X-Niwari-Service", name)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), want) {
			t.Fatalf("header %s: status=%d body=%s", name, resp.StatusCode, body)
		}
	}

	// Path mounts keep winning over the header.
	req, _ = http.NewRequest(http.MethodGet, e.server.URL+"/mirror/x", nil)
	req.Header.Set("X-Niwari-Service", "alt")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || gotUser != "mirror" || gotPath != "/x" {
		t.Fatalf("mount precedence: status=%d user=%q path=%q", resp.StatusCode, gotUser, gotPath)
	}
}

func TestPerUserDefaultRoot(t *testing.T) {
	var gotUser string
	backend := func(w http.ResponseWriter, r *http.Request) {
		gotUser, _, _ = r.BasicAuth()
		_, _ = io.WriteString(w, "ok")
	}
	e := extraBasicRootEnv(t, backend)
	client := login(t, e, "admin", e.password)

	// Without a preference the global root_default answers at "/".
	resp, _ := doRequest(t, client, http.MethodGet, e.server.URL+"/", nil)
	if resp.StatusCode != http.StatusOK || gotUser != "opencode" {
		t.Fatalf("default root: status=%d user=%q", resp.StatusCode, gotUser)
	}
	homeResp, homeBody := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/home", nil)
	if homeResp.StatusCode != http.StatusOK || !strings.Contains(homeBody, `href="/opencode"`) || !strings.Contains(homeBody, `href="/alt"`) {
		t.Fatalf("home does not list the root services: %s", homeBody)
	}

	// A root alias switches the user's default and lands at "/".
	resp, _ = doRequest(t, client, http.MethodGet, e.server.URL+"/alt", nil)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("switch status=%d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
	user, err := e.db.GetUser(context.Background(), e.admin)
	if err != nil || user.DefaultRoot != "alt" {
		t.Fatalf("default root not stored: %+v err=%v", user, err)
	}
	resp, _ = doRequest(t, client, http.MethodGet, e.server.URL+"/", nil)
	if resp.StatusCode != http.StatusOK || gotUser != "alt" {
		t.Fatalf("per-user root: status=%d user=%q", resp.StatusCode, gotUser)
	}
	// Deep links through the alias carry over.
	resp, _ = doRequest(t, client, http.MethodGet, e.server.URL+"/alt/settings", nil)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/settings" {
		t.Fatalf("switch deep link: status=%d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// The header still wins over the stored preference.
	req, _ := http.NewRequest(http.MethodGet, e.server.URL+"/api/info", nil)
	req.Header.Set("X-Niwari-Service", "opencode")
	resp2, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || gotUser != "opencode" {
		t.Fatalf("header over preference: status=%d user=%q", resp2.StatusCode, gotUser)
	}

	// Switching back through the OpenCode alias restores the global default.
	resp, _ = doRequest(t, client, http.MethodGet, e.server.URL+"/opencode", nil)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("switch back: status=%d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, _ = doRequest(t, client, http.MethodGet, e.server.URL+"/", nil)
	if resp.StatusCode != http.StatusOK || gotUser != "opencode" {
		t.Fatalf("restored root: status=%d user=%q", resp.StatusCode, gotUser)
	}

	// A stored preference for a service that disappeared falls back safely.
	if err := e.db.SetUserDefaultRoot(context.Background(), e.admin, "gone"); err != nil {
		t.Fatal(err)
	}
	resp, _ = doRequest(t, client, http.MethodGet, e.server.URL+"/", nil)
	if resp.StatusCode != http.StatusOK || gotUser != "opencode" {
		t.Fatalf("vanished preference: status=%d user=%q", resp.StatusCode, gotUser)
	}
}

func TestTokenServiceFromTOML(t *testing.T) {
	// A token-auth service defined purely through the config schema: the
	// contract fields (token pattern, cookie prefix, entry exchange) are
	// data, and no Go code knows about "stubsvc".
	doc := []byte(`
[[service]]
name = "opencode"
image = "example/opencode:1"
port = 4096
path = "/"
root_default = true
aliases = ["/opencode"]

[[service]]
name = "stubsvc"
image = "example/stubsvc:1"
port = 5000
path = "/stub/"
auth = "token"
token_pattern = '^stub ready token=([A-Za-z0-9_-]+)$'
auth_cookie_prefix = "stub-auth-"
workdir = "/data"
command = ["/bin/sh", "-c", "exec stubsvc --port $NIWARI_PORT"]
env = { STUB_HOME = "/data" }
health = { method = "GET", path = "/healthz" }

[[service.config_file]]
target = "/config/stub.patch"
content = "models: {{ range .LLMModels }}{{ . }} {{ end }}"
`)
	var gotPath, gotAuth string
	backend := func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotAuth = r.URL.Path, r.Header.Get("Authorization")
		if r.URL.Query().Get("token") != "" {
			w.Header().Set("Set-Cookie", "stub-auth-test=value; Path=/; HttpOnly; SameSite=Strict")
			w.Header().Set("Location", "./")
			w.WriteHeader(http.StatusSeeOther)
			return
		}
		_, _ = io.WriteString(w, "stub ok")
	}
	e := newTestEnvWith(t, backend, func(cfg *config.Config) {
		defs, err := config.ParseServices(doc, cfg.IdleTimeout, "")
		if err != nil {
			t.Fatal(err)
		}
		cfg.LLMBaseURL = "http://127.0.0.1:9/v1"
		cfg.LLMAPIKey = "tk-test"
		cfg.LLMModel = "stub-model"
		cfg.LLMModels = []string{"stub-model"}
		cfg.Services = defs
	})
	client := login(t, e, "admin", e.password)

	// The mount entry triggers the launch-token redirect.
	resp, _ := doRequest(t, client, http.MethodGet, e.server.URL+"/stub", nil)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/stub/" {
		t.Fatalf("mount entry: status=%d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, _ = doRequest(t, client, http.MethodGet, e.server.URL+"/stub/", nil)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/stub/?token=test-launch-token" {
		t.Fatalf("launch redirect: status=%d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
	// The token exchange stores the service's cookie, scoped to the mount.
	resp, _ = doRequest(t, client, http.MethodGet, e.server.URL+"/stub/?token=test-launch-token", nil)
	if resp.StatusCode != http.StatusSeeOther || gotPath != "/" || gotAuth != "" {
		t.Fatalf("token exchange: status=%d path=%q auth=%q", resp.StatusCode, gotPath, gotAuth)
	}
	if !strings.Contains(resp.Header.Get("Set-Cookie"), "Path=/stub/") {
		t.Fatalf("stub cookie path was not rewritten: %s", resp.Header.Get("Set-Cookie"))
	}
	// With the cookie, the service serves normally.
	resp, body := doRequest(t, client, http.MethodGet, e.server.URL+"/stub/", nil)
	if resp.StatusCode != http.StatusOK || body != "stub ok" || gotPath != "/" {
		t.Fatalf("stub index: status=%d body=%q path=%q", resp.StatusCode, body, gotPath)
	}
	// OpenCode at the root still sees its own credentials, not stub's.
	resp, _ = doRequest(t, client, http.MethodGet, e.server.URL+"/api/info", nil)
	resp.Body.Close()
	if gotPath != "/api/info" || gotAuth == "" {
		t.Fatalf("root service lost its auth: path=%q auth=%q", gotPath, gotAuth)
	}
}

func TestGatewayIndexRedirects(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	resp, _ := doRequest(t, e.client(t), http.MethodGet, e.server.URL+"/niwari", nil)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/niwari/login" {
		t.Fatalf("unauthenticated index status=%d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
	client := login(t, e, "admin", e.password)
	for _, path := range []string{"/niwari", "/niwari/", "/niwari/unknown-page"} {
		resp, _ := doRequest(t, client, http.MethodGet, e.server.URL+path, nil)
		if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/niwari/home" {
			t.Fatalf("%s status=%d location=%q", path, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
}

func TestServiceAliasRedirects(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	client := login(t, e, "admin", e.password)
	for path, want := range map[string]string{
		"/opencode":          "/",
		"/opencode/session":  "/session",
		"/opencode/_assets/": "/_assets/",
	} {
		resp, _ := doRequest(t, client, http.MethodGet, e.server.URL+path, nil)
		if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != want {
			t.Fatalf("%s status=%d location=%q want=%q", path, resp.StatusCode, resp.Header.Get("Location"), want)
		}
	}
	// Mount entries keep their trailing-slash redirect.
	resp, _ := doRequest(t, client, http.MethodGet, e.server.URL+"/dsh", nil)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/dsh/" {
		t.Fatalf("/dsh status=%d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
	// Anonymous browsers are sent to the login page, not the service.
	anon := e.client(t)
	req, _ := http.NewRequest(http.MethodGet, e.server.URL+"/opencode", nil)
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Accept", "text/html")
	resp, _ = anon.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/niwari/login" {
		t.Fatalf("anonymous alias status=%d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

// TestResponseSecretScrub pins the rule that values the gateway injects into
// a container (backend password, LLM key, declared secret_env values) never
// survive a proxied JSON response, while streams and oversized bodies pass
// through untouched.
func TestResponseSecretScrub(t *testing.T) {
	const llmKey = "otari-test-key-1234567890"
	var gotAuth string
	backend := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/stream" {
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprintf(w, "data: %q\n\n", llmKey)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/big":
			_, _ = w.Write([]byte(`{"pad":"`))
			_, _ = w.Write(bytes.Repeat([]byte("y"), 2*scrubBodyLimit))
			fmt.Fprintf(w, `","key":%q}`, llmKey)
		case "/echo":
			user, _, _ := r.BasicAuth()
			if user == "secsvc" {
				fmt.Fprintf(w, `{"declared":%q}`, "tok")
				return
			}
			gotAuth = r.Header.Get("Authorization")
			fmt.Fprintf(w, `{"auth":%q,"key":%q}`, r.Header.Get("Authorization"), llmKey)
		default:
			fmt.Fprintf(w, `{"path":%q}`, r.URL.Path)
		}
	}
	e := newTestEnvWith(t, backend, func(cfg *config.Config) {
		cfg.LLMAPIKey = llmKey
		cfg.Services = append(cfg.Services, config.ServiceDef{
			Name: "secsvc", Title: "Sec", Image: "example/sec:1", Port: 5003, Path: "/sec/",
			Auth: config.ServiceAuthBasic, Env: map[string]string{"MY_TOKEN": "tok"},
			SecretEnv: []string{"MY_TOKEN"}, IdleTimeout: cfg.IdleTimeout,
			HealthMethod: "GET", HealthPath: "/api/info", HealthAuth: true, Enabled: true,
		})
	})
	client := login(t, e, "admin", e.password)

	// The injected password (in both raw and Authorization-header base64
	// spelling) and the LLM key are redacted, and Content-Length stays honest.
	resp, body := doRequest(t, client, http.MethodGet, e.server.URL+"/echo", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("echo status=%d body=%s", resp.StatusCode, body)
	}
	if strings.Contains(body, llmKey) || strings.Contains(body, strings.TrimPrefix(gotAuth, "Basic ")) || !strings.Contains(body, `"key":"***"`) {
		t.Fatalf("secrets survived a JSON response: auth=%q body=%s", gotAuth, body)
	}
	if declared, _ := strconv.Atoi(resp.Header.Get("Content-Length")); declared != len(body) {
		t.Fatalf("content-length=%d body-length=%d", declared, len(body))
	}

	// A declared secret_env value is scrubbed without any length floor.
	resp, body = doRequest(t, client, http.MethodGet, e.server.URL+"/sec/echo", nil)
	if resp.StatusCode != http.StatusOK || body != `{"declared":"***"}` {
		t.Fatalf("declared secret: status=%d body=%s", resp.StatusCode, body)
	}

	// SSE streams must never be buffered, so they pass through as-is.
	resp, body = doRequest(t, client, http.MethodGet, e.server.URL+"/stream", nil)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/event-stream" || !strings.Contains(body, llmKey) {
		t.Fatalf("stream: status=%d content-type=%q body=%q", resp.StatusCode, resp.Header.Get("Content-Type"), body)
	}

	// Bodies too large to buffer stream through untouched.
	resp, body = doRequest(t, client, http.MethodGet, e.server.URL+"/big", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, llmKey) {
		t.Fatalf("oversize body: status=%d contains_key=%v", resp.StatusCode, strings.Contains(body, llmKey))
	}
}

// dashboardProviderStub supplies the sign-in credential a real Otari
// provider would report, without provisioning keys against a live gateway.
type dashboardProviderStub struct {
	credential map[string]any
}

func (*dashboardProviderStub) KeyForUser(context.Context, string) (string, error) {
	return "tk-dashboard", nil
}
func (*dashboardProviderStub) DisableUser(context.Context, string) error { return nil }
func (*dashboardProviderStub) EnableUser(context.Context, string) error  { return nil }
func (*dashboardProviderStub) DeleteUser(context.Context, string) error  { return nil }
func (p *dashboardProviderStub) DashboardCredential() map[string]any     { return p.credential }

// navigateHTML performs a browser-like page load: navigation headers on, so
// the proxy treats it as a document request.
func navigateHTML(t *testing.T, client *http.Client, target string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp, string(data)
}

// doRequestRaw sends a prepared request through a client and returns the
// response with its body read.
func doRequestRaw(t *testing.T, client *http.Client, req *http.Request) (*http.Response, string) {
	t.Helper()
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp, string(data)
}

// TestOtariDashboardService covers the built-in otari proxy service: the
// home page shows the card to administrators only, members are refused at
// the alias and over the service header, a member with a stale preference
// falls back to the global default root, and an administrator's root is
// forwarded to the Otari origin with the Niwari session cookie stripped and
// the dashboard's own session cookie passed through. The dashboard cookie
// must never reach a proxied user container.
func TestOtariDashboardService(t *testing.T) {
	var (
		mu            sync.Mutex
		gotPath       string
		gotCookie     string
		gotProto      string
		containerSeen bool
	)
	otari := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotPath, gotCookie, gotProto = r.URL.Path, r.Header.Get("Cookie"), r.Header.Get("X-Forwarded-Proto")
		cookie := gotCookie
		mu.Unlock()
		if strings.Contains(cookie, "niwari_session") {
			t.Errorf("the Niwari session cookie reached Otari: %q", cookie)
		}
		w.Header().Set("Set-Cookie", "otari_dashboard_session=abc; Path=/; HttpOnly; SameSite=Strict")
		_, _ = io.WriteString(w, "otari dashboard for "+r.URL.Path)
	}))
	t.Cleanup(otari.Close)

	provider := &dashboardProviderStub{}
	e := newTestEnvWith(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		containerSeen = strings.Contains(r.Header.Get("Cookie"), "otari_dashboard_session")
		mu.Unlock()
		_, _ = io.WriteString(w, "ok")
	}, func(cfg *config.Config) {
		cfg.LLMBackend = "otari"
		cfg.LLMKeyMode = "per-user"
		cfg.LLMBaseURL = otari.URL + "/api/v1"
		cfg.OtariAdminURL = otari.URL + "/api/v1"
		cfg.OtariMasterKey = "mk-test-master"
		if err := config.AppendBuiltinServices(cfg); err != nil {
			t.Fatal(err)
		}
	}, provider)
	otariDef, ok := e.gateway.cfg.ServiceByName("otari")
	if !ok || otariDef.Kind != config.ServiceKindProxy || !otariDef.OtariDashboard || !otariDef.AllowsRole(auth.RoleAdmin) || otariDef.AllowsRole(auth.RoleMember) {
		t.Fatalf("built-in otari service = %+v ok=%v", otariDef, ok)
	}

	// Members never see the card and are refused at the alias and the
	// service header alike.
	hash, _ := auth.HashPassword("member password 123")
	memberID, _ := ids.New("usr")
	_, _ = e.db.CreateUser(context.Background(), store.User{ID: memberID, Username: "member", PasswordHash: hash, Role: auth.RoleMember, Status: auth.StatusActive})
	member := login(t, e, "member", "member password 123")
	_, body := doRequest(t, member, http.MethodGet, e.server.URL+"/niwari/home", nil)
	// The dsh description mentions Otari too, so assert on the card link.
	if strings.Contains(body, `href="/otari"`) {
		t.Fatal("member home shows the otari card")
	}
	resp, body := doRequest(t, member, http.MethodGet, e.server.URL+"/otari", nil)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "権限") {
		t.Fatalf("member alias status=%d body=%q", resp.StatusCode, body)
	}
	req, _ := http.NewRequest(http.MethodGet, e.server.URL+"/", nil)
	req.Header.Set(serviceHeader, "otari")
	resp, body = doRequestRaw(t, member, req)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "error") {
		t.Fatalf("member header routing status=%d body=%q", resp.StatusCode, body)
	}

	// A stale preference for the restricted service must not trap the
	// member's root: the global default takes over.
	if err := e.db.SetUserDefaultRoot(context.Background(), memberID, "otari"); err != nil {
		t.Fatal(err)
	}
	resp, body = doRequest(t, member, http.MethodGet, e.server.URL+"/", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "ok") {
		t.Fatalf("member stale-root status=%d body=%q", resp.StatusCode, body)
	}

	// An administrator sees the card, switches their root through the
	// alias, and reaches the dashboard at "/". Its own cookie passes
	// through while the Niwari session stays behind.
	admin := login(t, e, "admin", e.password)
	_, body = doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/home", nil)
	if !strings.Contains(body, `href="/otari"`) {
		t.Fatal("admin home missing the otari card")
	}
	resp, _ = doRequest(t, admin, http.MethodGet, e.server.URL+"/otari", nil)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("admin alias status=%d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, body = doRequest(t, admin, http.MethodGet, e.server.URL+"/", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "otari dashboard for /") {
		t.Fatalf("admin root status=%d body=%q", resp.StatusCode, body)
	}
	if setCookie := resp.Header.Get("Set-Cookie"); !strings.Contains(setCookie, "otari_dashboard_session") {
		t.Fatalf("dashboard Set-Cookie did not pass through: %q", setCookie)
	}
	mu.Lock()
	path, proto := gotPath, gotProto
	mu.Unlock()
	if path != "/" {
		t.Fatalf("upstream path = %q", path)
	}
	if proto != "http" {
		t.Fatalf("X-Forwarded-Proto = %q", proto)
	}

	// The browser now holds the dashboard's cookie; the next root request
	// must carry it to Otari while the Niwari session stays behind.
	resp, body = doRequest(t, admin, http.MethodGet, e.server.URL+"/api/v1/bootstrap", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "otari dashboard for /api/v1/bootstrap") {
		t.Fatalf("admin follow-up status=%d body=%q", resp.StatusCode, body)
	}
	mu.Lock()
	cookie := gotCookie
	mu.Unlock()
	if strings.Contains(cookie, "niwari_session") {
		t.Fatalf("the Niwari session cookie reached Otari: %q", cookie)
	}
	if !strings.Contains(cookie, "otari_dashboard_session=abc") {
		t.Fatalf("the Otari session cookie did not reach Otari: %q", cookie)
	}

	// The dashboard's cookie, now in the shared browser jar, must not reach
	// a proxied user container. The admin's root is the dashboard now, so
	// the container is reached through its own path mount.
	if _, body := doRequest(t, admin, http.MethodGet, e.server.URL+"/dsh/manifest", nil); !strings.Contains(body, "ok") {
		t.Fatalf("container request failed: %q", body)
	}
	mu.Lock()
	leaked := containerSeen
	mu.Unlock()
	if leaked {
		t.Fatal("the Otari dashboard session cookie reached a user container")
	}
}

// budgetStub is an llmkey provider whose keys report a fixed budget, for
// testing the home page's spend card without a live Otari.
type budgetStub struct{}

func (budgetStub) KeyForUser(context.Context, string) (string, error) { return "tk-budget", nil }
func (budgetStub) DisableUser(context.Context, string) error          { return nil }
func (budgetStub) EnableUser(context.Context, string) error           { return nil }
func (budgetStub) DeleteUser(context.Context, string) error           { return nil }
func (budgetStub) KeyBudget(context.Context, string) (llmkey.KeyBudget, error) {
	return llmkey.KeyBudget{
		Enforced:     true,
		RemainingUSD: 4.86,
		Limits: []llmkey.BudgetLimit{{
			Scope: "user", LimitUSD: 5, UsedUSD: 0.14, RemainingUSD: 4.86,
			ResetsAt: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC),
		}},
	}, nil
}

func TestHomeShowsUserBudget(t *testing.T) {
	e := newTestEnvWith(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") },
		func(cfg *config.Config) {
			cfg.LLMBaseURL = "http://llm.invalid/api/v1"
			cfg.LLMAPIKey = "tk-test"
		}, budgetStub{})
	client := login(t, e, "admin", e.password)
	resp, body := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/home", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("home status=%d", resp.StatusCode)
	}
	for _, want := range []string{"今月のLLM使用状況", "使用料 <strong>$0.14</strong>", "$5.00", "$4.86", "2026-12-01"} {
		if !strings.Contains(body, want) {
			t.Fatalf("home budget card missing %q in: %s", want, truncateString(body, 400))
		}
	}

	// The shared-mode default provider reports no budget, so the card is
	// absent without an error.
	shared := newTestEnvWith(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }, nil)
	sharedClient := login(t, shared, "admin", shared.password)
	_, body = doRequest(t, sharedClient, http.MethodGet, shared.server.URL+"/niwari/home", nil)
	if strings.Contains(body, "今月のLLM使用状況") {
		t.Fatal("shared mode rendered a budget card")
	}
}

func TestAdminDoesNotShowUnavailableLLMUsage(t *testing.T) {
	e := newTestEnvWith(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") },
		func(cfg *config.Config) {
			cfg.LLMBaseURL = "http://llm.invalid/api/v1"
			cfg.LLMAPIKey = "tk-test"
		}, budgetStub{})
	client := login(t, e, "admin", e.password)

	for _, path := range []string{"/niwari/admin", "/niwari/admin/users/" + e.admin} {
		resp, body := doRequest(t, client, http.MethodGet, e.server.URL+path, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s status = %d", path, resp.StatusCode)
		}
		for _, unwanted := range []string{
			"LLM使用状況", "LLM usage", "キー未発行", "予算情報なし", "取得できません",
			"$0.14", "$5.00", "$4.86", "usage-detail",
		} {
			if strings.Contains(body, unwanted) {
				t.Errorf("%s still contains removed LLM usage display %q", path, unwanted)
			}
		}
	}

	_, list := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/admin/users", nil)
	if !strings.Contains(list, `class="list-row user-row"`) || !strings.Contains(list, ">admin<") {
		t.Fatalf("admin user summary row is missing: %s", list)
	}
}

func truncateString(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// TestOtariDashboardAutoSignIn covers the invisible operator sign-in on the
// built-in otari service: a navigation without a working Otari session
// triggers one server-side sign-in whose cookie rides back on the same
// response, a working session is left alone, an expired session is replaced,
// and API-style requests never trigger the control calls at all.
func TestOtariDashboardAutoSignIn(t *testing.T) {
	var (
		mu       sync.Mutex
		session  string
		signins  int
		probes   int
		apiCalls int
	)
	otari := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		cookie := r.Header.Get("Cookie")
		path, method := r.URL.Path, r.Method
		mu.Unlock()
		if strings.Contains(cookie, "niwari_session") {
			t.Errorf("the Niwari session cookie reached Otari: %q", cookie)
		}
		mu.Lock()
		defer mu.Unlock()
		switch {
		case method == http.MethodPost && path == "/api/v1/auth/session":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["email"] != "operator@example.com" || body["password"] != "correct otari password" {
				t.Errorf("sign-in body = %v", body)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			signins++
			session = fmt.Sprintf("s%d", signins)
			http.SetCookie(w, &http.Cookie{Name: "otari_dashboard_session", Value: session, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{"user_id": "u-1"})
		case method == http.MethodGet && path == "/api/v1/auth/profile":
			probes++
			if session != "" && strings.Contains(cookie, "otari_dashboard_session="+session) {
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		default:
			if strings.HasPrefix(path, "/api/") {
				apiCalls++
			}
			_, _ = io.WriteString(w, "otari dashboard for "+path)
		}
	}))
	t.Cleanup(otari.Close)

	provider := &dashboardProviderStub{
		credential: map[string]any{"email": "operator@example.com", "password": "correct otari password"},
	}
	e := newTestEnvWith(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }, func(cfg *config.Config) {
		cfg.LLMBackend = "otari"
		cfg.LLMKeyMode = "per-user"
		cfg.LLMBaseURL = otari.URL + "/api/v1"
		cfg.OtariAdminURL = otari.URL + "/api/v1"
		cfg.OtariMasterKey = "mk-test-master"
		cfg.OtariSigninEmail = "operator@example.com"
		cfg.OtariSigninPass = "correct otari password"
		if err := config.AppendBuiltinServices(cfg); err != nil {
			t.Fatal(err)
		}
	}, provider)
	admin := login(t, e, "admin", e.password)

	// First visit: the alias only switches the default root, so the sign-in
	// control calls happen on the "/" page that follows. No Otari cookie is
	// present yet, so one probe and one sign-in hand the session cookie
	// over on the page response itself.
	resp, _ := navigateHTML(t, admin, e.server.URL+"/otari")
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("alias navigation status=%d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, body := navigateHTML(t, admin, e.server.URL+"/")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "otari dashboard for /") {
		t.Fatalf("first navigation status=%d body=%q", resp.StatusCode, body)
	}
	if setCookie := resp.Header.Get("Set-Cookie"); !strings.Contains(setCookie, "otari_dashboard_session=s1") {
		t.Fatalf("first navigation Set-Cookie = %q", setCookie)
	}
	if signins != 1 || probes != 1 {
		t.Fatalf("first navigation: signins=%d probes=%d", signins, probes)
	}

	// Second visit with the working cookie: no further sign-in.
	navigateHTML(t, admin, e.server.URL+"/settings")
	if signins != 1 || probes != 2 {
		t.Fatalf("second navigation: signins=%d probes=%d", signins, probes)
	}

	// The session dies server-side; the next navigation signs in again.
	mu.Lock()
	session = "revoked"
	mu.Unlock()
	resp, _ = navigateHTML(t, admin, e.server.URL+"/settings")
	if setCookie := resp.Header.Get("Set-Cookie"); !strings.Contains(setCookie, "otari_dashboard_session=s2") {
		t.Fatalf("expired session Set-Cookie = %q", setCookie)
	}
	if signins != 2 {
		t.Fatalf("expired session signins=%d", signins)
	}

	// API-style traffic (the SPA's fetches) never pays for the control calls.
	req, _ := http.NewRequest(http.MethodGet, e.server.URL+"/api/v1/usage/summary", nil)
	resp, _ = doRequestRaw(t, admin, req)
	resp.Body.Close()
	if signins != 2 || probes != 3 {
		t.Fatalf("api fetch: signins=%d probes=%d", signins, probes)
	}
}

// TestOtariDashboardAutoSignInWithMasterKey verifies the fallback
// credential: with no operator account configured, the master key is offered
// instead (it works until the deployment is claimed).
func TestOtariDashboardAutoSignInWithMasterKey(t *testing.T) {
	var (
		mu      sync.Mutex
		gotBody map[string]any
		signins int
	)
	otari := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/v1/auth/session" {
			mu.Lock()
			_ = json.NewDecoder(r.Body).Decode(&gotBody)
			signins++
			mu.Unlock()
			http.SetCookie(w, &http.Cookie{Name: "otari_dashboard_session", Value: "s1", Path: "/", HttpOnly: true})
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(otari.Close)

	provider := &dashboardProviderStub{
		credential: map[string]any{"master_key": "mk-test-master"},
	}
	e := newTestEnvWith(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }, func(cfg *config.Config) {
		cfg.LLMBackend = "otari"
		cfg.LLMKeyMode = "per-user"
		cfg.LLMBaseURL = otari.URL + "/api/v1"
		cfg.OtariAdminURL = otari.URL + "/api/v1"
		cfg.OtariMasterKey = "mk-test-master"
		if err := config.AppendBuiltinServices(cfg); err != nil {
			t.Fatal(err)
		}
	}, provider)
	admin := login(t, e, "admin", e.password)

	// Switch the root to the dashboard first; the sign-in then runs on the
	// "/" page load that follows.
	resp, _ := navigateHTML(t, admin, e.server.URL+"/otari")
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("alias navigation status=%d", resp.StatusCode)
	}
	_, _ = navigateHTML(t, admin, e.server.URL+"/")
	mu.Lock()
	defer mu.Unlock()
	if signins != 1 {
		t.Fatalf("signins=%d", signins)
	}
	if gotBody["master_key"] != "mk-test-master" {
		t.Fatalf("sign-in body = %v", gotBody)
	}
}

// TestProxyServiceSubpath covers a user-defined proxy service mounted under
// its own path: the mount prefix is stripped before forwarding, the fixed
// Basic credential is injected and never echoed back through JSON, the
// gateway session cookie stays behind, and members are refused.
func TestProxyServiceSubpath(t *testing.T) {
	const password = "tool-shared-secret"
	t.Setenv("NIWARI_TOOL_PASSWORD", password)
	var (
		mu               sync.Mutex
		gotPath, gotAuth string
		gotCookie        string
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotPath, gotAuth, gotCookie = r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("Cookie")
		mu.Unlock()
		if strings.Contains(gotCookie, "niwari_session") {
			t.Errorf("the Niwari session cookie reached the upstream: %q", gotCookie)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"echo": password})
	}))
	t.Cleanup(upstream.Close)

	e := newTestEnvWith(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }, func(cfg *config.Config) {
		defs, err := config.ParseServices([]byte(`
[[service]]
name     = "tool"
title    = "Shared Tool"
kind     = "proxy"
upstream = "`+upstream.URL+`"
path     = "/tool/"
auth     = "basic"
username = "tooluser"
password_env = "NIWARI_TOOL_PASSWORD"
roles    = ["admin"]
`), cfg.IdleTimeout, "")
		if err != nil {
			t.Fatal(err)
		}
		cfg.Services = append(cfg.Services, defs...)
	})

	hash, _ := auth.HashPassword("member password 123")
	memberID, _ := ids.New("usr")
	_, _ = e.db.CreateUser(context.Background(), store.User{ID: memberID, Username: "member", PasswordHash: hash, Role: auth.RoleMember, Status: auth.StatusActive})
	member := login(t, e, "member", "member password 123")
	_, body := doRequest(t, member, http.MethodGet, e.server.URL+"/niwari/home", nil)
	if strings.Contains(body, `href="/tool/"`) {
		t.Fatal("member home shows the proxy service card")
	}
	resp, body := doRequest(t, member, http.MethodGet, e.server.URL+"/tool/data", nil)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "権限") {
		t.Fatalf("member status=%d body=%q", resp.StatusCode, body)
	}

	admin := login(t, e, "admin", e.password)
	_, body = doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/home", nil)
	if !strings.Contains(body, `href="/tool/"`) {
		t.Fatal("admin home missing the proxy service card")
	}
	// The bare alias redirects into the mount, like every path service.
	resp, _ = doRequest(t, admin, http.MethodGet, e.server.URL+"/tool", nil)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/tool/" {
		t.Fatalf("alias status=%d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, body = doRequest(t, admin, http.MethodGet, e.server.URL+"/tool/data", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin status=%d body=%q", resp.StatusCode, body)
	}
	mu.Lock()
	path, authHeader, cookie := gotPath, gotAuth, gotCookie
	mu.Unlock()
	if path != "/data" {
		t.Fatalf("upstream path = %q, want the mount prefix stripped", path)
	}
	expected := "Basic " + base64.StdEncoding.EncodeToString([]byte("tooluser:"+password))
	if authHeader != expected {
		t.Fatalf("upstream Authorization = %q, want %q", authHeader, expected)
	}
	if strings.Contains(cookie, "niwari_session") {
		t.Fatalf("the Niwari session cookie reached the upstream: %q", cookie)
	}
	// The injected password must never survive a JSON echo.
	if strings.Contains(body, password) || !strings.Contains(body, `"echo":"***"`) {
		t.Fatalf("injected password was not scrubbed: %q", body)
	}
}

// TestProxyServiceUpstreamUnavailable verifies the error path when a proxy
// service's origin is down: the gateway answers 502 instead of hanging.
func TestProxyServiceUpstreamUnavailable(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	upstreamURL := upstream.URL
	upstream.Close()

	e := newTestEnvWith(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }, func(cfg *config.Config) {
		defs, err := config.ParseServices([]byte(`
[[service]]
name     = "ghost"
title    = "Ghost Tool"
kind     = "proxy"
upstream = "`+upstreamURL+`"
path     = "/ghost/"
`), cfg.IdleTimeout, "")
		if err != nil {
			t.Fatal(err)
		}
		cfg.Services = append(cfg.Services, defs...)
	})
	admin := login(t, e, "admin", e.password)
	resp, body := doRequest(t, admin, http.MethodGet, e.server.URL+"/ghost/", nil)
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, "Ghost Tool upstream is unavailable") {
		t.Fatalf("status=%d body=%q", resp.StatusCode, body)
	}
}
