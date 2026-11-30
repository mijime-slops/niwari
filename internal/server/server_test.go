package server

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/config"
	"github.com/mijime-slops/niwari/internal/ids"
	"github.com/mijime-slops/niwari/internal/manager"
	"github.com/mijime-slops/niwari/internal/runtime"
	"github.com/mijime-slops/niwari/internal/store"
)

type stubRuntime struct {
	mu       sync.Mutex
	states   map[string]runtime.Status
	endpoint string
}

func newStubRuntime(endpoint string) *stubRuntime {
	return &stubRuntime{states: make(map[string]runtime.Status), endpoint: endpoint}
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
	return nil
}

type testEnv struct {
	server   *httptest.Server
	db       *store.DB
	manager  *manager.Manager
	admin    string
	password string
}

func newTestEnv(t *testing.T, backend http.HandlerFunc) *testEnv {
	t.Helper()
	backendServer := httptest.NewServer(backend)
	t.Cleanup(backendServer.Close)
	backendURL, _ := url.Parse(backendServer.URL)
	port := 4096
	fmt.Sscan(backendURL.Port(), &port)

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
	serviceID, _ := ids.New("svc")
	if err := db.SeedService(context.Background(), store.Service{ID: serviceID, Name: "opencode", Image: "example/image:1", Port: port, IdleTimeoutSecond: 60, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.BaseURL = "http://gateway.test"
	cfg.CookieSecure = false
	cfg.ListenAddr = "127.0.0.1:0"
	m := manager.New(db, newStubRuntime(backendURL.Host), cipher, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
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
	return &testEnv{server: httpServer, db: db, manager: m, admin: adminID, password: password}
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
	resp, _ := doRequest(t, client, http.MethodPost, e.server.URL+"/login", url.Values{"username": {username}, "password": {password}})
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
	resp, body := doRequest(t, client, http.MethodGet, e.server.URL+"/admin", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "管理画面") {
		t.Fatalf("admin page status=%d body=%s", resp.StatusCode, body)
	}
	createFormCSRF := regexp.MustCompile(`(?s)<form[^>]*action="/admin/users"[^>]*>.*?name="csrf"`)
	if !createFormCSRF.MatchString(body) {
		t.Fatal("user creation form is missing its CSRF field")
	}
	csrf := csrfFrom(t, body)
	resp, body = doRequest(t, client, http.MethodPost, e.server.URL+"/admin/users", url.Values{"username": {"alice"}, "role": {"member"}, "csrf": {csrf}})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "/setup?token=") {
		t.Fatalf("create user status=%d body=%s", resp.StatusCode, body)
	}
	setupURL := regexp.MustCompile(`value="([^"]*/setup\?token=[^"]+)"`).FindStringSubmatch(body)[1]
	setupURL = e.server.URL + setupURL[strings.Index(setupURL, "/setup"):]
	alice := e.client(t)
	resp, _ = doRequest(t, alice, http.MethodGet, setupURL, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("setup page status = %d", resp.StatusCode)
	}
	token := setupURL[strings.Index(setupURL, "token=")+6:]
	resp, _ = doRequest(t, alice, http.MethodPost, e.server.URL+"/setup", url.Values{"token": {token}, "password": {"alice password 123"}, "confirm": {"alice password 123"}})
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
	if strings.Contains(gotCookie, "ocg_session") || !strings.Contains(gotCookie, "backend_cookie=keep") {
		t.Fatalf("backend cookie = %q", gotCookie)
	}
}

func TestAdminCSRFAndAuthorization(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	admin := login(t, e, "admin", e.password)
	resp, _ := doRequest(t, admin, http.MethodPost, e.server.URL+"/admin/users", url.Values{"username": {"alice"}, "role": {"member"}})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("missing CSRF status = %d", resp.StatusCode)
	}
	// Create a member directly to test the admin boundary.
	hash, _ := auth.HashPassword("member password 123")
	memberID, _ := ids.New("usr")
	_, _ = e.db.CreateUser(context.Background(), store.User{ID: memberID, Username: "member", PasswordHash: hash, Role: auth.RoleMember, Status: auth.StatusActive})
	member := login(t, e, "member", "member password 123")
	resp, _ = doRequest(t, member, http.MethodGet, e.server.URL+"/admin", nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("member admin status = %d", resp.StatusCode)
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
	_, body := doRequest(t, admin, http.MethodGet, e.server.URL+"/admin", nil)
	csrf := csrfFrom(t, body)
	resp, _ := doRequest(t, admin, http.MethodPost, e.server.URL+"/admin/users/"+memberID+"/disable", url.Values{"csrf": {csrf}})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("disable status = %d", resp.StatusCode)
	}
	resp, _ = doRequest(t, member, http.MethodGet, e.server.URL+"/admin", nil)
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
	_, body := doRequest(t, admin, http.MethodGet, e.server.URL+"/admin", nil)
	csrf := csrfFrom(t, body)
	resp, body := doRequest(t, admin, http.MethodPost, e.server.URL+"/admin/users/"+memberID+"/setup", url.Values{"csrf": {csrf}})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "有効化") {
		t.Fatalf("disabled setup status=%d body=%s", resp.StatusCode, body)
	}
}

func TestSecurityHeaders(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	resp, _ := doRequest(t, e.client(t), http.MethodGet, e.server.URL+"/login", nil)
	if resp.Header.Get("Content-Security-Policy") == "" {
		t.Fatal("gateway page has no CSP")
	}
	client := login(t, e, "admin", e.password)
	resp, _ = doRequest(t, client, http.MethodGet, e.server.URL+"/api/info", nil)
	if resp.Header.Get("Content-Security-Policy") != "" {
		t.Fatal("gateway CSP leaked to proxied OpenCode response")
	}
}
