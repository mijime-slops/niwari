package server

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/config"
	"github.com/mijime-slops/niwari/internal/ids"
	"github.com/mijime-slops/niwari/internal/store"
)

func createBasicTestToken(t *testing.T, e *testEnv, userID string) (token, tokenID string) {
	t.Helper()
	token, err := auth.RandomToken(32)
	if err != nil {
		t.Fatal(err)
	}
	tokenID, err = ids.New("tok")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.db.CreateAPIToken(context.Background(), store.APIToken{
		ID: tokenID, UserID: userID, Name: "open-code-app",
		TokenHash: auth.HashToken(token), CreatedAt: time.Now().Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	return token, tokenID
}

func basicRequest(t *testing.T, method, target, username, password string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth(username, password)
	return req
}

type basicAuthRouteSnapshot func() (user, password, path, raw string)

func basicAuthRouteEnv(t *testing.T) (*testEnv, *http.Client, string, basicAuthRouteSnapshot) {
	t.Helper()
	var mu sync.Mutex
	var gotUser, gotPassword, gotPath, gotRawAuth string
	backend := func(w http.ResponseWriter, r *http.Request) {
		user, password, _ := r.BasicAuth()
		mu.Lock()
		gotUser, gotPassword, gotPath = user, password, r.URL.Path
		gotRawAuth = r.Header.Get("Authorization")
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}
	e := extraBasicRootEnv(t, backend)
	// Issue the token through the real settings UI to prove Basic auth reuses
	// the same app token contract as the CLI.
	loginClient := login(t, e, "admin", e.password)
	token, _ := issueTokenViaUI(t, e, loginClient, "basic-app")
	client := e.client(t)

	snapshot := func() (user, password, path, raw string) {
		mu.Lock()
		defer mu.Unlock()
		return gotUser, gotPassword, gotPath, gotRawAuth
	}
	return e, client, token, snapshot
}

func checkBasicAuthDefaultRoot(t *testing.T, client *http.Client, e *testEnv, token string, snapshot basicAuthRouteSnapshot) {
	t.Helper()

	// Without a stored preference the global root_default (OpenCode) answers.
	resp, body := doRequestRaw(t, client, basicRequest(t, http.MethodGet, e.server.URL+"/api/info", "admin", token))
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"ok":true`) {
		t.Fatalf("default basic proxy status=%d body=%s", resp.StatusCode, body)
	}
	user, password, path, raw := snapshot()
	if user != "opencode" || path != "/api/info" || password == "" || password == token {
		t.Fatalf("default backend auth user=%q path=%q password=%q", user, path, password)
	}
	if strings.Contains(raw, token) {
		t.Fatalf("app token leaked in upstream Authorization: %q", raw)
	}
}

func checkBasicAuthStoredDefaultAndExplicit(t *testing.T, client *http.Client, e *testEnv, token string, snapshot basicAuthRouteSnapshot) {
	t.Helper()

	// The user's stored default wins over the global default.
	if err := e.db.SetUserDefaultRoot(context.Background(), e.admin, "alt"); err != nil {
		t.Fatal(err)
	}
	resp, _ := doRequestRaw(t, client, basicRequest(t, http.MethodGet, e.server.URL+"/api/info", "admin", token))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("stored default status=%d", resp.StatusCode)
	}
	if user, _, _, _ := snapshot(); user != "alt" {
		t.Fatalf("stored default routed to %q", user)
	}

	// Explicit root service by username suffix wins over the stored default.
	for _, username := range []string{"admin@opencode", "admin+opencode"} {
		resp, _ = doRequestRaw(t, client, basicRequest(t, http.MethodGet, e.server.URL+"/api/info", username, token))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("explicit %s status=%d", username, resp.StatusCode)
		}
		if user, _, path, _ := snapshot(); user != "opencode" || path != "/api/info" {
			t.Fatalf("explicit %s routed user=%q path=%q", username, user, path)
		}
	}
}

func checkBasicAuthPathMountsAndRejections(t *testing.T, client *http.Client, e *testEnv, token string, snapshot basicAuthRouteSnapshot) {
	t.Helper()

	// Path mounts work with Basic auth and strip their prefix as usual.
	resp, _ := doRequestRaw(t, client, basicRequest(t, http.MethodGet, e.server.URL+"/mirror/x", "admin", token))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("path mount status=%d", resp.StatusCode)
	}
	if user, _, path, _ := snapshot(); user != "mirror" || path != "/x" {
		t.Fatalf("path mount routed user=%q path=%q", user, path)
	}
	// Path aliases still redirect to their mount, with Basic auth accepted.
	resp, body := doRequestRaw(t, client, basicRequest(t, http.MethodGet, e.server.URL+"/m/x", "admin", token))
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/mirror/x" {
		t.Fatalf("path alias status=%d location=%q body=%s", resp.StatusCode, resp.Header.Get("Location"), body)
	}

	// Unknown and non-root explicit services are rejected before proxying.
	resp, body = doRequestRaw(t, client, basicRequest(t, http.MethodGet, e.server.URL+"/", "admin@nope", token))
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "unknown service nope") {
		t.Fatalf("unknown explicit service status=%d body=%s", resp.StatusCode, body)
	}
	resp, body = doRequestRaw(t, client, basicRequest(t, http.MethodGet, e.server.URL+"/", "admin@mirror", token))
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "not a root service") {
		t.Fatalf("non-root explicit service status=%d body=%s", resp.StatusCode, body)
	}
}

func checkBasicAuthAccessLog(t *testing.T, e *testEnv, token string) {
	t.Helper()

	// The access is recorded in the access log without the token value.
	logs, err := e.db.ListAccess(context.Background(), 50)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, entry := range logs {
		if entry.Action == "basic_auth_access" && entry.UserID == e.admin && strings.Contains(entry.Detail, "path=/api/info") {
			if !strings.Contains(entry.Detail, "result=allowed") {
				t.Fatalf("basic auth access entry missing result: %+v", entry)
			}
			found = true
		}
		joined := entry.Action + entry.Target + entry.TargetName + entry.Detail + entry.ActorName
		if strings.Contains(joined, token) {
			t.Fatalf("basic API token leaked into access row: %+v", entry)
		}
	}
	if !found {
		t.Fatalf("basic auth access missing from access log: %+v", logs)
	}
}

func TestBasicAuthRoutesToDefaultAndExplicitService(t *testing.T) {
	e, client, token, snapshot := basicAuthRouteEnv(t)
	checkBasicAuthDefaultRoot(t, client, e, token, snapshot)
	checkBasicAuthStoredDefaultAndExplicit(t, client, e, token, snapshot)
	checkBasicAuthPathMountsAndRejections(t, client, e, token, snapshot)
	checkBasicAuthAccessLog(t, e, token)
}

func TestBasicAuthRootAliasIsStateless(t *testing.T) {
	var mu sync.Mutex
	var gotUser, gotPath string
	backend := func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotUser, _, _ = r.BasicAuth()
		gotPath = r.URL.Path
		mu.Unlock()
		_, _ = io.WriteString(w, "ok")
	}
	e := extraBasicRootEnv(t, backend)
	token, _ := createBasicTestToken(t, e, e.admin)
	if err := e.db.SetUserDefaultRoot(context.Background(), e.admin, "alt"); err != nil {
		t.Fatal(err)
	}
	client := e.client(t)

	// A Basic request through a root alias proxies straight to that service
	// with the alias stripped and does not rewrite the saved default; its
	// path wins over a path mount that happens to share the stripped prefix.
	for _, tc := range []struct{ alias, reqPath, wantUser, wantPath string }{
		{"/opencode", "/opencode/api/info", "opencode", "/api/info"},
		{"/alt", "/alt/api/info", "alt", "/api/info"},
		{"/opencode", "/opencode/mirror/x", "opencode", "/mirror/x"},
	} {
		resp, body := doRequestRaw(t, client, basicRequest(t, http.MethodGet, e.server.URL+tc.reqPath, "admin", token))
		if resp.StatusCode != http.StatusOK || body != "ok" {
			t.Fatalf("%s status=%d body=%s", tc.reqPath, resp.StatusCode, body)
		}
		mu.Lock()
		user, path := gotUser, gotPath
		mu.Unlock()
		if user != tc.wantUser || path != tc.wantPath {
			t.Fatalf("%s routed user=%q path=%q", tc.reqPath, user, path)
		}
		userRow, err := e.db.GetUser(context.Background(), e.admin)
		if err != nil {
			t.Fatal(err)
		}
		if userRow.DefaultRoot != "alt" {
			t.Fatalf("%s changed saved default to %q", tc.reqPath, userRow.DefaultRoot)
		}
	}
}

func TestBasicAuthProxyServiceStripsGatewayAuth(t *testing.T) {
	var mu sync.Mutex
	var gotAuth, gotPath, gotCookie, gotService string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		gotCookie = r.Header.Get("Cookie")
		gotService = r.Header.Get("X-Niwari-Service")
		mu.Unlock()
		_, _ = io.WriteString(w, "proxy ok")
	}))
	t.Cleanup(upstream.Close)
	upstreamURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	e := newTestEnvWith(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "container ok")
	}, func(cfg *config.Config) {
		cfg.Services = append(cfg.Services, config.ServiceDef{
			Name: "tool", Title: "Tool", Path: "/tool/", Kind: config.ServiceKindProxy,
			Upstream: upstreamURL, Enabled: true,
		})
	})
	token, _ := createBasicTestToken(t, e, e.admin)
	client := e.client(t)

	req := basicRequest(t, http.MethodGet, e.server.URL+"/tool/x", "admin", token)
	req.Header.Set("X-Niwari-Service", "opencode")
	req.Header.Set("Cookie", "niwari_session=should-not-leak")
	resp, body := doRequestRaw(t, client, req)
	if resp.StatusCode != http.StatusOK || body != "proxy ok" {
		t.Fatalf("proxy service status=%d body=%s", resp.StatusCode, body)
	}
	mu.Lock()
	authHeader, path, cookie, serviceHeader := gotAuth, gotPath, gotCookie, gotService
	mu.Unlock()
	if path != "/x" {
		t.Fatalf("proxy service path=%q", path)
	}
	if authHeader != "" {
		t.Fatalf("Basic app token reached proxy upstream: %q", authHeader)
	}
	if strings.Contains(cookie, "niwari_session") {
		t.Fatalf("gateway session cookie reached proxy upstream: %q", cookie)
	}
	if serviceHeader != "" {
		t.Fatalf("X-Niwari-Service reached proxy upstream: %q", serviceHeader)
	}
}

func TestBasicAuthRejectsWrongCredentials(t *testing.T) {
	var calls atomic.Int32
	backend := func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.WriteString(w, "should not be reached")
	}
	e := newTestEnv(t, backend)
	adminToken, adminTokenID := createBasicTestToken(t, e, e.admin)

	hash, _ := auth.HashPassword("member password 123")
	memberID, _ := ids.New("usr")
	_, _ = e.db.CreateUser(context.Background(), store.User{ID: memberID, Username: "member", PasswordHash: hash, Role: auth.RoleMember, Status: auth.StatusActive})
	memberToken, _ := createBasicTestToken(t, e, memberID)
	client := e.client(t)

	badRequests := map[string]*http.Request{
		"wrong token":           basicRequest(t, http.MethodGet, e.server.URL+"/api/info", "admin", "wrong-token"),
		"account password":      basicRequest(t, http.MethodGet, e.server.URL+"/api/info", "admin", e.password),
		"another user's token":  basicRequest(t, http.MethodGet, e.server.URL+"/api/info", "admin", memberToken),
		"unknown user":          basicRequest(t, http.MethodGet, e.server.URL+"/api/info", "nobody", adminToken),
		"malformed credentials": basicRequest(t, http.MethodGet, e.server.URL+"/api/info", "", adminToken),
	}
	malformed := basicRequest(t, http.MethodGet, e.server.URL+"/api/info", "admin", adminToken)
	malformed.Header.Set("Authorization", "Basic !!!")
	badRequests["malformed base64"] = malformed

	for name, req := range badRequests {
		resp, body := doRequestRaw(t, client, req)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s: status=%d body=%s", name, resp.StatusCode, body)
		}
		if strings.Contains(body, adminToken) || strings.Contains(body, memberToken) || strings.Contains(body, e.password) {
			t.Fatalf("%s: credential leaked in response: %s", name, body)
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("unauthenticated requests reached backend %d times", calls.Load())
	}

	// Revoked tokens and disabled owners stop working immediately.
	if err := e.db.RevokeAPIToken(context.Background(), e.admin, adminTokenID); err != nil {
		t.Fatal(err)
	}
	resp, _ := doRequestRaw(t, client, basicRequest(t, http.MethodGet, e.server.URL+"/api/info", "admin", adminToken))
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked token status=%d", resp.StatusCode)
	}
	if err := e.db.SetUserStatus(context.Background(), memberID, auth.StatusDisabled); err != nil {
		t.Fatal(err)
	}
	resp, _ = doRequestRaw(t, client, basicRequest(t, http.MethodGet, e.server.URL+"/api/info", "member", memberToken))
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("disabled user status=%d", resp.StatusCode)
	}
	if calls.Load() != 0 {
		t.Fatalf("rejected credentials reached backend %d times", calls.Load())
	}
}

func TestBasicAuthNoDefaultServiceListsServices(t *testing.T) {
	e := extraBasicRootEnv(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	})
	token, _ := createBasicTestToken(t, e, e.admin)
	client := e.client(t)

	// Remove any effective default root, both global and per-user.
	for i := range e.gateway.cfg.Services {
		e.gateway.cfg.Services[i].RootDefault = false
	}
	if err := e.db.SetUserDefaultRoot(context.Background(), e.admin, "gone"); err != nil {
		t.Fatal(err)
	}

	resp, body := doRequestRaw(t, client, basicRequest(t, http.MethodGet, e.server.URL+"/api/info", "admin", token))
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("no default status=%d body=%s", resp.StatusCode, body)
	}
	if !strings.Contains(resp.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("no default content-type=%q", resp.Header.Get("Content-Type"))
	}
	var listing struct {
		Error    string `json:"error"`
		Services []struct {
			Name string `json:"name"`
			Path string `json:"path"`
			Root bool   `json:"root"`
		} `json:"services"`
	}
	if err := json.Unmarshal([]byte(body), &listing); err != nil {
		t.Fatalf("decode listing %q: %v", body, err)
	}
	if listing.Error != "no default service is configured" || len(listing.Services) < 2 {
		t.Fatalf("no-default response = %+v", listing)
	}
	names := make(map[string]bool)
	for _, service := range listing.Services {
		names[service.Name] = true
	}
	if !names["opencode"] || !names["mirror"] {
		t.Fatalf("available services = %+v", listing.Services)
	}
	if strings.Contains(body, token) {
		t.Fatalf("token leaked in service listing: %s", body)
	}

	// An explicit root service still works when there is no default.
	resp, body = doRequestRaw(t, client, basicRequest(t, http.MethodGet, e.server.URL+"/api/info", "admin@alt", token))
	if resp.StatusCode != http.StatusOK || body != "ok" {
		t.Fatalf("explicit service without default status=%d body=%s", resp.StatusCode, body)
	}
}

func TestBasicAuthSuppressesControlPanel(t *testing.T) {
	var encoding string
	e := newTestEnv(t, htmlBackend(&encoding))
	token, _ := createBasicTestToken(t, e, e.admin)
	client := e.client(t)

	req := basicRequest(t, http.MethodGet, e.server.URL+"/", "admin", token)
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Accept-Encoding", "gzip")
	resp, body := doRequestRaw(t, client, req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.StatusCode, body)
	}
	if !strings.Contains(body, `<div id=root>app</div>`) {
		t.Fatalf("app HTML changed: %s", body)
	}
	if strings.Contains(body, "data-niwari-panel") || strings.Contains(body, "/niwari/static/panel.js") || strings.Contains(body, "name=\"csrf\"") {
		t.Fatalf("control panel injected on Basic route: %s", body)
	}
	if encoding == "identity" {
		t.Fatalf("Basic route forced identity encoding for panel injection: %q", encoding)
	}
}

func TestBasicAuthStreamsSSE(t *testing.T) {
	var once sync.Once
	release := make(chan struct{})
	unblock := func() { once.Do(func() { close(release) }) }
	t.Cleanup(unblock)

	var authHeader string
	var mu sync.Mutex
	backend := func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		authHeader = r.Header.Get("Authorization")
		mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "data: first\n\n")
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		<-release
		_, _ = io.WriteString(w, "data: second\n\n")
	}
	e := newTestEnv(t, backend)
	token, _ := createBasicTestToken(t, e, e.admin)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, e.server.URL+"/api/event", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth("admin", token)
	resp, err := e.client(t).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("SSE status=%d content-type=%q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	line, err := bufio.NewReader(resp.Body).ReadString('\n')
	if err != nil {
		t.Fatalf("read first SSE line: %v", err)
	}
	if line != "data: first\n" {
		t.Fatalf("first SSE line = %q", line)
	}
	mu.Lock()
	header := authHeader
	mu.Unlock()
	if strings.Contains(header, token) || !strings.HasPrefix(header, "Basic ") {
		t.Fatalf("upstream Authorization on SSE = %q", header)
	}
	unblock()
}

func TestBasicAuthWebSocketUpgrade(t *testing.T) {
	var mu sync.Mutex
	var upstreamAuth string
	backend := func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			http.Error(w, "expected upgrade", http.StatusBadRequest)
			return
		}
		mu.Lock()
		upstreamAuth = r.Header.Get("Authorization")
		mu.Unlock()
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijacker", http.StatusInternalServerError)
			return
		}
		conn, rw, err := hijacker.Hijack()
		if err != nil {
			return
		}
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		_ = rw.Flush()
		_, _ = conn.Write([]byte("hello"))
		_ = conn.Close()
	}
	e := newTestEnv(t, backend)
	token, _ := createBasicTestToken(t, e, e.admin)

	addr := strings.TrimPrefix(e.server.URL, "http://")
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	credentials := base64.StdEncoding.EncodeToString([]byte("admin:" + token))
	_, err = fmt.Fprintf(conn, "GET /api/pty HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nAuthorization: Basic %s\r\n\r\n", addr, credentials)
	if err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("websocket status=%d", resp.StatusCode)
	}
	payload := make([]byte, len("hello"))
	if _, err := io.ReadFull(reader, payload); err != nil {
		t.Fatalf("read websocket payload: %v", err)
	}
	if string(payload) != "hello" {
		t.Fatalf("websocket payload=%q", payload)
	}
	mu.Lock()
	header := upstreamAuth
	mu.Unlock()
	if strings.Contains(header, token) || !strings.HasPrefix(header, "Basic ") {
		t.Fatalf("upstream Authorization on websocket = %q", header)
	}
}
