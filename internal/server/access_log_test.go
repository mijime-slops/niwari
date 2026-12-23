package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/mijime-slops/niwari/internal/config"
	"github.com/mijime-slops/niwari/internal/store"
)

func testAccessRows(t *testing.T, e *testEnv) []store.AccessLog {
	t.Helper()
	logs, err := e.db.ListAccess(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	return logs
}

func testAuditRows(t *testing.T, e *testEnv) []store.AuditLog {
	t.Helper()
	logs, err := e.db.ListAudit(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	return logs
}

func proxyAccessTestRequest(t *testing.T, serverURL, method, path, body, contentType, token string) {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, serverURL+path, reader)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-Niwari-Test-Secret", "headersecret")
	req.Header.Set("Cookie", "upstream_session=cookiessecret")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(data) != "ok" {
		t.Fatalf("%s %s status=%d body=%q", method, path, resp.StatusCode, data)
	}
}

func assertProxyAccessEntry(t *testing.T, e *testEnv, entry store.AccessLog, token string) {
	t.Helper()
	if entry.Action != "proxy_access" || entry.UserID != e.admin || entry.ActorName != "admin" {
		t.Fatalf("proxy access row = %+v", entry)
	}
	if !strings.Contains(entry.Detail, "method=") || !strings.Contains(entry.Detail, "path=/api/info") || !strings.Contains(entry.Detail, "result=allowed") {
		t.Fatalf("proxy access detail = %q", entry.Detail)
	}
	if strings.Contains(entry.Detail, "?") {
		t.Fatalf("query string was logged: %q", entry.Detail)
	}
	joined := entry.Action + entry.Target + entry.TargetName + entry.Detail + entry.ActorName
	for _, secret := range []string{token, "querysecret", "headersecret", "cookiessecret", "BODYSECRET"} {
		if strings.Contains(joined, secret) {
			t.Fatalf("request secret %q leaked into access row: %+v", secret, entry)
		}
	}
}

func TestProxyAccessLogSeparatesFromAuditAndOmitsSecrets(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	token, _ := createBasicTestToken(t, e, e.admin)
	beforeAccess := len(testAccessRows(t, e))
	beforeAudit := len(testAuditRows(t, e))

	proxyAccessTestRequest(t, e.server.URL, http.MethodGet, "/api/info?access_token=querysecret", "", "", token)
	proxyAccessTestRequest(t, e.server.URL, http.MethodPost, "/api/info", "BODYSECRET", "application/json", token)

	audits := testAuditRows(t, e)
	if len(audits) != beforeAudit {
		t.Fatalf("proxy request wrote %d audit rows: %+v", len(audits)-beforeAudit, audits)
	}
	access := testAccessRows(t, e)
	if len(access) != beforeAccess+2 {
		t.Fatalf("access rows = %d, want %d: %+v", len(access), beforeAccess+2, access)
	}
	for i := 0; i < 2; i++ {
		assertProxyAccessEntry(t, e, access[i], token)
	}
	for _, entry := range audits {
		if strings.Contains(entry.Action, "proxy_") {
			t.Fatalf("proxy access row in audit log: %+v", entry)
		}
	}
}

func TestProxyStreamOpenIsLoggedInAccess(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: ok\n\n")
	})
	token, _ := createBasicTestToken(t, e, e.admin)
	req, err := http.NewRequest(http.MethodGet, e.server.URL+"/api/event", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/event-stream" || string(data) != "data: ok\n\n" {
		t.Fatalf("SSE status=%d content-type=%q body=%q", resp.StatusCode, resp.Header.Get("Content-Type"), data)
	}

	streams := 0
	accesses := 0
	for _, entry := range testAccessRows(t, e) {
		switch entry.Action {
		case "proxy_stream_open":
			streams++
			if entry.Target != "opencode" || !strings.Contains(entry.Detail, "stream=sse") || !strings.Contains(entry.Detail, "path=/api/event") {
				t.Fatalf("stream access row = %+v", entry)
			}
		case "proxy_access":
			accesses++
		}
	}
	if streams != 1 || accesses != 1 {
		t.Fatalf("access rows: stream=%d access=%d", streams, accesses)
	}
	if audits := testAuditRows(t, e); len(audits) != 0 {
		t.Fatalf("SSE wrote audit rows: %+v", audits)
	}
}

func TestProxyServiceStreamLogsAccessNotAudit(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/events" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: proxy\n\n")
	}))
	t.Cleanup(upstream.Close)
	upstreamURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	e := newTestEnvWith(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }, func(cfg *config.Config) {
		cfg.Services = append(cfg.Services, config.ServiceDef{
			Name: "sseproxy", Title: "SSE Proxy", Path: "/sse/", Kind: config.ServiceKindProxy,
			Upstream: upstreamURL, Enabled: true,
		})
	})
	token, _ := createBasicTestToken(t, e, e.admin)
	req, err := http.NewRequest(http.MethodGet, e.server.URL+"/sse/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "text/event-stream")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(data) != "data: proxy\n\n" {
		t.Fatalf("proxy SSE status=%d body=%q", resp.StatusCode, data)
	}
	actions := map[string]string{}
	for _, entry := range testAccessRows(t, e) {
		actions[entry.Action] = entry.Target + "|" + entry.TargetName + "|" + entry.Detail
	}
	if detail, ok := actions["proxy_access"]; !ok || !strings.HasPrefix(detail, "sseproxy|SSE Proxy|") {
		t.Fatalf("proxy access row = %q", detail)
	}
	if detail, ok := actions["proxy_stream_open"]; !ok || !strings.HasPrefix(detail, "sseproxy|SSE Proxy|") || !strings.Contains(detail, "stream=sse") || !strings.Contains(detail, "path=/sse/events") {
		t.Fatalf("proxy stream row = %q", detail)
	}
	if audits := testAuditRows(t, e); len(audits) != 0 {
		t.Fatalf("proxy SSE wrote audit rows: %+v", audits)
	}
}

func TestProxyStreamKind(t *testing.T) {
	cases := []struct {
		name   string
		path   string
		header map[string]string
		want   string
	}{
		{"websocket", "/x", map[string]string{"Upgrade": "websocket"}, "websocket"},
		{"event path", "/api/event", nil, "sse"},
		{"sse prefix", "/api/event/sub", nil, "sse"},
		{"accept header", "/route", map[string]string{"Accept": "text/event-stream"}, "sse"},
		{"plain", "/route", nil, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://gateway.test"+tc.path, nil)
			for key, value := range tc.header {
				req.Header.Set(key, value)
			}
			if got := proxyStreamKind(req, tc.path); got != tc.want {
				t.Fatalf("proxyStreamKind = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestLoginFailureLoggedWithoutPassword(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	const secret = "SuperSecretLoginPassword!"
	client := e.client(t)
	resp, _ := doRequest(t, client, http.MethodPost, e.server.URL+"/niwari/login", url.Values{
		"username": {"admin"}, "password": {secret},
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("invalid login status = %d", resp.StatusCode)
	}
	if rows := testAccessRows(t, e); len(rows) != 0 {
		t.Fatalf("login failure wrote access rows: %+v", rows)
	}
	audits := testAuditRows(t, e)
	if len(audits) != 1 {
		t.Fatalf("audit rows = %+v", audits)
	}
	entry := audits[0]
	if entry.Action != "login_failed" || entry.UserID != "" || entry.Target != "admin" || entry.TargetName != "admin" || !strings.Contains(entry.Detail, "reason=invalid_credentials") {
		t.Fatalf("login_failed row = %+v", entry)
	}
	joined := entry.Action + entry.Target + entry.TargetName + entry.Detail + entry.ActorName
	if strings.Contains(joined, secret) || strings.Contains(entry.Detail, "password") {
		t.Fatalf("login password leaked into audit row: %+v", entry)
	}
}

func TestBasicAuthRejectionLoggedWithoutCredentials(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	beforeAudit := len(testAuditRows(t, e))
	client := e.client(t)
	req := basicRequest(t, http.MethodGet, e.server.URL+"/api/info?token=queryshouldnotlog", "admin", "WrongSecretToken")
	resp, _ := doRequestRaw(t, client, req)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("Basic rejection status = %d", resp.StatusCode)
	}
	if audits := testAuditRows(t, e); len(audits) != beforeAudit {
		t.Fatalf("Basic rejection wrote audit rows: %+v", audits)
	}
	rows := testAccessRows(t, e)
	if len(rows) != 1 {
		t.Fatalf("access rows = %+v", rows)
	}
	entry := rows[0]
	if entry.Action != "basic_auth_rejected" || entry.UserID != "" || entry.Target != "" || entry.TargetName != "" {
		t.Fatalf("basic_auth_rejected row = %+v", entry)
	}
	if !strings.Contains(entry.Detail, "method=GET") || !strings.Contains(entry.Detail, "path=/api/info") || !strings.Contains(entry.Detail, "result=unauthenticated") {
		t.Fatalf("basic_auth_rejected detail = %q", entry.Detail)
	}
	joined := entry.Action + entry.Target + entry.TargetName + entry.Detail + entry.ActorName
	for _, secret := range []string{"admin", "WrongSecretToken", "queryshouldnotlog", "Basic"} {
		if strings.Contains(joined, secret) {
			t.Fatalf("Basic credential %q leaked into access row: %+v", secret, entry)
		}
	}
}

func accessLogPageSection(t *testing.T, body, id string) string {
	t.Helper()
	start := strings.Index(body, `id="`+id+`"`)
	if start < 0 {
		t.Fatalf("panel %s missing", id)
	}
	part := body[start:]
	if end := strings.Index(part, "</section>"); end >= 0 {
		part = part[:end]
	}
	return part
}

func checkAuditAccessPanel(t *testing.T, auditPanel string) {
	t.Helper()
	if !strings.Contains(auditPanel, "ユーザー無効化") || !strings.Contains(auditPanel, "ログイン") {
		t.Fatalf("audit panel missing audit actions: %s", auditPanel)
	}
	for _, unwanted := range []string{"プロキシアクセス", "Basic認証失敗", "proxy_access", "basic_auth_rejected", "acc_", "aud_"} {
		if strings.Contains(auditPanel, unwanted) {
			t.Fatalf("audit panel contains %q: %s", unwanted, auditPanel)
		}
	}
}

func checkAccessAccessPanel(t *testing.T, accessPanel string) {
	t.Helper()
	for _, want := range []string{"プロキシアクセス", "Basic認証失敗", "OpenCode", "method=POST; path=/api/info; result=allowed"} {
		if !strings.Contains(accessPanel, want) {
			t.Fatalf("access panel missing %q: %s", want, accessPanel)
		}
	}
	for _, unwanted := range []string{"ユーザー無効化", "ログイン", "user_disable", "acc_", "aud_"} {
		if strings.Contains(accessPanel, unwanted) {
			t.Fatalf("access panel contains %q: %s", unwanted, accessPanel)
		}
	}
}

func TestAdminAuditAndAccessPagesAreSeparated(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	ctx := context.Background()
	if err := e.db.AddAudit(ctx, store.AuditLog{ID: "aud_user_disable", UserID: e.admin, Action: "user_disable", Target: e.admin, TargetName: "admin", CreatedAt: 100}); err != nil {
		t.Fatal(err)
	}
	if err := e.db.AddAccess(ctx, store.AccessLog{ID: "acc_proxy", UserID: e.admin, Action: "proxy_access", Target: "opencode", TargetName: "OpenCode", Detail: "method=POST; path=/api/info; result=allowed", CreatedAt: 200}); err != nil {
		t.Fatal(err)
	}
	if err := e.db.AddAccess(ctx, store.AccessLog{ID: "acc_basic", Action: "basic_auth_rejected", Detail: "method=GET; path=/api/info; result=unauthenticated", CreatedAt: 201}); err != nil {
		t.Fatal(err)
	}
	client := login(t, e, "admin", e.password)

	resp, console := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/admin", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin console status = %d", resp.StatusCode)
	}
	for _, want := range []string{`href="/niwari/admin/audit"`, `href="/niwari/admin/access"`} {
		if !strings.Contains(console, want) {
			t.Fatalf("admin console missing %q", want)
		}
	}

	resp, auditPage := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/admin/audit", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("audit page status = %d", resp.StatusCode)
	}
	auditPanel := accessLogPageSection(t, auditPage, "audit")
	checkAuditAccessPanel(t, auditPanel)

	resp, accessPage := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/admin/access", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("access page status = %d", resp.StatusCode)
	}
	accessPanel := accessLogPageSection(t, accessPage, "access")
	checkAccessAccessPanel(t, accessPanel)

	_, password := makeMember(t, e, "member")
	member := login(t, e, "member", password)
	if resp, _ := doRequest(t, member, http.MethodGet, e.server.URL+"/niwari/admin/access", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("member without LogsView reached access page: %d", resp.StatusCode)
	}
	resp, memberConsole := doRequest(t, member, http.MethodGet, e.server.URL+"/niwari/admin", nil)
	if resp.StatusCode != http.StatusForbidden && strings.Contains(memberConsole, `href="/niwari/admin/access"`) {
		t.Fatalf("member console links to access log: %s", memberConsole)
	}
}
