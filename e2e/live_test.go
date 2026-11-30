// Package e2e exercises a running Niwari deployment over its real URL.
//
// The tests are skipped unless NIWARI_E2E_BASE_URL is set, so `go test ./...`
// stays hermetic. Unlike the Podman integration tests, nothing is built or
// started here: the point is to verify the deployed gateway, its Tailscale
// certificate, its session handling, and the real OpenCode/dsh backends.
//
// Minimal run:
//
//	NIWARI_E2E_BASE_URL=https://host.tailnet.ts.net:8443 \
//	NIWARI_E2E_ADMIN_PASSWORD=... \
//	make e2e
package e2e

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

type liveEnv struct {
	base     *url.URL
	insecure bool
	admin    credentials
	member   credentials
}

type credentials struct {
	username string
	password string
}

func loadEnv(t *testing.T) *liveEnv {
	t.Helper()
	raw := strings.TrimSpace(os.Getenv("NIWARI_E2E_BASE_URL"))
	if raw == "" {
		t.Skip("set NIWARI_E2E_BASE_URL to run the live end-to-end tests")
	}
	base, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse NIWARI_E2E_BASE_URL: %v", err)
	}
	if base.Scheme != "http" && base.Scheme != "https" {
		t.Fatalf("NIWARI_E2E_BASE_URL must be http or https, got %q", base.Scheme)
	}
	base.Path = strings.TrimRight(base.Path, "/")

	e := &liveEnv{base: base, insecure: os.Getenv("NIWARI_E2E_INSECURE_TLS") == "1"}
	e.admin = credentials{
		username: envOr("NIWARI_E2E_ADMIN_USERNAME", "admin"),
		password: os.Getenv("NIWARI_E2E_ADMIN_PASSWORD"),
	}
	if e.admin.password == "" {
		t.Fatal("NIWARI_E2E_ADMIN_PASSWORD is required when NIWARI_E2E_BASE_URL is set")
	}
	e.member = credentials{
		username: strings.TrimSpace(os.Getenv("NIWARI_E2E_MEMBER_USERNAME")),
		password: os.Getenv("NIWARI_E2E_MEMBER_PASSWORD"),
	}
	if (e.member.username == "") != (e.member.password == "") {
		t.Fatal("NIWARI_E2E_MEMBER_USERNAME and NIWARI_E2E_MEMBER_PASSWORD must be set together")
	}
	return e
}

// proxyCredentials prefers a dedicated Member account so the proxy tests do
// not disturb an administrator's own sessions.
func (e *liveEnv) proxyCredentials() credentials {
	if e.member.username != "" {
		return e.member
	}
	return e.admin
}

func envOr(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

func newClient(t *testing.T, e *liveEnv) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if e.insecure {
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	return &http.Client{
		Jar:       jar,
		Transport: transport,
		Timeout:   3 * time.Minute,
		// Assert redirects instead of silently following them.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (e *liveEnv) url(path string) string {
	u := *e.base
	if i := strings.IndexByte(path, '?'); i >= 0 {
		u.RawQuery = path[i+1:]
		path = path[:i]
	}
	u.Path = strings.TrimRight(e.base.Path, "/") + path
	return u.String()
}

func request(t *testing.T, client *http.Client, method, target string, headers map[string]string, form url.Values) (*http.Response, string) {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, target, body)
	if err != nil {
		t.Fatal(err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, target, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("%s %s: read body: %v", method, target, err)
	}
	return resp, string(data)
}

func get(t *testing.T, client *http.Client, target string) (*http.Response, string) {
	t.Helper()
	return request(t, client, http.MethodGet, target, nil, nil)
}

var csrfPattern = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func csrfFrom(t *testing.T, body string) string {
	t.Helper()
	match := csrfPattern.FindStringSubmatch(body)
	if len(match) != 2 {
		t.Fatalf("CSRF token not found in page (len=%d)", len(body))
	}
	return match[1]
}

func login(t *testing.T, client *http.Client, e *liveEnv, who credentials) {
	t.Helper()
	resp, body := request(t, client, http.MethodPost, e.url("/niwari/login"), nil, url.Values{
		"username": {who.username},
		"password": {who.password},
	})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("login as %q: status=%d location=%q", who.username, resp.StatusCode, resp.Header.Get("Location"))
	}
	if location := resp.Header.Get("Location"); location != "/niwari/home" {
		t.Fatalf("login as %q: location=%q want /niwari/home", who.username, location)
	}
	_ = body
}

func logout(t *testing.T, client *http.Client, e *liveEnv) {
	t.Helper()
	_, home := get(t, client, e.url("/niwari/home"))
	resp, _ := request(t, client, http.MethodPost, e.url("/niwari/logout"), nil, url.Values{"csrf": {csrfFrom(t, home)}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("logout status=%d", resp.StatusCode)
	}
	if location := resp.Header.Get("Location"); location != "/niwari/login" {
		t.Fatalf("logout location=%q want /niwari/login", location)
	}
}

func assertRedirect(t *testing.T, resp *http.Response, wantStatus int, wantLocation string) {
	t.Helper()
	if resp.StatusCode != wantStatus {
		t.Fatalf("status=%d want %d", resp.StatusCode, wantStatus)
	}
	if location := resp.Header.Get("Location"); location != wantLocation {
		t.Fatalf("location=%q want %q", location, wantLocation)
	}
}

func TestLiveHealth(t *testing.T) {
	e := loadEnv(t)
	client := newClient(t, e)
	for _, path := range []string{"/healthz", "/niwari/healthz"} {
		resp, body := get(t, client, e.url(path))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s status=%d", path, resp.StatusCode)
		}
		var payload struct {
			Status string `json:"status"`
		}
		if err := json.Unmarshal([]byte(body), &payload); err != nil || payload.Status != "ok" {
			t.Fatalf("%s body=%q err=%v", path, body, err)
		}
	}
}

func TestLiveUnauthenticated(t *testing.T) {
	e := loadEnv(t)
	client := newClient(t, e)

	// curl / fetch style: no navigation hints, so the gateway must answer JSON.
	resp, body := get(t, client, e.url("/api/session"))
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("API request status=%d want 401", resp.StatusCode)
	}
	if got := resp.Header.Get("Content-Type"); got != "application/json" {
		t.Fatalf("API 401 content-type=%q", got)
	}
	if location := resp.Header.Get("Location"); location != "" {
		t.Fatalf("API 401 must not redirect, location=%q", location)
	}
	var payload map[string]string
	if err := json.Unmarshal([]byte(body), &payload); err != nil || payload["error"] == "" {
		t.Fatalf("API 401 body=%q err=%v", body, err)
	}

	// Browser navigation to a proxied path: redirect to the login page.
	resp, _ = request(t, client, http.MethodGet, e.url("/"), map[string]string{
		"Accept":         "text/html,application/xhtml+xml",
		"Sec-Fetch-Mode": "navigate",
		"Sec-Fetch-Dest": "document",
		"Sec-Fetch-Site": "none",
		"Sec-Fetch-User": "?1",
	}, nil)
	assertRedirect(t, resp, http.StatusSeeOther, "/niwari/login")

	// Gateway pages always redirect, navigation or not.
	resp, _ = get(t, client, e.url("/niwari/home"))
	assertRedirect(t, resp, http.StatusSeeOther, "/niwari/login")
}

func TestLiveAdminFlow(t *testing.T) {
	e := loadEnv(t)
	client := newClient(t, e)
	login(t, client, e, e.admin)

	resp, home := get(t, client, e.url("/niwari/home"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("home status=%d", resp.StatusCode)
	}
	if !strings.Contains(home, "OpenCode") {
		t.Fatal("home page does not offer OpenCode")
	}

	resp, admin := get(t, client, e.url("/niwari/admin"))
	if resp.StatusCode != http.StatusOK || !strings.Contains(admin, "管理画面") {
		t.Fatalf("admin status=%d", resp.StatusCode)
	}

	// Legacy paths keep working for bookmarks and already-issued setup links.
	for _, tc := range []struct{ from, to string }{
		{"/login", "/niwari/login"},
		{"/home", "/niwari/home"},
		{"/admin", "/niwari/admin"},
		{"/setup?token=legacy-token", "/niwari/setup?token=legacy-token"},
	} {
		resp, _ := get(t, client, e.url(tc.from))
		assertRedirect(t, resp, http.StatusSeeOther, tc.to)
	}

	// Capture the live session cookie so it can be replayed after logout.
	sessionCookie := sessionCookie(t, client, e)
	logout(t, client, e)
	resp, _ = get(t, client, e.url("/niwari/home"))
	assertRedirect(t, resp, http.StatusSeeOther, "/niwari/login")

	// The server must invalidate the session itself, not just clear the cookie.
	replay := newClient(t, e)
	req, _ := http.NewRequest(http.MethodGet, e.url("/niwari/home"), nil)
	req.AddCookie(sessionCookie)
	resp, err := replay.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/niwari/login" {
		t.Fatalf("replayed session status=%d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func sessionCookie(t *testing.T, client *http.Client, e *liveEnv) *http.Cookie {
	t.Helper()
	u, err := url.Parse(e.url("/"))
	if err != nil {
		t.Fatal(err)
	}
	for _, cookie := range client.Jar.Cookies(u) {
		if cookie.Name == "niwari_session" {
			return cookie
		}
	}
	t.Fatal("niwari_session cookie not found after login")
	return nil
}

func TestLiveOpenCode(t *testing.T) {
	e := loadEnv(t)
	client := newClient(t, e)
	login(t, client, e, e.proxyCredentials())
	defer logout(t, client, e)

	resp, body := get(t, client, e.url("/api/info"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("OpenCode /api/info status=%d", resp.StatusCode)
	}
	var info map[string]any
	if err := json.Unmarshal([]byte(body), &info); err != nil {
		t.Fatalf("OpenCode /api/info is not JSON: %v", err)
	}
	if _, ok := info["version"]; !ok {
		t.Fatalf("OpenCode /api/info has no version: %s", truncate(body, 200))
	}
}

func TestLiveDSH(t *testing.T) {
	e := loadEnv(t)
	client := newClient(t, e)
	login(t, client, e, e.proxyCredentials())
	defer logout(t, client, e)

	_, home := get(t, client, e.url("/niwari/home"))
	if !strings.Contains(home, "DeepSeek Harness") {
		t.Skip("dsh is not enabled on this deployment")
	}

	launchURL := dshLaunch(t, client, e)
	resp, _ := get(t, client, launchURL)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("dsh token exchange status=%d", resp.StatusCode)
	}
	setCookie := resp.Header.Get("Set-Cookie")
	if !strings.Contains(setCookie, "dsh-auth-") || !strings.Contains(setCookie, "Path=/dsh/") {
		t.Fatalf("dsh token exchange cookie=%q", setCookie)
	}
	if e.base.Scheme == "https" && !strings.Contains(setCookie, "Secure") {
		t.Fatalf("dsh cookie is not Secure over https: %q", setCookie)
	}

	resp, body := get(t, client, e.url("/dsh/"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("dsh index status=%d", resp.StatusCode)
	}
	if !strings.Contains(strings.ToLower(body), "<html") {
		t.Fatalf("dsh index is not HTML: %s", truncate(body, 200))
	}
}

func TestLiveDSHWebSocketLogout(t *testing.T) {
	if os.Getenv("NIWARI_E2E_DESTRUCTIVE") != "1" {
		t.Skip("set NIWARI_E2E_DESTRUCTIVE=1 to test that logout closes live dsh WebSockets")
	}
	e := loadEnv(t)
	client := newClient(t, e)
	login(t, client, e, e.proxyCredentials())

	_, home := get(t, client, e.url("/niwari/home"))
	if !strings.Contains(home, "DeepSeek Harness") {
		t.Skip("dsh is not enabled on this deployment")
	}
	launchURL := dshLaunch(t, client, e)
	if resp, _ := get(t, client, launchURL); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("dsh token exchange status=%d", resp.StatusCode)
	}

	conn, reader := dialWebSocket(t, e, client, "/dsh/api/remote.mux")
	defer func() { _ = conn.Close() }()

	logout(t, client, e)

	// The gateway must close the proxied socket promptly. A timeout here means
	// the connection outlived the session.
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	for {
		_, err := reader.ReadByte()
		if err == nil {
			continue
		}
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			t.Fatal("dsh WebSocket stayed open after logout")
		}
		return
	}
}

// dshLaunch requests /dsh/ and returns the absolute token-exchange URL.
func dshLaunch(t *testing.T, client *http.Client, e *liveEnv) string {
	t.Helper()
	resp, _ := get(t, client, e.url("/dsh/"))
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("dsh launch status=%d", resp.StatusCode)
	}
	location := resp.Header.Get("Location")
	if !strings.HasPrefix(location, "/dsh/?token=") {
		t.Fatalf("dsh launch location=%q", location)
	}
	u, err := e.base.Parse(location)
	if err != nil {
		t.Fatal(err)
	}
	return u.String()
}

func dialWebSocket(t *testing.T, e *liveEnv, client *http.Client, path string) (net.Conn, *bufio.Reader) {
	t.Helper()
	target, err := e.base.Parse(path)
	if err != nil {
		t.Fatal(err)
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	var conn net.Conn
	if target.Scheme == "https" {
		conn, err = tls.DialWithDialer(dialer, "tcp", target.Host, &tls.Config{
			ServerName:         target.Hostname(),
			InsecureSkipVerify: e.insecure,
		})
	} else {
		conn, err = dialer.Dial("tcp", target.Host)
	}
	if err != nil {
		t.Fatalf("dial %s: %v", target.Host, err)
	}

	cookies := client.Jar.Cookies(target)
	parts := make([]string, 0, len(cookies))
	for _, cookie := range cookies {
		parts = append(parts, cookie.Name+"="+cookie.Value)
	}
	origin := e.base.Scheme + "://" + e.base.Host
	request := fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
			"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"+
			"Origin: %s\r\nCookie: %s\r\n\r\n",
		target.RequestURI(), target.Host, origin, strings.Join(parts, "; "),
	)
	if _, err := io.WriteString(conn, request); err != nil {
		_ = conn.Close()
		t.Fatalf("write upgrade request: %v", err)
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = conn.Close()
		t.Fatalf("read upgrade response: %v", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		conn.Close()
		t.Fatalf("WebSocket upgrade status=%d want 101", resp.StatusCode)
	}
	return conn, reader
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
