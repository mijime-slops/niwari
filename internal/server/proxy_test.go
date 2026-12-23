package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/config"
	"github.com/mijime-slops/niwari/internal/ids"
	"github.com/mijime-slops/niwari/internal/store"
)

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
	assertDSHHomeAndMountRedirects(t, e, client)
	assertDSHTokenExchangeAndCookies(t, e, client, &gotPath, &gotHost, &gotAuth, &gotCookie)
}

func assertDSHHomeAndMountRedirects(t *testing.T, e *testEnv, client *http.Client) {
	t.Helper()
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
}

func assertDSHTokenExchangeAndCookies(t *testing.T, e *testEnv, client *http.Client, gotPath, gotHost, gotAuth, gotCookie *string) {
	t.Helper()
	resp, _ := doRequest(t, client, http.MethodGet, e.server.URL+"/dsh/?token=test-launch-token", nil)
	if resp.StatusCode != http.StatusSeeOther || *gotPath != "/" || *gotHost != strings.TrimPrefix(e.server.URL, "http://") {
		t.Fatalf("token exchange status=%d path=%s host=%s", resp.StatusCode, *gotPath, *gotHost)
	}
	if *gotAuth != "" || strings.Contains(*gotCookie, "niwari_session") || strings.Contains(*gotCookie, "ocg_session") {
		t.Fatalf("dsh auth=%q cookie=%q", *gotAuth, *gotCookie)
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
	assertHeaderServiceBaselineAndSwitch(t, e, client, &gotUser, &gotHeader, &gotPath)
	assertHeaderServiceErrorsAndMountPrecedence(t, e, client, &gotUser, &gotPath)
}

func doServiceHeaderRequest(t *testing.T, client *http.Client, target, service string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, target, nil)
	if service != "" {
		req.Header.Set("X-Niwari-Service", service)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp, string(body)
}

func assertHeaderServiceBaselineAndSwitch(t *testing.T, e *testEnv, client *http.Client, gotUser, gotHeader, gotPath *string) {
	t.Helper()
	// Baseline: root requests work without the header.
	baseResp, _ := doServiceHeaderRequest(t, client, e.server.URL+"/api/info", "")
	if baseResp.StatusCode != http.StatusOK || *gotUser != "opencode" {
		t.Fatalf("baseline root: status=%d user=%q", baseResp.StatusCode, *gotUser)
	}

	// The header reroutes root requests to another basic service, with the
	// path forwarded unchanged and the header stripped before forwarding.
	resp, respBody := doServiceHeaderRequest(t, client, e.server.URL+"/api/info", "mirror")
	if resp.StatusCode != http.StatusOK || *gotUser != "mirror" || *gotPath != "/api/info" {
		t.Fatalf("header switch: status=%d user=%q path=%q body=%.200s", resp.StatusCode, *gotUser, *gotPath, respBody)
	}
	if *gotHeader != "" {
		t.Fatalf("X-Niwari-Service leaked to the backend")
	}
	vary := strings.Join(resp.Header.Values("Vary"), ", ")
	if !strings.Contains(vary, serviceHeader) || !strings.Contains(vary, "Cookie") {
		t.Fatalf("vary = %q", vary)
	}
}

func assertHeaderServiceErrorsAndMountPrecedence(t *testing.T, e *testEnv, client *http.Client, gotUser, gotPath *string) {
	t.Helper()
	// Unknown, disabled and token services are explicit errors.
	for name, want := range map[string]string{
		"nope": "unknown service",
		"dsh":  "does not support header routing",
	} {
		resp, body := doServiceHeaderRequest(t, client, e.server.URL+"/api/info", name)
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, want) {
			t.Fatalf("header %s: status=%d body=%s", name, resp.StatusCode, body)
		}
	}

	// Path mounts keep winning over the header.
	resp, _ := doServiceHeaderRequest(t, client, e.server.URL+"/mirror/x", "alt")
	if resp.StatusCode != http.StatusOK || *gotUser != "mirror" || *gotPath != "/x" {
		t.Fatalf("mount precedence: status=%d user=%q path=%q", resp.StatusCode, *gotUser, *gotPath)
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
	assertInitialDefaultRoot(t, e, client, &gotUser)
	assertAliasSwitchToAlt(t, e, client, &gotUser)
	assertHeaderOverridesStoredRoot(t, e, client, &gotUser)
	assertSwitchBackRestoresDefaultRoot(t, e, client, &gotUser)
}

func assertInitialDefaultRoot(t *testing.T, e *testEnv, client *http.Client, gotUser *string) {
	t.Helper()
	// Without a preference the global root_default answers at "/".
	resp, _ := doRequest(t, client, http.MethodGet, e.server.URL+"/", nil)
	if resp.StatusCode != http.StatusOK || *gotUser != "opencode" {
		t.Fatalf("default root: status=%d user=%q", resp.StatusCode, *gotUser)
	}
	homeResp, homeBody := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/home", nil)
	if homeResp.StatusCode != http.StatusOK || !strings.Contains(homeBody, `href="/opencode"`) || !strings.Contains(homeBody, `href="/alt"`) {
		t.Fatalf("home does not list the root services: %s", homeBody)
	}
}

func assertAliasSwitchToAlt(t *testing.T, e *testEnv, client *http.Client, gotUser *string) {
	t.Helper()
	// A root alias switches the user's default and lands at "/".
	resp, _ := doRequest(t, client, http.MethodGet, e.server.URL+"/alt", nil)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("switch status=%d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
	user, err := e.db.GetUser(context.Background(), e.admin)
	if err != nil || user.DefaultRoot != "alt" {
		t.Fatalf("default root not stored: %+v err=%v", user, err)
	}
	resp, _ = doRequest(t, client, http.MethodGet, e.server.URL+"/", nil)
	if resp.StatusCode != http.StatusOK || *gotUser != "alt" {
		t.Fatalf("per-user root: status=%d user=%q", resp.StatusCode, *gotUser)
	}
	// Deep links through the alias carry over.
	resp, _ = doRequest(t, client, http.MethodGet, e.server.URL+"/alt/settings", nil)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/settings" {
		t.Fatalf("switch deep link: status=%d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func assertHeaderOverridesStoredRoot(t *testing.T, e *testEnv, client *http.Client, gotUser *string) {
	t.Helper()
	// The header still wins over the stored preference.
	resp, _ := doServiceHeaderRequest(t, client, e.server.URL+"/api/info", "opencode")
	if resp.StatusCode != http.StatusOK || *gotUser != "opencode" {
		t.Fatalf("header over preference: status=%d user=%q", resp.StatusCode, *gotUser)
	}
}

func assertSwitchBackRestoresDefaultRoot(t *testing.T, e *testEnv, client *http.Client, gotUser *string) {
	t.Helper()
	// Switching back through the OpenCode alias restores the global default.
	resp, _ := doRequest(t, client, http.MethodGet, e.server.URL+"/opencode", nil)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("switch back: status=%d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, _ = doRequest(t, client, http.MethodGet, e.server.URL+"/", nil)
	if resp.StatusCode != http.StatusOK || *gotUser != "opencode" {
		t.Fatalf("restored root: status=%d user=%q", resp.StatusCode, *gotUser)
	}

	// A stored preference for a service that disappeared falls back safely.
	if err := e.db.SetUserDefaultRoot(context.Background(), e.admin, "gone"); err != nil {
		t.Fatal(err)
	}
	resp, _ = doRequest(t, client, http.MethodGet, e.server.URL+"/", nil)
	if resp.StatusCode != http.StatusOK || *gotUser != "opencode" {
		t.Fatalf("vanished preference: status=%d user=%q", resp.StatusCode, *gotUser)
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
	assertStubMountEntryRedirects(t, e, client)
	assertStubTokenExchange(t, e, client, &gotPath, &gotAuth)
	assertStubServesAndRootIsolation(t, e, client, &gotPath, &gotAuth)
}

func assertStubMountEntryRedirects(t *testing.T, e *testEnv, client *http.Client) {
	t.Helper()
	// The mount entry triggers the launch-token redirect.
	resp, _ := doRequest(t, client, http.MethodGet, e.server.URL+"/stub", nil)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/stub/" {
		t.Fatalf("mount entry: status=%d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, _ = doRequest(t, client, http.MethodGet, e.server.URL+"/stub/", nil)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/stub/?token=test-launch-token" {
		t.Fatalf("launch redirect: status=%d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func assertStubTokenExchange(t *testing.T, e *testEnv, client *http.Client, gotPath, gotAuth *string) {
	t.Helper()
	// The token exchange stores the service's cookie, scoped to the mount.
	resp, _ := doRequest(t, client, http.MethodGet, e.server.URL+"/stub/?token=test-launch-token", nil)
	if resp.StatusCode != http.StatusSeeOther || *gotPath != "/" || *gotAuth != "" {
		t.Fatalf("token exchange: status=%d path=%q auth=%q", resp.StatusCode, *gotPath, *gotAuth)
	}
	if !strings.Contains(resp.Header.Get("Set-Cookie"), "Path=/stub/") {
		t.Fatalf("stub cookie path was not rewritten: %s", resp.Header.Get("Set-Cookie"))
	}
}

func assertStubServesAndRootIsolation(t *testing.T, e *testEnv, client *http.Client, gotPath, gotAuth *string) {
	t.Helper()
	// With the cookie, the service serves normally.
	resp, body := doRequest(t, client, http.MethodGet, e.server.URL+"/stub/", nil)
	if resp.StatusCode != http.StatusOK || body != "stub ok" || *gotPath != "/" {
		t.Fatalf("stub index: status=%d body=%q path=%q", resp.StatusCode, body, *gotPath)
	}
	// OpenCode at the root still sees its own credentials, not stub's.
	resp, _ = doRequest(t, client, http.MethodGet, e.server.URL+"/api/info", nil)
	resp.Body.Close()
	if *gotPath != "/api/info" || *gotAuth == "" {
		t.Fatalf("root service lost its auth: path=%q auth=%q", *gotPath, *gotAuth)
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
	assertSecretScrubEchoResponse(t, client, e.server.URL, llmKey, &gotAuth)
	assertSecretScrubDeclaredSecret(t, client, e.server.URL)
	assertSecretScrubStreamAndOversize(t, client, e.server.URL, llmKey)
}

func assertSecretScrubEchoResponse(t *testing.T, client *http.Client, baseURL, llmKey string, gotAuth *string) {
	t.Helper()
	// The injected password (in both raw and Authorization-header base64
	// spelling) and the LLM key are redacted, and Content-Length stays honest.
	resp, body := doRequest(t, client, http.MethodGet, baseURL+"/echo", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("echo status=%d body=%s", resp.StatusCode, body)
	}
	if strings.Contains(body, llmKey) || strings.Contains(body, strings.TrimPrefix(*gotAuth, "Basic ")) || !strings.Contains(body, `"key":"***"`) {
		t.Fatalf("secrets survived a JSON response: auth=%q body=%s", *gotAuth, body)
	}
	if declared, _ := strconv.Atoi(resp.Header.Get("Content-Length")); declared != len(body) {
		t.Fatalf("content-length=%d body-length=%d", declared, len(body))
	}
}

func assertSecretScrubDeclaredSecret(t *testing.T, client *http.Client, baseURL string) {
	t.Helper()
	// A declared secret_env value is scrubbed without any length floor.
	resp, body := doRequest(t, client, http.MethodGet, baseURL+"/sec/echo", nil)
	if resp.StatusCode != http.StatusOK || body != `{"declared":"***"}` {
		t.Fatalf("declared secret: status=%d body=%s", resp.StatusCode, body)
	}
}

func assertSecretScrubStreamAndOversize(t *testing.T, client *http.Client, baseURL, llmKey string) {
	t.Helper()
	// SSE streams must never be buffered, so they pass through as-is.
	resp, body := doRequest(t, client, http.MethodGet, baseURL+"/stream", nil)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/event-stream" || !strings.Contains(body, llmKey) {
		t.Fatalf("stream: status=%d content-type=%q body=%q", resp.StatusCode, resp.Header.Get("Content-Type"), body)
	}

	// Bodies too large to buffer stream through untouched.
	resp, body = doRequest(t, client, http.MethodGet, baseURL+"/big", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, llmKey) {
		t.Fatalf("oversize body: status=%d contains_key=%v", resp.StatusCode, strings.Contains(body, llmKey))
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
