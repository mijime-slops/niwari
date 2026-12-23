package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/config"
	"github.com/mijime-slops/niwari/internal/ids"
	"github.com/mijime-slops/niwari/internal/llmkey"
	"github.com/mijime-slops/niwari/internal/store"
)

// dashboardProviderStub supplies the sign-in credential a real Otari
// provider would report, without provisioning keys against a live gateway.
type dashboardProviderStub struct {
	credential map[string]any
}

func (*dashboardProviderStub) KeyForUser(context.Context, string) (string, error) {
	return "tk-dashboard", nil
}

func (*dashboardProviderStub) DisableUser(context.Context, string) error { return nil }

func (*dashboardProviderStub) EnableUser(context.Context, string) error { return nil }

func (*dashboardProviderStub) DeleteUser(context.Context, string) error { return nil }

func (p *dashboardProviderStub) DashboardCredential() map[string]any { return p.credential }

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

// newDashboardTestEnv builds a gateway backed by the given Otari provider.
func newDashboardTestEnv(t *testing.T, otariURL string, provider llmkey.Provider, backend http.HandlerFunc) *testEnv {
	return newTestEnvWith(t, backend,
		func(cfg *config.Config) {
			cfg.LLMBackend = "otari"
			cfg.LLMKeyMode = "per-user"
			cfg.LLMBaseURL = otariURL + "/api/v1"
			cfg.OtariAdminURL = otariURL + "/api/v1"
			cfg.OtariMasterKey = "mk-test-master"
			if err := config.AppendBuiltinServices(cfg); err != nil {
				t.Fatal(err)
			}
		}, provider)
}

// TestOtariDashboardService covers the built-in otari proxy service: the
// home page shows the card to administrators only, members are refused at
// the alias and over the service header, a member with a stale preference
// falls back to the global default root, and an administrator's root is
// forwarded to the Otari origin with the Niwari session cookie stripped and
// the dashboard's own session cookie passed through. The dashboard cookie
// must never reach a proxied user container.
type otariDashboardHarness struct {
	env           *testEnv
	mu            sync.Mutex
	gotPath       string
	gotCookie     string
	gotProto      string
	containerSeen bool
}

func (h *otariDashboardHarness) snapshot() (path, cookie, proto string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.gotPath, h.gotCookie, h.gotProto
}

func (h *otariDashboardHarness) sawContainerDashboardCookie() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.containerSeen
}

func newOtariDashboardHarness(t *testing.T) *otariDashboardHarness {
	t.Helper()
	h := &otariDashboardHarness{}
	otari := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		h.gotPath, h.gotCookie, h.gotProto = r.URL.Path, r.Header.Get("Cookie"), r.Header.Get("X-Forwarded-Proto")
		cookie := h.gotCookie
		h.mu.Unlock()
		if strings.Contains(cookie, "niwari_session") {
			t.Errorf("the Niwari session cookie reached Otari: %q", cookie)
		}
		w.Header().Set("Set-Cookie", "otari_dashboard_session=abc; Path=/; HttpOnly; SameSite=Strict")
		_, _ = io.WriteString(w, "otari dashboard for "+r.URL.Path)
	}))
	t.Cleanup(otari.Close)

	provider := &dashboardProviderStub{}
	h.env = newDashboardTestEnv(t, otari.URL, provider, func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		h.containerSeen = strings.Contains(r.Header.Get("Cookie"), "otari_dashboard_session")
		h.mu.Unlock()
		_, _ = io.WriteString(w, "ok")
	})
	return h
}

func checkOtariDashboardServiceDef(t *testing.T, e *testEnv) {
	t.Helper()
	otariDef, ok := e.gateway.cfg.ServiceByName("otari")
	if !ok || otariDef.Kind != config.ServiceKindProxy || !otariDef.OtariDashboard || !otariDef.AllowsRole(auth.RoleAdmin) || otariDef.AllowsRole(auth.RoleMember) {
		t.Fatalf("built-in otari service = %+v ok=%v", otariDef, ok)
	}
}

func checkOtariDashboardMemberAccess(t *testing.T, h *otariDashboardHarness) {
	t.Helper()
	e := h.env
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
}

func checkOtariDashboardAdminRouting(t *testing.T, e *testEnv, admin *http.Client) {
	t.Helper()
	// An administrator sees the card, switches their root through the
	// alias, and reaches the dashboard at "/". Its own cookie passes
	// through while the Niwari session stays behind.
	_, body := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/home", nil)
	if !strings.Contains(body, `href="/otari"`) {
		t.Fatal("admin home missing the otari card")
	}
	resp, _ := doRequest(t, admin, http.MethodGet, e.server.URL+"/otari", nil)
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
}

func checkOtariDashboardCookieIsolation(t *testing.T, h *otariDashboardHarness, admin *http.Client) {
	t.Helper()
	e := h.env
	path, _, proto := h.snapshot()
	if path != "/" {
		t.Fatalf("upstream path = %q", path)
	}
	if proto != "http" {
		t.Fatalf("X-Forwarded-Proto = %q", proto)
	}

	// The browser now holds the dashboard's cookie; the next root request
	// must carry it to Otari while the Niwari session stays behind.
	resp, body := doRequest(t, admin, http.MethodGet, e.server.URL+"/api/v1/bootstrap", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "otari dashboard for /api/v1/bootstrap") {
		t.Fatalf("admin follow-up status=%d body=%q", resp.StatusCode, body)
	}
	_, cookie, _ := h.snapshot()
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
	if h.sawContainerDashboardCookie() {
		t.Fatal("the Otari dashboard session cookie reached a user container")
	}
}

func TestOtariDashboardService(t *testing.T) {
	h := newOtariDashboardHarness(t)
	e := h.env
	checkOtariDashboardServiceDef(t, e)
	checkOtariDashboardMemberAccess(t, h)
	admin := login(t, e, "admin", e.password)
	checkOtariDashboardAdminRouting(t, e, admin)
	checkOtariDashboardCookieIsolation(t, h, admin)
}

// budgetStub is an llmkey provider whose keys report a fixed budget, for
// testing the home page's spend card without a live Otari.
type budgetStub struct{}

func (budgetStub) KeyForUser(context.Context, string) (string, error) { return "tk-budget", nil }

func (budgetStub) DisableUser(context.Context, string) error { return nil }

func (budgetStub) EnableUser(context.Context, string) error { return nil }

func (budgetStub) DeleteUser(context.Context, string) error { return nil }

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
type otariAutoSignInState struct {
	mu       sync.Mutex
	session  string
	signins  int
	probes   int
	apiCalls int
}

func newOtariAutoSignInServer(t *testing.T) (*httptest.Server, *otariAutoSignInState) {
	t.Helper()
	state := &otariAutoSignInState{}
	otari := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state.mu.Lock()
		cookie := r.Header.Get("Cookie")
		path, method := r.URL.Path, r.Method
		state.mu.Unlock()
		if strings.Contains(cookie, "niwari_session") {
			t.Errorf("the Niwari session cookie reached Otari: %q", cookie)
		}
		state.mu.Lock()
		defer state.mu.Unlock()
		switch {
		case method == http.MethodPost && path == "/api/v1/auth/session":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["email"] != "operator@example.com" || body["password"] != "correct otari password" {
				t.Errorf("sign-in body = %v", body)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			state.signins++
			state.session = fmt.Sprintf("s%d", state.signins)
			http.SetCookie(w, &http.Cookie{Name: "otari_dashboard_session", Value: state.session, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{"user_id": "u-1"})
		case method == http.MethodGet && path == "/api/v1/auth/profile":
			state.probes++
			if state.session != "" && strings.Contains(cookie, "otari_dashboard_session="+state.session) {
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		default:
			if strings.HasPrefix(path, "/api/") {
				state.apiCalls++
			}
			_, _ = io.WriteString(w, "otari dashboard for "+path)
		}
	}))
	t.Cleanup(otari.Close)
	return otari, state
}

func newOtariAutoSignInHarness(t *testing.T) (*testEnv, *otariAutoSignInState) {
	t.Helper()
	otari, state := newOtariAutoSignInServer(t)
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
	return e, state
}

func checkOtariAutoSignInFirstVisit(t *testing.T, e *testEnv, state *otariAutoSignInState, admin *http.Client) {
	t.Helper()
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
	state.mu.Lock()
	signins, probes := state.signins, state.probes
	state.mu.Unlock()
	if signins != 1 || probes != 1 {
		t.Fatalf("first navigation: signins=%d probes=%d", signins, probes)
	}
}

func checkOtariAutoSignInReuseAndExpiry(t *testing.T, e *testEnv, state *otariAutoSignInState, admin *http.Client) {
	t.Helper()
	// Second visit with the working cookie: no further sign-in.
	navigateHTML(t, admin, e.server.URL+"/settings")
	state.mu.Lock()
	signins, probes := state.signins, state.probes
	state.mu.Unlock()
	if signins != 1 || probes != 2 {
		t.Fatalf("second navigation: signins=%d probes=%d", signins, probes)
	}

	// The session dies server-side; the next navigation signs in again.
	state.mu.Lock()
	state.session = "revoked"
	state.mu.Unlock()
	resp, _ := navigateHTML(t, admin, e.server.URL+"/settings")
	if setCookie := resp.Header.Get("Set-Cookie"); !strings.Contains(setCookie, "otari_dashboard_session=s2") {
		t.Fatalf("expired session Set-Cookie = %q", setCookie)
	}
	state.mu.Lock()
	signins = state.signins
	state.mu.Unlock()
	if signins != 2 {
		t.Fatalf("expired session signins=%d", signins)
	}
}

func checkOtariAutoSignInAPIBypass(t *testing.T, e *testEnv, state *otariAutoSignInState, admin *http.Client) {
	t.Helper()
	// API-style traffic (the SPA's fetches) never pays for the control calls.
	req, _ := http.NewRequest(http.MethodGet, e.server.URL+"/api/v1/usage/summary", nil)
	resp, _ := doRequestRaw(t, admin, req)
	resp.Body.Close()
	state.mu.Lock()
	signins, probes := state.signins, state.probes
	state.mu.Unlock()
	if signins != 2 || probes != 3 {
		t.Fatalf("api fetch: signins=%d probes=%d", signins, probes)
	}
}

func TestOtariDashboardAutoSignIn(t *testing.T) {
	e, state := newOtariAutoSignInHarness(t)
	admin := login(t, e, "admin", e.password)
	checkOtariAutoSignInFirstVisit(t, e, state, admin)
	checkOtariAutoSignInReuseAndExpiry(t, e, state, admin)
	checkOtariAutoSignInAPIBypass(t, e, state, admin)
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
	e := newDashboardTestEnv(t, otari.URL, provider, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	})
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
