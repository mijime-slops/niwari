package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

func TestAdminPageDefaultsToJapanese(t *testing.T) {
	e := newTestEnv(t, htmlBackend(nil))
	client := login(t, e, "admin", e.password)
	resp, body := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/admin", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Content-Language"); got != "ja" {
		t.Fatalf("content-language = %q", got)
	}
	if !strings.Contains(body, `<html lang="ja">`) || !strings.Contains(body, "管理画面") {
		t.Fatalf("admin page is not Japanese: %s", body)
	}
}

func TestAdminPageSwitchesToEnglish(t *testing.T) {
	e := newTestEnv(t, htmlBackend(nil))
	client := login(t, e, "admin", e.password)

	// The language switch stores the choice and returns to the admin page.
	resp, _ := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/lang?lang=en&next="+url.QueryEscape("/niwari/admin"), nil)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/niwari/admin" {
		t.Fatalf("language switch status=%d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}

	pages := []struct {
		path string
		want []string
	}{
		{"/niwari/admin", []string{"Admin", "Users", "Roles", "Approvals", "Audit log"}},
		{"/niwari/admin/users", []string{"Create user", "Details", "Users"}},
		{"/niwari/admin/users/" + e.admin, []string{"Last login", "Delete user", "Account"}},
		{"/niwari/admin/audit", []string{"Audit log", "Actor", "Target"}},
		{"/niwari/home/settings", []string{"Settings", "Log out", "Language"}},
	}
	var bodies []string
	for _, page := range pages {
		resp, body := doRequest(t, client, http.MethodGet, e.server.URL+page.path, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s status = %d", page.path, resp.StatusCode)
		}
		if got := resp.Header.Get("Content-Language"); got != "en" {
			t.Fatalf("%s content-language = %q", page.path, got)
		}
		if !strings.Contains(body, `<html lang="en">`) {
			t.Fatalf("%s html lang is not English: %s", page.path, body)
		}
		for _, want := range page.want {
			if !strings.Contains(body, want) {
				t.Fatalf("%s English page is missing %q: %s", page.path, want, body)
			}
		}
		bodies = append(bodies, body)
	}
	settings := bodies[len(bodies)-1]
	if !strings.Contains(settings, `/niwari/lang?lang=ja&amp;next=%2Fniwari%2Fhome%2Fsettings`) || !strings.Contains(settings, `class="list-row active" href="/niwari/lang?lang=en`) {
		t.Fatalf("language switch is missing or does not point back to settings: %s", settings)
	}
	all := strings.Join(bodies, "\n")
	for _, unwanted := range []string{"ユーザー作成", "監査ログ", "最終ログイン", "ログアウト"} {
		if strings.Contains(all, unwanted) {
			t.Fatalf("English pages still contain %q", unwanted)
		}
	}
}

func TestAdminFlashAndErrorsUseSelectedLanguage(t *testing.T) {
	e := newTestEnv(t, htmlBackend(nil))
	client := login(t, e, "admin", e.password)
	_, _ = doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/lang?lang=en&next="+url.QueryEscape("/niwari/admin"), nil)

	_, usersPage := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/admin/users", nil)
	csrf := csrfFrom(t, usersPage)
	resp, body := doRequest(t, client, http.MethodPost, e.server.URL+"/niwari/admin/users", url.Values{"username": {"alice"}, "role": {"member"}, "csrf": {csrf}})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "User created.") {
		t.Fatalf("English flash missing: status=%d body=%s", resp.StatusCode, body)
	}
	if strings.Contains(body, "ユーザーを作成しました") {
		t.Fatal("English response used the Japanese flash")
	}

	resp, body = doRequest(t, client, http.MethodPost, e.server.URL+"/niwari/admin/users", url.Values{"username": {"alice"}, "role": {"member"}, "csrf": {csrf}})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "That username already exists.") {
		t.Fatalf("English error missing: status=%d body=%s", resp.StatusCode, body)
	}
}

func TestAcceptLanguageSelectsPageLanguage(t *testing.T) {
	e := newTestEnv(t, htmlBackend(nil))
	client := e.client(t)

	req, _ := http.NewRequest(http.MethodGet, e.server.URL+"/niwari/login", nil)
	req.Header.Set("Accept-Language", "en-US,en;q=0.9,ja;q=0.8")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.Header.Get("Content-Language") != "en" || !strings.Contains(string(body), "Log in") {
		t.Fatalf("Accept-Language was not honored: content-language=%q body=%s", resp.Header.Get("Content-Language"), body)
	}

	// A valid cookie wins over the header.
	req, _ = http.NewRequest(http.MethodGet, e.server.URL+"/niwari/login", nil)
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.AddCookie(&http.Cookie{Name: languageCookieName, Value: "ja"})
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ = io.ReadAll(resp.Body)
	if resp.Header.Get("Content-Language") != "ja" || !strings.Contains(string(body), "ログイン") {
		t.Fatalf("language cookie was not honored: content-language=%q body=%s", resp.Header.Get("Content-Language"), body)
	}
}

func TestControlPanelUsesSelectedLanguage(t *testing.T) {
	e := newTestEnv(t, htmlBackend(nil))
	client := login(t, e, "admin", e.password)
	_, _ = doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/lang?lang=en&next="+url.QueryEscape("/niwari/admin"), nil)

	_, body := getHTML(t, client, e.server.URL+"/")
	if !strings.Contains(body, `data-niwari-panel`) || !strings.Contains(body, "Log out") || !strings.Contains(body, ">Admin<") {
		t.Fatalf("panel was not localized: %s", body)
	}
	if strings.Contains(body, "ログアウト") || strings.Contains(body, "管理画面") {
		t.Fatalf("panel still contains Japanese labels: %s", body)
	}
}

func TestLanguageReturnPathOnlyAllowsGatewayPages(t *testing.T) {
	cases := map[string]string{
		"":                                  "/niwari/home",
		"/niwari/admin":                     "/niwari/admin",
		"/niwari/setup?token=abc":           "/niwari/setup?token=abc",
		"/niwari/home?x=1":                  "/niwari/home?x=1",
		"https://evil.example/niwari/admin": "/niwari/home",
		"//evil.example/niwari/admin":       "/niwari/home",
		"/admin":                            "/niwari/home",
		"/niwari/../etc/passwd":             "/niwari/home",
		"/niwari\\..\\etc":                  "/niwari/home",
	}
	for in, want := range cases {
		if got := languageReturnPath(in); got != want {
			t.Fatalf("languageReturnPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLanguageFromAcceptHeaderQuality(t *testing.T) {
	cases := map[string]string{
		"en-US,en;q=0.9,ja;q=0.8": "en",
		"ja;q=0.5,en;q=0.9":       "en",
		"ja-JP":                   "ja",
		"fr-FR,de;q=0.7":          "",
		"en;q=0.4,ja;q=0.9":       "ja",
		"en;q=0":                  "",
	}
	for header, want := range cases {
		if got := languageFromAcceptHeader(header); got != want {
			t.Fatalf("languageFromAcceptHeader(%q) = %q, want %q", header, got, want)
		}
	}
}

func TestLanguageNextPath(t *testing.T) {
	setup := httptest.NewRequest(http.MethodGet, "/niwari/setup?token=secret", nil)
	if got := languageNextPath(setup); got != "/niwari/setup?token=secret" {
		t.Fatalf("GET setup next = %q", got)
	}

	post := httptest.NewRequest(http.MethodPost, "/niwari/admin/users", nil)
	post.Header.Set("Referer", "http://gateway.test/niwari/admin")
	if got := languageNextPath(post); got != "/niwari/admin" {
		t.Fatalf("POST next = %q", got)
	}

	post = httptest.NewRequest(http.MethodPost, "/niwari/admin/users", nil)
	if got := languageNextPath(post); got != "/niwari/admin" {
		t.Fatalf("POST without referer next = %q", got)
	}
}

func TestTranslationCatalogsAndTemplateKeys(t *testing.T) {
	for key := range translations["ja"] {
		if _, ok := translations["en"][key]; !ok {
			t.Errorf("English catalog is missing %q", key)
		}
	}
	for key := range translations["en"] {
		if _, ok := translations["ja"][key]; !ok {
			t.Errorf("Japanese catalog is missing %q", key)
		}
	}

	// Dynamic keys use printf to build the catalog key.
	for _, key := range []string{
		"role.admin", "role.member",
		"status.active", "status.invited", "status.disabled",
		"status.running", "status.stopped", "status.failed",
		"status.provisioning", "status.missing", "status.ready",
	} {
		if _, ok := translations["ja"][key]; !ok {
			t.Errorf("dynamic key %q is missing from Japanese", key)
		}
		if _, ok := translations["en"][key]; !ok {
			t.Errorf("dynamic key %q is missing from English", key)
		}
	}

	templateKey := regexp.MustCompile(`\.T[F]? "([^"]+)"`)
	for _, name := range []string{"components.html", "base.html", "login.html", "setup.html", "home.html", "settings.html", "admin.html", "admin_users.html", "admin_user.html", "admin_roles.html", "admin_approvals.html", "admin_audit.html", "admin_access.html", "error.html", "transfer.html", "deploy.html", "secrets.html", "env.html"} {
		raw, err := assets.ReadFile("templates/" + name)
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range templateKey.FindAllStringSubmatch(string(raw), -1) {
			if _, ok := translations["ja"][match[1]]; !ok {
				t.Errorf("%s uses missing Japanese key %q", name, match[1])
			}
			if _, ok := translations["en"][match[1]]; !ok {
				t.Errorf("%s uses missing English key %q", name, match[1])
			}
		}
	}
	for _, match := range templateKey.FindAllStringSubmatch(controlPanelTemplate.Tree.Root.String(), -1) {
		if _, ok := translations["ja"][match[1]]; !ok {
			t.Errorf("control panel uses missing Japanese key %q", match[1])
		}
		if _, ok := translations["en"][match[1]]; !ok {
			t.Errorf("control panel uses missing English key %q", match[1])
		}
	}
}
