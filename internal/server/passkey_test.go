package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/mijime-slops/niwari/internal/config"
)

func enablePasskeys(cfg *config.Config) {
	cfg.WebAuthnRPID = "niwari.example.ts.net"
	cfg.WebAuthnOrigins = []string{"https://niwari.example.ts.net"}
}

func TestPasskeyEndpointsDisabledWithoutRPID(t *testing.T) {
	t.Setenv("NIWARI_WEBAUTHN_RPID", "")
	t.Setenv("NIWARI_WEBAUTHN_ORIGINS", "")
	env := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) {})
	client := env.client(t)

	for _, path := range []string{"/niwari/passkey/login/begin", "/niwari/passkey/register/begin"} {
		for _, method := range []string{http.MethodPost, http.MethodGet} {
			resp, _ := doRequest(t, client, method, env.server.URL+path, url.Values{})
			if resp.StatusCode != http.StatusNotFound {
				t.Fatalf("%s %s status = %d, want 404", method, path, resp.StatusCode)
			}
		}
	}

	resp, body := doRequest(t, client, http.MethodGet, env.server.URL+"/niwari/login", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login page status = %d", resp.StatusCode)
	}
	if strings.Contains(body, "passkey-login-button") || strings.Contains(body, "passkey.js") {
		t.Fatal("login page exposed passkey UI while WebAuthn was disabled")
	}
}

func checkPasskeyLoginUI(t *testing.T, client *http.Client, baseURL string) {
	t.Helper()
	resp, body := doRequest(t, client, http.MethodGet, baseURL+"/niwari/login", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login page status = %d", resp.StatusCode)
	}
	if !strings.Contains(body, "passkey-login-button") || !strings.Contains(body, "/niwari/static/passkey.js") {
		t.Fatal("login page did not expose the passkey login UI")
	}
}

func requestPasskeyLoginOptions(t *testing.T, client *http.Client, baseURL string) *http.Response {
	t.Helper()
	resp, body := doRequest(t, client, http.MethodPost, baseURL+"/niwari/passkey/login/begin", url.Values{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login begin status = %d: %s", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("content type = %q", ct)
	}
	var options struct {
		PublicKey struct {
			Challenge          string            `json:"challenge"`
			RPID               string            `json:"rpId"`
			UserVerification   string            `json:"userVerification"`
			AllowedCredentials []json.RawMessage `json:"allowCredentials"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal([]byte(body), &options); err != nil {
		t.Fatalf("decode options: %v (%s)", err, body)
	}
	if options.PublicKey.Challenge == "" {
		t.Fatal("challenge is empty")
	}
	if options.PublicKey.RPID != "niwari.example.ts.net" {
		t.Fatalf("rpId = %q", options.PublicKey.RPID)
	}
	if options.PublicKey.UserVerification != "required" {
		t.Fatalf("userVerification = %q", options.PublicKey.UserVerification)
	}
	if len(options.PublicKey.AllowedCredentials) != 0 {
		t.Fatalf("allowCredentials = %v, want discoverable (empty)", options.PublicKey.AllowedCredentials)
	}
	return resp
}

func checkPasskeyCeremonyCookie(t *testing.T, resp *http.Response) {
	t.Helper()
	var ceremonyCookie *http.Cookie
	for _, cookie := range resp.Cookies() {
		if cookie.Name == passkeyCookieName {
			ceremonyCookie = cookie
		}
	}
	if ceremonyCookie == nil || ceremonyCookie.Value == "" {
		t.Fatal("ceremony cookie was not set")
	}
	if !ceremonyCookie.HttpOnly {
		t.Fatal("ceremony cookie is not HttpOnly")
	}
}

func TestPasskeyLoginBeginOptions(t *testing.T) {
	env := newTestEnvWith(t, func(w http.ResponseWriter, r *http.Request) {}, enablePasskeys)
	client := env.client(t)

	checkPasskeyLoginUI(t, client, env.server.URL)
	resp := requestPasskeyLoginOptions(t, client, env.server.URL)
	checkPasskeyCeremonyCookie(t, resp)
}

func TestPasskeyRegisterBeginOptions(t *testing.T) {
	env := newTestEnvWith(t, func(w http.ResponseWriter, r *http.Request) {}, enablePasskeys)
	client := login(t, env, "admin", env.password)

	_, settings := doRequest(t, client, http.MethodGet, env.server.URL+"/niwari/home/settings", nil)
	if !strings.Contains(settings, `id="passkey-register-form"`) || !strings.Contains(settings, "/niwari/static/passkey.js") {
		t.Fatalf("settings page did not render passkey management: %s", settings)
	}
	csrf := csrfFrom(t, settings)
	if csrf == "" {
		t.Fatal("no CSRF token found on the settings page")
	}

	resp, body := doRequest(t, client, http.MethodPost, env.server.URL+"/niwari/passkey/register/begin", url.Values{"csrf": {csrf}})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("register begin status = %d: %s", resp.StatusCode, body)
	}
	var options struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
			RP        struct {
				Name string `json:"name"`
			} `json:"rp"`
			User struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"user"`
			Attestation            string `json:"attestation"`
			AuthenticatorSelection struct {
				ResidentKey      string `json:"residentKey"`
				UserVerification string `json:"userVerification"`
			} `json:"authenticatorSelection"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal([]byte(body), &options); err != nil {
		t.Fatalf("decode options: %v (%s)", err, body)
	}
	if options.PublicKey.Challenge == "" || options.PublicKey.User.ID == "" {
		t.Fatalf("options missing challenge or user id: %s", body)
	}
	userHandle, err := base64.RawURLEncoding.DecodeString(options.PublicKey.User.ID)
	if err != nil {
		t.Fatalf("user.id is not base64url: %v", err)
	}
	if string(userHandle) != env.admin {
		t.Fatalf("user handle = %q, want existing user ID %q", userHandle, env.admin)
	}
	if options.PublicKey.RP.Name != "Niwari" {
		t.Fatalf("rp.name = %q", options.PublicKey.RP.Name)
	}
	if options.PublicKey.User.Name != "admin" {
		t.Fatalf("user.name = %q", options.PublicKey.User.Name)
	}
	if options.PublicKey.Attestation != "none" {
		t.Fatalf("attestation = %q", options.PublicKey.Attestation)
	}
	if options.PublicKey.AuthenticatorSelection.ResidentKey != "preferred" {
		t.Fatalf("residentKey = %q", options.PublicKey.AuthenticatorSelection.ResidentKey)
	}
	if options.PublicKey.AuthenticatorSelection.UserVerification != "required" {
		t.Fatalf("userVerification = %q", options.PublicKey.AuthenticatorSelection.UserVerification)
	}
}

func TestPasskeyRegisterBeginRequiresCSRF(t *testing.T) {
	env := newTestEnvWith(t, func(w http.ResponseWriter, r *http.Request) {}, enablePasskeys)
	client := login(t, env, "admin", env.password)
	resp, body := doRequest(t, client, http.MethodPost, env.server.URL+"/niwari/passkey/register/begin", url.Values{})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403: %s", resp.StatusCode, body)
	}
}
