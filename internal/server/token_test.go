package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/cli"
	"github.com/mijime-slops/niwari/internal/deploy"
	"github.com/mijime-slops/niwari/internal/perms"
	"github.com/mijime-slops/niwari/internal/store"
)

var newTokenPattern = regexp.MustCompile(`id="new-api-token"[^>]*value="([^"]+)"`)

// issueTokenViaUI exercises the real settings screen: login session + CSRF in,
// one-time plaintext token in the rendered response.
func issueTokenViaUI(t *testing.T, e *testEnv, client *http.Client, name string) (string, string) {
	t.Helper()
	resp, page := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/home/settings", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, `id="api-tokens"`) || !strings.Contains(page, `action="/niwari/home/tokens"`) {
		t.Fatalf("settings token UI status=%d body=%s", resp.StatusCode, page)
	}
	csrf := csrfFrom(t, page)
	resp, page = doRequest(t, client, http.MethodPost, e.server.URL+"/niwari/home/tokens", url.Values{
		"name": {name}, "csrf": {csrf},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create token status=%d body=%s", resp.StatusCode, page)
	}
	match := newTokenPattern.FindStringSubmatch(page)
	if len(match) != 2 || match[1] == "" {
		t.Fatalf("new token not shown once in settings: %s", page)
	}
	token := match[1]
	row, err := e.db.GetAPITokenByTokenHash(context.Background(), auth.HashToken(token))
	if err != nil {
		t.Fatalf("stored token hash not resolvable: %v", err)
	}
	if row.Name != name || row.UserID == "" {
		t.Fatalf("stored token row = %+v", row)
	}
	return token, row.ID
}

func runGatewayCLI(t *testing.T, env map[string]string, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := cli.Run(args, cli.Options{
		Stdin:  strings.NewReader(stdin),
		Stdout: &stdout,
		Stderr: &stderr,
		Getenv: func(key string) string { return env[key] },
		UserHomeDir: func() (string, error) {
			return t.TempDir(), nil
		},
	})
	return code, stdout.String(), stderr.String()
}

func decodeJSONTest[T any](t *testing.T, raw string) T {
	t.Helper()
	var out T
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatalf("decode JSON %q: %v", raw, err)
	}
	return out
}

func TestAPITokenSettingsAndCLIIntegration(t *testing.T) {
	fake := newFakeDeployer(t)
	e := newDeployTestEnv(t, fake)
	adminClient := login(t, e, "admin", e.password)
	adminToken, adminTokenID := issueTokenViaUI(t, e, adminClient, "cli-admin")

	// The plaintext value is shown once and never rendered again or persisted.
	resp, settingsPage := doRequest(t, adminClient, http.MethodGet, e.server.URL+"/niwari/home/settings", nil)
	if resp.StatusCode != http.StatusOK || strings.Contains(settingsPage, adminToken) {
		t.Fatalf("settings re-rendered plaintext token or failed: status=%d", resp.StatusCode)
	}
	if !strings.Contains(settingsPage, "cli-admin") || !strings.Contains(settingsPage, "/niwari/home/tokens/"+adminTokenID+"/revoke") {
		t.Fatal("settings token list is missing the issued token or revoke form")
	}
	if _, err := e.db.GetAPITokenByTokenHash(context.Background(), auth.HashToken(adminToken)); err != nil {
		t.Fatalf("token hash lookup: %v", err)
	}
	if _, err := e.db.GetAPITokenByTokenHash(context.Background(), auth.HashToken("wrong-token")); err == nil {
		t.Fatal("unknown token unexpectedly resolved")
	}

	env := map[string]string{"NIWARI_URL": e.server.URL, "NIWARI_TOKEN": adminToken}

	// CLI status against a token-authenticated admin.
	code, stdout, stderr := runGatewayCLI(t, env, "", "--json", "status")
	if code != 0 {
		t.Fatalf("cli status code=%d stderr=%s", code, stderr)
	}
	var status struct {
		URL           string `json:"url"`
		Auth          string `json:"auth"`
		DeployEnabled bool   `json:"deploy_enabled"`
		User          struct {
			Username string   `json:"username"`
			Roles    []string `json:"roles"`
		} `json:"user"`
		Permissions []string `json:"permissions"`
	}
	if err := json.Unmarshal([]byte(stdout), &status); err != nil {
		t.Fatalf("status JSON = %q err=%v", stdout, err)
	}
	if status.Auth != "token" || !status.DeployEnabled || status.User.Username != "admin" || status.URL != "http://gateway.test" {
		t.Fatalf("status = %+v", status)
	}
	if !strings.Contains(strings.Join(status.Permissions, ","), perms.DeployApprove) {
		t.Fatalf("admin status permissions = %v", status.Permissions)
	}

	code, stdout, stderr = runGatewayCLI(t, env, "", "status")
	if code != 0 || !strings.Contains(stdout, "admin") || !strings.Contains(stdout, "Auth:        token") {
		t.Fatalf("human status code=%d stdout=%q stderr=%s", code, stdout, stderr)
	}

	// CLI deploy list works with the token (initially empty).
	code, stdout, stderr = runGatewayCLI(t, env, "", "--json", "deploy", "list")
	if code != 0 {
		t.Fatalf("cli deploy list code=%d stderr=%s", code, stderr)
	}
	initial := decodeJSONTest[struct {
		Requests []store.DeployRequest `json:"requests"`
	}](t, stdout)
	if len(initial.Requests) != 0 {
		t.Fatalf("initial deploy requests = %+v", initial.Requests)
	}

	// CLI creates, lists, shows, approves and rejects through token auth.
	code, stdout, stderr = runGatewayCLI(t, env, "", "--json", "deploy", "request", "niwari", "feature/cli", "--reason", "cli integration")
	if code != 0 {
		t.Fatalf("cli deploy request code=%d stderr=%s", code, stderr)
	}
	req := decodeJSONTest[store.DeployRequest](t, stdout)
	if req.ID == "" || req.Service != "niwari" || req.Branch != "feature/cli" || req.Reason != "cli integration" || req.Status != "pending" {
		t.Fatalf("created request = %+v", req)
	}
	code, stdout, stderr = runGatewayCLI(t, env, "", "deploy", "list")
	if code != 0 || !strings.Contains(stdout, req.ID) || !strings.Contains(stdout, "feature/cli") {
		t.Fatalf("human deploy list code=%d stdout=%q stderr=%s", code, stdout, stderr)
	}
	code, stdout, stderr = runGatewayCLI(t, env, "", "deploy", "show", req.ID, "--json")
	if code != 0 || !strings.Contains(stdout, req.ID) {
		t.Fatalf("cli deploy show code=%d stdout=%q stderr=%s", code, stdout, stderr)
	}
	code, stdout, stderr = runGatewayCLI(t, env, "", "--json", "deploy", "approve", req.ID)
	if code != 0 {
		t.Fatalf("cli deploy approve code=%d stderr=%s", code, stderr)
	}
	approved := decodeJSONTest[struct {
		Request store.DeployRequest `json:"request"`
		Job     deploy.Job          `json:"job"`
	}](t, stdout)
	if approved.Request.Status != "approved" || approved.Job.ID == "" {
		t.Fatalf("approved response = %+v", approved)
	}
	calls := fake.snapshotCalls()
	if len(calls) != 1 || calls[0].Method != "deploy" || calls[0].Service != "niwari" || calls[0].Branch != "feature/cli" || calls[0].Actor != "admin" {
		t.Fatalf("deployer calls = %+v", calls)
	}

	second := decodeJSONTest[store.DeployRequest](t, func() string {
		code, stdout, stderr = runGatewayCLI(t, env, "", "deploy", "request", "niwari", "feature/reject", "--json")
		if code != 0 {
			t.Fatalf("second deploy request code=%d stderr=%s", code, stderr)
		}
		return stdout
	}())
	code, stdout, stderr = runGatewayCLI(t, env, "", "deploy", "reject", second.ID, "--json")
	if code != 0 {
		t.Fatalf("cli deploy reject code=%d stderr=%s", code, stderr)
	}
	rejected := decodeJSONTest[store.DeployRequest](t, stdout)
	if rejected.ID != second.ID || rejected.Status == "pending" {
		t.Fatalf("rejected request = %+v", rejected)
	}

	// Environment and secret API commands run over token auth.
	code, stdout, stderr = runGatewayCLI(t, env, "", "env", "set", "CLI_TEST", "hello", "--json")
	if code != 0 || !strings.Contains(stdout, `"key":"CLI_TEST"`) {
		t.Fatalf("cli env set code=%d stdout=%q stderr=%s", code, stdout, stderr)
	}
	code, stdout, stderr = runGatewayCLI(t, env, "", "--json", "env", "list")
	if code != 0 || !strings.Contains(stdout, "CLI_TEST") {
		t.Fatalf("cli env list code=%d stdout=%q stderr=%s", code, stdout, stderr)
	}
	code, stdout, stderr = runGatewayCLI(t, env, "", "--json", "env", "rm", "CLI_TEST")
	if code != 0 || !strings.Contains(stdout, `"deleted":true`) {
		t.Fatalf("cli env rm code=%d stdout=%q stderr=%s", code, stdout, stderr)
	}

	code, stdout, stderr = runGatewayCLI(t, env, "s3cret-value\n", "secret", "set", "cli-secret")
	if code != 0 || stdout != "Saved secret cli-secret.\n" || strings.Contains(stdout, "s3cret-value") || strings.Contains(stderr, "s3cret-value") {
		t.Fatalf("cli secret set code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	code, stdout, stderr = runGatewayCLI(t, env, "", "--json", "secret", "list")
	if code != 0 || !strings.Contains(stdout, "cli-secret") || strings.Contains(stdout, "s3cret-value") {
		t.Fatalf("cli secret list code=%d stdout=%q stderr=%s", code, stdout, stderr)
	}
	code, stdout, stderr = runGatewayCLI(t, env, "", "--json", "secret", "rm", "cli-secret")
	if code != 0 || !strings.Contains(stdout, `"deleted":true`) {
		t.Fatalf("cli secret rm code=%d stdout=%q stderr=%s", code, stdout, stderr)
	}
	code, stdout, stderr = runGatewayCLI(t, env, "", "secret", "set", "cli-secret", "argv-value")
	if code != 2 || stdout != "" || !strings.Contains(stderr, "stdin only") {
		t.Fatalf("secret value as argv code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Approvals list works for admin (empty without a configured secret proxy).
	code, stdout, stderr = runGatewayCLI(t, env, "", "--json", "approvals")
	if code != 0 || !strings.Contains(stdout, `"approvals":[]`) {
		t.Fatalf("cli approvals code=%d stdout=%q stderr=%s", code, stdout, stderr)
	}

	// Cookie-authenticated API mutations still require a CSRF token.
	cookieReq, err := http.NewRequest(http.MethodPut, e.server.URL+"/niwari/api/env/COOKIE_TEST", strings.NewReader(`{"value":"no-csrf"}`))
	if err != nil {
		t.Fatal(err)
	}
	cookieReq.Header.Set("Content-Type", "application/json")
	cookieReq.Header.Set("Accept", "application/json")
	cookieResp, err := adminClient.Do(cookieReq)
	if err != nil {
		t.Fatal(err)
	}
	cookieBody, _ := io.ReadAll(cookieResp.Body)
	cookieResp.Body.Close()
	if cookieResp.StatusCode != http.StatusForbidden || !strings.Contains(string(cookieBody), "csrf") && !strings.Contains(string(cookieBody), "CSRF") {
		t.Fatalf("cookie API without CSRF status=%d body=%s", cookieResp.StatusCode, cookieBody)
	}
	csrf := metaCSRF(t, adminClient, e.server.URL)
	cookieReq, err = http.NewRequest(http.MethodPut, e.server.URL+"/niwari/api/env/COOKIE_TEST", strings.NewReader(`{"value":"with-csrf"}`))
	if err != nil {
		t.Fatal(err)
	}
	cookieReq.Header.Set("Content-Type", "application/json")
	cookieReq.Header.Set("Accept", "application/json")
	cookieReq.Header.Set("X-CSRF-Token", csrf)
	cookieResp, err = adminClient.Do(cookieReq)
	if err != nil {
		t.Fatal(err)
	}
	cookieBody, _ = io.ReadAll(cookieResp.Body)
	cookieResp.Body.Close()
	if cookieResp.StatusCode != http.StatusOK {
		t.Fatalf("cookie API with CSRF status=%d body=%s", cookieResp.StatusCode, cookieBody)
	}

	// An unauthenticated API request gets JSON 401, never a login redirect.
	anon := e.client(t)
	anonResp, anonBody := doRequest(t, anon, http.MethodGet, e.server.URL+"/niwari/api/status", nil)
	if anonResp.StatusCode != http.StatusUnauthorized || !strings.Contains(anonBody, `"error"`) {
		t.Fatalf("anonymous status code=%d body=%q", anonResp.StatusCode, anonBody)
	}

	// A member token carries only the member's current permissions.
	memberPass := "member cli password 123"
	memberID := addTestUser(t, e, "example", auth.RoleMember, memberPass)
	memberClient := login(t, e, "example", memberPass)
	memberToken, memberTokenID := issueTokenViaUI(t, e, memberClient, "cli-member")
	memberEnv := map[string]string{"NIWARI_URL": e.server.URL, "NIWARI_TOKEN": memberToken}

	code, stdout, stderr = runGatewayCLI(t, memberEnv, "", "--json", "status")
	if code != 0 {
		t.Fatalf("member status code=%d stderr=%s", code, stderr)
	}
	var memberStatus struct {
		Permissions []string `json:"permissions"`
	}
	if err := json.Unmarshal([]byte(stdout), &memberStatus); err != nil {
		t.Fatal(err)
	}
	memberPerms := strings.Join(memberStatus.Permissions, ",")
	if !strings.Contains(memberPerms, perms.DeployRequest) || strings.Contains(memberPerms, perms.DeployApprove) {
		t.Fatalf("member token permissions = %v", memberStatus.Permissions)
	}

	// Member may request a deploy, but approving it (an admin action) is denied.
	memberReq := decodeJSONTest[store.DeployRequest](t, func() string {
		code, stdout, stderr = runGatewayCLI(t, memberEnv, "", "--json", "deploy", "request", "niwari", "feature/member")
		if code != 0 {
			t.Fatalf("member deploy request code=%d stderr=%s", code, stderr)
		}
		return stdout
	}())
	beforeCalls := len(fake.snapshotCalls())
	code, stdout, stderr = runGatewayCLI(t, memberEnv, "", "--json", "deploy", "approve", memberReq.ID)
	if code != 1 || stdout != "" {
		t.Fatalf("member approve code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	var denyPayload map[string]any
	if err := json.Unmarshal([]byte(stderr), &denyPayload); err != nil || denyPayload["status"] != float64(http.StatusForbidden) {
		t.Fatalf("member approve denial = %q err=%v", stderr, err)
	}
	if len(fake.snapshotCalls()) != beforeCalls {
		t.Fatalf("member approve reached deployer: %+v", fake.snapshotCalls())
	}

	// Member lacks secret permissions entirely.
	for _, args := range [][]string{{"--json", "secret", "list"}, {"--json", "approvals"}, {"--json", "deploy", "reject", memberReq.ID}} {
		code, stdout, stderr = runGatewayCLI(t, memberEnv, "", args...)
		if code != 1 || stdout != "" {
			t.Fatalf("member %v code=%d stdout=%q stderr=%q", args, code, stdout, stderr)
		}
		var payload map[string]any
		if err := json.Unmarshal([]byte(stderr), &payload); err != nil || payload["status"] != float64(http.StatusForbidden) {
			t.Fatalf("member %v denial = %q err=%v", args, stderr, err)
		}
	}
	// A member token cannot revoke another user's token through the settings form.
	_, memberSettings := doRequest(t, memberClient, http.MethodGet, e.server.URL+"/niwari/home/settings", nil)
	memberCSRF := csrfFrom(t, memberSettings)
	resp, _ = doRequest(t, memberClient, http.MethodPost, e.server.URL+"/niwari/home/tokens/"+adminTokenID+"/revoke", url.Values{"csrf": {memberCSRF}})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("foreign token revoke status = %d", resp.StatusCode)
	}
	if code, _, _ = runGatewayCLI(t, env, "", "status"); code != 0 {
		t.Fatalf("admin token stopped working after foreign revoke attempt: code=%d", code)
	}

	// Tokens resolve roles/overrides fresh on every request: granting then
	// denying secret.read changes the same token immediately.
	setAccess(t, e, memberID, auth.RoleMember, nil, map[string]string{perms.SecretRead: "allow"})
	code, stdout, stderr = runGatewayCLI(t, memberEnv, "", "--json", "secret", "list")
	if code != 0 || !strings.Contains(stdout, `"secrets":[]`) {
		t.Fatalf("member granted secret list code=%d stdout=%q stderr=%s", code, stdout, stderr)
	}
	setAccess(t, e, memberID, auth.RoleMember, nil, map[string]string{perms.SecretRead: "deny"})
	code, _, stderr = runGatewayCLI(t, memberEnv, "", "--json", "secret", "list")
	if code != 1 || !strings.Contains(stderr, `"status":403`) {
		t.Fatalf("member denied secret list code=%d stderr=%q", code, stderr)
	}

	// Revoking via the settings UI immediately invalidates the token.
	_, adminSettings := doRequest(t, adminClient, http.MethodGet, e.server.URL+"/niwari/home/settings", nil)
	adminCSRF := csrfFrom(t, adminSettings)
	resp, _ = doRequest(t, adminClient, http.MethodPost, e.server.URL+"/niwari/home/tokens/"+adminTokenID+"/revoke", url.Values{"csrf": {adminCSRF}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("revoke token status = %d", resp.StatusCode)
	}
	resp, revokedPage := doRequest(t, adminClient, http.MethodGet, e.server.URL+"/niwari/home/settings", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(revokedPage, "cli-admin") || !strings.Contains(revokedPage, "無効") {
		t.Fatalf("revoked token missing from settings: status=%d", resp.StatusCode)
	}
	code, stdout, stderr = runGatewayCLI(t, env, "", "--json", "status")
	if code != 1 || stdout != "" {
		t.Fatalf("revoked token status code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	var revokedErr map[string]any
	if err := json.Unmarshal([]byte(stderr), &revokedErr); err != nil || revokedErr["status"] != float64(http.StatusUnauthorized) {
		t.Fatalf("revoked token error = %q err=%v", stderr, err)
	}

	// Disabling the issuing user also immediately rejects their live token.
	if err := e.db.SetUserStatus(context.Background(), memberID, auth.StatusDisabled); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = runGatewayCLI(t, memberEnv, "", "--json", "status")
	if code != 1 || !strings.Contains(stderr, `"status":401`) {
		t.Fatalf("disabled user token code=%d stderr=%q", code, stderr)
	}
	if memberTokenID == "" {
		t.Fatal("member token id should not be empty")
	}
}
