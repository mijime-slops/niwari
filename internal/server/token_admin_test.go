package server

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/store"
)

var adminNewTokenPattern = regexp.MustCompile(`id="new-admin-api-token"[^>]*value="([^"]+)"`)

func tokenRowStatus(t *testing.T, e *testEnv, userID, tokenID string) store.APIToken {
	t.Helper()
	token, err := e.db.GetAPIToken(context.Background(), userID, tokenID)
	if err != nil {
		t.Fatalf("get token %s: %v", tokenID, err)
	}
	return token
}

type adminCLICreatedToken struct {
	Token         string `json:"token"`
	ID            string `json:"id"`
	Name          string `json:"name"`
	Username      string `json:"username"`
	IssuedBy      string `json:"issued_by"`
	IssuedByAdmin bool   `json:"issued_by_admin"`
	ExpiresAt     int64  `json:"expires_at"`
	RemainingDays int    `json:"remaining_days"`
}

type adminCLITokenSummary struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Status        string `json:"status"`
	IssuedBy      string `json:"issued_by"`
	IssuedByAdmin bool   `json:"issued_by_admin"`
	RemainingDays int    `json:"remaining_days"`
}

type adminCLITokenList struct {
	Username string                 `json:"username"`
	Tokens   []adminCLITokenSummary `json:"tokens"`
}

type adminCLISecondToken struct {
	ID        string `json:"id"`
	ExpiresAt int64  `json:"expires_at"`
}

func adminTokenFormCSRF(t *testing.T, e *testEnv, client *http.Client, memberID string) string {
	t.Helper()
	// The admin user detail page exposes the token list and issuance form.
	resp, detail := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/admin/users/"+memberID, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(detail, `id="user-api-tokens"`) || !strings.Contains(detail, "/niwari/admin/users/"+memberID+"/tokens") {
		t.Fatalf("admin detail missing token section: status=%d body=%s", resp.StatusCode, detail)
	}
	for _, want := range []string{`name="expiry"`, `value="unlimited"`, `value="30d"`, `value="90d"`} {
		if !strings.Contains(detail, want) {
			t.Fatalf("admin token form missing %s: %s", want, detail)
		}
	}
	return csrfFrom(t, detail)
}

func issueAdminToken(t *testing.T, e *testEnv, client *http.Client, memberID, csrf string) (string, store.APIToken) {
	t.Helper()
	// Admin issues a 30-day token for the member.
	resp, issuedPage := doRequest(t, client, http.MethodPost, e.server.URL+"/niwari/admin/users/"+memberID+"/tokens", url.Values{
		"name": {"laptop"}, "expiry": {"30d"}, "csrf": {csrf},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin issue token status=%d body=%s", resp.StatusCode, issuedPage)
	}
	match := adminNewTokenPattern.FindStringSubmatch(issuedPage)
	if len(match) != 2 || match[1] == "" {
		t.Fatalf("admin issued token plaintext not shown once: %s", issuedPage)
	}
	memberToken := match[1]
	if !strings.Contains(issuedPage, "管理者が代理発行") || !strings.Contains(issuedPage, "残り") || !strings.Contains(issuedPage, "laptop") {
		t.Fatalf("admin token page missing provenance/expiry: %s", issuedPage)
	}
	stored, err := e.db.GetAPITokenByTokenHash(context.Background(), auth.HashToken(memberToken))
	if err != nil {
		t.Fatalf("resolve issued token: %v", err)
	}
	return memberToken, stored
}

func assertAdminIssuedProvenance(t *testing.T, stored store.APIToken, memberID, adminID string) {
	t.Helper()
	if stored.UserID != memberID || stored.CreatedBy != adminID || !stored.CreatedByAdmin || stored.Name != "laptop" {
		t.Fatalf("admin-issued token provenance = %+v", stored)
	}
	now := time.Now().Unix()
	if stored.ExpiresAt < now+29*24*60*60 || stored.ExpiresAt > now+31*24*60*60 {
		t.Fatalf("30d expiry = %d (now=%d)", stored.ExpiresAt, now)
	}
}

func assertAdminDetailRerender(t *testing.T, e *testEnv, client *http.Client, memberID, tokenID, plaintext string) {
	t.Helper()
	// Re-rendering the page never shows the plaintext again.
	resp, detailAgain := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/admin/users/"+memberID, nil)
	if resp.StatusCode != http.StatusOK || strings.Contains(detailAgain, plaintext) {
		t.Fatalf("admin detail re-rendered plaintext token: status=%d", resp.StatusCode)
	}
	if !strings.Contains(detailAgain, "/tokens/"+tokenID+"/revoke") {
		t.Fatalf("admin detail missing token revoke action: %s", detailAgain)
	}
}

func assertAdminTokenCLIStatus(t *testing.T, e *testEnv, token string) {
	t.Helper()
	env := map[string]string{"NIWARI_URL": e.server.URL, "NIWARI_TOKEN": token}
	code, stdout, stderr := runGatewayCLI(t, env, "", "--json", "status")
	if code != 0 || !strings.Contains(stdout, `"username":"example"`) {
		t.Fatalf("admin-issued token status code=%d stdout=%q stderr=%s", code, stdout, stderr)
	}
}

func ownerTokenSettingsCSRF(t *testing.T, e *testEnv, client *http.Client, tokenID, plaintext string) string {
	t.Helper()
	// The target user sees the admin-issued token and can revoke it.
	resp, settingsPage := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/home/settings", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("member settings status=%d", resp.StatusCode)
	}
	if !strings.Contains(settingsPage, "laptop") || !strings.Contains(settingsPage, "管理者が代理発行") || !strings.Contains(settingsPage, "admin") {
		t.Fatalf("owner settings missing admin-issued token provenance: %s", settingsPage)
	}
	if !strings.Contains(settingsPage, "/niwari/home/tokens/"+tokenID+"/revoke") {
		t.Fatalf("owner settings missing revoke action: %s", settingsPage)
	}
	if strings.Contains(settingsPage, plaintext) {
		t.Fatal("owner settings re-rendered plaintext token")
	}
	return csrfFrom(t, settingsPage)
}

func assertActiveTokenDeleteRefused(t *testing.T, e *testEnv, client *http.Client, memberID, tokenID, csrf string) {
	t.Helper()
	// Deleting an active token is refused and distinct from revoking.
	resp, activeDelete := doRequest(t, client, http.MethodPost, e.server.URL+"/niwari/home/tokens/"+tokenID+"/delete", url.Values{"csrf": {csrf}})
	if resp.StatusCode != http.StatusConflict || !strings.Contains(activeDelete, "先に無効化") {
		t.Fatalf("active token delete status=%d body=%s", resp.StatusCode, activeDelete)
	}
	if tokenRowStatus(t, e, memberID, tokenID).RevokedAt != 0 {
		t.Fatal("active token was deleted without revocation")
	}
}

func revokeOwnerToken(t *testing.T, e *testEnv, client *http.Client, memberID, tokenID, csrf, plaintext string) {
	t.Helper()
	resp, _ := doRequest(t, client, http.MethodPost, e.server.URL+"/niwari/home/tokens/"+tokenID+"/revoke", url.Values{"csrf": {csrf}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("owner revoke status=%d", resp.StatusCode)
	}
	if tokenRowStatus(t, e, memberID, tokenID).RevokedAt == 0 {
		t.Fatal("revoked token did not record revoked_at")
	}
	env := map[string]string{"NIWARI_URL": e.server.URL, "NIWARI_TOKEN": plaintext}
	code, _, stderr := runGatewayCLI(t, env, "", "--json", "status")
	if code != 1 || !strings.Contains(stderr, `"status":401`) {
		t.Fatalf("revoked owner token code=%d stderr=%q", code, stderr)
	}
}

func deleteRevokedOwnerToken(t *testing.T, e *testEnv, client *http.Client, memberID, tokenID string) {
	t.Helper()
	// Revoked tokens remain listed and can now be deleted by the owner.
	resp, revokedSettings := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/home/settings", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(revokedSettings, "laptop") || !strings.Contains(revokedSettings, "無効") {
		t.Fatalf("revoked token missing from settings: status=%d body=%s", resp.StatusCode, revokedSettings)
	}
	if !strings.Contains(revokedSettings, "/niwari/home/tokens/"+tokenID+"/delete") {
		t.Fatalf("revoked token missing delete action: %s", revokedSettings)
	}
	deleteCSRF := csrfFrom(t, revokedSettings)
	resp, _ = doRequest(t, client, http.MethodPost, e.server.URL+"/niwari/home/tokens/"+tokenID+"/delete", url.Values{"csrf": {deleteCSRF}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("owner delete revoked token status=%d", resp.StatusCode)
	}
	if _, err := e.db.GetAPIToken(context.Background(), memberID, tokenID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("deleted revoked token error=%v, want ErrNotFound", err)
	}
}

func assertMemberAdminIssueForbidden(t *testing.T, e *testEnv, client *http.Client, csrf string) {
	t.Helper()
	// Member cannot use the admin token management endpoints.
	resp, _ := doRequest(t, client, http.MethodPost, e.server.URL+"/niwari/admin/users/"+e.admin+"/tokens", url.Values{
		"name": {"forbidden"}, "expiry": {"30d"}, "csrf": {csrf},
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("member admin token issue status=%d, want 403", resp.StatusCode)
	}
}

func TestAdminIssuedTokenProvenanceExpiryAndOwnerRevokeDelete(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	memberID, memberPassword := makeMember(t, e, "example")
	adminClient := login(t, e, "admin", e.password)

	csrf := adminTokenFormCSRF(t, e, adminClient, memberID)
	memberToken, stored := issueAdminToken(t, e, adminClient, memberID, csrf)
	assertAdminIssuedProvenance(t, stored, memberID, e.admin)
	assertAdminDetailRerender(t, e, adminClient, memberID, stored.ID, memberToken)
	assertAdminTokenCLIStatus(t, e, memberToken)

	memberClient := login(t, e, "example", memberPassword)
	memberCSRF := ownerTokenSettingsCSRF(t, e, memberClient, stored.ID, memberToken)
	assertActiveTokenDeleteRefused(t, e, memberClient, memberID, stored.ID, memberCSRF)
	revokeOwnerToken(t, e, memberClient, memberID, stored.ID, memberCSRF, memberToken)
	deleteRevokedOwnerToken(t, e, memberClient, memberID, stored.ID)
	assertMemberAdminIssueForbidden(t, e, memberClient, memberCSRF)
}

func issue90DayToken(t *testing.T, e *testEnv, client *http.Client) string {
	t.Helper()
	_, settings := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/home/settings", nil)
	csrf := csrfFrom(t, settings)
	resp, issued := doRequest(t, client, http.MethodPost, e.server.URL+"/niwari/home/tokens", url.Values{
		"name": {"ninety"}, "expiry": {"90d"}, "csrf": {csrf},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create 90d token status=%d body=%s", resp.StatusCode, issued)
	}
	match := newTokenPattern.FindStringSubmatch(issued)
	if len(match) != 2 {
		t.Fatalf("new token missing from settings: %s", issued)
	}
	return match[1]
}

func assert90DayTokenExpiry(t *testing.T, e *testEnv, token string) {
	t.Helper()
	row, err := e.db.GetAPITokenByTokenHash(context.Background(), auth.HashToken(token))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	if row.ExpiresAt < now+89*24*60*60 || row.ExpiresAt > now+91*24*60*60 {
		t.Fatalf("90d expiry = %d (now=%d)", row.ExpiresAt, now)
	}
}

func seedUnlimitedAndExpiredTokens(t *testing.T, e *testEnv, memberID string, now int64) (string, string, string) {
	t.Helper()
	// An existing token with no expiry (ExpiresAt=0) stays valid.
	legacyValue := "legacy-unlimited-token"
	if err := e.db.CreateAPIToken(context.Background(), store.APIToken{
		ID: "tok_legacy", UserID: memberID, Name: "legacy",
		TokenHash: auth.HashToken(legacyValue), CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	// An expired row is rejected by auth but retained for the list.
	expiredValue := "expired-token-value"
	expiredID := "tok_expired"
	if err := e.db.CreateAPIToken(context.Background(), store.APIToken{
		ID: expiredID, UserID: memberID, Name: "old",
		TokenHash: auth.HashToken(expiredValue), CreatedAt: now - 10*24*60*60,
		ExpiresAt: now - 60, CreatedBy: memberID,
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.db.Cleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.GetAPITokenByTokenHash(context.Background(), auth.HashToken(expiredValue)); !errors.Is(err, store.ErrInvalidToken) {
		t.Fatalf("expired token auth error = %v, want ErrInvalidToken", err)
	}
	return legacyValue, expiredValue, expiredID
}

func assertTokenCLIStatus(t *testing.T, e *testEnv, name, token string, ok bool) {
	t.Helper()
	env := map[string]string{"NIWARI_URL": e.server.URL, "NIWARI_TOKEN": token}
	code, _, stderr := runGatewayCLI(t, env, "", "--json", "status")
	if ok && code != 0 {
		t.Fatalf("%s token status code=%d stderr=%s", name, code, stderr)
	}
	if !ok && (code != 1 || !strings.Contains(stderr, `"status":401`)) {
		t.Fatalf("%s token status code=%d stderr=%q", name, code, stderr)
	}
}

func assertExpirySettingsAndDeleteExpired(t *testing.T, e *testEnv, client *http.Client, memberID, expiredID string) {
	t.Helper()
	// The settings list shows expiry with remaining days and expired status.
	resp, page := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/home/settings", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("settings status=%d", resp.StatusCode)
	}
	for _, want := range []string{"ninety", "残り90日", "legacy", "無期限", "old", "期限切れ"} {
		if !strings.Contains(page, want) {
			t.Fatalf("settings list missing %q: %s", want, page)
		}
	}
	if !strings.Contains(page, "/niwari/home/tokens/"+expiredID+"/delete") {
		t.Fatalf("expired token missing delete action: %s", page)
	}
	// Invalid expiry is rejected.
	csrf := csrfFrom(t, page)
	resp, bad := doRequest(t, client, http.MethodPost, e.server.URL+"/niwari/home/tokens", url.Values{
		"name": {"bad-expiry"}, "expiry": {"1y"}, "csrf": {csrf},
	})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(bad, "有効期限") {
		t.Fatalf("invalid expiry status=%d body=%s", resp.StatusCode, bad)
	}
	// Expired token can be deleted directly by the owner.
	resp, _ = doRequest(t, client, http.MethodPost, e.server.URL+"/niwari/home/tokens/"+expiredID+"/delete", url.Values{"csrf": {csrf}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("delete expired token status=%d", resp.StatusCode)
	}
	if _, err := e.db.GetAPIToken(context.Background(), memberID, expiredID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("deleted expired token error=%v", err)
	}
}

func TestTokenExpiryRejectedButListedAndExistingUnlimitedTokensWork(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	memberID, memberPassword := makeMember(t, e, "example")
	memberClient := login(t, e, "example", memberPassword)

	ninetyToken := issue90DayToken(t, e, memberClient)
	assert90DayTokenExpiry(t, e, ninetyToken)

	now := time.Now().Unix()
	legacyValue, expiredValue, expiredID := seedUnlimitedAndExpiredTokens(t, e, memberID, now)
	for _, tc := range []struct {
		name  string
		token string
		ok    bool
	}{
		{"90d", ninetyToken, true},
		{"unlimited", legacyValue, true},
		{"expired", expiredValue, false},
	} {
		assertTokenCLIStatus(t, e, tc.name, tc.token, tc.ok)
	}
	assertExpirySettingsAndDeleteExpired(t, e, memberClient, memberID, expiredID)
}

func createAdminTokenCLI(t *testing.T, env map[string]string) adminCLICreatedToken {
	t.Helper()
	// Admin issues a 30-day token for another user through the CLI.
	code, stdout, stderr := runGatewayCLI(t, env, "", "--json", "token", "create", "--user", "example", "--expiry", "30d", "cli-laptop")
	if code != 0 {
		t.Fatalf("admin cli token create code=%d stderr=%s", code, stderr)
	}
	return decodeJSONTest[adminCLICreatedToken](t, stdout)
}

func assertAdminCLICreatedTokenPayload(t *testing.T, e *testEnv, created adminCLICreatedToken, memberID, adminID string) {
	t.Helper()
	if created.Token == "" || created.ID == "" || created.Name != "cli-laptop" || created.Username != "example" || created.IssuedBy != "admin" || !created.IssuedByAdmin {
		t.Fatalf("created token payload = %+v", created)
	}
	stored, err := e.db.GetAPITokenByTokenHash(context.Background(), auth.HashToken(created.Token))
	if err != nil {
		t.Fatalf("admin cli token not stored: %v", err)
	}
	if stored.UserID != memberID || stored.CreatedBy != adminID || !stored.CreatedByAdmin {
		t.Fatalf("admin cli token provenance = %+v", stored)
	}
}

func assertAdminCLICreatedTokenExpiry(t *testing.T, created adminCLICreatedToken) {
	t.Helper()
	now := time.Now().Unix()
	if created.ExpiresAt < now+29*24*60*60 || created.ExpiresAt > now+31*24*60*60 || created.RemainingDays < 29 || created.RemainingDays > 30 {
		t.Fatalf("created token expiry = %+v now=%d", created, now)
	}
}

func assertAdminCLITokenListJSON(t *testing.T, env map[string]string, createdID string) {
	t.Helper()
	// Admin lists the target user's tokens and sees provenance/expiry.
	code, stdout, stderr := runGatewayCLI(t, env, "", "--json", "token", "list", "--user", "example")
	if code != 0 {
		t.Fatalf("admin cli token list code=%d stderr=%s", code, stderr)
	}
	list := decodeJSONTest[adminCLITokenList](t, stdout)
	if list.Username != "example" || len(list.Tokens) != 1 || list.Tokens[0].ID != createdID || list.Tokens[0].Status != "active" || list.Tokens[0].IssuedBy != "admin" || !list.Tokens[0].IssuedByAdmin || list.Tokens[0].RemainingDays == 0 {
		t.Fatalf("admin cli token list = %+v", list)
	}
}

func assertAdminCLITokenListHuman(t *testing.T, env map[string]string) {
	t.Helper()
	code, stdout, stderr := runGatewayCLI(t, env, "", "token", "list", "--user", "example")
	if code != 0 || !strings.Contains(stdout, "cli-laptop") || !strings.Contains(stdout, "admin (admin)") || !strings.Contains(stdout, "30d") {
		t.Fatalf("admin cli human token list code=%d stdout=%q stderr=%s", code, stdout, stderr)
	}
}

func assertMemberUsesAdminIssuedToken(t *testing.T, e *testEnv, token string) {
	t.Helper()
	// The admin-issued token authenticates as the member, not the admin.
	memberEnv := map[string]string{"NIWARI_URL": e.server.URL, "NIWARI_TOKEN": token}
	code, stdout, stderr := runGatewayCLI(t, memberEnv, "", "--json", "status")
	if code != 0 || !strings.Contains(stdout, `"username":"example"`) || strings.Contains(stdout, `"deploy.approve"`) {
		t.Fatalf("member status with admin-issued token code=%d stdout=%q stderr=%s", code, stdout, stderr)
	}
}

func assertMemberOwnTokenList(t *testing.T, e *testEnv, token, createdID string) {
	t.Helper()
	// Own list without --user works for the member.
	memberEnv := map[string]string{"NIWARI_URL": e.server.URL, "NIWARI_TOKEN": token}
	code, stdout, stderr := runGatewayCLI(t, memberEnv, "", "--json", "token", "list")
	if code != 0 || !strings.Contains(stdout, createdID) {
		t.Fatalf("member own token list code=%d stdout=%q stderr=%s", code, stdout, stderr)
	}
}

func assertMemberAdminTokenCallsForbidden(t *testing.T, e *testEnv, token, adminTokenID string) {
	t.Helper()
	memberEnv := map[string]string{"NIWARI_URL": e.server.URL, "NIWARI_TOKEN": token}
	// Member cannot create/list/delete tokens for another user.
	for _, args := range [][]string{
		{"--json", "token", "create", "--user", "admin", "forbidden"},
		{"--json", "token", "list", "--user", "admin"},
		{"--json", "token", "rm", adminTokenID, "--user", "admin"},
	} {
		code, _, stderr := runGatewayCLI(t, memberEnv, "", args...)
		if code != 1 || !strings.Contains(stderr, `"status":403`) {
			t.Fatalf("member %v code=%d stderr=%q", args, code, stderr)
		}
	}
}

func assertMemberRevokeAdminIssuedToken(t *testing.T, e *testEnv, token, createdID string) {
	t.Helper()
	memberEnv := map[string]string{"NIWARI_URL": e.server.URL, "NIWARI_TOKEN": token}
	// The member can revoke the admin-issued token (it authenticates this request).
	code, stdout, stderr := runGatewayCLI(t, memberEnv, "", "--json", "token", "revoke", createdID)
	if code != 0 || !strings.Contains(stdout, `"revoked":true`) {
		t.Fatalf("member revoke code=%d stdout=%q stderr=%s", code, stdout, stderr)
	}
	code, _, stderr = runGatewayCLI(t, memberEnv, "", "--json", "status")
	if code != 1 || !strings.Contains(stderr, `"status":401`) {
		t.Fatalf("revoked token status code=%d stderr=%q", code, stderr)
	}
}

func assertAdminDeletesRevokedTokenCLI(t *testing.T, e *testEnv, env map[string]string, memberID, createdID string) {
	t.Helper()
	// Admin deletes the revoked record through the CLI.
	code, stdout, stderr := runGatewayCLI(t, env, "", "--json", "token", "rm", createdID, "--user", "example")
	if code != 0 || !strings.Contains(stdout, `"deleted":true`) {
		t.Fatalf("admin cli token rm code=%d stdout=%q stderr=%s", code, stdout, stderr)
	}
	if _, err := e.db.GetAPIToken(context.Background(), memberID, createdID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("CLI-deleted token error=%v, want ErrNotFound", err)
	}
}

func assertAdminUnlimitedRevokeDeleteCLI(t *testing.T, env map[string]string) {
	t.Helper()
	// Admin can revoke and then delete another active token; delete of an
	// active token is refused to keep revoke and delete distinct.
	code, stdout, stderr := runGatewayCLI(t, env, "", "--json", "token", "create", "second", "--user", "example")
	if code != 0 {
		t.Fatalf("admin unlimited token create code=%d stderr=%s", code, stderr)
	}
	second := decodeJSONTest[adminCLISecondToken](t, stdout)
	if second.ID == "" || second.ExpiresAt != 0 {
		t.Fatalf("default expiry token = %+v, want unlimited", second)
	}
	code, stdout, stderr = runGatewayCLI(t, env, "", "--json", "token", "rm", second.ID, "--user", "example")
	if code != 1 || !strings.Contains(stderr, `"status":409`) {
		t.Fatalf("admin active delete code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	code, stdout, stderr = runGatewayCLI(t, env, "", "--json", "token", "revoke", second.ID, "--user", "example")
	if code != 0 || !strings.Contains(stdout, `"revoked":true`) {
		t.Fatalf("admin revoke code=%d stdout=%q stderr=%s", code, stdout, stderr)
	}
	code, stdout, stderr = runGatewayCLI(t, env, "", "--json", "token", "rm", second.ID, "--user", "example")
	if code != 0 || !strings.Contains(stdout, `"deleted":true`) {
		t.Fatalf("admin delete revoked code=%d stdout=%q stderr=%s", code, stdout, stderr)
	}
}

func assertAdminTokenInSettings(t *testing.T, e *testEnv, client *http.Client) {
	t.Helper()
	_, adminSettings := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/home/settings", nil)
	if !strings.Contains(adminSettings, "admin-cli") {
		t.Fatal("admin token missing from admin settings")
	}
}

func TestTokenAdminCLIProvenancePermissionsAndDelete(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	memberID, _ := makeMember(t, e, "example")
	adminClient := login(t, e, "admin", e.password)
	adminToken, adminTokenID := issueTokenViaUI(t, e, adminClient, "admin-cli")
	adminEnv := map[string]string{"NIWARI_URL": e.server.URL, "NIWARI_TOKEN": adminToken}

	created := createAdminTokenCLI(t, adminEnv)
	assertAdminCLICreatedTokenPayload(t, e, created, memberID, e.admin)
	assertAdminCLICreatedTokenExpiry(t, created)
	assertAdminCLITokenListJSON(t, adminEnv, created.ID)
	assertAdminCLITokenListHuman(t, adminEnv)
	assertMemberUsesAdminIssuedToken(t, e, created.Token)
	assertMemberOwnTokenList(t, e, created.Token, created.ID)
	assertMemberAdminTokenCallsForbidden(t, e, created.Token, adminTokenID)
	assertMemberRevokeAdminIssuedToken(t, e, created.Token, created.ID)
	assertAdminDeletesRevokedTokenCLI(t, e, adminEnv, memberID, created.ID)
	assertAdminUnlimitedRevokeDeleteCLI(t, adminEnv)
	assertAdminTokenInSettings(t, e, adminClient)
}
