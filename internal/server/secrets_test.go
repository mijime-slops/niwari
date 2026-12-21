package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/ids"
	"github.com/mijime-slops/niwari/internal/perms"
	"github.com/mijime-slops/niwari/internal/secretproxy"
	"github.com/mijime-slops/niwari/internal/store"
)

func secretRole(t *testing.T, e *testEnv, userID, username, password string, permissions ...string) *http.Client {
	t.Helper()
	role := makeRole(t, e, "role-"+username+"-"+strings.Join(permissions, "-"), permissions...)
	setAccess(t, e, userID, auth.RoleMember, []string{role.ID}, nil)
	return login(t, e, username, password)
}

func auditRows(t *testing.T, e *testEnv, action string) []store.AuditLog {
	t.Helper()
	logs, err := e.db.ListAudit(context.Background(), 500)
	if err != nil {
		t.Fatal(err)
	}
	var out []store.AuditLog
	for _, entry := range logs {
		if entry.Action == action {
			out = append(out, entry)
		}
	}
	return out
}

func requireNoSecretText(t *testing.T, label, body string, forbidden ...string) {
	t.Helper()
	for _, text := range forbidden {
		if text != "" && strings.Contains(body, text) {
			t.Fatalf("%s leaked %q: %s", label, text, body)
		}
	}
}

func TestSelfSecretLifecycleIsEncryptedAuditedAndNeverDisplayed(t *testing.T) {
	e := newTestEnv(t, htmlBackend(nil))
	aliceID, password := makeMember(t, e, "alice")
	client := secretRole(t, e, aliceID, "alice", password, perms.SecretRead, perms.SecretUpdate, perms.SecretDelete)

	const firstValue, secondValue = "first-secret-value-123", "second-secret-value-456"
	csrf := metaCSRF(t, client, e.server.URL)
	resp, body := doRequest(t, client, http.MethodPost, e.server.URL+"/niwari/home/secrets", url.Values{
		"name": {"api_token"}, "kind": {"bearer"}, "value": {firstValue}, "csrf": {csrf},
	})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("register status=%d body=%s", resp.StatusCode, body)
	}
	secret, err := e.db.GetUserSecret(context.Background(), aliceID, "api_token")
	if err != nil {
		t.Fatal(err)
	}
	if secret.RegisteredBy != aliceID || secret.RegisteredByAdmin || secret.Disabled || secret.Kind != secretproxy.DefaultSecretKind {
		t.Fatalf("metadata = %+v", secret)
	}
	if secret.ValueEnc != "" {
		t.Fatalf("metadata getter returned ciphertext: %q", secret.ValueEnc)
	}
	stored, err := e.db.GetUserSecretValue(context.Background(), aliceID, "api_token")
	if err != nil {
		t.Fatal(err)
	}
	if stored.ValueEnc == "" || stored.ValueEnc == firstValue || strings.Contains(stored.ValueEnc, firstValue) {
		t.Fatalf("value was not stored as ciphertext: %q", stored.ValueEnc)
	}
	plain, err := e.cipher.Decrypt(stored.ValueEnc)
	if err != nil || plain != firstValue {
		t.Fatalf("decrypt = %q, %v", plain, err)
	}

	resp, body = doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/home/secrets", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "api_token") {
		t.Fatalf("secrets page status=%d body=%s", resp.StatusCode, body)
	}
	requireNoSecretText(t, "secrets page", body, firstValue, stored.ValueEnc)
	if !strings.Contains(body, "本人が登録") {
		t.Fatal("owner-registered secret is missing its provenance badge")
	}

	// Registering the same name again overwrites the ciphertext and clears
	// any disabled state without ever revealing the previous value.
	csrf = metaCSRF(t, client, e.server.URL)
	resp, body = doRequest(t, client, http.MethodPost, e.server.URL+"/niwari/home/secrets", url.Values{
		"name": {"api_token"}, "kind": {"bearer"}, "value": {secondValue}, "csrf": {csrf},
	})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("overwrite status=%d body=%s", resp.StatusCode, body)
	}
	encrypted, err := e.db.GetUserSecretValue(context.Background(), aliceID, "api_token")
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := e.cipher.Decrypt(encrypted.ValueEnc); err != nil || plain != secondValue {
		t.Fatalf("overwritten decrypt = %q, %v", plain, err)
	}
	if encrypted.ValueEnc == stored.ValueEnc || strings.Contains(encrypted.ValueEnc, secondValue) {
		t.Fatal("overwrite did not replace the encrypted value")
	}

	// Disable, enable and delete are owner operations on the stored metadata.
	for _, step := range []struct {
		path     string
		disabled bool
	}{
		{"/niwari/home/secrets/api_token/disable", true},
		{"/niwari/home/secrets/api_token/enable", false},
	} {
		csrf = metaCSRF(t, client, e.server.URL)
		resp, body = doRequest(t, client, http.MethodPost, e.server.URL+step.path, url.Values{"csrf": {csrf}})
		if resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("%s status=%d body=%s", step.path, resp.StatusCode, body)
		}
		got, err := e.db.GetUserSecret(context.Background(), aliceID, "api_token")
		if err != nil {
			t.Fatal(err)
		}
		if got.Disabled != step.disabled {
			t.Fatalf("%s disabled=%v", step.path, got.Disabled)
		}
	}

	csrf = metaCSRF(t, client, e.server.URL)
	resp, body = doRequest(t, client, http.MethodPost, e.server.URL+"/niwari/home/secrets/api_token/delete", url.Values{"csrf": {csrf}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("delete status=%d body=%s", resp.StatusCode, body)
	}
	if _, err := e.db.GetUserSecret(context.Background(), aliceID, "api_token"); err == nil {
		t.Fatal("secret still exists after delete")
	}

	// Every mutation is audited with the secret name, actor and target, never
	// with a value, ciphertext or injected header.
	wantActions := []string{"secret_register", "secret_overwrite", "secret_disable", "secret_enable", "secret_delete"}
	for _, action := range wantActions {
		rows := auditRows(t, e, action)
		if len(rows) == 0 {
			t.Fatalf("missing audit action %q", action)
		}
		entry := rows[0]
		if entry.UserID != aliceID || entry.Target != aliceID || entry.TargetName != "alice" || entry.CreatedAt == 0 {
			t.Fatalf("audit %s = %+v", action, entry)
		}
		if !strings.Contains(entry.Detail, "secret=api_token") {
			t.Fatalf("audit %s detail = %q", action, entry.Detail)
		}
		for _, forbidden := range []string{firstValue, secondValue, stored.ValueEnc, encrypted.ValueEnc} {
			if strings.Contains(entry.Detail, forbidden) {
				t.Fatalf("audit %s leaked a value: %q", action, entry.Detail)
			}
		}
	}
	all, err := e.db.ListAudit(context.Background(), 500)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range all {
		for _, forbidden := range []string{firstValue, secondValue, stored.ValueEnc, encrypted.ValueEnc} {
			if strings.Contains(entry.Detail, forbidden) {
				t.Fatalf("audit row leaked a value: %+v", entry)
			}
		}
	}

	// The admin detail page also renders metadata and audit only.
	admin := login(t, e, "admin", e.password)
	resp, body = doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/admin/users/"+aliceID, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin detail status=%d body=%s", resp.StatusCode, body)
	}
	requireNoSecretText(t, "admin detail page", body, firstValue, secondValue, stored.ValueEnc, encrypted.ValueEnc)
}

func TestDefaultMemberNeedsExplicitSecretPermissionButCanEditOwnEnv(t *testing.T) {
	e := newTestEnv(t, htmlBackend(nil))
	aliceID, password := makeMember(t, e, "alice")
	client := login(t, e, "alice", password)
	csrf := metaCSRF(t, client, e.server.URL)

	if resp, _ := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/home/secrets", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("default member secrets page = %d", resp.StatusCode)
	}
	resp, body := doRequest(t, client, http.MethodPost, e.server.URL+"/niwari/home/secrets", url.Values{
		"name": {"api_token"}, "kind": {"bearer"}, "value": {"should-not-save"}, "csrf": {csrf},
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("default member register = %d body=%s", resp.StatusCode, body)
	}
	if _, err := e.db.GetUserSecret(context.Background(), aliceID, "api_token"); err == nil {
		t.Fatal("default member registered a secret without secret.update")
	}

	// Initial environment variables are self-service for every authenticated
	// user and carry the restart note on the page.
	resp, body = doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/home/env", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("env page = %d body=%s", resp.StatusCode, body)
	}
	if !strings.Contains(body, "次回起動") {
		t.Fatal("env page does not explain that changes apply on next start")
	}
	csrf = metaCSRF(t, client, e.server.URL)
	resp, body = doRequest(t, client, http.MethodPost, e.server.URL+"/niwari/home/env", url.Values{
		"key": {"GIT_AUTHOR_NAME"}, "value": {"Alice Example <alice@example.test>"}, "csrf": {csrf},
	})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("env save = %d body=%s", resp.StatusCode, body)
	}
	vars, err := e.db.ListUserEnvVars(context.Background(), aliceID)
	if err != nil || len(vars) != 1 || vars[0].Key != "GIT_AUTHOR_NAME" || vars[0].Value != "Alice Example <alice@example.test>" || vars[0].UpdatedBy != aliceID {
		t.Fatalf("env vars = %+v, %v", vars, err)
	}
	rows := auditRows(t, e, "user_env_update")
	if len(rows) == 0 || rows[0].UserID != aliceID || rows[0].Target != aliceID || !strings.Contains(rows[0].Detail, "key=GIT_AUTHOR_NAME") || strings.Contains(rows[0].Detail, "Alice Example") {
		t.Fatalf("env audit = %+v", rows)
	}
}

func TestInitialEnvValidationOverwriteAndDelete(t *testing.T) {
	e := newTestEnv(t, htmlBackend(nil))
	aliceID, password := makeMember(t, e, "alice")
	client := login(t, e, "alice", password)
	csrf := metaCSRF(t, client, e.server.URL)

	invalid := []struct {
		key, value string
	}{
		{"1BAD", "value"},
		{"BAD-KEY", "value"},
		{"https_proxy", "http://evil.invalid"},
		{"HTTPS_PROXY", "http://evil.invalid"},
		{"GIT_SSL_CAINFO", "/tmp/other.pem"},
		{"NIWARI_LLM_API_KEY", "stolen"},
		{"PATH", "/tmp"},
		{"GIT_AUTHOR_NAME", "two\nlines"},
	}
	for _, tc := range invalid {
		resp, body := doRequest(t, client, http.MethodPost, e.server.URL+"/niwari/home/env", url.Values{
			"key": {tc.key}, "value": {tc.value}, "csrf": {csrf},
		})
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "error") {
			t.Fatalf("env %q=%q status=%d body=%s", tc.key, tc.value, resp.StatusCode, body)
		}
	}
	if vars, _ := e.db.ListUserEnvVars(context.Background(), aliceID); len(vars) != 0 {
		t.Fatalf("invalid env variables were stored: %+v", vars)
	}

	for _, value := range []string{"Alice O'Brien", "updated value"} {
		resp, body := doRequest(t, client, http.MethodPost, e.server.URL+"/niwari/home/env", url.Values{
			"key": {"GIT_AUTHOR_NAME"}, "value": {value}, "csrf": {csrf},
		})
		if resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("save env value %q status=%d body=%s", value, resp.StatusCode, body)
		}
	}
	vars, err := e.db.ListUserEnvVars(context.Background(), aliceID)
	if err != nil || len(vars) != 1 || vars[0].Value != "updated value" {
		t.Fatalf("updated env = %+v, %v", vars, err)
	}

	_, body := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/home/env", nil)
	requireNoSecretText(t, "env page", body, "no-such-value")
	if !strings.Contains(body, "updated value") {
		t.Fatal("env page does not show the configured non-secret value")
	}

	resp, body := doRequest(t, client, http.MethodPost, e.server.URL+"/niwari/home/env/GIT_AUTHOR_NAME/delete", url.Values{"csrf": {csrf}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("delete env status=%d body=%s", resp.StatusCode, body)
	}
	if vars, _ := e.db.ListUserEnvVars(context.Background(), aliceID); len(vars) != 0 {
		t.Fatalf("env var still exists after delete: %+v", vars)
	}
	resp, _ = doRequest(t, client, http.MethodPost, e.server.URL+"/niwari/home/env/GIT_AUTHOR_NAME/delete", url.Values{"csrf": {csrf}})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("missing env delete status=%d", resp.StatusCode)
	}
	if rows := auditRows(t, e, "user_env_delete"); len(rows) == 0 || rows[0].UserID != aliceID || rows[0].Target != aliceID || !strings.Contains(rows[0].Detail, "key=GIT_AUTHOR_NAME") || strings.Contains(rows[0].Detail, "updated value") {
		t.Fatalf("env delete audit = %+v", rows)
	}
}

func TestAdminSecretRegistrationRequiresSecretAdminAndShowsProvenance(t *testing.T) {
	e := newTestEnv(t, htmlBackend(nil))
	aliceID, alicePassword := makeMember(t, e, "alice")
	const adminValue = "admin-registered-secret-value"

	// The administrator registers a secret for Alice through the account
	// detail page. The value is never returned, not even in the response.
	admin := login(t, e, "admin", e.password)
	csrf := metaCSRF(t, admin, e.server.URL)
	resp, body := doRequest(t, admin, http.MethodPost, e.server.URL+"/niwari/admin/users/"+aliceID+"/secrets", url.Values{
		"name": {"admin_token"}, "kind": {"bearer"}, "value": {adminValue}, "csrf": {csrf},
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "シークレットを登録しました") {
		t.Fatalf("admin register status=%d body=%s", resp.StatusCode, body)
	}
	requireNoSecretText(t, "admin register response", body, adminValue)
	if !strings.Contains(body, "admin_token") || !strings.Contains(body, "管理者が代理登録") {
		t.Fatalf("admin page missing registered metadata or provenance: %s", body)
	}
	meta, err := e.db.GetUserSecret(context.Background(), aliceID, "admin_token")
	if err != nil {
		t.Fatal(err)
	}
	if meta.RegisteredBy != e.admin || !meta.RegisteredByAdmin || meta.ValueEnc == adminValue {
		t.Fatalf("admin secret metadata = %+v", meta)
	}

	// Audit carries registrant, target, name and time, never the value.
	rows := auditRows(t, e, "secret_register")
	if len(rows) != 1 {
		t.Fatalf("secret_register audit rows = %+v", rows)
	}
	entry := rows[0]
	if entry.UserID != e.admin || entry.ActorName != "admin" || entry.Target != aliceID || entry.TargetName != "alice" || entry.CreatedAt == 0 {
		t.Fatalf("admin registration audit = %+v", entry)
	}
	if !strings.Contains(entry.Detail, "secret=admin_token") || !strings.Contains(entry.Detail, "registered_by=admin") || strings.Contains(entry.Detail, adminValue) {
		t.Fatalf("admin registration audit detail = %q", entry.Detail)
	}

	// The target user sees the provenance badge, can disable and delete the
	// admin-registered secret, and still never sees its value.
	alice := secretRole(t, e, aliceID, "alice", alicePassword, perms.SecretRead, perms.SecretUpdate, perms.SecretDelete)
	csrf = metaCSRF(t, alice, e.server.URL)
	resp, body = doRequest(t, alice, http.MethodGet, e.server.URL+"/niwari/home/secrets", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "admin_token") || !strings.Contains(body, "管理者が代理登録") {
		t.Fatalf("owner secrets page status=%d body=%s", resp.StatusCode, body)
	}
	requireNoSecretText(t, "owner secrets page", body, adminValue, meta.ValueEnc)
	resp, body = doRequest(t, alice, http.MethodPost, e.server.URL+"/niwari/home/secrets/admin_token/disable", url.Values{"csrf": {csrf}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("owner disable admin secret status=%d body=%s", resp.StatusCode, body)
	}
	if got, _ := e.db.GetUserSecret(context.Background(), aliceID, "admin_token"); !got.Disabled {
		t.Fatal("owner could not disable admin-registered secret")
	}
	resp, _ = doRequest(t, alice, http.MethodPost, e.server.URL+"/niwari/home/secrets/admin_token/delete", url.Values{"csrf": {csrf}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("owner delete admin secret status=%d", resp.StatusCode)
	}
	if _, err := e.db.GetUserSecret(context.Background(), aliceID, "admin_token"); err == nil {
		t.Fatal("owner delete did not remove admin-registered secret")
	}
	ownerRows := auditRows(t, e, "secret_delete")
	if len(ownerRows) == 0 || ownerRows[0].UserID != aliceID || ownerRows[0].Target != aliceID || !strings.Contains(ownerRows[0].Detail, "secret=admin_token") || strings.Contains(ownerRows[0].Detail, adminValue) {
		t.Fatalf("owner delete audit = %+v", ownerRows)
	}

	// A user with user.manage but without secret.admin cannot view or
	// register the target's secrets.
	managerID, managerPassword := makeMember(t, e, "manager")
	managerRole := makeRole(t, e, "user-manager", perms.UserManage, perms.UserRead, perms.LogsView)
	setAccess(t, e, managerID, auth.RoleMember, []string{managerRole.ID}, nil)
	manager := login(t, e, "manager", managerPassword)
	csrf = metaCSRF(t, manager, e.server.URL)
	resp, body = doRequest(t, manager, http.MethodPost, e.server.URL+"/niwari/admin/users/"+aliceID+"/secrets", url.Values{
		"name": {"sneaky_token"}, "kind": {"bearer"}, "value": {"should-not-save"}, "csrf": {csrf},
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("user.manage-only secret register status=%d body=%s", resp.StatusCode, body)
	}
	if _, err := e.db.GetUserSecret(context.Background(), aliceID, "sneaky_token"); err == nil {
		t.Fatal("user.manage-only actor registered a target secret")
	}
	resp, body = doRequest(t, manager, http.MethodGet, e.server.URL+"/niwari/admin/users/"+aliceID, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("manager user detail status=%d body=%s", resp.StatusCode, body)
	}
	if strings.Contains(body, "代理登録") || strings.Contains(body, "sneaky_token") {
		t.Fatal("user.manage-only page rendered the secret administration section")
	}

	// Alice without secret.* cannot open the secrets page either.
	_, noRolePassword := makeMember(t, e, "carol")
	carol := login(t, e, "carol", noRolePassword)
	if resp, _ := doRequest(t, carol, http.MethodGet, e.server.URL+"/niwari/home/secrets", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("permissionless secrets page = %d", resp.StatusCode)
	}
}

func TestAdminEnvViewDeleteRequiresUserManageAndNoEditRoute(t *testing.T) {
	e := newTestEnv(t, htmlBackend(nil))
	aliceID, _ := makeMember(t, e, "alice")
	if err := e.db.PutUserEnvVar(context.Background(), store.UserEnvVar{UserID: aliceID, Key: "GIT_AUTHOR_NAME", Value: "Alice Example", UpdatedBy: aliceID}); err != nil {
		t.Fatal(err)
	}

	// UserManage can view and delete another user's initial environment.
	managerID, managerPassword := makeMember(t, e, "manager")
	managerRole := makeRole(t, e, "env-manager", perms.UserManage, perms.UserRead)
	setAccess(t, e, managerID, auth.RoleMember, []string{managerRole.ID}, nil)
	manager := login(t, e, "manager", managerPassword)
	csrf := metaCSRF(t, manager, e.server.URL)
	resp, body := doRequest(t, manager, http.MethodGet, e.server.URL+"/niwari/admin/users/"+aliceID, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("manager user detail status=%d body=%s", resp.StatusCode, body)
	}
	if !strings.Contains(body, "GIT_AUTHOR_NAME") || !strings.Contains(body, "Alice Example") || !strings.Contains(body, "/niwari/admin/users/"+aliceID+"/env/GIT_AUTHOR_NAME/delete") {
		t.Fatalf("manager page missing target env view/delete: %s", body)
	}
	// There is no admin edit endpoint: users edit their own variables.
	resp, body = doRequest(t, manager, http.MethodPost, e.server.URL+"/niwari/admin/users/"+aliceID+"/env", url.Values{
		"key": {"GIT_COMMITTER_NAME"}, "value": {"Should Not Save"}, "csrf": {csrf},
	})
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusSeeOther {
		t.Fatalf("admin env edit unexpectedly succeeded: status=%d body=%s", resp.StatusCode, body)
	}
	vars, err := e.db.ListUserEnvVars(context.Background(), aliceID)
	if err != nil || len(vars) != 1 || vars[0].Key != "GIT_AUTHOR_NAME" {
		t.Fatalf("env edit changed target vars: %+v, %v", vars, err)
	}

	resp, body = doRequest(t, manager, http.MethodPost, e.server.URL+"/niwari/admin/users/"+aliceID+"/env/GIT_AUTHOR_NAME/delete", url.Values{"csrf": {csrf}})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin env delete status=%d body=%s", resp.StatusCode, body)
	}
	if vars, _ := e.db.ListUserEnvVars(context.Background(), aliceID); len(vars) != 0 {
		t.Fatalf("admin delete left env vars: %+v", vars)
	}
	rows := auditRows(t, e, "user_env_delete")
	if len(rows) == 0 || rows[0].UserID != managerID || rows[0].Target != aliceID || rows[0].TargetName != "alice" || !strings.Contains(rows[0].Detail, "key=GIT_AUTHOR_NAME") || strings.Contains(rows[0].Detail, "Alice Example") {
		t.Fatalf("admin env delete audit = %+v", rows)
	}

	// A user with only user.read sees the account page without the env
	// section and cannot call the delete endpoint.
	readerID, readerPassword := makeMember(t, e, "reader")
	if err := e.db.PutUserEnvVar(context.Background(), store.UserEnvVar{UserID: aliceID, Key: "GIT_AUTHOR_EMAIL", Value: "alice@example.test", UpdatedBy: aliceID}); err != nil {
		t.Fatal(err)
	}
	readerRole := makeRole(t, e, "env-reader", perms.UserRead)
	setAccess(t, e, readerID, auth.RoleMember, []string{readerRole.ID}, nil)
	reader := login(t, e, "reader", readerPassword)
	csrf = metaCSRF(t, reader, e.server.URL)
	resp, body = doRequest(t, reader, http.MethodGet, e.server.URL+"/niwari/admin/users/"+aliceID, nil)
	if resp.StatusCode != http.StatusOK || strings.Contains(body, "alice@example.test") || strings.Contains(body, "/env/GIT_AUTHOR_EMAIL/delete") {
		t.Fatalf("user.read page exposed env section: status=%d body=%s", resp.StatusCode, body)
	}
	resp, _ = doRequest(t, reader, http.MethodPost, e.server.URL+"/niwari/admin/users/"+aliceID+"/env/GIT_AUTHOR_EMAIL/delete", url.Values{"csrf": {csrf}})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("user.read env delete status=%d", resp.StatusCode)
	}
	if vars, _ := e.db.ListUserEnvVars(context.Background(), aliceID); len(vars) != 1 {
		t.Fatalf("denied env delete changed vars: %+v", vars)
	}
}

func TestSecretApprovalDecisionThroughWebUI(t *testing.T) {
	const secretValue = "approval-secret-value"
	var (
		mu         sync.Mutex
		upstreamN  int
		authHeader string
	)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		upstreamN++
		authHeader = r.Header.Get("Authorization")
		mu.Unlock()
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	t.Cleanup(upstream.Close)
	upstreamHost := upstream.Listener.Addr().String()

	e := newTestEnv(t, htmlBackend(nil))
	aliceID, alicePassword := makeMember(t, e, "alice")
	alice := secretRole(t, e, aliceID, "alice", alicePassword, perms.SecretRead, perms.SecretUpdate)

	cfg, err := secretproxy.ParseConfig([]byte(fmt.Sprintf(`
approval_timeout = "5s"
approval_window = "1m"
[[secrets]]
name = "api_token"
[[routes]]
name = "example-api"
secret = "api_token"
host = %q
paths = ["/v1/*"]
methods = ["GET"]
approval = "once"
`, upstreamHost)))
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := secretproxy.NewService(cfg, secretproxy.Options{
		StateDir: t.TempDir(), ListenAddr: "127.0.0.1:0", AdvertiseHost: "127.0.0.1",
	}, e.db, e.cipher, nil)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(upstream.Certificate())
	proxy.SetUpstreamRootCAs(roots)
	if err := proxy.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = proxy.Close(ctx)
	})
	e.gateway.SetSecretProxy(proxy)

	enc, err := e.cipher.Encrypt(secretValue)
	if err != nil {
		t.Fatal(err)
	}
	secID, _ := ids.New("sec")
	if _, err := e.db.PutUserSecret(context.Background(), store.UserSecret{
		ID: secID, UserID: aliceID, Name: "api_token", Kind: secretproxy.DefaultSecretKind,
		ValueEnc: enc, RegisteredBy: aliceID,
	}); err != nil {
		t.Fatal(err)
	}

	proxyURL, err := url.Parse(proxy.ClientURL(aliceID))
	if err != nil {
		t.Fatal(err)
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(proxy.CAPEM()) {
		t.Fatal("failed to load proxy CA")
	}
	proxyClient := &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(proxyURL),
			ForceAttemptHTTP2: false,
			TLSClientConfig:   &tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS12},
		},
	}
	target := "https://" + upstreamHost + "/v1/approval"
	type result struct {
		status int
		body   string
		err    error
	}
	startRequest := func() <-chan result {
		ch := make(chan result, 1)
		go func() {
			resp, err := proxyClient.Get(target)
			if err != nil {
				ch <- result{err: err}
				return
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			ch <- result{status: resp.StatusCode, body: string(body)}
		}()
		return ch
	}
	waitPending := func() secretproxy.PendingApproval {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if pending := proxy.ListPendingApprovals(aliceID); len(pending) > 0 {
				return pending[0]
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatal("timed out waiting for pending approval")
		return secretproxy.PendingApproval{}
	}

	// Approve through the UI; the waiting request then reaches upstream with
	// the injected header.
	first := startRequest()
	pending := waitPending()
	resp, body := doRequest(t, alice, http.MethodGet, e.server.URL+"/niwari/home/secrets", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, upstreamHost) || !strings.Contains(body, "/v1/approval") || !strings.Contains(body, "api_token") {
		t.Fatalf("pending approval not rendered: status=%d body=%s", resp.StatusCode, body)
	}
	requireNoSecretText(t, "pending approval page", body, secretValue)
	if !strings.Contains(body, "/niwari/home/secrets/approvals/"+pending.ID+"/approve") || !strings.Contains(body, "/niwari/home/secrets/approvals/"+pending.ID+"/reject") {
		t.Fatalf("approval controls missing for %s: %s", pending.ID, body)
	}
	csrf := csrfFrom(t, body)
	resp, body = doRequest(t, alice, http.MethodPost, e.server.URL+"/niwari/home/secrets/approvals/"+pending.ID+"/approve", url.Values{"csrf": {csrf}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("approve status=%d body=%s", resp.StatusCode, body)
	}
	got := <-first
	if got.err != nil || got.status != http.StatusOK || got.body != "upstream-ok" {
		t.Fatalf("approved request = %+v", got)
	}
	mu.Lock()
	if upstreamN != 1 || authHeader != "Bearer "+secretValue {
		t.Fatalf("upstream calls=%d header=%q", upstreamN, authHeader)
	}
	mu.Unlock()
	approveRows := auditRows(t, e, "secret_approval_approve")
	if len(approveRows) == 0 || approveRows[0].UserID != aliceID || approveRows[0].Target != aliceID || !strings.Contains(approveRows[0].Detail, "secret=api_token") || strings.Contains(approveRows[0].Detail, secretValue) {
		t.Fatalf("approval audit = %+v", approveRows)
	}

	// A second request inside the grant window is approved silently.
	request := startRequest()
	select {
	case got = <-request:
		if got.err != nil || got.status != http.StatusOK {
			t.Fatalf("window request = %+v", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("request inside approval window waited instead of using the grant")
	}
	mu.Lock()
	if upstreamN != 2 {
		t.Fatalf("window request upstream calls=%d", upstreamN)
	}
	mu.Unlock()

	// Dropping the grant forces a new pending request that the owner rejects
	// through the UI; it must not reach upstream.
	proxy.Invalidate(aliceID, "api_token")
	second := startRequest()
	pending = waitPending()
	resp, body = doRequest(t, alice, http.MethodGet, e.server.URL+"/niwari/home/secrets", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, pending.ID) {
		t.Fatalf("pending list missing request: status=%d body=%s", resp.StatusCode, body)
	}
	csrf = csrfFrom(t, body)
	resp, body = doRequest(t, alice, http.MethodPost, e.server.URL+"/niwari/home/secrets/approvals/"+pending.ID+"/reject", url.Values{"csrf": {csrf}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("reject status=%d body=%s", resp.StatusCode, body)
	}
	got = <-second
	if got.err != nil || got.status != http.StatusForbidden {
		t.Fatalf("rejected request = %+v", got)
	}
	mu.Lock()
	if upstreamN != 2 {
		t.Fatalf("rejected request reached upstream: calls=%d", upstreamN)
	}
	mu.Unlock()
	rejectRows := auditRows(t, e, "secret_approval_reject")
	if len(rejectRows) == 0 || rejectRows[0].UserID != aliceID || strings.Contains(rejectRows[0].Detail, secretValue) {
		t.Fatalf("reject audit = %+v", rejectRows)
	}

	// A default member cannot decide another user's pending request or open
	// the global admin approvals screen.
	_, bobPassword := makeMember(t, e, "bob")
	bob := login(t, e, "bob", bobPassword)
	bobCSRF := metaCSRF(t, bob, e.server.URL)
	third := startRequest()
	pending = waitPending()
	resp, _ = doRequest(t, bob, http.MethodPost, e.server.URL+"/niwari/home/secrets/approvals/"+pending.ID+"/approve", url.Values{"csrf": {bobCSRF}})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unprivileged approval status=%d", resp.StatusCode)
	}
	if resp, _ := doRequest(t, bob, http.MethodGet, e.server.URL+"/niwari/admin/approvals", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unprivileged admin approvals status=%d", resp.StatusCode)
	}
	resp, _ = doRequest(t, bob, http.MethodPost, e.server.URL+"/niwari/admin/approvals/"+pending.ID+"/approve", url.Values{"csrf": {bobCSRF}})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unprivileged admin approval status=%d", resp.StatusCode)
	}
	if got := proxy.ListPendingApprovals(aliceID); len(got) != 1 {
		t.Fatalf("unprivileged actor changed pending approvals: %+v", got)
	}

	// secret.admin sees all pending approvals on /niwari/admin/approvals and
	// can decide them there. The home screen stays owner-scoped: it does not
	// list Alice's secret/pending request and its approval handler denies even
	// an administrator deciding another user's request.
	admin := login(t, e, "admin", e.password)
	resp, adminHome := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/home/secrets", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin home secrets status=%d body=%s", resp.StatusCode, adminHome)
	}
	if strings.Contains(adminHome, pending.ID) || strings.Contains(adminHome, upstreamHost) || strings.Contains(adminHome, "api_token") {
		t.Fatalf("admin home secrets leaked Alice's data: %s", adminHome)
	}
	adminCSRF := csrfFrom(t, adminHome)
	resp, _ = doRequest(t, admin, http.MethodPost, e.server.URL+"/niwari/home/secrets/approvals/"+pending.ID+"/approve", url.Values{"csrf": {adminCSRF}})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("admin home approval of another user status=%d", resp.StatusCode)
	}
	if got := proxy.ListPendingApprovals(aliceID); len(got) != 1 {
		t.Fatalf("admin home approval changed pending approvals: %+v", got)
	}
	resp, adminApprovals := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/admin/approvals", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(adminApprovals, pending.ID) || !strings.Contains(adminApprovals, upstreamHost) {
		t.Fatalf("admin approvals status=%d body=%s", resp.StatusCode, adminApprovals)
	}
	requireNoSecretText(t, "admin approvals page", adminApprovals, secretValue)
	if strings.Contains(adminApprovals, "/niwari/home/secrets/approvals/") {
		t.Fatalf("admin approvals page rendered home actions: %s", adminApprovals)
	}
	resp, _ = doRequest(t, admin, http.MethodPost, e.server.URL+"/niwari/admin/approvals/"+pending.ID+"/approve", url.Values{"csrf": {adminCSRF}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/niwari/admin/approvals?flash=secrets.flash.approved" {
		t.Fatalf("admin approval status=%d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if got = <-third; got.err != nil || got.status != http.StatusOK || got.body != "upstream-ok" {
		t.Fatalf("admin-approved request = %+v", got)
	}
	mu.Lock()
	if upstreamN != 3 || authHeader != "Bearer "+secretValue {
		t.Fatalf("admin-approved upstream calls=%d header=%q", upstreamN, authHeader)
	}
	mu.Unlock()
	adminRows := auditRows(t, e, "secret_approval_approve")
	foundAdmin := false
	for _, row := range adminRows {
		if row.UserID == e.admin && row.Target == aliceID && strings.Contains(row.Detail, "secret=api_token") {
			foundAdmin = true
		}
		if strings.Contains(row.Detail, secretValue) {
			t.Fatalf("admin approval audit leaked value: %+v", row)
		}
	}
	if !foundAdmin {
		t.Fatalf("admin approval audit missing: %+v", adminRows)
	}
}
