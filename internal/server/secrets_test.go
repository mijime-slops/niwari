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
	stored := registerSelfSecret(t, e, client, aliceID, firstValue)
	assertSecretsPageMetadata(t, e, client, firstValue, stored.ValueEnc)
	encrypted := overwriteSelfSecret(t, e, client, aliceID, stored.ValueEnc, secondValue)
	assertSelfSecretToggleAndDelete(t, e, client, aliceID)
	assertSecretMutationAudits(t, e, aliceID, firstValue, secondValue, stored.ValueEnc, encrypted.ValueEnc)
	assertNoAuditEntryLeaks(t, e, firstValue, secondValue, stored.ValueEnc, encrypted.ValueEnc)
	assertAdminDetailHidesSelfSecrets(t, e, aliceID, firstValue, secondValue, stored.ValueEnc, encrypted.ValueEnc)
}

func registerSelfSecret(t *testing.T, e *testEnv, client *http.Client, aliceID, value string) store.UserSecret {
	t.Helper()
	csrf := metaCSRF(t, client, e.server.URL)
	resp, body := doRequest(t, client, http.MethodPost, e.server.URL+"/niwari/home/secrets", url.Values{
		"name": {"api_token"}, "kind": {"bearer"}, "value": {value}, "csrf": {csrf},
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
	if stored.ValueEnc == "" || stored.ValueEnc == value || strings.Contains(stored.ValueEnc, value) {
		t.Fatalf("value was not stored as ciphertext: %q", stored.ValueEnc)
	}
	plain, err := e.cipher.Decrypt(stored.ValueEnc)
	if err != nil || plain != value {
		t.Fatalf("decrypt = %q, %v", plain, err)
	}
	return stored
}

func assertSecretsPageMetadata(t *testing.T, e *testEnv, client *http.Client, firstValue, storedEnc string) {
	t.Helper()
	resp, body := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/home/secrets", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "api_token") {
		t.Fatalf("secrets page status=%d body=%s", resp.StatusCode, body)
	}
	requireNoSecretText(t, "secrets page", body, firstValue, storedEnc)
	if !strings.Contains(body, "本人が登録") {
		t.Fatal("owner-registered secret is missing its provenance badge")
	}
}

func overwriteSelfSecret(t *testing.T, e *testEnv, client *http.Client, aliceID, storedEnc, value string) store.UserSecret {
	t.Helper()
	// Registering the same name again overwrites the ciphertext and clears
	// any disabled state without ever revealing the previous value.
	csrf := metaCSRF(t, client, e.server.URL)
	resp, body := doRequest(t, client, http.MethodPost, e.server.URL+"/niwari/home/secrets", url.Values{
		"name": {"api_token"}, "kind": {"bearer"}, "value": {value}, "csrf": {csrf},
	})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("overwrite status=%d body=%s", resp.StatusCode, body)
	}
	encrypted, err := e.db.GetUserSecretValue(context.Background(), aliceID, "api_token")
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := e.cipher.Decrypt(encrypted.ValueEnc); err != nil || plain != value {
		t.Fatalf("overwritten decrypt = %q, %v", plain, err)
	}
	if encrypted.ValueEnc == storedEnc || strings.Contains(encrypted.ValueEnc, value) {
		t.Fatal("overwrite did not replace the encrypted value")
	}
	return encrypted
}

func assertSelfSecretToggleAndDelete(t *testing.T, e *testEnv, client *http.Client, aliceID string) {
	t.Helper()
	// Disable, enable and delete are owner operations on the stored metadata.
	for _, step := range []struct {
		path     string
		disabled bool
	}{
		{"/niwari/home/secrets/api_token/disable", true},
		{"/niwari/home/secrets/api_token/enable", false},
	} {
		csrf := metaCSRF(t, client, e.server.URL)
		resp, body := doRequest(t, client, http.MethodPost, e.server.URL+step.path, url.Values{"csrf": {csrf}})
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

	csrf := metaCSRF(t, client, e.server.URL)
	resp, body := doRequest(t, client, http.MethodPost, e.server.URL+"/niwari/home/secrets/api_token/delete", url.Values{"csrf": {csrf}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("delete status=%d body=%s", resp.StatusCode, body)
	}
	if _, err := e.db.GetUserSecret(context.Background(), aliceID, "api_token"); err == nil {
		t.Fatal("secret still exists after delete")
	}
}

func assertSecretMutationAudits(t *testing.T, e *testEnv, aliceID string, forbidden ...string) {
	t.Helper()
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
		for _, text := range forbidden {
			if strings.Contains(entry.Detail, text) {
				t.Fatalf("audit %s leaked a value: %q", action, entry.Detail)
			}
		}
	}
}

func assertNoAuditEntryLeaks(t *testing.T, e *testEnv, forbidden ...string) {
	t.Helper()
	all, err := e.db.ListAudit(context.Background(), 500)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range all {
		for _, text := range forbidden {
			if strings.Contains(entry.Detail, text) {
				t.Fatalf("audit row leaked a value: %+v", entry)
			}
		}
	}
}

func assertAdminDetailHidesSelfSecrets(t *testing.T, e *testEnv, aliceID string, forbidden ...string) {
	t.Helper()
	// The admin detail page also renders metadata and audit only.
	admin := login(t, e, "admin", e.password)
	resp, body := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/admin/users/"+aliceID, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin detail status=%d body=%s", resp.StatusCode, body)
	}
	requireNoSecretText(t, "admin detail page", body, forbidden...)
}

func TestDefaultMemberNeedsExplicitSecretPermissionButCanEditOwnEnv(t *testing.T) {
	e := newTestEnv(t, htmlBackend(nil))
	aliceID, password := makeMember(t, e, "alice")
	client := login(t, e, "alice", password)
	assertDefaultMemberSecretsForbidden(t, e, client, aliceID)
	assertDefaultMemberEnvSelfService(t, e, client, aliceID)
}

func assertDefaultMemberSecretsForbidden(t *testing.T, e *testEnv, client *http.Client, aliceID string) {
	t.Helper()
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
}

func assertDefaultMemberEnvSelfService(t *testing.T, e *testEnv, client *http.Client, aliceID string) {
	t.Helper()
	// Initial environment variables are self-service for every authenticated
	// user.
	resp, body := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/home/env", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("env page = %d body=%s", resp.StatusCode, body)
	}
	if strings.Contains(body, "次回起動") {
		t.Fatal("env page still renders the removed restart note")
	}
	csrf := metaCSRF(t, client, e.server.URL)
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
	assertUserEnvUpdateAudit(t, e, aliceID)
}

func assertUserEnvUpdateAudit(t *testing.T, e *testEnv, aliceID string) {
	t.Helper()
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

	assertInvalidInitialEnvRejected(t, e, client, aliceID, csrf)
	assertInitialEnvOverwrite(t, e, client, aliceID, csrf)
	assertInitialEnvDelete(t, e, client, aliceID, csrf)
}

func assertInvalidInitialEnvRejected(t *testing.T, e *testEnv, client *http.Client, aliceID, csrf string) {
	t.Helper()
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
}

func assertInitialEnvOverwrite(t *testing.T, e *testEnv, client *http.Client, aliceID, csrf string) {
	t.Helper()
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
}

func assertInitialEnvDelete(t *testing.T, e *testEnv, client *http.Client, aliceID, csrf string) {
	t.Helper()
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
	requireEnvDeleteAudit(t, e, "env delete audit", aliceID, aliceID, "", "GIT_AUTHOR_NAME", "updated value")
}

func requireEnvDeleteAudit(t *testing.T, e *testEnv, label, userID, targetID, targetName, key, forbidden string) {
	t.Helper()
	rows := auditRows(t, e, "user_env_delete")
	if len(rows) == 0 || rows[0].UserID != userID || rows[0].Target != targetID ||
		(targetName != "" && rows[0].TargetName != targetName) ||
		!strings.Contains(rows[0].Detail, "key="+key) ||
		(forbidden != "" && strings.Contains(rows[0].Detail, forbidden)) {
		t.Fatalf("%s = %+v", label, rows)
	}
}

func TestAdminSecretRegistrationRequiresSecretAdminAndShowsProvenance(t *testing.T) {
	e := newTestEnv(t, htmlBackend(nil))
	aliceID, alicePassword := makeMember(t, e, "alice")
	const adminValue = "admin-registered-secret-value"

	// The administrator registers a secret for Alice through the account
	// detail page. The value is never returned, not even in the response.
	admin := login(t, e, "admin", e.password)
	meta := registerAdminSecret(t, e, admin, aliceID, adminValue)
	assertAdminSecretRegisterAudit(t, e, aliceID, adminValue)
	assertOwnerManagesAdminSecret(t, e, aliceID, alicePassword, adminValue, meta.ValueEnc)
	assertOwnerSecretDeleteAudit(t, e, aliceID, adminValue)
	assertManagerCannotAccessSecrets(t, e, aliceID)
	assertPermissionlessSecretsForbidden(t, e)
}

func registerAdminSecret(t *testing.T, e *testEnv, admin *http.Client, aliceID, adminValue string) store.UserSecret {
	t.Helper()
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
	return meta
}

func assertAdminSecretRegisterAudit(t *testing.T, e *testEnv, aliceID, adminValue string) {
	t.Helper()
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
}

func assertOwnerManagesAdminSecret(t *testing.T, e *testEnv, aliceID, alicePassword, adminValue, enc string) {
	t.Helper()
	// The target user sees the provenance badge, can disable and delete the
	// admin-registered secret, and still never sees its value.
	alice := secretRole(t, e, aliceID, "alice", alicePassword, perms.SecretRead, perms.SecretUpdate, perms.SecretDelete)
	csrf := metaCSRF(t, alice, e.server.URL)
	resp, body := doRequest(t, alice, http.MethodGet, e.server.URL+"/niwari/home/secrets", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "admin_token") || !strings.Contains(body, "管理者が代理登録") {
		t.Fatalf("owner secrets page status=%d body=%s", resp.StatusCode, body)
	}
	requireNoSecretText(t, "owner secrets page", body, adminValue, enc)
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
}

func assertOwnerSecretDeleteAudit(t *testing.T, e *testEnv, aliceID, adminValue string) {
	t.Helper()
	ownerRows := auditRows(t, e, "secret_delete")
	if len(ownerRows) == 0 || ownerRows[0].UserID != aliceID || ownerRows[0].Target != aliceID || !strings.Contains(ownerRows[0].Detail, "secret=admin_token") || strings.Contains(ownerRows[0].Detail, adminValue) {
		t.Fatalf("owner delete audit = %+v", ownerRows)
	}
}

func assertManagerCannotAccessSecrets(t *testing.T, e *testEnv, aliceID string) {
	t.Helper()
	// A user with user.manage but without secret.admin cannot view or
	// register the target's secrets.
	managerID, managerPassword := makeMember(t, e, "manager")
	managerRole := makeRole(t, e, "user-manager", perms.UserManage, perms.UserRead, perms.LogsView)
	setAccess(t, e, managerID, auth.RoleMember, []string{managerRole.ID}, nil)
	manager := login(t, e, "manager", managerPassword)
	csrf := metaCSRF(t, manager, e.server.URL)
	resp, body := doRequest(t, manager, http.MethodPost, e.server.URL+"/niwari/admin/users/"+aliceID+"/secrets", url.Values{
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
}

func assertPermissionlessSecretsForbidden(t *testing.T, e *testEnv) {
	t.Helper()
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

	assertManagerViewsAndDeletesUserEnv(t, e, aliceID)
	assertReaderCannotSeeOrDeleteUserEnv(t, e, aliceID)
}

func assertManagerViewsAndDeletesUserEnv(t *testing.T, e *testEnv, aliceID string) {
	t.Helper()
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
	requireEnvDeleteAudit(t, e, "admin env delete audit", managerID, aliceID, "alice", "GIT_AUTHOR_NAME", "Alice Example")
}

func assertReaderCannotSeeOrDeleteUserEnv(t *testing.T, e *testEnv, aliceID string) {
	t.Helper()
	// A user with only user.read sees the account page without the env
	// section and cannot call the delete endpoint.
	readerID, readerPassword := makeMember(t, e, "reader")
	if err := e.db.PutUserEnvVar(context.Background(), store.UserEnvVar{UserID: aliceID, Key: "GIT_AUTHOR_EMAIL", Value: "alice@example.test", UpdatedBy: aliceID}); err != nil {
		t.Fatal(err)
	}
	readerRole := makeRole(t, e, "env-reader", perms.UserRead)
	setAccess(t, e, readerID, auth.RoleMember, []string{readerRole.ID}, nil)
	reader := login(t, e, "reader", readerPassword)
	csrf := metaCSRF(t, reader, e.server.URL)
	resp, body := doRequest(t, reader, http.MethodGet, e.server.URL+"/niwari/admin/users/"+aliceID, nil)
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
	h := newSecretApprovalHarness(t, secretValue)

	approveFirstPendingSecretRequest(h, secretValue)
	assertWindowRequestAutoApproved(h)
	rejectSecondPendingSecretRequest(h, secretValue)
	bob, bobCSRF := newSecretApprovalMemberClient(h)
	third := h.startRequest()
	pending := h.waitPending()
	assertDefaultMemberCannotDecideApprovals(h, bob, bobCSRF, pending.ID)
	admin, adminCSRF := assertAdminHomeApprovalsOwnerScoped(h, pending.ID)
	assertAdminApprovesOnAdminScreen(h, admin, adminCSRF, pending.ID, third, secretValue)
	assertAdminApprovalAudit(t, h.env, h.aliceID, secretValue)
}

type secretApprovalHarness struct {
	t             *testing.T
	env           *testEnv
	proxy         *secretproxy.Service
	upstreamHost  string
	aliceID       string
	alicePassword string
	alice         *http.Client
	proxyClient   *http.Client
	target        string
	mu            sync.Mutex
	upstreamN     int
	authHeader    string
}

type secretApprovalResult struct {
	status int
	body   string
	err    error
}

func newSecretApprovalHarness(t *testing.T, secretValue string) *secretApprovalHarness {
	t.Helper()
	h := &secretApprovalHarness{t: t}
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		h.upstreamN++
		h.authHeader = r.Header.Get("Authorization")
		h.mu.Unlock()
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	t.Cleanup(upstream.Close)
	h.upstreamHost = upstream.Listener.Addr().String()

	e := newTestEnv(t, htmlBackend(nil))
	h.env = e
	aliceID, alicePassword := makeMember(t, e, "alice")
	h.aliceID = aliceID
	h.alicePassword = alicePassword
	h.alice = secretRole(t, e, aliceID, "alice", alicePassword, perms.SecretRead, perms.SecretUpdate)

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
`, h.upstreamHost)))
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := secretproxy.NewService(cfg, secretproxy.Options{
		StateDir: t.TempDir(), ListenAddr: "127.0.0.1:0", AdvertiseHost: "127.0.0.1",
	}, e.db, e.cipher, nil)
	if err != nil {
		t.Fatal(err)
	}
	h.proxy = proxy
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
	h.proxyClient = &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(proxyURL),
			ForceAttemptHTTP2: false,
			TLSClientConfig:   &tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS12},
		},
	}
	h.target = "https://" + h.upstreamHost + "/v1/approval"
	return h
}

func (h *secretApprovalHarness) startRequest() <-chan secretApprovalResult {
	ch := make(chan secretApprovalResult, 1)
	go func() {
		resp, err := h.proxyClient.Get(h.target)
		if err != nil {
			ch <- secretApprovalResult{err: err}
			return
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		ch <- secretApprovalResult{status: resp.StatusCode, body: string(body)}
	}()
	return ch
}

func (h *secretApprovalHarness) waitPending() secretproxy.PendingApproval {
	h.t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if pending := h.proxy.ListPendingApprovals(h.aliceID); len(pending) > 0 {
			return pending[0]
		}
		time.Sleep(5 * time.Millisecond)
	}
	h.t.Fatal("timed out waiting for pending approval")
	return secretproxy.PendingApproval{}
}

func (h *secretApprovalHarness) upstreamSnapshot() (int, string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.upstreamN, h.authHeader
}

func approveFirstPendingSecretRequest(h *secretApprovalHarness, secretValue string) {
	t := h.t
	// Approve through the UI; the waiting request then reaches upstream with
	// the injected header.
	first := h.startRequest()
	pending := h.waitPending()
	resp, body := doRequest(t, h.alice, http.MethodGet, h.env.server.URL+"/niwari/home/secrets", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, h.upstreamHost) || !strings.Contains(body, "/v1/approval") || !strings.Contains(body, "api_token") {
		t.Fatalf("pending approval not rendered: status=%d body=%s", resp.StatusCode, body)
	}
	requireNoSecretText(t, "pending approval page", body, secretValue)
	if !strings.Contains(body, "/niwari/home/secrets/approvals/"+pending.ID+"/approve") || !strings.Contains(body, "/niwari/home/secrets/approvals/"+pending.ID+"/reject") {
		t.Fatalf("approval controls missing for %s: %s", pending.ID, body)
	}
	csrf := csrfFrom(t, body)
	resp, body = doRequest(t, h.alice, http.MethodPost, h.env.server.URL+"/niwari/home/secrets/approvals/"+pending.ID+"/approve", url.Values{"csrf": {csrf}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("approve status=%d body=%s", resp.StatusCode, body)
	}
	got := <-first
	if got.err != nil || got.status != http.StatusOK || got.body != "upstream-ok" {
		t.Fatalf("approved request = %+v", got)
	}
	count, header := h.upstreamSnapshot()
	if count != 1 || header != "Bearer "+secretValue {
		t.Fatalf("upstream calls=%d header=%q", count, header)
	}
	assertApprovalAudit(t, h.env, h.aliceID, secretValue)
}

func assertApprovalAudit(t *testing.T, e *testEnv, aliceID, secretValue string) {
	t.Helper()
	approveRows := auditRows(t, e, "secret_approval_approve")
	if len(approveRows) == 0 || approveRows[0].UserID != aliceID || approveRows[0].Target != aliceID || !strings.Contains(approveRows[0].Detail, "secret=api_token") || strings.Contains(approveRows[0].Detail, secretValue) {
		t.Fatalf("approval audit = %+v", approveRows)
	}
}

func assertWindowRequestAutoApproved(h *secretApprovalHarness) {
	t := h.t
	// A second request inside the grant window is approved silently.
	request := h.startRequest()
	select {
	case got := <-request:
		if got.err != nil || got.status != http.StatusOK {
			t.Fatalf("window request = %+v", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("request inside approval window waited instead of using the grant")
	}
	if count, _ := h.upstreamSnapshot(); count != 2 {
		t.Fatalf("window request upstream calls=%d", count)
	}
}

func rejectSecondPendingSecretRequest(h *secretApprovalHarness, secretValue string) {
	t := h.t
	// Dropping the grant forces a new pending request that the owner rejects
	// through the UI; it must not reach upstream.
	h.proxy.Invalidate(h.aliceID, "api_token")
	second := h.startRequest()
	pending := h.waitPending()
	resp, body := doRequest(t, h.alice, http.MethodGet, h.env.server.URL+"/niwari/home/secrets", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, pending.ID) {
		t.Fatalf("pending list missing request: status=%d body=%s", resp.StatusCode, body)
	}
	csrf := csrfFrom(t, body)
	resp, body = doRequest(t, h.alice, http.MethodPost, h.env.server.URL+"/niwari/home/secrets/approvals/"+pending.ID+"/reject", url.Values{"csrf": {csrf}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("reject status=%d body=%s", resp.StatusCode, body)
	}
	got := <-second
	if got.err != nil || got.status != http.StatusForbidden {
		t.Fatalf("rejected request = %+v", got)
	}
	if count, _ := h.upstreamSnapshot(); count != 2 {
		t.Fatalf("rejected request reached upstream: calls=%d", count)
	}
	rejectRows := auditRows(t, h.env, "secret_approval_reject")
	if len(rejectRows) == 0 || rejectRows[0].UserID != h.aliceID || strings.Contains(rejectRows[0].Detail, secretValue) {
		t.Fatalf("reject audit = %+v", rejectRows)
	}
}

func newSecretApprovalMemberClient(h *secretApprovalHarness) (*http.Client, string) {
	t := h.t
	_, bobPassword := makeMember(t, h.env, "bob")
	bob := login(t, h.env, "bob", bobPassword)
	return bob, metaCSRF(t, bob, h.env.server.URL)
}

func assertDefaultMemberCannotDecideApprovals(h *secretApprovalHarness, bob *http.Client, bobCSRF, pendingID string) {
	t := h.t
	// A default member cannot decide another user's pending request or open
	// the global admin approvals screen.
	resp, _ := doRequest(t, bob, http.MethodPost, h.env.server.URL+"/niwari/home/secrets/approvals/"+pendingID+"/approve", url.Values{"csrf": {bobCSRF}})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unprivileged approval status=%d", resp.StatusCode)
	}
	if resp, _ := doRequest(t, bob, http.MethodGet, h.env.server.URL+"/niwari/admin/approvals", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unprivileged admin approvals status=%d", resp.StatusCode)
	}
	resp, _ = doRequest(t, bob, http.MethodPost, h.env.server.URL+"/niwari/admin/approvals/"+pendingID+"/approve", url.Values{"csrf": {bobCSRF}})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unprivileged admin approval status=%d", resp.StatusCode)
	}
	if got := h.proxy.ListPendingApprovals(h.aliceID); len(got) != 1 {
		t.Fatalf("unprivileged actor changed pending approvals: %+v", got)
	}
}

func assertAdminHomeApprovalsOwnerScoped(h *secretApprovalHarness, pendingID string) (*http.Client, string) {
	t := h.t
	// secret.admin sees all pending approvals on /niwari/admin/approvals and
	// can decide them there. The home screen stays owner-scoped: it does not
	// list Alice's secret/pending request and its approval handler denies even
	// an administrator deciding another user's request.
	admin := login(t, h.env, "admin", h.env.password)
	resp, adminHome := doRequest(t, admin, http.MethodGet, h.env.server.URL+"/niwari/home/secrets", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin home secrets status=%d body=%s", resp.StatusCode, adminHome)
	}
	if strings.Contains(adminHome, pendingID) || strings.Contains(adminHome, h.upstreamHost) || strings.Contains(adminHome, "api_token") {
		t.Fatalf("admin home secrets leaked Alice's data: %s", adminHome)
	}
	adminCSRF := csrfFrom(t, adminHome)
	resp, _ = doRequest(t, admin, http.MethodPost, h.env.server.URL+"/niwari/home/secrets/approvals/"+pendingID+"/approve", url.Values{"csrf": {adminCSRF}})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("admin home approval of another user status=%d", resp.StatusCode)
	}
	if got := h.proxy.ListPendingApprovals(h.aliceID); len(got) != 1 {
		t.Fatalf("admin home approval changed pending approvals: %+v", got)
	}
	return admin, adminCSRF
}

func assertAdminApprovesOnAdminScreen(h *secretApprovalHarness, admin *http.Client, adminCSRF, pendingID string, third <-chan secretApprovalResult, secretValue string) {
	t := h.t
	resp, adminApprovals := doRequest(t, admin, http.MethodGet, h.env.server.URL+"/niwari/admin/approvals", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(adminApprovals, pendingID) || !strings.Contains(adminApprovals, h.upstreamHost) {
		t.Fatalf("admin approvals status=%d body=%s", resp.StatusCode, adminApprovals)
	}
	requireNoSecretText(t, "admin approvals page", adminApprovals, secretValue)
	if strings.Contains(adminApprovals, "/niwari/home/secrets/approvals/") {
		t.Fatalf("admin approvals page rendered home actions: %s", adminApprovals)
	}
	resp, _ = doRequest(t, admin, http.MethodPost, h.env.server.URL+"/niwari/admin/approvals/"+pendingID+"/approve", url.Values{"csrf": {adminCSRF}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/niwari/admin/approvals?flash=secrets.flash.approved" {
		t.Fatalf("admin approval status=%d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
	got := <-third
	if got.err != nil || got.status != http.StatusOK || got.body != "upstream-ok" {
		t.Fatalf("admin-approved request = %+v", got)
	}
	count, header := h.upstreamSnapshot()
	if count != 3 || header != "Bearer "+secretValue {
		t.Fatalf("admin-approved upstream calls=%d header=%q", count, header)
	}
}

func assertAdminApprovalAudit(t *testing.T, e *testEnv, aliceID, secretValue string) {
	t.Helper()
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
