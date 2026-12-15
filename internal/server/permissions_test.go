package server

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/ids"
	"github.com/mijime-slops/niwari/internal/perms"
	"github.com/mijime-slops/niwari/internal/store"
)

// makeMember creates an active member and returns its ID and password.
func makeMember(t *testing.T, e *testEnv, username string) (string, string) {
	t.Helper()
	password := username + " password 123"
	hash, _ := auth.HashPassword(password)
	id, _ := ids.New("usr")
	if _, err := e.db.CreateUser(context.Background(), store.User{ID: id, Username: username, PasswordHash: hash, Role: auth.RoleMember, Status: auth.StatusActive}); err != nil {
		t.Fatal(err)
	}
	return id, password
}

func makeAdmin(t *testing.T, e *testEnv, username string) (string, string) {
	t.Helper()
	password := username + " password 123"
	hash, _ := auth.HashPassword(password)
	id, _ := ids.New("usr")
	if _, err := e.db.CreateUser(context.Background(), store.User{ID: id, Username: username, PasswordHash: hash, Role: auth.RoleAdmin, Status: auth.StatusActive}); err != nil {
		t.Fatal(err)
	}
	return id, password
}

func makeRole(t *testing.T, e *testEnv, name string, permissions ...string) store.Role {
	t.Helper()
	id, _ := ids.New("rol")
	role, err := e.db.CreateRole(context.Background(), store.Role{ID: id, Name: name, Permissions: permissions})
	if err != nil {
		t.Fatal(err)
	}
	return role
}

func setAccess(t *testing.T, e *testEnv, userID, defaultRole string, roleIDs []string, overrides map[string]string) {
	t.Helper()
	if err := e.db.SaveUserAccess(context.Background(), userID, defaultRole, roleIDs, overrides); err != nil {
		t.Fatal(err)
	}
}

func metaCSRF(t *testing.T, client *http.Client, baseURL string) string {
	t.Helper()
	resp, body := doRequest(t, client, http.MethodGet, baseURL+"/niwari/home", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("home status = %d", resp.StatusCode)
	}
	match := metaCSRFPattern.FindStringSubmatch(body)
	if len(match) != 2 {
		t.Fatalf("CSRF meta tag missing: %s", body)
	}
	return match[1]
}

func TestDefaultRolesPreserveAdminAndMemberBoundaries(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	roles, err := e.db.ListRoles(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var sawAdmin, sawMember bool
	for _, role := range roles {
		switch role.Name {
		case "admin":
			sawAdmin = role.Builtin && len(role.Permissions) == 1 && role.Permissions[0] == perms.All
		case "member":
			sawMember = role.Builtin
		}
	}
	if !sawAdmin || !sawMember {
		t.Fatalf("built-in roles missing: %+v", roles)
	}

	memberID, password := makeMember(t, e, "alice")
	member := login(t, e, "alice", password)
	resp, body := doRequest(t, member, http.MethodGet, e.server.URL+"/niwari/home", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("member home = %d", resp.StatusCode)
	}
	if !strings.Contains(body, "/niwari/files") {
		t.Fatalf("member home lost the transfer card: %s", body)
	}
	if strings.Contains(body, `href="/niwari/admin"`) {
		t.Fatal("member home advertises the admin console")
	}
	if resp, _ := doRequest(t, member, http.MethodGet, e.server.URL+"/niwari/admin", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("member admin = %d", resp.StatusCode)
	}
	if resp, _ := doRequest(t, member, http.MethodGet, e.server.URL+"/niwari/admin/roles", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("member roles = %d", resp.StatusCode)
	}
	if resp, _ := doRequest(t, member, http.MethodGet, e.server.URL+"/niwari/files", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("member transfers = %d", resp.StatusCode)
	}

	admin := login(t, e, "admin", e.password)
	if resp, _ := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/admin", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("admin console = %d", resp.StatusCode)
	}
	// The old membership row is untouched; no write-time backfill happened.
	user, _ := e.db.GetUser(context.Background(), memberID)
	if user.Role != auth.RoleMember {
		t.Fatalf("member role changed to %q", user.Role)
	}
	assignments, _ := e.db.ListRoleAssignments(context.Background())
	if len(assignments) != 0 {
		t.Fatalf("assignments were created for existing users: %+v", assignments)
	}
}

func TestRoleGrantAndDenyOverridePrecedence(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	viewer := makeRole(t, e, "viewer", perms.LogsView)
	memberID, password := makeMember(t, e, "alice")

	// The role grants logs.view, which is enough for the admin console.
	setAccess(t, e, memberID, auth.RoleMember, []string{viewer.ID}, nil)
	member := login(t, e, "alice", password)
	if resp, _ := doRequest(t, member, http.MethodGet, e.server.URL+"/niwari/admin", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("role grant did not open the console: %d", resp.StatusCode)
	}
	if _, body := doRequest(t, member, http.MethodGet, e.server.URL+"/niwari/admin", nil); !strings.Contains(body, `id="audit"`) {
		t.Fatal("logs.view did not render the audit section")
	}

	// A per-user deny beats the role grant.
	setAccess(t, e, memberID, auth.RoleMember, []string{viewer.ID}, map[string]string{perms.LogsView: "deny"})
	if resp, _ := doRequest(t, member, http.MethodGet, e.server.URL+"/niwari/admin", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("deny did not win over role: %d", resp.StatusCode)
	}

	// A per-user allow works without any role.
	setAccess(t, e, memberID, auth.RoleMember, nil, map[string]string{perms.LogsView: "allow"})
	if resp, _ := doRequest(t, member, http.MethodGet, e.server.URL+"/niwari/admin", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("per-user allow did not open the console: %d", resp.StatusCode)
	}
}

func TestShellAndTransferPermissionsAreEnforcedInHandlers(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	memberID, password := makeMember(t, e, "alice")
	client := login(t, e, "alice", password)
	csrf := metaCSRF(t, client, e.server.URL)
	instance := shellTestInstance(t, e, memberID, "opencode", "stopped")

	// Default member may use the shell; a deny stops it at the handler.
	if resp, _, body := doShellExec(t, client, e.server.URL, csrf, map[string]any{"command": "true", "instance_id": instance.ID}); resp.StatusCode != http.StatusOK {
		t.Fatalf("baseline shell = %d %s", resp.StatusCode, body)
	}
	setAccess(t, e, memberID, auth.RoleMember, nil, map[string]string{perms.ShellExec: "deny"})
	if resp, _, body := doShellExec(t, client, e.server.URL, csrf, map[string]any{"command": "true", "instance_id": instance.ID}); resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "パーミッション") {
		t.Fatalf("denied shell = %d %s", resp.StatusCode, body)
	}

	// Every transfer verb is permission-gated, including the read-only GETs.
	if resp, body := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/transfer", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("baseline transfer list = %d %s", resp.StatusCode, body)
	}
	setAccess(t, e, memberID, auth.RoleMember, nil, map[string]string{
		perms.TransferList: "deny", perms.TransferUpload: "deny",
		perms.TransferDownload: "deny", perms.TransferDelete: "deny",
	})
	if resp, _ := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/transfer", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("denied transfer list = %d", resp.StatusCode)
	}
	if resp, _ := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/files", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("denied transfer page = %d", resp.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodPut, e.server.URL+"/niwari/transfer/report.pdf", strings.NewReader("data"))
	req.Header.Set("X-CSRF-Token", csrf)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("denied upload = %d", resp.StatusCode)
	}
}

func TestRolePagesCreateEditAssignAndDelete(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	admin := login(t, e, "admin", e.password)
	memberID, memberPassword := makeMember(t, e, "alice")

	resp, page := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/admin", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, `href="/niwari/admin/roles"`) {
		t.Fatalf("admin page has no role link: %d %s", resp.StatusCode, page)
	}
	csrf := csrfFrom(t, page)
	resp, body := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/admin/roles", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "admin") || !strings.Contains(body, "member") {
		t.Fatalf("role list = %d %s", resp.StatusCode, body)
	}
	if !strings.Contains(body, `name="perm" value="`+perms.ShellExec+`"`) {
		t.Fatal("create form has no permission checkboxes")
	}

	resp, body = doRequest(t, admin, http.MethodPost, e.server.URL+"/niwari/admin/roles", url.Values{
		"name": {"ops"}, "description": {"operations"}, "csrf": {csrf},
		"perm": {perms.ShellExec, perms.LogsView},
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "ops") {
		t.Fatalf("create role = %d %s", resp.StatusCode, body)
	}
	role, err := e.db.GetRoleByName(context.Background(), "ops")
	if err != nil {
		t.Fatal(err)
	}
	if len(role.Permissions) != 2 {
		t.Fatalf("role permissions = %v", role.Permissions)
	}

	// Assign it to the member through the account detail form.
	resp, detail := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/admin/users/"+memberID, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(detail, `action="/niwari/admin/users/`+memberID+`/roles"`) {
		t.Fatalf("permission form missing: %d", resp.StatusCode)
	}
	if !strings.Contains(detail, `name="override.`+perms.ShellExec+`"`) {
		t.Fatal("override matrix is missing permission fields")
	}
	csrf = csrfFrom(t, detail)
	resp, body = doRequest(t, admin, http.MethodPost, e.server.URL+"/niwari/admin/users/"+memberID+"/roles", url.Values{
		"default_role": {auth.RoleMember}, "role": {role.ID}, "csrf": {csrf},
		"override." + perms.ShellExec: {"deny"},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("assign role = %d %s", resp.StatusCode, body)
	}
	overrides, _ := e.db.ListPermissionOverrides(context.Background())
	if len(overrides) != 1 || overrides[0].Permission != perms.ShellExec || overrides[0].Effect != "deny" {
		t.Fatalf("override was not saved: %+v", overrides)
	}

	// The audit row names the actor and the target and records the change.
	logs, err := e.db.ListAuditByUser(context.Background(), memberID, 50)
	if err != nil {
		t.Fatal(err)
	}
	var audited *store.AuditLog
	for i := range logs {
		if logs[i].Action == "user_permissions_update" {
			audited = &logs[i]
			break
		}
	}
	if audited == nil {
		t.Fatal("user_permissions_update audit entry missing")
	}
	if audited.ActorName != "admin" || audited.TargetName != "alice" {
		t.Fatalf("audit actor/target = %q/%q", audited.ActorName, audited.TargetName)
	}
	if !strings.Contains(audited.Detail, "roles=member,ops") || !strings.Contains(audited.Detail, "deny="+perms.ShellExec) {
		t.Fatalf("audit detail = %q", audited.Detail)
	}

	// Removing logs.view from the role takes the console away again.
	resp, body = doRequest(t, admin, http.MethodPost, e.server.URL+"/niwari/admin/roles/"+role.ID, url.Values{
		"name": {"ops"}, "description": {"operations"}, "csrf": {csrf}, "perm": {perms.ShellExec},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update role = %d %s", resp.StatusCode, body)
	}
	logs, _ = e.db.ListAudit(context.Background(), 50)
	var updated bool
	for _, entry := range logs {
		if entry.Action == "role_update" && entry.Target == role.ID && strings.Contains(entry.Detail, "removed="+perms.LogsView) {
			updated = true
		}
	}
	if !updated {
		t.Fatal("role_update audit entry with permission diff missing")
	}
	member := login(t, e, "alice", memberPassword)
	if resp, _ := doRequest(t, member, http.MethodGet, e.server.URL+"/niwari/admin", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("role edit did not apply immediately: %d", resp.StatusCode)
	}

	// Delete: assignments go away and the role page no longer lists it.
	resp, body = doRequest(t, admin, http.MethodPost, e.server.URL+"/niwari/admin/roles/"+role.ID+"/delete", url.Values{"csrf": {csrf}})
	if resp.StatusCode != http.StatusOK || strings.Contains(body, ">ops<") {
		t.Fatalf("delete role = %d %s", resp.StatusCode, body)
	}
	assignments, _ := e.db.ListRoleAssignments(context.Background())
	if len(assignments) != 0 {
		t.Fatalf("assignments survived role deletion: %+v", assignments)
	}
	logs, _ = e.db.ListAudit(context.Background(), 50)
	var deleted bool
	for _, entry := range logs {
		if entry.Action == "role_delete" && entry.Target == role.ID && entry.TargetName == "ops" {
			deleted = true
		}
	}
	if !deleted {
		t.Fatal("role_delete audit entry missing")
	}
}

func TestBuiltinRolesAreProtected(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	admin := login(t, e, "admin", e.password)
	_, page := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/admin/roles", nil)
	csrf := csrfFrom(t, page)
	roles, _ := e.db.ListRoles(context.Background())
	byName := map[string]store.Role{}
	for _, role := range roles {
		byName[role.Name] = role
	}
	resp, body := doRequest(t, admin, http.MethodPost, e.server.URL+"/niwari/admin/roles/"+byName["admin"].ID, url.Values{
		"csrf": {csrf}, "perm": {perms.ShellExec},
	})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "組み込み管理者") {
		t.Fatalf("admin role edit = %d %s", resp.StatusCode, body)
	}
	resp, body = doRequest(t, admin, http.MethodPost, e.server.URL+"/niwari/admin/roles/"+byName["member"].ID+"/delete", url.Values{"csrf": {csrf}})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "既定ロール") {
		t.Fatalf("member role delete = %d %s", resp.StatusCode, body)
	}
}

func TestSelfLockoutIsRefused(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	admin := login(t, e, "admin", e.password)
	_, detail := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/admin/users/"+e.admin, nil)
	csrf := csrfFrom(t, detail)

	resp, body := doRequest(t, admin, http.MethodPost, e.server.URL+"/niwari/admin/users/"+e.admin+"/roles", url.Values{
		"default_role": {auth.RoleMember}, "csrf": {csrf},
	})
	if resp.StatusCode != http.StatusBadRequest || (!strings.Contains(body, "自分自身") && !strings.Contains(body, "ロール管理者")) {
		t.Fatalf("self demotion = %d %s", resp.StatusCode, body)
	}
	resp, body = doRequest(t, admin, http.MethodPost, e.server.URL+"/niwari/admin/users/"+e.admin+"/roles", url.Values{
		"default_role": {auth.RoleAdmin}, "csrf": {csrf},
		"override." + perms.RoleManage: {"deny"},
	})
	if resp.StatusCode != http.StatusBadRequest || (!strings.Contains(body, "自分自身") && !strings.Contains(body, "ロール管理者")) {
		t.Fatalf("self role.manage deny = %d %s", resp.StatusCode, body)
	}
	user, _ := e.db.GetUser(context.Background(), e.admin)
	if user.Role != auth.RoleAdmin {
		t.Fatalf("admin role changed to %q", user.Role)
	}
	if resp, _ := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/admin", nil); resp.StatusCode != http.StatusOK {
		t.Fatal("admin lost the console after refused self lockout")
	}

	// Handing administration to another admin works, but the actor still
	// cannot demote themselves.
	admin2ID, admin2Password := makeAdmin(t, e, "root")
	admin2 := login(t, e, "root", admin2Password)
	_, detail = doRequest(t, admin2, http.MethodGet, e.server.URL+"/niwari/admin/users/"+e.admin, nil)
	csrf = csrfFrom(t, detail)
	resp, body = doRequest(t, admin2, http.MethodPost, e.server.URL+"/niwari/admin/users/"+e.admin+"/roles", url.Values{
		"default_role": {auth.RoleMember}, "csrf": {csrf},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("demote other admin = %d %s", resp.StatusCode, body)
	}
	demoted, _ := e.db.GetUser(context.Background(), e.admin)
	if demoted.Role != auth.RoleMember {
		t.Fatalf("other admin was not demoted: %q", demoted.Role)
	}
	_, detail = doRequest(t, admin2, http.MethodGet, e.server.URL+"/niwari/admin/users/"+admin2ID, nil)
	csrf = csrfFrom(t, detail)
	if resp, _ := doRequest(t, admin2, http.MethodPost, e.server.URL+"/niwari/admin/users/"+admin2ID+"/roles", url.Values{
		"default_role": {auth.RoleMember}, "csrf": {csrf},
	}); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("last admin self-demotion = %d", resp.StatusCode)
	}
}

func TestRoleEditCannotStripOwnManagementPermission(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	managers := makeRole(t, e, "managers", perms.RoleManage)
	memberID, password := makeMember(t, e, "alice")
	setAccess(t, e, memberID, auth.RoleMember, []string{managers.ID}, nil)
	alice := login(t, e, "alice", password)

	resp, page := doRequest(t, alice, http.MethodGet, e.server.URL+"/niwari/admin/roles/"+managers.ID, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("role edit page = %d", resp.StatusCode)
	}
	csrf := csrfFrom(t, page)
	resp, body := doRequest(t, alice, http.MethodPost, e.server.URL+"/niwari/admin/roles/"+managers.ID, url.Values{
		"name": {"managers"}, "csrf": {csrf}, "perm": {perms.ShellExec},
	})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "自分自身") {
		t.Fatalf("self role.manage removal = %d %s", resp.StatusCode, body)
	}
	role, _ := e.db.GetRole(context.Background(), managers.ID)
	if len(role.Permissions) != 1 || role.Permissions[0] != perms.RoleManage {
		t.Fatalf("role permissions changed: %v", role.Permissions)
	}
}

func TestUserManagerCannotAdministerRoleManagers(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	userAdmin := makeRole(t, e, "useradmin", perms.UserRead, perms.UserManage)
	memberID, password := makeMember(t, e, "alice")
	setAccess(t, e, memberID, auth.RoleMember, []string{userAdmin.ID}, nil)
	alice := login(t, e, "alice", password)
	_, page := doRequest(t, alice, http.MethodGet, e.server.URL+"/niwari/admin", nil)
	csrf := csrfFrom(t, page)

	for _, action := range []string{"setup", "disable", "enable", "delete"} {
		resp, body := doRequest(t, alice, http.MethodPost, e.server.URL+"/niwari/admin/users/"+e.admin+"/"+action, url.Values{"csrf": {csrf}})
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "パーミッション") {
			t.Fatalf("%s role manager = %d %s", action, resp.StatusCode, body)
		}
	}
	admin, err := e.db.GetUser(context.Background(), e.admin)
	if err != nil || admin.Status != auth.StatusActive {
		t.Fatalf("role manager changed: %+v err=%v", admin, err)
	}
	// Nor can the user manager mint a new administrator.
	resp, body := doRequest(t, alice, http.MethodPost, e.server.URL+"/niwari/admin/users", url.Values{
		"username": {"newroot"}, "role": {auth.RoleAdmin}, "csrf": {csrf},
	})
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "パーミッション") {
		t.Fatalf("create admin = %d %s", resp.StatusCode, body)
	}
}

func TestInstanceActionsRequirePermissionAndOwnership(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	aliceID, password := makeMember(t, e, "alice")
	bobID, _ := makeMember(t, e, "bob")
	aliceInstance := shellTestInstance(t, e, aliceID, "opencode", "stopped")
	bobInstance := shellTestInstance(t, e, bobID, "opencode", "stopped")
	alice := login(t, e, "alice", password)
	csrf := metaCSRF(t, alice, e.server.URL)

	start := func(instanceID string) *http.Response {
		resp, _ := doRequest(t, alice, http.MethodPost, e.server.URL+"/niwari/admin/instances/"+instanceID+"/start", url.Values{"csrf": {csrf}})
		return resp
	}
	if resp := start(aliceInstance.ID); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unpermitted start = %d", resp.StatusCode)
	}
	setAccess(t, e, aliceID, auth.RoleMember, nil, map[string]string{perms.InstanceStart: "allow"})
	if resp := start(aliceInstance.ID); resp.StatusCode != http.StatusOK {
		t.Fatalf("permitted own start = %d", resp.StatusCode)
	}
	if resp := start(bobInstance.ID); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-user start = %d", resp.StatusCode)
	}

	// instance.access alone must not open another account's container.
	setAccess(t, e, aliceID, auth.RoleMember, nil, map[string]string{perms.InstanceStart: "allow", perms.InstanceAccess: "allow"})
	resp, _ := doRequest(t, alice, http.MethodPost, e.server.URL+"/niwari/admin/instances/"+bobInstance.ID+"/access", url.Values{"csrf": {csrf}})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-user access = %d", resp.StatusCode)
	}
}

func TestExpiredViewAsIsClearedWhenPermissionIsRevoked(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	admin := login(t, e, "admin", e.password)
	memberID, _ := makeMember(t, e, "alice")
	instance := shellTestInstance(t, e, memberID, "opencode", "stopped")
	_, page := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/admin/users/"+memberID, nil)
	csrf := csrfFrom(t, page)
	resp, _ := doRequest(t, admin, http.MethodPost, e.server.URL+"/niwari/admin/instances/"+instance.ID+"/access", url.Values{"csrf": {csrf}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("view-as start = %d", resp.StatusCode)
	}
	setAccess(t, e, e.admin, auth.RoleAdmin, nil, map[string]string{perms.InstanceAccess: "deny"})
	// The next request clears the view-as override instead of proxying.
	resp, _ = doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/home", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("home after revocation = %d", resp.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodGet, e.server.URL+"/niwari/admin", nil)
	consoleResp, err := admin.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	consoleResp.Body.Close()
	if consoleResp.StatusCode != http.StatusOK {
		t.Fatalf("admin console after revocation = %d", consoleResp.StatusCode)
	}
}

func TestRoleDeletionCannotRemoveLastManager(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	// Make the only manager a custom role: the built-in admin role is
	// demoted first, then the custom role is the sole source of role.manage.
	managers := makeRole(t, e, "managers", perms.RoleManage)
	memberID, password := makeMember(t, e, "alice")
	setAccess(t, e, memberID, auth.RoleMember, []string{managers.ID}, nil)
	setAccess(t, e, e.admin, auth.RoleMember, nil, nil)
	alice := login(t, e, "alice", password)
	if resp, _ := doRequest(t, alice, http.MethodGet, e.server.URL+"/niwari/admin/roles", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("role page = %d", resp.StatusCode)
	}

	// Deleting the role would leave nobody able to manage roles.
	csrf := metaCSRF(t, alice, e.server.URL)
	resp, body := doRequest(t, alice, http.MethodPost, e.server.URL+"/niwari/admin/roles/"+managers.ID+"/delete", url.Values{"csrf": {csrf}})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "ロール管理者") {
		t.Fatalf("role delete guard = %d %s", resp.StatusCode, body)
	}
	if _, err := e.db.GetRole(context.Background(), managers.ID); err != nil {
		t.Fatalf("role was deleted: %v", err)
	}
}

func TestStoreRoleLookupErrorsAreStable(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	if _, err := e.db.GetRole(context.Background(), "rol_nope"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing role error = %v", err)
	}
	if _, err := e.db.GetRoleByName(context.Background(), "nope"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing role name error = %v", err)
	}
}

func TestResolvedDefaultAccessMatchesPreRoleAbilities(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	memberID, _ := makeMember(t, e, "alice")
	model, err := e.gateway.loadAccessModel(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	admin, _ := e.db.GetUser(context.Background(), e.admin)
	adminAccess := model.accessFor(admin)
	for _, id := range perms.AllIDs() {
		if !adminAccess.Permissions[id] {
			t.Fatalf("admin lacks %q", id)
		}
	}
	if len(adminAccess.Permissions) != len(perms.AllIDs()) {
		t.Fatalf("admin has unexpected permissions: %+v", adminAccess.Permissions)
	}

	member, _ := e.db.GetUser(context.Background(), memberID)
	memberAccess := model.accessFor(member)
	want := perms.Resolve([]perms.Role{{Name: "member", Permissions: perms.DefaultMember()}}, nil, nil)
	if len(memberAccess.Permissions) != len(want) {
		t.Fatalf("member permissions = %+v, want %+v", memberAccess.Permissions, want)
	}
	for id := range want {
		if !memberAccess.Permissions[id] {
			t.Fatalf("member lost %q", id)
		}
	}
	for _, id := range []string{perms.UserRead, perms.UserManage, perms.RoleManage, perms.LogsView, perms.InstanceStart, perms.DeployExecute, perms.DeployApprove, perms.DeployRollback} {
		if memberAccess.Permissions[id] {
			t.Fatalf("member gained %q", id)
		}
	}
}

func TestUserManagerWithoutRoleManageCanAdministerOrdinaryUsers(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	userAdmin := makeRole(t, e, "useradmin", perms.UserRead, perms.UserManage)
	actorID, password := makeMember(t, e, "alice")
	setAccess(t, e, actorID, auth.RoleMember, []string{userAdmin.ID}, nil)
	targetID, _ := makeMember(t, e, "bob")

	actor := login(t, e, "alice", password)
	resp, page := doRequest(t, actor, http.MethodGet, e.server.URL+"/niwari/admin", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("user manager admin page = %d", resp.StatusCode)
	}
	if strings.Contains(page, `href="/niwari/admin/roles"`) {
		t.Fatal("user manager without role.manage sees the role console")
	}
	csrf := csrfFrom(t, page)
	resp, body := doRequest(t, actor, http.MethodPost, e.server.URL+"/niwari/admin/users/"+targetID+"/disable", url.Values{"csrf": {csrf}})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("disable ordinary user = %d %s", resp.StatusCode, body)
	}
	disabled, _ := e.db.GetUser(context.Background(), targetID)
	if disabled.Status != auth.StatusDisabled {
		t.Fatalf("target status = %q", disabled.Status)
	}
}

func TestServiceOpenPermissionGatesLauncherAndProxy(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	memberID, password := makeMember(t, e, "alice")
	setAccess(t, e, memberID, auth.RoleMember, nil, map[string]string{perms.ServiceOpen: "deny"})
	client := login(t, e, "alice", password)

	_, body := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/home", nil)
	if !strings.Contains(body, "利用できるサービスがありません") {
		t.Fatalf("home still advertises services: %s", body)
	}
	if resp, _ := doRequest(t, client, http.MethodGet, e.server.URL+"/", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("proxy without service.open = %d", resp.StatusCode)
	}
	if resp, _ := doRequest(t, client, http.MethodGet, e.server.URL+"/opencode", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("alias without service.open = %d", resp.StatusCode)
	}
}
