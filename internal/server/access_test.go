package server

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/perms"
	"github.com/mijime-slops/niwari/internal/store"
)

func TestBuiltinRolesAreProtected(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	admin := login(t, e, "admin", e.password)
	_, page := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/admin/roles/new", nil)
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
	_, page := doRequest(t, alice, http.MethodGet, e.server.URL+"/niwari/admin/users", nil)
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
	resp, usersPage := doRequest(t, actor, http.MethodGet, e.server.URL+"/niwari/admin/users", nil)
	if resp.StatusCode != http.StatusOK || strings.Contains(usersPage, `href="/niwari/admin/roles"`) {
		t.Fatalf("user manager users page = %d %s", resp.StatusCode, usersPage)
	}
	csrf := csrfFrom(t, usersPage)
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
