package server

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/ids"
	"github.com/mijime-slops/niwari/internal/perms"
	"github.com/mijime-slops/niwari/internal/store"
)

func makeUserWithRole(t *testing.T, e *testEnv, username, role string) (string, string) {
	t.Helper()
	password := username + " password 123"
	hash, _ := auth.HashPassword(password)
	id, _ := ids.New("usr")
	if _, err := e.db.CreateUser(context.Background(), store.User{ID: id, Username: username, PasswordHash: hash, Role: role, Status: auth.StatusActive}); err != nil {
		t.Fatal(err)
	}
	return id, password
}

func containsAll(text string, parts ...string) bool {
	for _, part := range parts {
		if !strings.Contains(text, part) {
			return false
		}
	}
	return true
}

// makeMember creates an active member and returns its ID and password.
func makeMember(t *testing.T, e *testEnv, username string) (string, string) {
	t.Helper()
	return makeUserWithRole(t, e, username, auth.RoleMember)
}

func makeAdmin(t *testing.T, e *testEnv, username string) (string, string) {
	t.Helper()
	return makeUserWithRole(t, e, username, auth.RoleAdmin)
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

func checkBuiltinRoleBoundaries(t *testing.T, e *testEnv) {
	t.Helper()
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
}

func checkMemberRoleBoundaries(t *testing.T, e *testEnv) string {
	t.Helper()
	memberID, password := makeMember(t, e, "alice")
	member := login(t, e, "alice", password)
	resp, body := doRequest(t, member, http.MethodGet, e.server.URL+"/niwari/home", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("member home = %d", resp.StatusCode)
	}
	if !strings.Contains(body, "/niwari/home/files") {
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
	if resp, _ := doRequest(t, member, http.MethodGet, e.server.URL+"/niwari/home/files", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("member transfers = %d", resp.StatusCode)
	}
	return memberID
}

func checkAdminRoleBoundaries(t *testing.T, e *testEnv, memberID string) {
	t.Helper()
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

func TestDefaultRolesPreserveAdminAndMemberBoundaries(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	checkBuiltinRoleBoundaries(t, e)
	memberID := checkMemberRoleBoundaries(t, e)
	checkAdminRoleBoundaries(t, e, memberID)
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
	if _, body := doRequest(t, member, http.MethodGet, e.server.URL+"/niwari/admin/audit", nil); !strings.Contains(body, `id="audit"`) {
		t.Fatal("logs.view did not render the audit page")
	}

	// A per-user deny beats the role grant.
	setAccess(t, e, memberID, auth.RoleMember, []string{viewer.ID}, map[string]string{perms.LogsView: "deny"})
	if resp, _ := doRequest(t, member, http.MethodGet, e.server.URL+"/niwari/admin", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("deny did not win over role: %d", resp.StatusCode)
	}
	if resp, _ := doRequest(t, member, http.MethodGet, e.server.URL+"/niwari/admin/audit", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("deny did not close the audit page: %d", resp.StatusCode)
	}

	// A per-user allow works without any role.
	setAccess(t, e, memberID, auth.RoleMember, nil, map[string]string{perms.LogsView: "allow"})
	if resp, _ := doRequest(t, member, http.MethodGet, e.server.URL+"/niwari/admin", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("per-user allow did not open the console: %d", resp.StatusCode)
	}
	if resp, _ := doRequest(t, member, http.MethodGet, e.server.URL+"/niwari/admin/audit", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("per-user allow did not open the audit page: %d", resp.StatusCode)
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
	if resp, _ := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/home/files", nil); resp.StatusCode != http.StatusForbidden {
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
