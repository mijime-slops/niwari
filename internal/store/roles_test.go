package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/perms"
)

func seededRoles(t *testing.T, db *DB) map[string]Role {
	t.Helper()
	roles, err := db.ListRoles(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string]Role, len(roles))
	for _, role := range roles {
		out[role.Name] = role
	}
	return out
}

func TestBuiltinRolesAreSeeded(t *testing.T) {
	db := openTestDB(t)
	roles := seededRoles(t, db)
	admin, ok := roles["admin"]
	if !ok || !admin.Builtin {
		t.Fatalf("admin role missing or not builtin: %+v", admin)
	}
	if len(admin.Permissions) != 1 || admin.Permissions[0] != perms.All {
		t.Fatalf("admin permissions = %v", admin.Permissions)
	}
	member, ok := roles["member"]
	if !ok || !member.Builtin {
		t.Fatalf("member role missing or not builtin: %+v", member)
	}
	if len(member.Permissions) != len(perms.DefaultMember()) {
		t.Fatalf("member permissions = %v, want %v", member.Permissions, perms.DefaultMember())
	}
}

func createRoleSeedingUsers(t *testing.T, ctx context.Context, db *DB) (adminID, memberID string) {
	t.Helper()
	adminID, _ = auth.RandomToken(12)
	memberID, _ = auth.RandomToken(12)
	if _, err := db.CreateUser(ctx, User{ID: adminID, Username: "root", Role: auth.RoleAdmin, Status: auth.StatusActive}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateUser(ctx, User{ID: memberID, Username: "example", Role: auth.RoleMember, Status: auth.StatusActive}); err != nil {
		t.Fatal(err)
	}
	return adminID, memberID
}

func customizeMemberRole(t *testing.T, ctx context.Context, db *DB) {
	t.Helper()
	roles := seededRoles(t, db)
	member := roles["member"]
	member.Permissions = []string{perms.ServiceOpen}
	if _, err := db.UpdateRole(ctx, member); err != nil {
		t.Fatal(err)
	}
}

func verifyRoleSeedingPreserved(t *testing.T, ctx context.Context, db *DB, adminID, memberID string) {
	t.Helper()
	roles := seededRoles(t, db)
	if len(roles) != 2 {
		t.Fatalf("roles after reopen = %+v", roles)
	}
	if got := roles["member"].Permissions; len(got) != 1 || got[0] != perms.ServiceOpen {
		t.Fatalf("member permissions were reset: %v", got)
	}
	admin, err := db.GetUser(ctx, adminID)
	if err != nil || admin.Role != auth.RoleAdmin {
		t.Fatalf("admin user changed: %+v err=%v", admin, err)
	}
	memberUser, err := db.GetUser(ctx, memberID)
	if err != nil || memberUser.Role != auth.RoleMember {
		t.Fatalf("member user changed: %+v err=%v", memberUser, err)
	}
	assignments, err := db.ListRoleAssignments(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(assignments) != 0 {
		t.Fatalf("seeding added assignments: %+v", assignments)
	}
}

func TestRoleSeedingDoesNotRewriteExistingUsersOrMemberRole(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "gateway.db")
	ctx := context.Background()
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	adminID, memberID := createRoleSeedingUsers(t, ctx, db)
	customizeMemberRole(t, ctx, db)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	db, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	verifyRoleSeedingPreserved(t, ctx, db, adminID, memberID)
}

func TestSaveUserAccessReplacesDefaultRolesAndOverrides(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	userID, _ := auth.RandomToken(12)
	if _, err := db.CreateUser(ctx, User{ID: userID, Username: "alice", Role: auth.RoleMember, Status: auth.StatusActive}); err != nil {
		t.Fatal(err)
	}
	roleID, _ := auth.RandomToken(12)
	if _, err := db.CreateRole(ctx, Role{ID: roleID, Name: "ops", Permissions: []string{perms.ShellExec}}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveUserAccess(ctx, userID, "admin", []string{roleID}, map[string]string{perms.LogsView: "deny", perms.DeployExecute: "allow"}); err != nil {
		t.Fatal(err)
	}
	user, _ := db.GetUser(ctx, userID)
	if user.Role != "admin" {
		t.Fatalf("default role = %q", user.Role)
	}
	assignments, _ := db.ListRoleAssignments(ctx)
	if len(assignments) != 1 || assignments[0].RoleID != roleID {
		t.Fatalf("assignments = %+v", assignments)
	}
	overrides, _ := db.ListPermissionOverrides(ctx)
	if len(overrides) != 2 {
		t.Fatalf("overrides = %+v", overrides)
	}
	// A second save replaces the whole set.
	if err := db.SaveUserAccess(ctx, userID, "member", nil, nil); err != nil {
		t.Fatal(err)
	}
	assignments, _ = db.ListRoleAssignments(ctx)
	overrides, _ = db.ListPermissionOverrides(ctx)
	user, _ = db.GetUser(ctx, userID)
	if user.Role != "member" || len(assignments) != 0 || len(overrides) != 0 {
		t.Fatalf("access was not replaced: role=%q assignments=%+v overrides=%+v", user.Role, assignments, overrides)
	}
}

func TestSaveUserAccessRejectsInvalidInputAndRollsBack(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	userID, _ := auth.RandomToken(12)
	if _, err := db.CreateUser(ctx, User{ID: userID, Username: "alice", Role: auth.RoleMember, Status: auth.StatusActive}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveUserAccess(ctx, userID, "owner", nil, nil); err == nil {
		t.Fatal("invalid default role accepted")
	}
	if err := db.SaveUserAccess(ctx, userID, "member", []string{"rol_missing"}, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing role error = %v", err)
	}
	if err := db.SaveUserAccess(ctx, userID, "member", nil, map[string]string{"made.up": "allow"}); err == nil {
		t.Fatal("unknown permission accepted")
	}
	if err := db.SaveUserAccess(ctx, userID, "member", nil, map[string]string{perms.ShellExec: "maybe"}); err == nil {
		t.Fatal("invalid effect accepted")
	}
	user, _ := db.GetUser(ctx, userID)
	assignments, _ := db.ListRoleAssignments(ctx)
	overrides, _ := db.ListPermissionOverrides(ctx)
	if user.Role != "member" || len(assignments) != 0 || len(overrides) != 0 {
		t.Fatalf("failed validation changed state: %q %+v %+v", user.Role, assignments, overrides)
	}
}

func TestDeleteRoleRemovesAssignmentsButNotOverrides(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	userID, _ := auth.RandomToken(12)
	if _, err := db.CreateUser(ctx, User{ID: userID, Username: "alice", Role: auth.RoleMember, Status: auth.StatusActive}); err != nil {
		t.Fatal(err)
	}
	roleID, _ := auth.RandomToken(12)
	if _, err := db.CreateRole(ctx, Role{ID: roleID, Name: "ops", Permissions: []string{perms.ShellExec}}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveUserAccess(ctx, userID, "member", []string{roleID}, map[string]string{perms.LogsView: "allow"}); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteRole(ctx, roleID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetRole(ctx, roleID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted role lookup = %v", err)
	}
	assignments, _ := db.ListRoleAssignments(ctx)
	if len(assignments) != 0 {
		t.Fatalf("assignments survived role deletion: %+v", assignments)
	}
	overrides, _ := db.ListPermissionOverrides(ctx)
	if len(overrides) != 1 || overrides[0].Permission != perms.LogsView {
		t.Fatalf("overrides changed by role deletion: %+v", overrides)
	}
}

func TestBuiltinRolesCannotBeDeleted(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	roles := seededRoles(t, db)
	for _, name := range []string{"admin", "member"} {
		if err := db.DeleteRole(ctx, roles[name].ID); !errors.Is(err, ErrBuiltinRole) {
			t.Fatalf("delete %s = %v", name, err)
		}
		if _, err := db.GetRole(ctx, roles[name].ID); err != nil {
			t.Fatalf("%s role disappeared: %v", name, err)
		}
	}
}

func TestDeleteUserRemovesRoleAssignmentsAndOverrides(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	userID, _ := auth.RandomToken(12)
	if _, err := db.CreateUser(ctx, User{ID: userID, Username: "alice", Role: auth.RoleMember, Status: auth.StatusActive}); err != nil {
		t.Fatal(err)
	}
	roleID, _ := auth.RandomToken(12)
	if _, err := db.CreateRole(ctx, Role{ID: roleID, Name: "ops"}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveUserAccess(ctx, userID, "member", []string{roleID}, map[string]string{perms.ShellExec: "allow"}); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteUser(ctx, userID); err != nil {
		t.Fatal(err)
	}
	assignments, _ := db.ListRoleAssignments(ctx)
	overrides, _ := db.ListPermissionOverrides(ctx)
	if len(assignments) != 0 || len(overrides) != 0 {
		t.Fatalf("user rows survived deletion: %+v %+v", assignments, overrides)
	}
}
