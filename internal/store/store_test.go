package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"pgregory.net/rapid"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/ids"
)

type testCleanup interface {
	Fatalf(string, ...any)
	Cleanup(func())
}

func openTestDB(t testCleanup) *DB {
	dir, err := os.MkdirTemp("", "niwari-store-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	db, err := Open(filepath.Join(dir, "gateway.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestSetupTokenSingleUse(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		db := openTestDB(t)
		ctx := context.Background()
		userID, err := ids.New("usr")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.CreateUser(ctx, User{ID: userID, Username: "alice", Role: auth.RoleMember, Status: auth.StatusInvited, MustChangePassword: true}); err != nil {
			t.Fatal(err)
		}
		token, err := auth.RandomToken(32)
		if err != nil {
			t.Fatal(err)
		}
		tokenID, err := ids.New("set")
		if err != nil {
			t.Fatal(err)
		}
		if err := db.CreateSetupToken(ctx, SetupToken{ID: tokenID, UserID: userID, TokenHash: auth.HashToken(token), ExpiresAt: time.Now().Add(time.Hour).Unix()}); err != nil {
			t.Fatal(err)
		}
		hash, err := auth.HashPassword("correct horse battery staple")
		if err != nil {
			t.Fatal(err)
		}
		consumedBy, err := db.ConsumeSetupToken(ctx, auth.HashToken(token), hash)
		if err != nil {
			t.Fatalf("first consume: %v", err)
		}
		if consumedBy != userID {
			t.Fatalf("consumed by %q, want %q", consumedBy, userID)
		}
		if _, err := db.ConsumeSetupToken(ctx, auth.HashToken(token), hash); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("second consume error = %v, want ErrInvalidToken", err)
		}
		user, err := db.GetUser(ctx, userID)
		if err != nil {
			t.Fatal(err)
		}
		if user.Status != auth.StatusActive || user.MustChangePassword {
			t.Fatalf("user after setup = %+v", user)
		}
	})
}

func TestExpiredSetupTokenIsRejected(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	userID, _ := ids.New("usr")
	_, _ = db.CreateUser(ctx, User{ID: userID, Username: "alice", Role: auth.RoleMember, Status: auth.StatusInvited, MustChangePassword: true})
	tokenID, _ := ids.New("set")
	_ = db.CreateSetupToken(ctx, SetupToken{ID: tokenID, UserID: userID, TokenHash: auth.HashToken("expired"), ExpiresAt: time.Now().Add(-time.Minute).Unix()})
	hash, _ := auth.HashPassword("correct horse battery staple")
	if _, err := db.ConsumeSetupToken(ctx, auth.HashToken("expired"), hash); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("consume expired token error = %v", err)
	}
}

func TestReissuingSetupTokenInvalidatesOldToken(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	userID, _ := ids.New("usr")
	_, _ = db.CreateUser(ctx, User{ID: userID, Username: "alice", Role: auth.RoleMember, Status: auth.StatusInvited, MustChangePassword: true})
	firstID, _ := ids.New("set")
	secondID, _ := ids.New("set")
	_ = db.CreateSetupToken(ctx, SetupToken{ID: firstID, UserID: userID, TokenHash: auth.HashToken("first"), ExpiresAt: time.Now().Add(time.Hour).Unix()})
	_ = db.CreateSetupToken(ctx, SetupToken{ID: secondID, UserID: userID, TokenHash: auth.HashToken("second"), ExpiresAt: time.Now().Add(time.Hour).Unix()})
	if _, err := db.GetSetupToken(ctx, auth.HashToken("first")); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("old token error = %v", err)
	}
	if _, err := db.GetSetupToken(ctx, auth.HashToken("second")); err != nil {
		t.Fatalf("new token: %v", err)
	}
}

func TestDisabledUserCannotReceiveSetupToken(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	userID, _ := ids.New("usr")
	_, _ = db.CreateUser(ctx, User{ID: userID, Username: "alice", Role: auth.RoleMember, Status: auth.StatusInvited, MustChangePassword: true})
	_ = db.SetUserStatus(ctx, userID, auth.StatusDisabled)
	tokenID, _ := ids.New("set")
	if err := db.CreateSetupToken(ctx, SetupToken{ID: tokenID, UserID: userID, TokenHash: auth.HashToken("token"), ExpiresAt: time.Now().Add(time.Hour).Unix()}); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("CreateSetupToken for disabled user error = %v", err)
	}
}

func TestDisabledUserCannotConsumeSetupToken(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	userID, _ := ids.New("usr")
	_, _ = db.CreateUser(ctx, User{ID: userID, Username: "alice", Role: auth.RoleMember, Status: auth.StatusInvited, MustChangePassword: true})
	tokenID, _ := ids.New("set")
	_ = db.CreateSetupToken(ctx, SetupToken{ID: tokenID, UserID: userID, TokenHash: auth.HashToken("token"), ExpiresAt: time.Now().Add(time.Hour).Unix()})
	_ = db.SetUserStatus(ctx, userID, auth.StatusDisabled)
	if _, err := db.GetSetupToken(ctx, auth.HashToken("token")); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("disabled user token error = %v", err)
	}
}

func TestInstanceUniquePerUserAndService(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		db := openTestDB(t)
		ctx := context.Background()
		userID, _ := ids.New("usr")
		serviceID, _ := ids.New("svc")
		_, _ = db.CreateUser(ctx, User{ID: userID, Username: "alice", Role: auth.RoleMember, Status: auth.StatusActive})
		_ = db.SeedService(ctx, Service{ID: serviceID, Name: "opencode", Image: "example/image:1", Port: 4096, IdleTimeoutSecond: 60, Enabled: true})
		firstID, _ := ids.New("ins")
		_, err := db.CreateInstance(ctx, Instance{ID: firstID, UserID: userID, ServiceID: serviceID, ContainerName: "one", VolumeName: "one-data", NetworkName: "one-net", BackendPasswordEnc: "encrypted"})
		if err != nil {
			t.Fatal(err)
		}
		secondID, _ := ids.New("ins")
		_, err = db.CreateInstance(ctx, Instance{ID: secondID, UserID: userID, ServiceID: serviceID, ContainerName: "two", VolumeName: "two-data", NetworkName: "two-net", BackendPasswordEnc: "encrypted"})
		if !errors.Is(err, ErrConflict) {
			t.Fatalf("duplicate instance error = %v, want ErrConflict", err)
		}
		instances, err := db.ListInstancesByUser(ctx, userID)
		if err != nil {
			t.Fatal(err)
		}
		if len(instances) != 1 {
			t.Fatalf("instance count = %d, want 1", len(instances))
		}
	})
}

func TestGetInstanceView(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	userID, _ := ids.New("usr")
	serviceID, _ := ids.New("svc")
	instanceID, _ := ids.New("ins")
	_, _ = db.CreateUser(ctx, User{ID: userID, Username: "alice", Role: auth.RoleMember, Status: auth.StatusActive})
	_ = db.SeedService(ctx, Service{ID: serviceID, Name: "opencode", Image: "example/image:1", Port: 4096, IdleTimeoutSecond: 60, Enabled: true})
	if _, err := db.CreateInstance(ctx, Instance{ID: instanceID, UserID: userID, ServiceID: serviceID, ContainerName: "one", VolumeName: "one-data", NetworkName: "one-net", BackendPasswordEnc: "encrypted"}); err != nil {
		t.Fatal(err)
	}
	view, err := db.GetInstanceView(ctx, instanceID)
	if err != nil {
		t.Fatal(err)
	}
	if view.Username != "alice" || view.Service != "opencode" {
		t.Fatalf("instance view = %+v", view)
	}
	if _, err := db.GetInstanceView(ctx, "ins_missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing instance error = %v, want ErrNotFound", err)
	}
}

func TestInstanceStateTracksStoppedAt(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	userID, _ := ids.New("usr")
	serviceID, _ := ids.New("svc")
	instanceID, _ := ids.New("ins")
	_, _ = db.CreateUser(ctx, User{ID: userID, Username: "alice", Role: auth.RoleMember, Status: auth.StatusActive})
	_ = db.SeedService(ctx, Service{ID: serviceID, Name: "opencode", Image: "example/image:1", Port: 4096, IdleTimeoutSecond: 60, Enabled: true})
	if _, err := db.CreateInstance(ctx, Instance{ID: instanceID, UserID: userID, ServiceID: serviceID, ContainerName: "one", VolumeName: "one-data", NetworkName: "one-net", BackendPasswordEnc: "encrypted", State: "running"}); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateInstanceState(ctx, instanceID, "stopped"); err != nil {
		t.Fatal(err)
	}
	instance, err := db.GetInstance(ctx, instanceID)
	if err != nil {
		t.Fatal(err)
	}
	if instance.StoppedAt == 0 {
		t.Fatal("stopped state did not set StoppedAt")
	}
	firstStoppedAt := instance.StoppedAt
	if err := db.UpdateInstanceState(ctx, instanceID, "stopped"); err != nil {
		t.Fatal(err)
	}
	instance, err = db.GetInstance(ctx, instanceID)
	if err != nil {
		t.Fatal(err)
	}
	if instance.StoppedAt != firstStoppedAt {
		t.Fatalf("StoppedAt changed on repeated stop: %d -> %d", firstStoppedAt, instance.StoppedAt)
	}
	if err := db.UpdateInstanceState(ctx, instanceID, "running"); err != nil {
		t.Fatal(err)
	}
	instance, err = db.GetInstance(ctx, instanceID)
	if err != nil {
		t.Fatal(err)
	}
	if instance.StoppedAt != 0 {
		t.Fatalf("StoppedAt after running = %d, want 0", instance.StoppedAt)
	}
}

func TestSessionExpiryAndUserDisable(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	userID, _ := ids.New("usr")
	_, _ = db.CreateUser(ctx, User{ID: userID, Username: "alice", Role: auth.RoleMember, Status: auth.StatusActive})
	sessionID, _ := ids.New("ses")
	_ = db.CreateSession(ctx, Session{ID: sessionID, UserID: userID, TokenHash: auth.HashToken("token"), CSRFToken: "csrf", CreatedAt: time.Now().Unix(), ExpiresAt: time.Now().Add(-time.Second).Unix(), LastSeenAt: time.Now().Unix()})
	if _, err := db.GetSessionByTokenHash(ctx, auth.HashToken("token")); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("expired session error = %v", err)
	}
	_ = db.DeleteUserSessions(ctx, userID)
	if _, err := db.GetSessionByTokenHash(ctx, auth.HashToken("token")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted session error = %v", err)
	}
}

func TestAuditLogRoundTrip(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		db := openTestDB(t)
		ctx := context.Background()
		action := rapid.StringMatching(`[a-z_]{1,32}`).Draw(t, "action")
		detail := rapid.StringMatching(`[a-zA-Z0-9 _-]{0,128}`).Draw(t, "detail")
		targetName := rapid.StringMatching(`[a-zA-Z0-9 _-]{0,64}`).Draw(t, "target_name")
		user, err := db.CreateUser(ctx, User{ID: "usr_actor", Username: "root", Role: auth.RoleAdmin, Status: auth.StatusActive})
		if err != nil {
			t.Fatal(err)
		}
		id := fmt.Sprintf("aud_%s", action)
		log := AuditLog{ID: id, UserID: user.ID, Action: action, Target: "usr_target", TargetName: targetName, Detail: detail}
		if err := db.AddAudit(ctx, log); err != nil {
			t.Fatal(err)
		}
		logs, err := db.ListAudit(ctx, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(logs) != 1 || logs[0].Action != action || logs[0].Detail != detail || logs[0].TargetName != targetName || logs[0].ActorName != "root" {
			t.Fatalf("audit logs = %+v", logs)
		}
	})
}

// TestAuditTargetNameBackfill covers rows written before audit entries carried
// a display name: migration labels them from the users table.
func TestAuditTargetNameBackfill(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	user, err := db.CreateUser(ctx, User{ID: "usr_alice", Username: "alice", Role: auth.RoleMember, Status: auth.StatusActive})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.conn.ExecContext(ctx, `INSERT INTO audit_logs(id,user_id,action,target,detail,created_at) VALUES(?,?,?,?,?,?)`,
		"aud_legacy", user.ID, "user_disable", user.ID, "", 1); err != nil {
		t.Fatal(err)
	}
	if err := db.migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	logs, err := db.ListAudit(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 1 || logs[0].TargetName != "alice" || logs[0].ActorName != "alice" {
		t.Fatalf("backfilled audit = %+v", logs)
	}
}

// TestDeleteUserRefusesLastAdmin enforces the invariant at the store boundary
// as well as in the handler, so no future caller can strand the deployment.
func TestDeleteUserRefusesLastAdmin(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if _, err := db.CreateUser(ctx, User{ID: "usr_root", Username: "root", Role: auth.RoleAdmin, Status: auth.StatusActive}); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteUser(ctx, "usr_root"); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("DeleteUser(last admin) error = %v, want ErrLastAdmin", err)
	}
	if _, err := db.GetUser(ctx, "usr_root"); err != nil {
		t.Fatalf("last admin was deleted: %v", err)
	}

	// A second administrator makes the deletion legal, and only the target is
	// removed.
	if _, err := db.CreateUser(ctx, User{ID: "usr_second", Username: "second", Role: auth.RoleAdmin, Status: auth.StatusActive}); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteUser(ctx, "usr_second"); err != nil {
		t.Fatalf("DeleteUser(second admin): %v", err)
	}
	if _, err := db.GetUser(ctx, "usr_second"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second admin still exists: %v", err)
	}
	if count, err := db.CountAdminsExcluding(ctx, "usr_root"); err != nil || count != 0 {
		t.Fatalf("remaining admins = %d err=%v", count, err)
	}
}

func seedAccessLogRoundTrip(t *testing.T, ctx context.Context, db *DB) *User {
	t.Helper()
	user, err := db.CreateUser(ctx, User{ID: "usr_actor", Username: "alice", Role: auth.RoleMember, Status: auth.StatusActive})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AddAccess(ctx, AccessLog{
		ID: "acc_one", UserID: user.ID, Action: "proxy_access", Target: "opencode",
		TargetName: "OpenCode", Detail: `method=GET; path=/api/info; remote=127.0.0.1; result=allowed`, CreatedAt: 101,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.AddAccess(ctx, AccessLog{
		ID: "acc_two", UserID: user.ID, Action: "secret_request", Target: "git.example.test",
		TargetName: "git.example.test", Detail: "method=GET; path=/repo; status=200", CreatedAt: 202,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.AddAudit(ctx, AuditLog{ID: "aud_state", UserID: user.ID, Action: "user_disable", Target: user.ID, TargetName: "alice", CreatedAt: 303}); err != nil {
		t.Fatal(err)
	}
	return &user
}

func verifyAccessLogRow(t *testing.T, logs []AccessLog, userID string) {
	t.Helper()
	if logs[1].UserID != userID || logs[1].ActorName != "alice" || logs[1].Action != "proxy_access" || logs[1].Target != "opencode" || logs[1].TargetName != "OpenCode" || logs[1].CreatedAt != 101 {
		t.Fatalf("access row = %+v", logs[1])
	}
}

func verifyAccessLogRoundTrip(t *testing.T, ctx context.Context, db *DB, user *User) {
	t.Helper()
	logs, err := db.ListAccess(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 2 || logs[0].ID != "acc_two" || logs[1].ID != "acc_one" {
		t.Fatalf("access logs = %+v", logs)
	}
	verifyAccessLogRow(t, logs, user.ID)
	audits, err := db.ListAudit(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(audits) != 1 || audits[0].ID != "aud_state" {
		t.Fatalf("audit logs = %+v", audits)
	}
	if len(logs) == 1 && logs[0].ID == "aud_state" {
		t.Fatal("audit row leaked into access log")
	}
}

func TestAccessLogRoundTrip(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	user := seedAccessLogRoundTrip(t, ctx, db)
	verifyAccessLogRoundTrip(t, ctx, db, user)
}

func insertLegacyAuditRow(t *testing.T, ctx context.Context, db *DB, userID, id, action, target, targetName, detail string, createdAt int64) {
	t.Helper()
	if _, err := db.conn.ExecContext(ctx, `INSERT INTO audit_logs(id,user_id,action,target,target_name,detail,created_at) VALUES(?,?,?,?,?,?,?)`,
		id, userID, action, target, targetName, detail, createdAt); err != nil {
		t.Fatal(err)
	}
}

func seedLegacyAccessLogs(t *testing.T, ctx context.Context, db *DB, userID string) {
	t.Helper()
	insertLegacyAuditRow(t, ctx, db, userID, "aud_old_proxy", "proxy_access", "opencode", "OpenCode", "method=GET; path=/api/info", 10)
	insertLegacyAuditRow(t, ctx, db, userID, "aud_old_basic", "basic_auth_access", "opencode", "", "method=GET; path=/api/info; result=allowed", 20)
	insertLegacyAuditRow(t, ctx, db, userID, "aud_old_secret", "secret_request", "git.example.test", "git.example.test", "status=200", 30)
	insertLegacyAuditRow(t, ctx, db, userID, "aud_old_download", "transfer_download", "ins_gone", "alice / opencode", `name="a.txt"; size=1`, 40)
	insertLegacyAuditRow(t, ctx, db, userID, "aud_old_list", "transfer_list", "ins_gone", "alice / opencode", "files=1", 50)
	insertLegacyAuditRow(t, ctx, db, userID, "aud_old_upload", "transfer_upload", "ins_gone", "alice / opencode", `name="a.txt"; size=1`, 60)
	insertLegacyAuditRow(t, ctx, db, userID, "aud_old_state", "user_disable", userID, "", "", 70)
}

func migrateTwice(t *testing.T, db *DB) {
	t.Helper()
	if err := db.migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	// A second run must be a no-op: no duplicates and no loss of state rows.
	if err := db.migrate(); err != nil {
		t.Fatalf("second migrate: %v", err)
	}
}

func listMigratedAccessLogs(t *testing.T, ctx context.Context, db *DB) ([]AccessLog, map[string]AccessLog) {
	t.Helper()
	access, err := db.ListAccess(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(access) != 5 {
		t.Fatalf("migrated access rows = %d: %+v", len(access), access)
	}
	byID := make(map[string]AccessLog, len(access))
	for _, row := range access {
		byID[row.ID] = row
	}
	return access, byID
}

func verifyMigratedAccessLogDetails(t *testing.T, byID map[string]AccessLog) {
	t.Helper()
	if row := byID["aud_old_proxy"]; row.Action != "proxy_access" || row.TargetName != "OpenCode" || row.ActorName != "alice" || row.Detail != "method=GET; path=/api/info" {
		t.Fatalf("migrated proxy row = %+v", row)
	}
	if row := byID["aud_old_basic"]; row.TargetName != "" || row.ActorName != "alice" {
		t.Fatalf("migrated basic row = %+v", row)
	}
	if row := byID["aud_old_download"]; row.TargetName != "alice / opencode" {
		t.Fatalf("migrated download kept target name = %+v", row)
	}
}

func verifyMigratedAccessLogMembership(t *testing.T, access []AccessLog, byID map[string]AccessLog) {
	t.Helper()
	for _, id := range []string{"aud_old_secret", "aud_old_list"} {
		if _, ok := byID[id]; !ok {
			t.Fatalf("missing migrated row %s: %+v", id, access)
		}
	}
	if _, ok := byID["aud_old_upload"]; ok {
		t.Fatal("transfer_upload must stay in the audit log")
	}
	if _, ok := byID["aud_old_state"]; ok {
		t.Fatal("state-change audit row moved to access log")
	}
}

func verifyMigratedAuditLogs(t *testing.T, ctx context.Context, db *DB) {
	t.Helper()
	audits, err := db.ListAudit(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	auditByID := make(map[string]AuditLog, len(audits))
	for _, row := range audits {
		auditByID[row.ID] = row
	}
	if len(audits) != 2 {
		t.Fatalf("remaining audit rows = %d: %+v", len(audits), audits)
	}
	if row := auditByID["aud_old_upload"]; row.Action != "transfer_upload" || row.TargetName != "alice / opencode" {
		t.Fatalf("retained upload row = %+v", row)
	}
	if row := auditByID["aud_old_state"]; row.Action != "user_disable" || row.TargetName != "alice" {
		t.Fatalf("retained state row = %+v", row)
	}
}

func TestAccessLogMigration(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	user, err := db.CreateUser(ctx, User{ID: "usr_alice", Username: "alice", Role: auth.RoleMember, Status: auth.StatusActive})
	if err != nil {
		t.Fatal(err)
	}
	// Rows written before the split: access kinds and state changes share the
	// audit table, and legacy rows have no target_name.
	seedLegacyAccessLogs(t, ctx, db, user.ID)
	migrateTwice(t, db)
	access, byID := listMigratedAccessLogs(t, ctx, db)
	verifyMigratedAccessLogDetails(t, byID)
	verifyMigratedAccessLogMembership(t, access, byID)
	verifyMigratedAuditLogs(t, ctx, db)
}

func requireRetentionDefaults(t *testing.T) {
	t.Helper()
	if DefaultAuditRetention != 180*24*time.Hour {
		t.Fatalf("DefaultAuditRetention = %v", DefaultAuditRetention)
	}
	if DefaultAccessRetention != 72*time.Hour {
		t.Fatalf("DefaultAccessRetention = %v", DefaultAccessRetention)
	}
}

func addAuditAt(t *testing.T, ctx context.Context, db *DB, id string, createdAt int64) {
	t.Helper()
	if err := db.AddAudit(ctx, AuditLog{ID: id, Action: "user_disable", CreatedAt: createdAt}); err != nil {
		t.Fatal(err)
	}
}

func addAccessAt(t *testing.T, ctx context.Context, db *DB, id string, createdAt int64) {
	t.Helper()
	if err := db.AddAccess(ctx, AccessLog{ID: id, Action: "proxy_access", CreatedAt: createdAt}); err != nil {
		t.Fatal(err)
	}
}

func loadAuditIDs(t *testing.T, ctx context.Context, db *DB) ([]AuditLog, map[string]bool) {
	t.Helper()
	audits, err := db.ListAudit(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, row := range audits {
		ids[row.ID] = true
	}
	return audits, ids
}

func loadAccessIDs(t *testing.T, ctx context.Context, db *DB) ([]AccessLog, map[string]bool) {
	t.Helper()
	access, err := db.ListAccess(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, row := range access {
		ids[row.ID] = true
	}
	return access, ids
}

func verifyDefaultRetentionCleanup(t *testing.T, ctx context.Context, db *DB, nowTS, day int64) {
	t.Helper()
	// Default windows: audit 180 days, access 72 hours.
	addAuditAt(t, ctx, db, "aud_old", nowTS-181*day)
	addAuditAt(t, ctx, db, "aud_keep", nowTS-179*day)
	addAuditAt(t, ctx, db, "aud_mid", nowTS-3*day) // ~72h+ -> deleted from access but kept in audit
	addAccessAt(t, ctx, db, "acc_old", nowTS-73*3600)
	addAccessAt(t, ctx, db, "acc_keep", nowTS-71*3600)
	addAccessAt(t, ctx, db, "acc_keep_recent", nowTS-1*3600)
	if err := db.Cleanup(ctx); err != nil {
		t.Fatal(err)
	}
	audits, auditIDs := loadAuditIDs(t, ctx, db)
	if auditIDs["aud_old"] || !auditIDs["aud_keep"] || !auditIDs["aud_mid"] {
		t.Fatalf("default audit cleanup = %+v", audits)
	}
	access, accessIDs := loadAccessIDs(t, ctx, db)
	if accessIDs["acc_old"] || !accessIDs["acc_keep"] || !accessIDs["acc_keep_recent"] {
		t.Fatalf("default access cleanup = %+v", access)
	}
}

func verifyZeroAuditRetentionCleanup(t *testing.T, ctx context.Context, db *DB, nowTS, day int64) {
	t.Helper()
	// 0 audit retention means keep indefinitely; access is bounded separately.
	db.SetRetention(0, 24*time.Hour)
	addAuditAt(t, ctx, db, "aud_ancient", nowTS-400*day)
	addAccessAt(t, ctx, db, "acc_25h", nowTS-25*3600)
	addAccessAt(t, ctx, db, "acc_23h", nowTS-23*3600)
	if err := db.Cleanup(ctx); err != nil {
		t.Fatal(err)
	}
	audits, auditIDs := loadAuditIDs(t, ctx, db)
	if !auditIDs["aud_ancient"] {
		t.Fatalf("audit with retention 0 was deleted: %+v", audits)
	}
	access, accessIDs := loadAccessIDs(t, ctx, db)
	if accessIDs["acc_25h"] || !accessIDs["acc_23h"] {
		t.Fatalf("24h access cleanup = %+v", access)
	}
}

func verifyFallbackAccessRetentionCleanup(t *testing.T, ctx context.Context, db *DB, nowTS, day int64) {
	t.Helper()
	// Non-positive access retention falls back to the default so access rows
	// never grow without bound.
	db.SetRetention(0, 0)
	addAccessAt(t, ctx, db, "acc_fallback", nowTS-73*3600)
	if err := db.Cleanup(ctx); err != nil {
		t.Fatal(err)
	}
	access, accessIDs := loadAccessIDs(t, ctx, db)
	if accessIDs["acc_fallback"] {
		t.Fatalf("non-positive access retention did not fall back to default: %+v", access)
	}
}

func TestCleanupHonorsAuditAndAccessRetention(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	nowTS := now()
	day := int64((24 * time.Hour) / time.Second)
	requireRetentionDefaults(t)
	verifyDefaultRetentionCleanup(t, ctx, db, nowTS, day)
	verifyZeroAuditRetentionCleanup(t, ctx, db, nowTS, day)
	verifyFallbackAccessRetentionCleanup(t, ctx, db, nowTS, day)
}
