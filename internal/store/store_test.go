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
