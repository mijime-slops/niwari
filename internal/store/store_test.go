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
		id := fmt.Sprintf("aud_%s", action)
		if err := db.AddAudit(ctx, AuditLog{ID: id, UserID: "usr_test", Action: action, Detail: detail}); err != nil {
			t.Fatal(err)
		}
		logs, err := db.ListAudit(ctx, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(logs) != 1 || logs[0].Action != action || logs[0].Detail != detail {
			t.Fatalf("audit logs = %+v", logs)
		}
	})
}
