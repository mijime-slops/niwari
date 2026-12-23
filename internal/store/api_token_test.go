package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/ids"
)

type apiTokenFixture struct {
	userID, otherID       string
	firstID, secondID     string
	firstHash, secondHash string
	expiredHash           string
}

func seedAPITokenFixture(t *testing.T, ctx context.Context, db *DB) apiTokenFixture {
	t.Helper()
	var f apiTokenFixture
	f.userID, _ = ids.New("usr")
	f.otherID, _ = ids.New("usr")
	for _, u := range []User{
		{ID: f.userID, Username: "alice", Role: auth.RoleMember, Status: auth.StatusActive},
		{ID: f.otherID, Username: "bob", Role: auth.RoleMember, Status: auth.StatusActive},
	} {
		if _, err := db.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
	}

	f.firstID, _ = ids.New("tok")
	f.secondID, _ = ids.New("tok")
	f.firstHash = auth.HashToken("first-token")
	f.secondHash = auth.HashToken("second-token")
	f.expiredHash = auth.HashToken("expired-token")
	if err := db.CreateAPIToken(ctx, APIToken{ID: f.firstID, UserID: f.userID, Name: "laptop", TokenHash: f.firstHash}); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateAPIToken(ctx, APIToken{ID: f.secondID, UserID: f.userID, Name: "ci", TokenHash: f.secondHash, CreatedBy: f.otherID, CreatedByAdmin: true}); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateAPIToken(ctx, APIToken{ID: f.firstID + "x", UserID: f.userID, Name: "dup", TokenHash: f.firstHash}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate token hash error = %v, want ErrConflict", err)
	}
	if err := db.CreateAPIToken(ctx, APIToken{ID: "expired", UserID: f.userID, Name: "old", TokenHash: f.expiredHash, ExpiresAt: time.Now().Add(-time.Minute).Unix()}); err != nil {
		t.Fatal(err)
	}
	return f
}

func verifyAPITokenLookupAndDeleteGuards(t *testing.T, ctx context.Context, db *DB, f apiTokenFixture) {
	t.Helper()
	got, err := db.GetAPITokenByTokenHash(ctx, f.firstHash)
	if err != nil || got.ID != f.firstID || got.UserID != f.userID || got.Name != "laptop" || got.TokenHash != f.firstHash {
		t.Fatalf("GetAPITokenByTokenHash = %+v err=%v", got, err)
	}
	issued, err := db.GetAPIToken(ctx, f.userID, f.secondID)
	if err != nil || issued.CreatedBy != f.otherID || !issued.CreatedByAdmin {
		t.Fatalf("GetAPIToken provenance = %+v err=%v", issued, err)
	}
	if _, err := db.GetAPIToken(ctx, f.otherID, f.secondID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("foreign GetAPIToken error = %v, want ErrNotFound", err)
	}
	if err := db.DeleteAPIToken(ctx, f.userID, f.secondID); !errors.Is(err, ErrTokenActive) {
		t.Fatalf("active delete error = %v, want ErrTokenActive", err)
	}
	if err := db.DeleteAPIToken(ctx, f.otherID, f.firstID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("foreign delete error = %v, want ErrNotFound", err)
	}
	if _, err := db.GetAPITokenByTokenHash(ctx, auth.HashToken("missing")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing token error = %v, want ErrNotFound", err)
	}
	if _, err := db.GetAPITokenByTokenHash(ctx, f.expiredHash); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expired token error = %v, want ErrInvalidToken", err)
	}
}

func verifyAPITokenTouchAndRevoke(t *testing.T, ctx context.Context, db *DB, f apiTokenFixture) {
	t.Helper()
	if err := db.TouchAPIToken(ctx, f.firstID, 123456); err != nil {
		t.Fatal(err)
	}
	use, err := db.GetAPITokenByTokenHash(ctx, f.firstHash)
	if err != nil || use.LastUsedAt != 123456 {
		t.Fatalf("after touch = %+v err=%v", use, err)
	}

	// Another user's revocation attempt cannot touch the owner's token.
	if err := db.RevokeAPIToken(ctx, f.otherID, f.firstID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("foreign revoke error = %v, want ErrNotFound", err)
	}
	if _, err := db.GetAPITokenByTokenHash(ctx, f.firstHash); err != nil {
		t.Fatalf("foreign revoke changed token: %v", err)
	}
	if err := db.RevokeAPIToken(ctx, f.userID, f.firstID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetAPITokenByTokenHash(ctx, f.firstHash); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("revoked token error = %v, want ErrInvalidToken", err)
	}
	if err := db.RevokeAPIToken(ctx, f.userID, f.firstID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second revoke error = %v, want ErrNotFound", err)
	}
}

func verifyAPITokenList(t *testing.T, ctx context.Context, db *DB, f apiTokenFixture) {
	t.Helper()
	listed, err := db.ListAPITokensByUser(ctx, f.userID)
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 3 {
		t.Fatalf("listed tokens = %+v", listed)
	}
	for _, token := range listed {
		if token.TokenHash != "" {
			t.Fatalf("list exposed token hash: %+v", token)
		}
		if token.ID == f.firstID && token.RevokedAt == 0 {
			t.Fatalf("revoked token lost revoked_at: %+v", token)
		}
		if token.ID == f.secondID && (token.CreatedBy != f.otherID || !token.CreatedByAdmin) {
			t.Fatalf("admin-issued token lost provenance: %+v", token)
		}
	}
}

func verifyAPITokenCleanup(t *testing.T, ctx context.Context, db *DB, f apiTokenFixture) {
	t.Helper()
	// Expired rows stay visible after Cleanup so the list can show them and
	// let the owner or an admin delete the record. Authentication still
	// rejects them.
	if err := db.Cleanup(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetAPITokenByTokenHash(ctx, f.expiredHash); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expired token after cleanup error = %v, want ErrInvalidToken", err)
	}
	if _, err := db.GetAPIToken(ctx, f.userID, "expired"); err != nil {
		t.Fatalf("expired token was purged by cleanup: %v", err)
	}
	if _, err := db.GetAPITokenByTokenHash(ctx, f.secondHash); err != nil {
		t.Fatalf("active token after cleanup: %v", err)
	}
}

func verifyAPITokenDeletion(t *testing.T, ctx context.Context, db *DB, f apiTokenFixture) {
	t.Helper()
	// Expired and revoked tokens can be deleted; deletion removes the record.
	if err := db.DeleteAPIToken(ctx, f.userID, "expired"); err != nil {
		t.Fatalf("delete expired token: %v", err)
	}
	if _, err := db.GetAPIToken(ctx, f.userID, "expired"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired token after delete error = %v, want ErrNotFound", err)
	}
	if err := db.DeleteAPIToken(ctx, f.userID, "expired"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete error = %v, want ErrNotFound", err)
	}
	if err := db.DeleteAPIToken(ctx, f.userID, f.firstID); err != nil {
		t.Fatalf("delete revoked token: %v", err)
	}
	if _, err := db.GetAPIToken(ctx, f.userID, f.firstID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked token after delete error = %v, want ErrNotFound", err)
	}
}

func verifyAPITokenUserCascade(t *testing.T, ctx context.Context, db *DB, f apiTokenFixture) {
	t.Helper()
	// Deleting the owning user removes every remaining token for that user.
	if err := db.DeleteUser(ctx, f.userID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetAPITokenByTokenHash(ctx, f.secondHash); !errors.Is(err, ErrNotFound) {
		t.Fatalf("token after user delete error = %v, want ErrNotFound", err)
	}
}

func TestAPITokenLifecycle(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	f := seedAPITokenFixture(t, ctx, db)
	verifyAPITokenLookupAndDeleteGuards(t, ctx, db, f)
	verifyAPITokenTouchAndRevoke(t, ctx, db, f)
	verifyAPITokenList(t, ctx, db, f)
	verifyAPITokenCleanup(t, ctx, db, f)
	verifyAPITokenDeletion(t, ctx, db, f)
	verifyAPITokenUserCascade(t, ctx, db, f)
}
