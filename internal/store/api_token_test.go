package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/ids"
)

func TestAPITokenLifecycle(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()

	userID, _ := ids.New("usr")
	otherID, _ := ids.New("usr")
	for _, u := range []User{
		{ID: userID, Username: "alice", Role: auth.RoleMember, Status: auth.StatusActive},
		{ID: otherID, Username: "bob", Role: auth.RoleMember, Status: auth.StatusActive},
	} {
		if _, err := db.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
	}

	firstID, _ := ids.New("tok")
	secondID, _ := ids.New("tok")
	firstHash := auth.HashToken("first-token")
	secondHash := auth.HashToken("second-token")
	expiredHash := auth.HashToken("expired-token")
	if err := db.CreateAPIToken(ctx, APIToken{ID: firstID, UserID: userID, Name: "laptop", TokenHash: firstHash}); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateAPIToken(ctx, APIToken{ID: secondID, UserID: userID, Name: "ci", TokenHash: secondHash, CreatedBy: otherID, CreatedByAdmin: true}); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateAPIToken(ctx, APIToken{ID: firstID + "x", UserID: userID, Name: "dup", TokenHash: firstHash}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate token hash error = %v, want ErrConflict", err)
	}
	if err := db.CreateAPIToken(ctx, APIToken{ID: "expired", UserID: userID, Name: "old", TokenHash: expiredHash, ExpiresAt: time.Now().Add(-time.Minute).Unix()}); err != nil {
		t.Fatal(err)
	}

	got, err := db.GetAPITokenByTokenHash(ctx, firstHash)
	if err != nil || got.ID != firstID || got.UserID != userID || got.Name != "laptop" || got.TokenHash != firstHash {
		t.Fatalf("GetAPITokenByTokenHash = %+v err=%v", got, err)
	}
	issued, err := db.GetAPIToken(ctx, userID, secondID)
	if err != nil || issued.CreatedBy != otherID || !issued.CreatedByAdmin {
		t.Fatalf("GetAPIToken provenance = %+v err=%v", issued, err)
	}
	if _, err := db.GetAPIToken(ctx, otherID, secondID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("foreign GetAPIToken error = %v, want ErrNotFound", err)
	}
	if err := db.DeleteAPIToken(ctx, userID, secondID); !errors.Is(err, ErrTokenActive) {
		t.Fatalf("active delete error = %v, want ErrTokenActive", err)
	}
	if err := db.DeleteAPIToken(ctx, otherID, firstID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("foreign delete error = %v, want ErrNotFound", err)
	}
	if _, err := db.GetAPITokenByTokenHash(ctx, auth.HashToken("missing")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing token error = %v, want ErrNotFound", err)
	}
	if _, err := db.GetAPITokenByTokenHash(ctx, expiredHash); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expired token error = %v, want ErrInvalidToken", err)
	}

	if err := db.TouchAPIToken(ctx, firstID, 123456); err != nil {
		t.Fatal(err)
	}
	use, err := db.GetAPITokenByTokenHash(ctx, firstHash)
	if err != nil || use.LastUsedAt != 123456 {
		t.Fatalf("after touch = %+v err=%v", use, err)
	}

	// Another user's revocation attempt cannot touch the owner's token.
	if err := db.RevokeAPIToken(ctx, otherID, firstID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("foreign revoke error = %v, want ErrNotFound", err)
	}
	if _, err := db.GetAPITokenByTokenHash(ctx, firstHash); err != nil {
		t.Fatalf("foreign revoke changed token: %v", err)
	}
	if err := db.RevokeAPIToken(ctx, userID, firstID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetAPITokenByTokenHash(ctx, firstHash); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("revoked token error = %v, want ErrInvalidToken", err)
	}
	if err := db.RevokeAPIToken(ctx, userID, firstID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second revoke error = %v, want ErrNotFound", err)
	}

	listed, err := db.ListAPITokensByUser(ctx, userID)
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
		if token.ID == firstID && token.RevokedAt == 0 {
			t.Fatalf("revoked token lost revoked_at: %+v", token)
		}
		if token.ID == secondID && (token.CreatedBy != otherID || !token.CreatedByAdmin) {
			t.Fatalf("admin-issued token lost provenance: %+v", token)
		}
	}

	// Expired rows stay visible after Cleanup so the list can show them and
	// let the owner or an admin delete the record. Authentication still
	// rejects them.
	if err := db.Cleanup(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetAPITokenByTokenHash(ctx, expiredHash); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expired token after cleanup error = %v, want ErrInvalidToken", err)
	}
	if _, err := db.GetAPIToken(ctx, userID, "expired"); err != nil {
		t.Fatalf("expired token was purged by cleanup: %v", err)
	}
	if _, err := db.GetAPITokenByTokenHash(ctx, secondHash); err != nil {
		t.Fatalf("active token after cleanup: %v", err)
	}

	// Expired and revoked tokens can be deleted; deletion removes the record.
	if err := db.DeleteAPIToken(ctx, userID, "expired"); err != nil {
		t.Fatalf("delete expired token: %v", err)
	}
	if _, err := db.GetAPIToken(ctx, userID, "expired"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired token after delete error = %v, want ErrNotFound", err)
	}
	if err := db.DeleteAPIToken(ctx, userID, "expired"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete error = %v, want ErrNotFound", err)
	}
	if err := db.DeleteAPIToken(ctx, userID, firstID); err != nil {
		t.Fatalf("delete revoked token: %v", err)
	}
	if _, err := db.GetAPIToken(ctx, userID, firstID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked token after delete error = %v, want ErrNotFound", err)
	}

	// Deleting the owning user removes every remaining token for that user.
	if err := db.DeleteUser(ctx, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetAPITokenByTokenHash(ctx, secondHash); !errors.Is(err, ErrNotFound) {
		t.Fatalf("token after user delete error = %v, want ErrNotFound", err)
	}
}
