package store

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/ids"
)

func createPasskeyUser(t *testing.T, db *DB, username string) string {
	t.Helper()
	userID, err := ids.New("usr")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateUser(context.Background(), User{ID: userID, Username: username, Role: auth.RoleMember, Status: auth.StatusActive}); err != nil {
		t.Fatal(err)
	}
	return userID
}

type webAuthnCredentialFixture struct {
	userID, otherID, rowID string
	credentialID           []byte
}

func seedWebAuthnCredential(t *testing.T, ctx context.Context, db *DB) webAuthnCredentialFixture {
	t.Helper()
	f := webAuthnCredentialFixture{
		userID:       createPasskeyUser(t, db, "alice"),
		otherID:      createPasskeyUser(t, db, "bob"),
		credentialID: []byte{1, 2, 3, 4, 5},
	}
	f.rowID, _ = ids.New("wak")
	created, err := db.CreateWebAuthnCredential(ctx, WebAuthnCredential{
		ID:              f.rowID,
		UserID:          f.userID,
		CredentialID:    f.credentialID,
		PublicKey:       []byte("public-key"),
		AttestationType: "none",
		Transports:      []string{"internal", "hybrid"},
		Flags:           0x45,
		SignCount:       7,
		DisplayName:     "Laptop",
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if created.CreatedAt == 0 {
		t.Fatal("created_at was not set")
	}
	return f
}

func verifyWebAuthnCredentialList(t *testing.T, ctx context.Context, db *DB, f webAuthnCredentialFixture) {
	t.Helper()
	list, err := db.ListWebAuthnCredentialsByUser(ctx, f.userID)
	if err != nil || len(list) != 1 {
		t.Fatalf("list = %v, %v", list, err)
	}
	if list[0].DisplayName != "Laptop" || !bytes.Equal(list[0].PublicKey, []byte("public-key")) {
		t.Fatalf("unexpected credential: %+v", list[0])
	}
	if len(list[0].Transports) != 2 || list[0].Transports[0] != "internal" || list[0].Transports[1] != "hybrid" {
		t.Fatalf("transports = %v", list[0].Transports)
	}
}

func verifyWebAuthnCredentialLookupAndUsage(t *testing.T, ctx context.Context, db *DB, f webAuthnCredentialFixture) {
	t.Helper()
	byID, err := db.GetWebAuthnCredential(ctx, f.rowID)
	if err != nil || byID.SignCount != 7 || byID.Flags != 0x45 {
		t.Fatalf("get by id = %+v, %v", byID, err)
	}
	byCredential, err := db.GetWebAuthnCredentialByCredentialID(ctx, f.credentialID)
	if err != nil || byCredential.ID != f.rowID {
		t.Fatalf("get by credential id = %+v, %v", byCredential, err)
	}

	if err := db.UpdateWebAuthnCredentialUsage(ctx, f.credentialID, 9, 0x55, 1234); err != nil {
		t.Fatalf("update usage: %v", err)
	}
	updated, err := db.GetWebAuthnCredential(ctx, f.rowID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.SignCount != 9 || updated.Flags != 0x55 || updated.LastUsedAt != 1234 {
		t.Fatalf("updated = %+v", updated)
	}
}

func verifyWebAuthnCredentialDelete(t *testing.T, ctx context.Context, db *DB, f webAuthnCredentialFixture) {
	t.Helper()
	if err := db.DeleteWebAuthnCredential(ctx, f.rowID, f.otherID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete another user's credential error = %v", err)
	}
	if err := db.DeleteWebAuthnCredential(ctx, f.rowID, f.userID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := db.GetWebAuthnCredential(ctx, f.rowID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get after delete error = %v", err)
	}
}

func TestWebAuthnCredentialCRUD(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	f := seedWebAuthnCredential(t, ctx, db)
	verifyWebAuthnCredentialList(t, ctx, db, f)
	verifyWebAuthnCredentialLookupAndUsage(t, ctx, db, f)
	verifyWebAuthnCredentialDelete(t, ctx, db, f)
}

func TestWebAuthnCredentialIDIsUnique(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	userID := createPasskeyUser(t, db, "alice")
	credential := WebAuthnCredential{
		ID:           "wak_one",
		UserID:       userID,
		CredentialID: []byte("same"),
		PublicKey:    []byte("key"),
	}
	if _, err := db.CreateWebAuthnCredential(ctx, credential); err != nil {
		t.Fatal(err)
	}
	credential.ID = "wak_two"
	if _, err := db.CreateWebAuthnCredential(ctx, credential); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate credential id error = %v", err)
	}
}

func TestWebAuthnCeremonyLifecycle(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	userID := createPasskeyUser(t, db, "alice")

	if err := db.CreateWebAuthnCeremony(ctx, WebAuthnCeremony{
		TokenHash:   "hash",
		UserID:      userID,
		Kind:        "register",
		SessionData: []byte(`{"challenge":"abc"}`),
		ExpiresAt:   time.Now().Add(time.Minute).Unix(),
	}); err != nil {
		t.Fatalf("create: %v", err)
	}
	ceremony, err := db.GetWebAuthnCeremony(ctx, "hash")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if ceremony.UserID != userID || ceremony.Kind != "register" || !bytes.Contains(ceremony.SessionData, []byte("abc")) {
		t.Fatalf("unexpected ceremony: %+v", ceremony)
	}
	if err := db.DeleteWebAuthnCeremony(ctx, "hash"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetWebAuthnCeremony(ctx, "hash"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("get after delete error = %v", err)
	}

	if err := db.CreateWebAuthnCeremony(ctx, WebAuthnCeremony{
		TokenHash:   "consume",
		UserID:      userID,
		Kind:        "register",
		SessionData: []byte(`{}`),
		ExpiresAt:   time.Now().Add(time.Minute).Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ConsumeWebAuthnCeremony(ctx, "consume"); err != nil {
		t.Fatalf("first consume: %v", err)
	}
	if _, err := db.ConsumeWebAuthnCeremony(ctx, "consume"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("second consume error = %v", err)
	}

	if err := db.CreateWebAuthnCeremony(ctx, WebAuthnCeremony{
		TokenHash:   "expired",
		Kind:        "login",
		SessionData: []byte(`{}`),
		ExpiresAt:   time.Now().Add(-time.Second).Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetWebAuthnCeremony(ctx, "expired"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expired ceremony error = %v", err)
	}
}

func TestWebAuthnCeremonyCleanup(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if err := db.CreateWebAuthnCeremony(ctx, WebAuthnCeremony{
		TokenHash:   "expired",
		Kind:        "login",
		SessionData: []byte(`{}`),
		ExpiresAt:   time.Now().Add(-time.Second).Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Cleanup(ctx); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	if _, err := db.GetWebAuthnCeremony(ctx, "expired"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expired ceremony error = %v", err)
	}
}
