package store

import (
	"context"
	"path/filepath"
	"testing"
)

func createLLMKeyTestUser(t *testing.T, ctx context.Context, db *DB, id, username string) {
	t.Helper()
	if _, err := db.CreateUser(ctx, User{ID: id, Username: username, Role: "member", Status: "active"}); err != nil {
		t.Fatal(err)
	}
}

func verifyLLMKeySaveAndGet(t *testing.T, ctx context.Context, db *DB, record UserLLMKey) {
	t.Helper()
	if err := db.SaveUserLLMKey(ctx, record); err != nil {
		t.Fatal(err)
	}
	got, err := db.GetUserLLMKey(ctx, "usr_1")
	if err != nil {
		t.Fatal(err)
	}
	if got.RemoteKeyID != record.RemoteKeyID || got.SecretEnc != record.SecretEnc || got.State != "ready" {
		t.Fatalf("got %+v", got)
	}
}

func verifyLLMKeyStateAndReplacement(t *testing.T, ctx context.Context, db *DB, record UserLLMKey) {
	t.Helper()
	if err := db.SetUserLLMKeyState(ctx, "usr_1", "disabled"); err != nil {
		t.Fatal(err)
	}
	got, _ := db.GetUserLLMKey(ctx, "usr_1")
	if got.State != "disabled" {
		t.Fatalf("state = %q", got.State)
	}
	// Saving again replaces the row.
	record.RemoteKeyID = "key_2"
	if err := db.SaveUserLLMKey(ctx, record); err != nil {
		t.Fatal(err)
	}
	keys, err := db.ListUserLLMKeys(ctx)
	if err != nil || len(keys) != 1 || keys[0].RemoteKeyID != "key_2" {
		t.Fatalf("keys = %+v err=%v", keys, err)
	}
}

func verifyLLMKeyDelete(t *testing.T, ctx context.Context, db *DB) {
	t.Helper()
	if err := db.DeleteUserLLMKey(ctx, "usr_1"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetUserLLMKey(ctx, "usr_1"); err == nil {
		t.Fatal("record survived delete")
	}
}

func TestUserLLMKeyRoundTrip(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "gateway.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	createLLMKeyTestUser(t, ctx, db, "usr_1", "alice")
	record := UserLLMKey{
		UserID:       "usr_1",
		RemoteUserID: "niwari-usr_1",
		RemoteKeyID:  "key_1",
		SecretEnc:    "encrypted",
		KeyPrefix:    "tk-abc",
		BudgetID:     "niwari-usr_1-budget",
		State:        "ready",
	}
	verifyLLMKeySaveAndGet(t, ctx, db, record)
	verifyLLMKeyStateAndReplacement(t, ctx, db, record)
	verifyLLMKeyDelete(t, ctx, db)
}

func TestUserLLMKeyCascadesWithUser(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "gateway.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	if _, err := db.CreateUser(ctx, User{ID: "usr_2", Username: "bob", Role: "member", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveUserLLMKey(ctx, UserLLMKey{UserID: "usr_2", RemoteUserID: "r", RemoteKeyID: "k", SecretEnc: "e"}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.conn.ExecContext(ctx, `DELETE FROM users WHERE id=?`, "usr_2"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetUserLLMKey(ctx, "usr_2"); err == nil {
		t.Fatal("credential survived its user")
	}
}

func requireLLMBudgetUnset(t *testing.T, ctx context.Context, db *DB, userID, format string) {
	t.Helper()
	_, ok, err := db.GetUserLLMBudget(ctx, userID)
	if err != nil || ok {
		t.Fatalf(format, ok, err)
	}
}

func requireLLMBudgetValue(t *testing.T, ctx context.Context, db *DB, userID, format string, want float64) {
	t.Helper()
	got, ok, err := db.GetUserLLMBudget(ctx, userID)
	if err != nil || !ok || got != want {
		t.Fatalf(format, got, ok, err)
	}
}

func setLLMBudgetRequired(t *testing.T, ctx context.Context, db *DB, userID string, budget *float64) {
	t.Helper()
	if err := db.SetUserLLMBudget(ctx, userID, budget); err != nil {
		t.Fatal(err)
	}
}

func TestUserLLMBudgetOverrideRoundTrip(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "gateway.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	createLLMKeyTestUser(t, ctx, db, "usr_budget", "alice")
	requireLLMBudgetUnset(t, ctx, db, "usr_budget", "initial override = ok:%v err:%v, want unset")
	budget := 12.5
	setLLMBudgetRequired(t, ctx, db, "usr_budget", &budget)
	requireLLMBudgetValue(t, ctx, db, "usr_budget", "override = %v ok:%v err:%v", budget)
	zero := 0.0
	setLLMBudgetRequired(t, ctx, db, "usr_budget", &zero)
	requireLLMBudgetValue(t, ctx, db, "usr_budget", "zero override = %v ok:%v err:%v", 0)
	negative := -1.0
	if err := db.SetUserLLMBudget(ctx, "usr_budget", &negative); err == nil {
		t.Fatal("negative budget accepted")
	}
	setLLMBudgetRequired(t, ctx, db, "usr_budget", nil)
	requireLLMBudgetUnset(t, ctx, db, "usr_budget", "cleared override = ok:%v err:%v, want unset")

	// Deleting the user removes the override row too.
	setLLMBudgetRequired(t, ctx, db, "usr_budget", &budget)
	if err := db.DeleteUser(ctx, "usr_budget"); err != nil {
		t.Fatal(err)
	}
	requireLLMBudgetUnset(t, ctx, db, "usr_budget", "override survived user deletion: ok:%v err:%v")
}
