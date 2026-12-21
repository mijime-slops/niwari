package store

import (
	"context"
	"path/filepath"
	"testing"
)

func TestUserLLMKeyRoundTrip(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "gateway.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	if _, err := db.CreateUser(ctx, User{ID: "usr_1", Username: "alice", Role: "member", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	record := UserLLMKey{
		UserID:       "usr_1",
		RemoteUserID: "niwari-usr_1",
		RemoteKeyID:  "key_1",
		SecretEnc:    "encrypted",
		KeyPrefix:    "tk-abc",
		BudgetID:     "niwari-usr_1-budget",
		State:        "ready",
	}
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
	if err := db.SetUserLLMKeyState(ctx, "usr_1", "disabled"); err != nil {
		t.Fatal(err)
	}
	got, _ = db.GetUserLLMKey(ctx, "usr_1")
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
	if err := db.DeleteUserLLMKey(ctx, "usr_1"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetUserLLMKey(ctx, "usr_1"); err == nil {
		t.Fatal("record survived delete")
	}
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

func TestUserLLMBudgetOverrideRoundTrip(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "gateway.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	if _, err := db.CreateUser(ctx, User{ID: "usr_budget", Username: "alice", Role: "member", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := db.GetUserLLMBudget(ctx, "usr_budget"); err != nil || ok {
		t.Fatalf("initial override = ok:%v err:%v, want unset", ok, err)
	}
	budget := 12.5
	if err := db.SetUserLLMBudget(ctx, "usr_budget", &budget); err != nil {
		t.Fatal(err)
	}
	got, ok, err := db.GetUserLLMBudget(ctx, "usr_budget")
	if err != nil || !ok || got != budget {
		t.Fatalf("override = %v ok:%v err:%v", got, ok, err)
	}
	zero := 0.0
	if err := db.SetUserLLMBudget(ctx, "usr_budget", &zero); err != nil {
		t.Fatal(err)
	}
	got, ok, err = db.GetUserLLMBudget(ctx, "usr_budget")
	if err != nil || !ok || got != 0 {
		t.Fatalf("zero override = %v ok:%v err:%v", got, ok, err)
	}
	negative := -1.0
	if err := db.SetUserLLMBudget(ctx, "usr_budget", &negative); err == nil {
		t.Fatal("negative budget accepted")
	}
	if err := db.SetUserLLMBudget(ctx, "usr_budget", nil); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := db.GetUserLLMBudget(ctx, "usr_budget"); err != nil || ok {
		t.Fatalf("cleared override = ok:%v err:%v, want unset", ok, err)
	}

	// Deleting the user removes the override row too.
	if err := db.SetUserLLMBudget(ctx, "usr_budget", &budget); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteUser(ctx, "usr_budget"); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := db.GetUserLLMBudget(ctx, "usr_budget"); err != nil || ok {
		t.Fatalf("override survived user deletion: ok:%v err:%v", ok, err)
	}
}
