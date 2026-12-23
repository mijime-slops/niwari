package store

import (
	"context"
	"errors"
	"testing"
)

func seedDeployRequestUsers(t *testing.T, ctx context.Context, db *DB) {
	t.Helper()
	if _, err := db.CreateUser(ctx, User{ID: "usr_example", Username: "example", Role: "member", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateUser(ctx, User{ID: "usr_admin", Username: "admin", Role: "admin", Status: "active"}); err != nil {
		t.Fatal(err)
	}
}

func verifyDeployRequestClaimFlow(t *testing.T, ctx context.Context, db *DB) DeployRequest {
	t.Helper()
	req, err := db.CreateDeployRequest(ctx, DeployRequest{ID: "drq_1", RequesterID: "usr_example", Service: "niwari", Branch: "feature/x", Reason: "fix"})
	if err != nil {
		t.Fatal(err)
	}
	if req.Status != "pending" || req.RequesterName != "example" || req.CreatedAt == 0 {
		t.Fatalf("created = %+v", req)
	}
	claimed, err := db.ClaimDeployRequest(ctx, req.ID, "usr_admin")
	if err != nil {
		t.Fatal(err)
	}
	if claimed.Status != "approving" || claimed.DecidedByName != "admin" {
		t.Fatalf("claimed = %+v", claimed)
	}
	if _, err := db.ClaimDeployRequest(ctx, req.ID, "usr_admin"); !errors.Is(err, ErrConflict) {
		t.Fatalf("double claim err = %v", err)
	}
	if _, err := db.RejectDeployRequest(ctx, req.ID, "usr_admin"); !errors.Is(err, ErrConflict) {
		t.Fatalf("reject approving err = %v", err)
	}
	if err := db.ReleaseDeployRequest(ctx, req.ID); err != nil {
		t.Fatal(err)
	}
	return req
}

func verifyDeployRequestReleaseAndApprove(t *testing.T, ctx context.Context, db *DB, reqID string) {
	t.Helper()
	released, err := db.GetDeployRequest(ctx, reqID)
	if err != nil || released.Status != "pending" || released.DecidedBy != "" {
		t.Fatalf("released = %+v err=%v", released, err)
	}
	if _, err := db.ClaimDeployRequest(ctx, reqID, "usr_admin"); err != nil {
		t.Fatal(err)
	}
	if err := db.CompleteDeployRequest(ctx, reqID, "job_1"); err != nil {
		t.Fatal(err)
	}
	approved, err := db.GetDeployRequest(ctx, reqID)
	if err != nil || approved.Status != "approved" || approved.JobID != "job_1" {
		t.Fatalf("approved = %+v err=%v", approved, err)
	}
	if _, err := db.RejectDeployRequest(ctx, reqID, "usr_admin"); !errors.Is(err, ErrConflict) {
		t.Fatalf("reject approved err = %v", err)
	}
}

func createAndRejectDeployRequest(t *testing.T, ctx context.Context, db *DB) DeployRequest {
	t.Helper()
	req2, err := db.CreateDeployRequest(ctx, DeployRequest{ID: "drq_2", RequesterID: "usr_example", Service: "otari", Branch: "feature/y"})
	if err != nil {
		t.Fatal(err)
	}
	rejected, err := db.RejectDeployRequest(ctx, req2.ID, "usr_admin")
	if err != nil || rejected.Status != "rejected" || rejected.DecidedByName != "admin" {
		t.Fatalf("rejected = %+v err=%v", rejected, err)
	}
	return req2
}

func verifyDeployRequestLists(t *testing.T, ctx context.Context, db *DB) {
	t.Helper()
	all, err := db.ListDeployRequests(ctx, "", 10)
	if err != nil || len(all) != 2 {
		t.Fatalf("all = %+v err=%v", all, err)
	}
	mine, err := db.ListDeployRequests(ctx, "usr_example", 10)
	if err != nil || len(mine) != 2 {
		t.Fatalf("mine = %+v err=%v", mine, err)
	}
	other, err := db.ListDeployRequests(ctx, "usr_admin", 10)
	if err != nil || len(other) != 0 {
		t.Fatalf("other = %+v err=%v", other, err)
	}
}

func verifyDeployRequestMissing(t *testing.T, ctx context.Context, db *DB) {
	t.Helper()
	if _, err := db.GetDeployRequest(ctx, "drq_missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing err = %v", err)
	}
	if _, err := db.ClaimDeployRequest(ctx, "drq_missing", "usr_admin"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("claim missing err = %v", err)
	}
}

func TestDeployRequestLifecycle(t *testing.T) {
	db, err := Open(t.TempDir() + "/gateway.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	seedDeployRequestUsers(t, ctx, db)
	req := verifyDeployRequestClaimFlow(t, ctx, db)
	verifyDeployRequestReleaseAndApprove(t, ctx, db, req.ID)
	createAndRejectDeployRequest(t, ctx, db)
	verifyDeployRequestLists(t, ctx, db)
	verifyDeployRequestMissing(t, ctx, db)
}
