package server

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/ids"
	"github.com/mijime-slops/niwari/internal/store"
)

// recordingKeys is an llmkey.Provider that records DeleteUser into the same
// order log as the stub runtime, so a test can assert that gateway credentials
// are revoked after the container is gone but before the database row.
type recordingKeys struct {
	mu      sync.Mutex
	runtime *stubRuntime
	deleted []string
	err     error
}

func (*recordingKeys) KeyForUser(context.Context, string) (string, error) { return "tk-test", nil }
func (*recordingKeys) DisableUser(context.Context, string) error          { return nil }
func (*recordingKeys) EnableUser(context.Context, string) error           { return nil }

func (p *recordingKeys) DeleteUser(_ context.Context, userID string) error {
	p.mu.Lock()
	p.deleted = append(p.deleted, userID)
	runtimeStub := p.runtime
	err := p.err
	p.mu.Unlock()
	if runtimeStub != nil {
		runtimeStub.mu.Lock()
		runtimeStub.record("llm:" + userID)
		runtimeStub.mu.Unlock()
	}
	return err
}

func seedDeleteUserFixture(t *testing.T, e *testEnv) (string, store.Instance) {
	t.Helper()
	ctx := context.Background()
	hash, _ := auth.HashPassword("member password 123")
	memberID, _ := ids.New("usr")
	if _, err := e.db.CreateUser(ctx, store.User{ID: memberID, Username: "alice", PasswordHash: hash, Role: auth.RoleMember, Status: auth.StatusActive}); err != nil {
		t.Fatal(err)
	}
	service, err := e.db.GetServiceByName(ctx, "opencode")
	if err != nil {
		t.Fatal(err)
	}
	enc, err := e.cipher.Encrypt("instance-password")
	if err != nil {
		t.Fatal(err)
	}
	instanceID, _ := ids.New("ins")
	instance, err := e.db.CreateInstance(ctx, store.Instance{
		ID: instanceID, UserID: memberID, ServiceID: service.ID,
		ContainerName: "niwari-opencode-alice", VolumeName: "niwari-opencode-alice-data",
		NetworkName: "niwari-opencode-alice-net", BackendPasswordEnc: enc, State: "running",
	})
	if err != nil {
		t.Fatal(err)
	}
	sessionID, _ := ids.New("ses")
	if err := e.db.CreateSession(ctx, store.Session{
		ID: sessionID, UserID: memberID, TokenHash: auth.HashToken("alice-session"), CSRFToken: "csrf",
		CreatedAt: time.Now().Unix(), ExpiresAt: time.Now().Add(time.Hour).Unix(), LastSeenAt: time.Now().Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	setupID, _ := ids.New("set")
	if err := e.db.CreateSetupToken(ctx, store.SetupToken{ID: setupID, UserID: memberID, TokenHash: auth.HashToken("alice-setup"), ExpiresAt: time.Now().Add(time.Hour).Unix()}); err != nil {
		t.Fatal(err)
	}
	credentialID, _ := ids.New("cred")
	if _, err := e.db.CreateWebAuthnCredential(ctx, store.WebAuthnCredential{
		ID: credentialID, UserID: memberID, CredentialID: []byte("credential-id"), PublicKey: []byte("public-key"),
		AttestationType: "none", DisplayName: "laptop",
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.db.CreateWebAuthnCeremony(ctx, store.WebAuthnCeremony{
		TokenHash: "ceremony-hash", UserID: memberID, Kind: "register",
		SessionData: []byte("ceremony-state"), ExpiresAt: time.Now().Add(time.Hour).Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.db.SaveUserLLMKey(ctx, store.UserLLMKey{
		UserID: memberID, RemoteUserID: "niwari-" + memberID, RemoteKeyID: "key_1",
		SecretEnc: "encrypted-secret", State: "ready", CreatedAt: time.Now().Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	return memberID, instance
}

func checkDeletedUserCleanup(t *testing.T, e *testEnv, memberID string) {
	t.Helper()
	ctx := context.Background()
	if _, err := e.db.GetUser(ctx, memberID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("user still exists: %v", err)
	}
	if instances, err := e.db.ListInstancesByUser(ctx, memberID); err != nil || len(instances) != 0 {
		t.Fatalf("instances = %+v err=%v", instances, err)
	}
	if _, err := e.db.GetSessionByTokenHash(ctx, auth.HashToken("alice-session")); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("session survived deletion: %v", err)
	}
	if credentials, err := e.db.ListWebAuthnCredentialsByUser(ctx, memberID); err != nil || len(credentials) != 0 {
		t.Fatalf("passkeys = %+v err=%v", credentials, err)
	}
	if _, err := e.db.GetUserLLMKey(ctx, memberID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("stored LLM key survived deletion: %v", err)
	}
	if _, err := e.db.GetSetupToken(ctx, auth.HashToken("alice-setup")); err == nil {
		t.Fatal("setup token survived deletion")
	}
	if _, err := e.db.GetWebAuthnCeremony(ctx, "ceremony-hash"); err == nil {
		t.Fatal("WebAuthn ceremony survived deletion")
	}
}

func checkUserDeleteAudit(t *testing.T, e *testEnv, memberID string) {
	t.Helper()
	logs, err := e.db.ListAudit(context.Background(), 20)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, log := range logs {
		if log.Action == "user_delete" && log.Target == memberID && log.TargetName == "alice" && log.ActorName == "admin" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("user_delete audit entry missing: %+v", logs)
	}
}

func TestAdminDeleteUserCleansUpInOrder(t *testing.T) {
	keys := &recordingKeys{}
	e := newTestEnvWith(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}, nil, keys)
	keys.runtime = e.runtime
	memberID, instance := seedDeleteUserFixture(t, e)

	admin := login(t, e, "admin", e.password)
	_, page := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/admin/users", nil)
	csrf := csrfFrom(t, page)
	resp, body := doRequest(t, admin, http.MethodPost, e.server.URL+"/niwari/admin/users/"+memberID+"/delete", urlValues(csrf))
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "ユーザーを削除しました") {
		t.Fatalf("delete status=%d body=%s", resp.StatusCode, body)
	}

	// stop, container+volume removal, then LLM key revocation; the user row is
	// only removed by the store transaction after all three succeed.
	e.runtime.mu.Lock()
	calls := append([]string(nil), e.runtime.calls...)
	e.runtime.mu.Unlock()
	want := []string{"stop:" + instance.ContainerName, "delete:" + instance.ContainerName, "llm:" + memberID}
	if strings.Join(calls, ",") != strings.Join(want, ",") {
		t.Fatalf("cleanup order = %v, want %v", calls, want)
	}
	keys.mu.Lock()
	deleted := append([]string(nil), keys.deleted...)
	keys.mu.Unlock()
	if len(deleted) != 1 || deleted[0] != memberID {
		t.Fatalf("deleted LLM key users = %v, want [%s]", deleted, memberID)
	}

	checkDeletedUserCleanup(t, e, memberID)
	checkUserDeleteAudit(t, e, memberID)
}

func TestAdminCannotDeleteOwnAccount(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})
	admin := login(t, e, "admin", e.password)
	_, page := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/admin/users", nil)
	csrf := csrfFrom(t, page)
	resp, body := doRequest(t, admin, http.MethodPost, e.server.URL+"/niwari/admin/users/"+e.admin+"/delete", urlValues(csrf))
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "自分自身") {
		t.Fatalf("self delete status=%d body=%s", resp.StatusCode, body)
	}
	if _, err := e.db.GetUser(context.Background(), e.admin); err != nil {
		t.Fatalf("admin was deleted: %v", err)
	}
}

func TestAdminUserPageHasTypedDeleteConfirmation(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})
	hash, _ := auth.HashPassword("member password 123")
	memberID, _ := ids.New("usr")
	if _, err := e.db.CreateUser(context.Background(), store.User{ID: memberID, Username: "alice", PasswordHash: hash, Role: auth.RoleMember, Status: auth.StatusActive}); err != nil {
		t.Fatal(err)
	}
	admin := login(t, e, "admin", e.password)
	// Account deletion lives on the account's own page, not the list.
	_, body := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/admin/users/"+memberID, nil)
	for _, want := range []string{
		`action="/niwari/admin/users/` + memberID + `/delete"`,
		`data-confirm-user="alice"`,
		`id="confirm-delete-user"`,
		`id="confirm-delete-username"`,
		`id="confirm-delete-submit"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("admin user page is missing %q", want)
		}
	}
	// The destructive form must carry the same CSRF field as the other admin
	// POST actions.
	deleteForm := regexp.MustCompile(`(?s)<form[^>]*action="/niwari/admin/users/` + memberID + `/delete"[^>]*>.*?</form>`).FindString(body)
	if !strings.Contains(deleteForm, `name="csrf"`) {
		t.Fatalf("delete form has no CSRF field: %s", deleteForm)
	}
}

func urlValues(csrf string) url.Values {
	return url.Values{"csrf": {csrf}}
}
