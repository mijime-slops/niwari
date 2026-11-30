package llmkey

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/config"
	"github.com/mijime-slops/niwari/internal/store"
)

type otariCall struct {
	Method string
	Path   string
	Body   map[string]any
}

type otariFake struct {
	mu          sync.Mutex
	calls       []otariCall
	keys        []keyInfo
	userExists  bool
	nextKey     int
	rotateKey   string
	budgetUSD   float64
	budgetReset string
}

func (f *otariFake) record(r *http.Request) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	var body map[string]any
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&body)
	}
	f.calls = append(f.calls, otariCall{Method: r.Method, Path: r.URL.Path, Body: body})
	return body
}

func (f *otariFake) count(method, path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, call := range f.calls {
		if call.Method == method && call.Path == path {
			n++
		}
	}
	return n
}

func (f *otariFake) server(t *testing.T, masterKey string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+masterKey {
			t.Errorf("request %s %s lacked the master key", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		body := f.record(r)
		switch {
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/budgets/"):
			f.mu.Lock()
			wantUSD, wantReset := f.budgetUSD, f.budgetReset
			f.mu.Unlock()
			if wantUSD == 0 {
				wantUSD = 5
			}
			if wantReset == "" {
				wantReset = "calendar_month"
			}
			if body["max_budget"] != wantUSD || body["reset_alignment"] != wantReset {
				t.Errorf("budget body = %v, want %v/%s", body, wantUSD, wantReset)
			}
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/users/"):
			f.mu.Lock()
			exists := f.userExists
			f.mu.Unlock()
			if !exists {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"user_id": strings.TrimPrefix(r.URL.Path, "/users/")})
		case r.Method == http.MethodPost && r.URL.Path == "/users":
			if body["user_id"] == "" || body["budget_id"] == "" {
				t.Errorf("user body = %v", body)
			}
			f.mu.Lock()
			f.userExists = true
			f.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"user_id": body["user_id"]})
		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/users/"):
			_ = json.NewEncoder(w).Encode(map[string]any{})
		case r.Method == http.MethodGet && r.URL.Path == "/keys":
			f.mu.Lock()
			keys := append([]keyInfo(nil), f.keys...)
			f.mu.Unlock()
			_ = json.NewEncoder(w).Encode(keys)
		case r.Method == http.MethodPost && r.URL.Path == "/keys":
			if body["user_id"] == "" || body["key_name"] == "" {
				t.Errorf("key body = %v", body)
			}
			scopes, _ := body["scopes"].([]any)
			if len(scopes) != 1 || scopes[0] != "inference:run" {
				t.Errorf("scopes = %v", body["scopes"])
			}
			f.mu.Lock()
			f.nextKey++
			id := "key_new"
			if f.nextKey > 1 {
				id = "key_more"
			}
			f.keys = append(f.keys, keyInfo{ID: id, IsActive: true, Metadata: body["metadata"].(map[string]any)})
			f.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "key": "tk-new-secret-123456", "key_prefix": "tk-new"})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/rotate"):
			f.mu.Lock()
			id := f.rotateKey
			if id == "" {
				id = strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/keys/"), "/rotate")
			}
			f.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "key": "tk-rotated-secret-123456", "key_prefix": "tk-rot"})
		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/keys/"):
			_ = json.NewEncoder(w).Encode(map[string]any{})
		case r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected call %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	})
	return httptest.NewServer(mux)
}

func newFixture(t *testing.T) (*Otari, *store.DB, *otariFake, string) {
	t.Helper()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "gateway.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	cipher, err := auth.LoadCipher(filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatalf("load cipher: %v", err)
	}
	userID := "usr_test123"
	if _, err := db.CreateUser(context.Background(), store.User{ID: userID, Username: "alice", Role: auth.RoleMember, Status: auth.StatusActive}); err != nil {
		t.Fatalf("create user: %v", err)
	}
	fake := &otariFake{}
	srv := fake.server(t, "mk-test")
	t.Cleanup(srv.Close)
	cfg := config.Default()
	cfg.LLMBaseURL = "http://llm.invalid/api/v1"
	cfg.OtariAdminURL = srv.URL
	cfg.OtariMasterKey = "mk-test"
	cfg.OtariTenant = "niwari"
	cfg.LLMKeyMode = "per-user"
	cfg.LLMUserBudgetUSD = 5
	cfg.LLMUserBudgetReset = "calendar_month"
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	return NewOtari(cfg, db, cipher, logger), db, fake, userID
}

func TestKeyForUserProvisionsBudgetUserAndKey(t *testing.T) {
	provider, db, fake, userID := newFixture(t)
	ctx := context.Background()

	secret, err := provider.KeyForUser(ctx, userID)
	if err != nil {
		t.Fatalf("KeyForUser: %v", err)
	}
	if secret != "tk-new-secret-123456" {
		t.Fatalf("secret = %q", secret)
	}
	if fake.count(http.MethodPut, "/budgets/niwari-"+userID+"-budget") != 1 {
		t.Fatal("budget was not created exactly once")
	}
	if fake.count(http.MethodPost, "/users") != 1 {
		t.Fatal("otari user was not created exactly once")
	}
	if fake.count(http.MethodPost, "/keys") != 1 {
		t.Fatal("api key was not created exactly once")
	}
	record, err := db.GetUserLLMKey(ctx, userID)
	if err != nil {
		t.Fatalf("GetUserLLMKey: %v", err)
	}
	if record.SecretEnc == secret || record.RemoteKeyID == "" || record.BudgetID == "" {
		t.Fatalf("record = %+v", record)
	}

	// The cached record is used without another remote call.
	if _, err := provider.KeyForUser(ctx, userID); err != nil {
		t.Fatalf("second KeyForUser: %v", err)
	}
	if fake.count(http.MethodPost, "/keys") != 1 {
		t.Fatal("second KeyForUser minted another key")
	}
}

func TestDisableEnableAndDeleteKey(t *testing.T) {
	provider, db, fake, userID := newFixture(t)
	ctx := context.Background()
	if _, err := provider.KeyForUser(ctx, userID); err != nil {
		t.Fatal(err)
	}
	if err := provider.DisableUser(ctx, userID); err != nil {
		t.Fatalf("DisableUser: %v", err)
	}
	record, err := db.GetUserLLMKey(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	if record.State != "disabled" {
		t.Fatalf("state = %q", record.State)
	}
	if err := provider.EnableUser(ctx, userID); err != nil {
		t.Fatalf("EnableUser: %v", err)
	}
	record, _ = db.GetUserLLMKey(ctx, userID)
	if record.State != "ready" {
		t.Fatalf("state = %q", record.State)
	}
	if err := provider.DeleteUser(ctx, userID); err != nil {
		t.Fatalf("DeleteUser: %v", err)
	}
	if _, err := db.GetUserLLMKey(ctx, userID); err == nil {
		t.Fatal("local key record survived DeleteUser")
	}
	if fake.count(http.MethodDelete, "/keys/"+record.RemoteKeyID) != 1 {
		t.Fatal("remote key was not deleted")
	}
	if fake.count(http.MethodDelete, "/users/"+record.RemoteUserID) != 1 {
		t.Fatal("remote user was not deleted")
	}
	if fake.count(http.MethodDelete, "/budgets/"+record.BudgetID) != 1 {
		t.Fatal("remote budget was not deleted")
	}
}

func TestKeyForUserRotatesAnOrphanedRemoteKey(t *testing.T) {
	provider, db, fake, userID := newFixture(t)
	ctx := context.Background()
	fake.userExists = true
	fake.keys = []keyInfo{{
		ID: "key_orphan", IsActive: true,
		Metadata: map[string]any{"niwari_user_id": userID, "niwari_tenant": "niwari"},
	}}

	secret, err := provider.KeyForUser(ctx, userID)
	if err != nil {
		t.Fatalf("KeyForUser: %v", err)
	}
	if secret != "tk-rotated-secret-123456" {
		t.Fatalf("secret = %q", secret)
	}
	if fake.count(http.MethodPost, "/keys") != 0 {
		t.Fatal("orphaned key was replaced instead of rotated")
	}
	if fake.count(http.MethodPost, "/keys/key_orphan/rotate") != 1 {
		t.Fatal("orphaned key was not rotated")
	}
	record, err := db.GetUserLLMKey(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	if record.RemoteKeyID != "key_orphan" {
		t.Fatalf("remote key id = %q", record.RemoteKeyID)
	}
}

func TestSharedProviderReturnsConfiguredKey(t *testing.T) {
	shared := Shared{Key: "tk-shared"}
	secret, err := shared.KeyForUser(context.Background(), "anyone")
	if err != nil || secret != "tk-shared" {
		t.Fatalf("secret = %q err=%v", secret, err)
	}
}

func TestKeyForUserSyncsChangedBudget(t *testing.T) {
	provider, db, fake, userID := newFixture(t)
	ctx := context.Background()
	if _, err := provider.KeyForUser(ctx, userID); err != nil {
		t.Fatal(err)
	}
	provider.budgetUSD = 12.5
	provider.budgetReset = "calendar_day"
	fake.budgetUSD = 12.5
	fake.budgetReset = "calendar_day"

	if _, err := provider.KeyForUser(ctx, userID); err != nil {
		t.Fatalf("KeyForUser after budget change: %v", err)
	}
	record, err := db.GetUserLLMKey(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	if record.BudgetUSD != 12.5 || record.BudgetReset != "calendar_day" {
		t.Fatalf("record budget = %v/%s", record.BudgetUSD, record.BudgetReset)
	}
	if fake.count(http.MethodPost, "/keys") != 1 {
		t.Fatal("budget sync rotated the key")
	}
	if got := fake.count(http.MethodPut, "/budgets/niwari-"+userID+"-budget"); got != 2 {
		t.Fatalf("budget PUT count = %d, want 2", got)
	}
}
