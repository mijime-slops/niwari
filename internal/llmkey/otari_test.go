package llmkey

import (
	"context"
	"encoding/json"
	"fmt"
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
	mu             sync.Mutex
	calls          []otariCall
	keys           []keyInfo
	userExists     bool
	userBudgetID   string
	nextKey        int
	rotateKey      string
	budgetUSD      float64
	budgetReset    string
	budgetResponse map[string]any
	// failUserDeletes makes the next N DELETE /users calls fail, exercising a
	// partial cleanup that must be retryable.
	failUserDeletes int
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

// lastBody returns the body of the most recent recorded call for a method
// and path, or nil when none happened.
func (f *otariFake) lastBody(method, path string) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	var body map[string]any
	for _, call := range f.calls {
		if call.Method == method && call.Path == path {
			body = call.Body
		}
	}
	return body
}

func (f *otariFake) server(t *testing.T, masterKey string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if auth != "Bearer "+masterKey && (r.URL.Path != "/key/budget" || auth == "") {
			t.Errorf("request %s %s lacked the master key", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		body := f.record(r)
		f.dispatch(t, w, r, body)
	})
	return httptest.NewServer(mux)
}

func (f *otariFake) dispatch(t *testing.T, w http.ResponseWriter, r *http.Request, body map[string]any) {
	switch r.Method {
	case http.MethodPut:
		if strings.HasPrefix(r.URL.Path, "/budgets/") {
			f.handlePutBudget(t, w, body)
			return
		}
	case http.MethodGet:
		f.dispatchGet(t, w, r)
		return
	case http.MethodPost:
		f.dispatchPost(t, w, r, body)
		return
	case http.MethodPatch:
		f.dispatchPatch(t, w, r, body)
		return
	case http.MethodDelete:
		f.handleDelete(w, r)
		return
	}
	t.Errorf("unexpected call %s %s", r.Method, r.URL.Path)
	w.WriteHeader(http.StatusNotFound)
}

func (f *otariFake) dispatchGet(t *testing.T, w http.ResponseWriter, r *http.Request) {
	switch {
	case strings.HasPrefix(r.URL.Path, "/users/"):
		f.handleGetUser(t, w, r)
	case r.URL.Path == "/keys":
		f.handleGetKeys(t, w)
	case r.URL.Path == "/key/budget":
		f.handleGetKeyBudget(t, w)
	default:
		t.Errorf("unexpected call %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *otariFake) dispatchPost(t *testing.T, w http.ResponseWriter, r *http.Request, body map[string]any) {
	switch {
	case r.URL.Path == "/users":
		f.handlePostUser(t, w, body)
	case r.URL.Path == "/keys":
		f.handlePostKey(t, w, body)
	case strings.HasSuffix(r.URL.Path, "/rotate"):
		f.handleRotateKey(t, w, r)
	default:
		t.Errorf("unexpected call %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *otariFake) dispatchPatch(t *testing.T, w http.ResponseWriter, r *http.Request, body map[string]any) {
	switch {
	case strings.HasPrefix(r.URL.Path, "/users/"):
		f.handlePatchUser(t, w, body)
	case strings.HasPrefix(r.URL.Path, "/keys/"):
		_ = json.NewEncoder(w).Encode(map[string]any{})
	default:
		t.Errorf("unexpected call %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *otariFake) handlePutBudget(t *testing.T, w http.ResponseWriter, body map[string]any) {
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
}

func (f *otariFake) handleGetUser(t *testing.T, w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	exists := f.userExists
	budgetID := f.userBudgetID
	f.mu.Unlock()
	if !exists {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"user_id": strings.TrimPrefix(r.URL.Path, "/users/"), "budget_id": budgetID})
}

func (f *otariFake) handlePostUser(t *testing.T, w http.ResponseWriter, body map[string]any) {
	if body["user_id"] == "" {
		t.Errorf("user body = %v", body)
	}
	f.mu.Lock()
	f.userExists = true
	if id, ok := body["budget_id"].(string); ok {
		f.userBudgetID = id
	}
	f.mu.Unlock()
	_ = json.NewEncoder(w).Encode(map[string]any{"user_id": body["user_id"]})
}

func (f *otariFake) handlePatchUser(t *testing.T, w http.ResponseWriter, body map[string]any) {
	f.mu.Lock()
	if value, ok := body["budget_id"]; ok {
		if value == nil {
			f.userBudgetID = ""
		} else if id, ok := value.(string); ok {
			f.userBudgetID = id
		}
	}
	f.mu.Unlock()
	_ = json.NewEncoder(w).Encode(map[string]any{})
}

func (f *otariFake) handleGetKeys(t *testing.T, w http.ResponseWriter) {
	f.mu.Lock()
	keys := append([]keyInfo(nil), f.keys...)
	f.mu.Unlock()
	_ = json.NewEncoder(w).Encode(keys)
}

func (f *otariFake) handlePostKey(t *testing.T, w http.ResponseWriter, body map[string]any) {
	if body["user_id"] == "" || body["key_name"] == "" {
		t.Errorf("key body = %v", body)
	}
	scopes, _ := body["scopes"].([]any)
	if fmt.Sprint(scopes) != fmt.Sprint([]any{"inference:run", "usage:read"}) {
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
}

func (f *otariFake) handleRotateKey(t *testing.T, w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	id := f.rotateKey
	if id == "" {
		id = strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/keys/"), "/rotate")
	}
	f.mu.Unlock()
	_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "key": "tk-rotated-secret-123456", "key_prefix": "tk-rot"})
}

func (f *otariFake) handleGetKeyBudget(t *testing.T, w http.ResponseWriter) {
	f.mu.Lock()
	response := f.budgetResponse
	f.mu.Unlock()
	if response == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	_ = json.NewEncoder(w).Encode(response)
}

func (f *otariFake) handleDelete(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/users/") {
		f.mu.Lock()
		fail := f.failUserDeletes > 0
		if fail {
			f.failUserDeletes--
		}
		f.mu.Unlock()
		if fail {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func TestDashboardCredential(t *testing.T) {
	cfg := config.Default()
	cfg.OtariAdminURL = "https://otari.example.com/api/v1"
	cfg.OtariMasterKey = "mk-test"
	cfg.OtariSigninEmail = "operator@example.com"
	cfg.OtariSigninPass = "correct password"
	provider := NewOtari(cfg, nil, nil, nil)

	credential := provider.DashboardCredential()
	if credential["email"] != "operator@example.com" || credential["password"] != "correct password" {
		t.Fatalf("credential = %v", credential)
	}

	// Without an operator account the master key is offered instead.
	cfg.OtariSigninEmail = ""
	cfg.OtariSigninPass = ""
	credential = NewOtari(cfg, nil, nil, nil).DashboardCredential()
	if credential["master_key"] != "mk-test" {
		t.Fatalf("master-key credential = %v", credential)
	}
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
	cfg.OtariAllowedModels = []string{"model-a", "model-b"}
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

func TestDeleteUserCanRetryAfterPartialRemoteFailure(t *testing.T) {
	provider, db, fake, userID := newFixture(t)
	ctx := context.Background()
	if _, err := provider.KeyForUser(ctx, userID); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	fake.failUserDeletes = 1
	fake.mu.Unlock()

	if err := provider.DeleteUser(ctx, userID); err == nil {
		t.Fatal("DeleteUser succeeded despite a remote user deletion failure")
	}
	// The local record must survive so a retry still knows the remote IDs.
	if _, err := db.GetUserLLMKey(ctx, userID); err != nil {
		t.Fatalf("local key record was lost after a partial failure: %v", err)
	}
	if err := provider.DeleteUser(ctx, userID); err != nil {
		t.Fatalf("retry DeleteUser: %v", err)
	}
	if _, err := db.GetUserLLMKey(ctx, userID); err == nil {
		t.Fatal("local key record survived a successful retry")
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

func TestKeyForUserUsesPerUserBudgetOverride(t *testing.T) {
	provider, db, fake, userID := newFixture(t)
	ctx := context.Background()
	override := 12.5
	if err := db.SetUserLLMBudget(ctx, userID, &override); err != nil {
		t.Fatal(err)
	}
	fake.budgetUSD = override

	if _, err := provider.KeyForUser(ctx, userID); err != nil {
		t.Fatalf("KeyForUser: %v", err)
	}
	if got := fake.lastBody(http.MethodPut, "/budgets/niwari-"+userID+"-budget"); got == nil || got["max_budget"] != override {
		t.Fatalf("budget body = %v, want max_budget %v", got, override)
	}
	record, err := db.GetUserLLMKey(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	if record.BudgetUSD != override || record.BudgetID == "" {
		t.Fatalf("record budget = %+v", record)
	}
}

func TestSyncBudgetAppliesOverrideChangesAndDetachesAtZero(t *testing.T) {
	provider, db, fake, userID := newFixture(t)
	ctx := context.Background()
	if _, err := provider.KeyForUser(ctx, userID); err != nil {
		t.Fatal(err)
	}
	budgetID := "niwari-" + userID + "-budget"
	if got := fake.count(http.MethodPut, "/budgets/"+budgetID); got != 1 {
		t.Fatalf("initial budget PUT count = %d", got)
	}
	assertSyncBudgetOverrideApplied(t, ctx, provider, db, fake, userID, budgetID)
	assertSyncBudgetZeroAndCleared(t, ctx, provider, db, fake, userID, budgetID)
}

func assertSyncBudgetOverrideApplied(t *testing.T, ctx context.Context, provider *Otari, db *store.DB, fake *otariFake, userID, budgetID string) {
	// A changed override is pushed immediately without rotating the key.
	override := 8.0
	if err := db.SetUserLLMBudget(ctx, userID, &override); err != nil {
		t.Fatal(err)
	}
	fake.budgetUSD = override
	if err := provider.SyncBudget(ctx, userID); err != nil {
		t.Fatalf("SyncBudget: %v", err)
	}
	if got := fake.count(http.MethodPut, "/budgets/"+budgetID); got != 2 {
		t.Fatalf("budget PUT count = %d, want 2", got)
	}
	record, err := db.GetUserLLMKey(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	if record.BudgetUSD != override {
		t.Fatalf("record budget = %v, want %v", record.BudgetUSD, override)
	}
}

func assertSyncBudgetZeroAndCleared(t *testing.T, ctx context.Context, provider *Otari, db *store.DB, fake *otariFake, userID, budgetID string) {
	// Zero detaches the user from the remote budget (uncapped).
	zero := 0.0
	if err := db.SetUserLLMBudget(ctx, userID, &zero); err != nil {
		t.Fatal(err)
	}
	if err := provider.SyncBudget(ctx, userID); err != nil {
		t.Fatalf("SyncBudget zero: %v", err)
	}
	record, err := db.GetUserLLMKey(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	if record.BudgetID != "" || record.BudgetUSD != 0 {
		t.Fatalf("record after zero = %+v", record)
	}
	fake.mu.Lock()
	remoteBudget := fake.userBudgetID
	fake.mu.Unlock()
	if remoteBudget != "" {
		t.Fatalf("remote user budget = %q, want detached", remoteBudget)
	}
	if got := fake.count(http.MethodPost, "/keys"); got != 1 {
		t.Fatalf("budget sync rotated the key: POST /keys count = %d", got)
	}

	// Clearing the override falls back to the configured default ($5).
	if err := db.SetUserLLMBudget(ctx, userID, nil); err != nil {
		t.Fatal(err)
	}
	fake.budgetUSD = 0 // fake expects the fixture default, 5
	if err := provider.SyncBudget(ctx, userID); err != nil {
		t.Fatalf("SyncBudget default: %v", err)
	}
	record, err = db.GetUserLLMKey(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	if record.BudgetID != budgetID || record.BudgetUSD != 5 {
		t.Fatalf("record after clearing override = %+v", record)
	}
}

func TestKeyForUserAppliesModelAllowList(t *testing.T) {
	provider, db, fake, userID := newFixture(t)
	ctx := context.Background()

	if _, err := provider.KeyForUser(ctx, userID); err != nil {
		t.Fatalf("KeyForUser: %v", err)
	}
	userPatch := fake.lastBody(http.MethodPatch, "/users/niwari-"+userID)
	if userPatch == nil {
		t.Fatal("provisioning did not push the model allow-list to the remote user")
	}
	if fmt.Sprint(userPatch["allowed_models"]) != "[model-a model-b]" {
		t.Fatalf("remote user allowed_models = %v", userPatch["allowed_models"])
	}
	record, err := db.GetUserLLMKey(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	if record.AllowedModels != "model-a,model-b" {
		t.Fatalf("record allowed models = %q", record.AllowedModels)
	}
	if keyPatch := fake.lastBody(http.MethodPatch, "/keys/key_new"); keyPatch == nil {
		t.Fatal("provisioning did not push the model allow-list to the minted key")
	} else if fmt.Sprint(keyPatch["allowed_models"]) != "[model-a model-b]" {
		t.Fatalf("remote key allowed_models = %v", keyPatch["allowed_models"])
	}

	// A matching cached record makes no further remote calls.
	before := len(fake.calls)
	if _, err := provider.KeyForUser(ctx, userID); err != nil {
		t.Fatal(err)
	}
	if len(fake.calls) != before {
		t.Fatalf("matching allow-list still made %d remote calls", len(fake.calls)-before)
	}
}

func TestKeyForUserSyncsChangedModelAllowList(t *testing.T) {
	provider, db, fake, userID := newFixture(t)
	ctx := context.Background()
	if _, err := provider.KeyForUser(ctx, userID); err != nil {
		t.Fatal(err)
	}
	provider.allowedModels = []string{"model-c"}
	if _, err := provider.KeyForUser(ctx, userID); err != nil {
		t.Fatalf("KeyForUser after model change: %v", err)
	}
	assertChangedModelAllowListSynced(t, ctx, db, fake, userID)
	assertClearedModelAllowListSynced(t, ctx, provider, db, fake, userID)
}

func assertChangedModelAllowListSynced(t *testing.T, ctx context.Context, db *store.DB, fake *otariFake, userID string) {
	userPatch := fake.lastBody(http.MethodPatch, "/users/niwari-"+userID)
	if userPatch == nil || fmt.Sprint(userPatch["allowed_models"]) != "[model-c]" {
		t.Fatalf("remote user allowed_models = %v", userPatch["allowed_models"])
	}
	if keyPatch := fake.lastBody(http.MethodPatch, "/keys/key_new"); keyPatch == nil || fmt.Sprint(keyPatch["allowed_models"]) != "[model-c]" {
		t.Fatalf("remote key allowed_models = %v", keyPatch["allowed_models"])
	}
	record, err := db.GetUserLLMKey(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	if record.AllowedModels != "model-c" {
		t.Fatalf("record allowed models = %q", record.AllowedModels)
	}
	if fake.count(http.MethodPost, "/keys") != 1 {
		t.Fatal("model sync rotated the key")
	}
}

func assertClearedModelAllowListSynced(t *testing.T, ctx context.Context, provider *Otari, db *store.DB, fake *otariFake, userID string) {
	// Clearing the configuration lifts the remote restriction again: the
	// next access pushes null (not "deny all") and clears the record.
	provider.allowedModels = nil
	if _, err := provider.KeyForUser(ctx, userID); err != nil {
		t.Fatalf("KeyForUser after model clear: %v", err)
	}
	clearPatch := fake.lastBody(http.MethodPatch, "/keys/key_new")
	if clearPatch == nil {
		t.Fatal("clearing the list made no remote call")
	}
	if models, present := clearPatch["allowed_models"]; present && models != nil {
		t.Fatalf("clear sent allowed_models = %v, want null", models)
	}
	record, err := db.GetUserLLMKey(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	if record.AllowedModels != "" {
		t.Fatalf("record allowed models after clear = %q", record.AllowedModels)
	}
}

func TestKeyForUserWithoutModelsLeavesRemoteAccessAlone(t *testing.T) {
	provider, _, fake, userID := newFixture(t)
	ctx := context.Background()
	provider.allowedModels = nil

	if _, err := provider.KeyForUser(ctx, userID); err != nil {
		t.Fatal(err)
	}
	for _, call := range fake.calls {
		if models, ok := call.Body["allowed_models"]; ok {
			t.Fatalf("no configured list still sent allowed_models on %s %s: %v", call.Method, call.Path, models)
		}
	}
}

func TestKeyForUserSyncsChangedScopes(t *testing.T) {
	provider, db, fake, userID := newFixture(t)
	ctx := context.Background()
	if _, err := provider.KeyForUser(ctx, userID); err != nil {
		t.Fatal(err)
	}
	record, err := db.GetUserLLMKey(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	if record.Scopes != "inference:run,usage:read" {
		t.Fatalf("record scopes = %q", record.Scopes)
	}

	// A key minted by an older release holds the old scope set; the next
	// access patches the key without rotating its secret.
	record.Scopes = "inference:run"
	if err := db.SaveUserLLMKey(ctx, record); err != nil {
		t.Fatal(err)
	}
	if _, err := provider.KeyForUser(ctx, userID); err != nil {
		t.Fatal(err)
	}
	if fake.count(http.MethodPost, "/keys") != 1 {
		t.Fatal("scope sync rotated the key")
	}
	patch := fake.lastBody(http.MethodPatch, "/keys/key_new")
	if patch == nil {
		t.Fatal("scope sync made no key patch")
	}
	if fmt.Sprint(patch["scopes"]) != fmt.Sprint([]any{"inference:run", "usage:read"}) {
		t.Fatalf("scope patch body = %v", patch["scopes"])
	}
	record, err = db.GetUserLLMKey(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	if record.Scopes != "inference:run,usage:read" {
		t.Fatalf("record scopes after sync = %q", record.Scopes)
	}
}

func TestKeyBudget(t *testing.T) {
	provider, db, fake, userID := newFixture(t)
	ctx := context.Background()
	if _, err := provider.KeyForUser(ctx, userID); err != nil {
		t.Fatal(err)
	}
	fake.budgetResponse = map[string]any{
		"budgets_enforced": true,
		"remaining_usd":    4.86,
		"limits": []map[string]any{{
			"scope":         "user",
			"limit_usd":     5.0,
			"used_usd":      0.14,
			"remaining_usd": 4.86,
			"resets_at":     "2026-12-01T09:00:00Z",
		}},
	}

	budget, err := provider.KeyBudget(ctx, userID)
	if err != nil {
		t.Fatalf("KeyBudget: %v", err)
	}
	if !budget.Enforced || budget.RemainingUSD != 4.86 {
		t.Fatalf("budget = %+v", budget)
	}
	if len(budget.Limits) != 1 || budget.Limits[0].Scope != "user" || budget.Limits[0].UsedUSD != 0.14 {
		t.Fatalf("limits = %+v", budget.Limits)
	}
	if budget.Limits[0].ResetsAt.UTC().Format("2006-01-02") != "2026-12-01" {
		t.Fatalf("resets_at = %v", budget.Limits[0].ResetsAt)
	}
	if _, err := db.GetUserLLMKey(ctx, userID); err != nil {
		t.Fatal(err)
	}
}
