package server

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/config"
	"github.com/mijime-slops/niwari/internal/llmkey"
	"github.com/mijime-slops/niwari/internal/perms"
)

type budgetSyncStub struct {
	mu     sync.Mutex
	synced []string
}

func (s *budgetSyncStub) KeyForUser(context.Context, string) (string, error) { return "tk-budget", nil }
func (s *budgetSyncStub) DisableUser(context.Context, string) error          { return nil }
func (s *budgetSyncStub) EnableUser(context.Context, string) error           { return nil }
func (s *budgetSyncStub) DeleteUser(context.Context, string) error           { return nil }
func (s *budgetSyncStub) KeyBudget(context.Context, string) (llmkey.KeyBudget, error) {
	return llmkey.KeyBudget{}, nil
}
func (s *budgetSyncStub) SyncBudget(_ context.Context, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.synced = append(s.synced, userID)
	return nil
}

func (s *budgetSyncStub) syncedUsers() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.synced...)
}

func enableOtariBudgetConfig(cfg *config.Config) {
	cfg.LLMBackend = "otari"
	cfg.LLMKeyMode = "per-user"
	cfg.LLMBaseURL = "http://otari.invalid/api/v1"
	cfg.OtariAdminURL = "http://otari.invalid/api/v1"
	cfg.OtariMasterKey = "mk-test"
	cfg.LLMUserBudgetUSD = 5
	cfg.LLMUserBudgetReset = "calendar_month"
}

func checkBudgetDetailLayout(t *testing.T, e *testEnv, admin *http.Client, memberID string) string {
	t.Helper()
	resp, page := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/admin/users/"+memberID, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("detail status = %d", resp.StatusCode)
	}
	for _, want := range []string{
		`action="/niwari/admin/users/` + memberID + `/budget"`,
		`name="budget_usd"`,
		"LLM予算",
		"現在の上限: $5.00",
		"デフォルト: $5.00",
		"毎月リセット",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("detail page is missing %q", want)
		}
	}
	return csrfFrom(t, page)
}

func checkBudgetSaveAndAudit(t *testing.T, e *testEnv, admin *http.Client, memberID, csrf string, ctx context.Context, stub *budgetSyncStub) {
	t.Helper()
	resp, body := doRequest(t, admin, http.MethodPost, e.server.URL+"/niwari/admin/users/"+memberID+"/budget",
		url.Values{"budget_usd": {"12.5"}, "csrf": {csrf}})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "LLM予算を保存しました") {
		t.Fatalf("save status=%d body=%s", resp.StatusCode, body)
	}
	if !strings.Contains(body, `value="12.5"`) || !strings.Contains(body, "現在の上限: $12.50") {
		t.Fatalf("saved override not rendered: %s", body)
	}
	budget, ok, err := e.db.GetUserLLMBudget(ctx, memberID)
	if err != nil || !ok || budget != 12.5 {
		t.Fatalf("stored override = %v ok:%v err:%v", budget, ok, err)
	}
	if synced := stub.syncedUsers(); len(synced) != 1 || synced[0] != memberID {
		t.Fatalf("synced users = %v, want [%s]", synced, memberID)
	}
	audit := auditRows(t, e, "user_budget_update")
	if len(audit) != 1 || audit[0].Target != memberID || audit[0].Detail != "budget_usd=12.5" {
		t.Fatalf("audit rows = %+v", audit)
	}
}

func checkBudgetInvalidAndClear(t *testing.T, e *testEnv, admin *http.Client, memberID, csrf string, ctx context.Context, stub *budgetSyncStub) {
	t.Helper()
	// Invalid input is refused and leaves the stored override alone.
	resp, body := doRequest(t, admin, http.MethodPost, e.server.URL+"/niwari/admin/users/"+memberID+"/budget",
		url.Values{"budget_usd": {"-1"}, "csrf": {csrf}})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "LLM予算は0以上の数値で入力してください") {
		t.Fatalf("invalid budget status=%d body=%s", resp.StatusCode, body)
	}
	if budget, ok, _ := e.db.GetUserLLMBudget(ctx, memberID); !ok || budget != 12.5 {
		t.Fatalf("invalid input changed override to %v ok:%v", budget, ok)
	}

	// A blank value clears the override and returns to the default.
	resp, body = doRequest(t, admin, http.MethodPost, e.server.URL+"/niwari/admin/users/"+memberID+"/budget",
		url.Values{"budget_usd": {""}, "csrf": {csrf}})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "現在の上限: $5.00") {
		t.Fatalf("clear status=%d body=%s", resp.StatusCode, body)
	}
	if _, ok, err := e.db.GetUserLLMBudget(ctx, memberID); err != nil || ok {
		t.Fatalf("override after clear = ok:%v err:%v", ok, err)
	}
	if synced := stub.syncedUsers(); len(synced) != 2 {
		t.Fatalf("synced users after clear = %v", synced)
	}
}

func checkBudgetAuthorization(t *testing.T, e *testEnv, memberID, memberPassword string, ctx context.Context) {
	t.Helper()
	// Members cannot change budgets, even with a valid CSRF token.
	member := login(t, e, "alice", memberPassword)
	memberCSRF := metaCSRF(t, member, e.server.URL)
	resp, _ := doRequest(t, member, http.MethodPost, e.server.URL+"/niwari/admin/users/"+memberID+"/budget",
		url.Values{"budget_usd": {"1"}, "csrf": {memberCSRF}})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("member budget update status = %d", resp.StatusCode)
	}
	if _, ok, _ := e.db.GetUserLLMBudget(ctx, memberID); ok {
		t.Fatal("member changed the budget override")
	}

	// A read-only role can see the account but not the budget editor.
	readerID, readerPassword := makeMember(t, e, "reader")
	readerRole := makeRole(t, e, "reader-role", perms.UserRead)
	setAccess(t, e, readerID, auth.RoleMember, []string{readerRole.ID}, nil)
	reader := login(t, e, "reader", readerPassword)
	resp, readerPage := doRequest(t, reader, http.MethodGet, e.server.URL+"/niwari/admin/users/"+memberID, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("reader detail status = %d", resp.StatusCode)
	}
	if strings.Contains(readerPage, `/budget"`) || strings.Contains(readerPage, "LLM予算") {
		t.Fatalf("reader sees the budget editor: %s", readerPage)
	}
	resp, _ = doRequest(t, reader, http.MethodPost, e.server.URL+"/niwari/admin/users/"+memberID+"/budget",
		url.Values{"budget_usd": {"1"}, "csrf": {memberCSRF}})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("reader budget update status = %d", resp.StatusCode)
	}
}

func TestAdminSetsPerUserLLMBudget(t *testing.T) {
	stub := &budgetSyncStub{}
	e := newTestEnvWith(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) }, enableOtariBudgetConfig, stub)
	ctx := context.Background()
	memberID, memberPassword := makeMember(t, e, "alice")
	admin := login(t, e, "admin", e.password)

	csrf := checkBudgetDetailLayout(t, e, admin, memberID)
	checkBudgetSaveAndAudit(t, e, admin, memberID, csrf, ctx, stub)
	checkBudgetInvalidAndClear(t, e, admin, memberID, csrf, ctx, stub)
	checkBudgetAuthorization(t, e, memberID, memberPassword, ctx)
}
