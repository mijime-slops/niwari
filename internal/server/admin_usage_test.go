package server

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/config"
	"github.com/mijime-slops/niwari/internal/llmkey"
	"github.com/mijime-slops/niwari/internal/store"
)

func TestBuildAccountUsageShowsBudgetAndActivity(t *testing.T) {
	users := []store.User{{
		ID: "usr_1", Username: "alice", Role: auth.RoleMember, Status: auth.StatusActive, LastLoginAt: 1700000000,
	}}
	instances := []store.InstanceView{
		{Instance: store.Instance{ID: "ins_1", UserID: "usr_1", State: "running", LastActivityAt: 1700000100}, Username: "alice", Service: "opencode"},
		{Instance: store.Instance{ID: "ins_2", UserID: "usr_1", State: "stopped", LastActivityAt: 1700000200}, Username: "alice", Service: "dsh"},
	}
	keys := []store.UserLLMKey{{UserID: "usr_1", State: "ready", BudgetUSD: 5, BudgetReset: "calendar_month"}}
	resets := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	lookup := func(context.Context, string) (llmkey.KeyBudget, error) {
		return llmkey.KeyBudget{
			Enforced:     true,
			RemainingUSD: 4.86,
			Limits: []llmkey.BudgetLimit{{
				Scope: "user", LimitUSD: 5, UsedUSD: 0.14, RemainingUSD: 4.86, ResetsAt: resets,
			}},
		}, nil
	}

	got := buildAccountUsage(context.Background(), users, instances, keys, lookup, time.Second)
	if len(got) != 1 {
		t.Fatalf("usage rows = %d, want 1", len(got))
	}
	row := got[0]
	if row.LastActivityAt != 1700000200 {
		t.Fatalf("last activity = %d", row.LastActivityAt)
	}
	if len(row.Instances) != 2 || row.Instances[0].Service != "opencode" || row.Instances[1].State != "stopped" {
		t.Fatalf("instances = %+v", row.Instances)
	}
	if row.Budget == nil {
		t.Fatal("budget is nil, want the user-scope limit")
	}
	if row.Budget.UsedUSD != 0.14 || row.Budget.LimitUSD != 5 || row.Budget.RemainingUSD != 4.86 {
		t.Fatalf("budget = %+v", row.Budget)
	}
	if want := resets.Local().Format("2006-01-02 15:04"); row.Budget.ResetAt != want {
		t.Fatalf("reset = %q, want %q", row.Budget.ResetAt, want)
	}
	if row.BudgetState != "" {
		t.Fatalf("budget state = %q, want empty for a usable budget", row.BudgetState)
	}
}

func TestBuildAccountUsageWithoutBackendFields(t *testing.T) {
	users, instances, keys := usageFixture()
	lookup := func(context.Context, string) (llmkey.KeyBudget, error) {
		// A reachable backend that reports no enforced budget or limits.
		return llmkey.KeyBudget{}, nil
	}

	got := buildAccountUsage(context.Background(), users, instances, keys, lookup, time.Second)
	if len(got) != 1 {
		t.Fatalf("usage rows = %d, want 1", len(got))
	}
	if got[0].Budget != nil {
		t.Fatalf("budget = %+v, want nil", got[0].Budget)
	}
	if got[0].BudgetState != usageBudgetNotEnforced {
		t.Fatalf("budget state = %q, want %q", got[0].BudgetState, usageBudgetNotEnforced)
	}
	if got[0].Key == nil {
		t.Fatal("local key state should still be shown")
	}
}

func TestBuildAccountUsageDegradesOnBackendError(t *testing.T) {
	users, instances, keys := usageFixture()
	lookup := func(context.Context, string) (llmkey.KeyBudget, error) {
		return llmkey.KeyBudget{}, errors.New("otari is down")
	}

	got := buildAccountUsage(context.Background(), users, instances, keys, lookup, time.Second)
	if len(got) != 1 {
		t.Fatalf("usage rows = %d, want 1", len(got))
	}
	if got[0].Budget != nil {
		t.Fatalf("budget = %+v, want nil", got[0].Budget)
	}
	if got[0].BudgetState != usageBudgetUnavailable {
		t.Fatalf("budget state = %q, want %q", got[0].BudgetState, usageBudgetUnavailable)
	}
}

func TestBuildAccountUsageDegradesOnTimeout(t *testing.T) {
	users, instances, keys := usageFixture()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	lookup := func(ctx context.Context, _ string) (llmkey.KeyBudget, error) {
		<-ctx.Done()
		return llmkey.KeyBudget{}, ctx.Err()
	}

	start := time.Now()
	got := buildAccountUsage(ctx, users, instances, keys, lookup, time.Second)
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("usage lookup took %s, want it bounded by the context", elapsed)
	}
	if len(got) != 1 || got[0].BudgetState != usageBudgetUnavailable {
		t.Fatalf("usage = %+v, want one unavailable row", got)
	}
}

func TestBuildAccountUsageDoesNotQueryInactiveKeys(t *testing.T) {
	cases := []struct {
		name   string
		status string
		key    store.UserLLMKey
	}{
		{name: "disabled key", status: auth.StatusActive, key: store.UserLLMKey{UserID: "usr_1", State: "disabled"}},
		{name: "disabled user", status: auth.StatusDisabled, key: store.UserLLMKey{UserID: "usr_1", State: "ready"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			users := []store.User{{ID: "usr_1", Username: "alice", Status: tc.status}}
			called := false
			lookup := func(context.Context, string) (llmkey.KeyBudget, error) {
				called = true
				return llmkey.KeyBudget{}, nil
			}

			got := buildAccountUsage(context.Background(), users, nil, []store.UserLLMKey{tc.key}, lookup, time.Second)
			if called {
				t.Fatal("inactive account triggered a backend budget lookup")
			}
			if len(got) != 1 || got[0].BudgetState != usageBudgetKeyInactive {
				t.Fatalf("usage = %+v, want an inactive key row", got)
			}
		})
	}
}

func usageFixture() ([]store.User, []store.InstanceView, []store.UserLLMKey) {
	users := []store.User{{
		ID: "usr_1", Username: "alice", Status: auth.StatusActive, LastLoginAt: 1700000000,
	}}
	instances := []store.InstanceView{{
		Instance: store.Instance{ID: "ins_1", UserID: "usr_1", State: "running", LastActivityAt: 1700000100},
		Username: "alice", Service: "opencode",
	}}
	keys := []store.UserLLMKey{{UserID: "usr_1", State: "ready", BudgetUSD: 5, BudgetReset: "calendar_month"}}
	return users, instances, keys
}

// failingBudgetStub is an llmkey provider whose backend lookup always fails,
// for checking the admin page's graceful degradation without a live Otari.
type failingBudgetStub struct{}

func (failingBudgetStub) KeyForUser(context.Context, string) (string, error) {
	return "tk-failing", nil
}
func (failingBudgetStub) DisableUser(context.Context, string) error { return nil }
func (failingBudgetStub) EnableUser(context.Context, string) error  { return nil }
func (failingBudgetStub) DeleteUser(context.Context, string) error  { return nil }
func (failingBudgetStub) KeyBudget(context.Context, string) (llmkey.KeyBudget, error) {
	return llmkey.KeyBudget{}, errors.New("otari unavailable")
}

func saveReadyKey(t *testing.T, e *testEnv) {
	t.Helper()
	if err := e.db.SaveUserLLMKey(context.Background(), store.UserLLMKey{
		UserID: e.admin, RemoteUserID: "niwari-" + e.admin, RemoteKeyID: "key_test",
		SecretEnc: "encrypted", KeyPrefix: "tk-test", BudgetID: "niwari-" + e.admin + "-budget",
		BudgetUSD: 5, BudgetReset: "calendar_month", State: "ready",
	}); err != nil {
		t.Fatalf("save LLM key: %v", err)
	}
}

func TestAdminListShowsCompactBudgetAndDetailShowsFullBudget(t *testing.T) {
	e := newTestEnvWith(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") },
		func(cfg *config.Config) {
			cfg.LLMBaseURL = "http://llm.invalid/api/v1"
			cfg.LLMAPIKey = "tk-test"
		}, budgetStub{})
	saveReadyKey(t, e)

	client := login(t, e, "admin", e.password)
	resp, body := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/admin", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin status = %d", resp.StatusCode)
	}
	// The list row carries only the spend figure; the detail page has the
	// full budget breakdown and the note explaining what Otari reports.
	for _, want := range []string{"$0.14 / $5.00"} {
		if !strings.Contains(body, want) {
			t.Fatalf("admin list row is missing %q", want)
		}
	}

	resp, page := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/admin/users/"+e.admin, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("detail status = %d", resp.StatusCode)
	}
	for _, want := range []string{
		"使用料 <strong>$0.14</strong>", "$5.00", "$4.86", "2026-12-01", "トークン消費数", "準備完了",
	} {
		if !strings.Contains(page, want) {
			t.Fatalf("detail page is missing %q", want)
		}
	}
}

func TestAdminUsageDegradesOnBackendError(t *testing.T) {
	e := newTestEnvWith(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") },
		func(cfg *config.Config) {
			cfg.LLMBaseURL = "http://llm.invalid/api/v1"
			cfg.LLMAPIKey = "tk-test"
		}, failingBudgetStub{})
	saveReadyKey(t, e)

	client := login(t, e, "admin", e.password)
	resp, body := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/admin", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin status = %d, want a rendered page", resp.StatusCode)
	}
	for _, want := range []string{"取得できません", "admin"} {
		if !strings.Contains(body, want) {
			t.Fatalf("degraded admin list row is missing %q", want)
		}
	}
	resp, page := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/admin/users/"+e.admin, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, "取得できません") {
		t.Fatalf("degraded detail page status=%d missing note: %s", resp.StatusCode, page)
	}
}
