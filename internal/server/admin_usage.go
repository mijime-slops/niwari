package server

import (
	"context"
	"errors"
	"time"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/llmkey"
	"github.com/mijime-slops/niwari/internal/store"
)

const (
	// adminUsageTimeout bounds the whole usage pass for one admin page, so a
	// slow or unreachable Otari cannot stall the page.
	adminUsageTimeout = 3 * time.Second
	// adminUsagePerAccountTimeout bounds one account's lookup. Accounts are
	// queried sequentially, so a stuck key cannot spend more than this on its
	// own before the next account gets a chance.
	adminUsagePerAccountTimeout = time.Second
)

// Budget states shown in the admin usage view. A missing state means the
// backend reported a usable budget.
const (
	usageBudgetNotProvisioned = "not_provisioned"
	usageBudgetKeyInactive    = "key_inactive"
	usageBudgetNotEnforced    = "not_enforced"
	usageBudgetUnavailable    = "unavailable"
)

var errBudgetUnavailable = errors.New("LLM budget unavailable")

// accountInstance is one service instance summarised for the usage table.
type accountInstance struct {
	Service string
	State   string
}

// accountUsage is one account row in the admin usage view. Budget is nil
// unless Otari reported an enforced per-user limit; BudgetState then explains
// why the LLM cell shows something other than a spend figure.
type accountUsage struct {
	User           store.User
	Instances      []accountInstance
	LastActivityAt int64
	Key            *store.UserLLMKey
	Budget         *budgetView
	BudgetState    string
}

// budgetLookup fetches the user-scope budget from the configured provider.
// Tests substitute a fake, which is also how backend errors and timeouts are
// exercised without a live Otari.
type budgetLookup func(context.Context, string) (llmkey.KeyBudget, error)

// accountUsageFor loads the admin usage rows. It only asks the backend for
// active accounts with a ready stored key; missing or disabled keys are
// answered from local state, so the view never needs to provision them.
func (s *Server) accountUsageFor(ctx context.Context, users []store.User, instances []store.InstanceView, keys []store.UserLLMKey) []accountUsage {
	ctx, cancel := context.WithTimeout(ctx, adminUsageTimeout)
	defer cancel()
	lookup := func(ctx context.Context, userID string) (llmkey.KeyBudget, error) {
		budget, ok := s.manager.UserBudget(ctx, userID)
		if !ok {
			return llmkey.KeyBudget{}, errBudgetUnavailable
		}
		return budget, nil
	}
	return buildAccountUsage(ctx, users, instances, keys, lookup, adminUsagePerAccountTimeout)
}

// buildAccountUsage joins the local account, instance and key state with the
// optional backend budget. It is deliberately side-effect free apart from the
// supplied lookup.
func buildAccountUsage(ctx context.Context, users []store.User, instances []store.InstanceView, keys []store.UserLLMKey, lookup budgetLookup, perAccountTimeout time.Duration) []accountUsage {
	instancesByUser := make(map[string][]accountInstance, len(users))
	lastActivityByUser := make(map[string]int64, len(users))
	for _, instance := range instances {
		instancesByUser[instance.UserID] = append(instancesByUser[instance.UserID], accountInstance{
			Service: instance.Service,
			State:   instance.State,
		})
		if instance.LastActivityAt > lastActivityByUser[instance.UserID] {
			lastActivityByUser[instance.UserID] = instance.LastActivityAt
		}
	}

	keyByUser := make(map[string]*store.UserLLMKey, len(keys))
	for i := range keys {
		keyByUser[keys[i].UserID] = &keys[i]
	}

	usage := make([]accountUsage, 0, len(users))
	for _, user := range users {
		row := accountUsage{
			User:           user,
			Instances:      instancesByUser[user.ID],
			LastActivityAt: lastActivityByUser[user.ID],
			Key:            keyByUser[user.ID],
		}
		switch {
		case row.Key == nil:
			row.BudgetState = usageBudgetNotProvisioned
		case user.Status != auth.StatusActive || row.Key.State != "ready":
			// Do not call the backend here: KeyForUser would happily re-enable
			// a disabled key, and the admin view must not change remote state.
			row.BudgetState = usageBudgetKeyInactive
		default:
			callCtx, cancel := context.WithTimeout(ctx, perAccountTimeout)
			budget, err := lookup(callCtx, user.ID)
			cancel()
			switch {
			case err != nil:
				row.BudgetState = usageBudgetUnavailable
			default:
				row.Budget = budgetViewFrom(budget)
				if row.Budget == nil {
					row.BudgetState = usageBudgetNotEnforced
				}
			}
		}
		usage = append(usage, row)
	}
	return usage
}

// budgetViewFrom flattens the user-scope limit into the fields the home and
// admin pages render. A provider that does not enforce a per-user limit yields
// nil.
func budgetViewFrom(budget llmkey.KeyBudget) *budgetView {
	if !budget.Enforced || len(budget.Limits) == 0 {
		return nil
	}
	for _, limit := range budget.Limits {
		if limit.Scope != "user" {
			continue
		}
		view := &budgetView{
			UsedUSD:      limit.UsedUSD,
			LimitUSD:     limit.LimitUSD,
			RemainingUSD: limit.RemainingUSD,
		}
		if !limit.ResetsAt.IsZero() {
			view.ResetAt = limit.ResetsAt.Local().Format("2006-01-02 15:04")
		}
		return view
	}
	return nil
}
