package secretproxy

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/mijime-slops/niwari/internal/ids"
)

func approvalKey(userID string, route Route) string {
	return userID + "\x00" + route.RouteKey()
}

func (s *Service) waitForApproval(ctx context.Context, userID string, route Route, method, path string) (bool, string) {
	if route.Approval == "none" {
		return true, ""
	}
	key := approvalKey(userID, route)
	now := s.now()
	s.approvalMu.Lock()
	if route.Approval == "once" {
		if expiry, ok := s.grants[key]; ok {
			if now.Before(expiry) {
				s.approvalMu.Unlock()
				return true, ""
			}
			delete(s.grants, key)
		}
	}
	var pending *pendingApproval
	if route.Approval == "once" {
		if existing, ok := s.pendingByKey[key]; ok && !existing.decided {
			pending = existing
		}
	}
	if pending == nil {
		id, err := ids.New("apr")
		if err != nil {
			s.approvalMu.Unlock()
			return false, "denied"
		}
		deadline := now.Add(s.approvalTimeout)
		pending = &pendingApproval{
			info: PendingApproval{
				ID: id, UserID: userID, Secret: route.Secret, Host: route.Host,
				Method: method, Path: sanitizeDetail(path), Kind: route.Approval,
				RequestedAt: now.Unix(), ExpiresAt: deadline.Unix(),
			},
			routeKey: key,
			deadline: deadline,
			done:     make(chan struct{}),
		}
		s.pendingByID[id] = pending
		if route.Approval == "once" {
			s.pendingByKey[key] = pending
		}
	}
	pending.waiters++
	deadline := pending.deadline
	s.approvalMu.Unlock()

	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	select {
	case <-pending.done:
		s.approvalMu.Lock()
		approved := pending.approved
		s.approvalMu.Unlock()
		return approved, decisionReason(approved)
	case <-timer.C:
		s.cleanupWaiter(pending)
		return false, "timeout"
	case <-ctx.Done():
		s.cleanupWaiter(pending)
		return false, "canceled"
	}
}

func decisionReason(approved bool) string {
	if approved {
		return ""
	}
	return "denied"
}

func (s *Service) cleanupWaiter(p *pendingApproval) {
	s.approvalMu.Lock()
	defer s.approvalMu.Unlock()
	if p.decided {
		return
	}
	p.waiters--
	if p.waiters > 0 {
		return
	}
	p.decided = true
	p.approved = false
	close(p.done)
	delete(s.pendingByID, p.info.ID)
	for key, existing := range s.pendingByKey {
		if existing == p {
			delete(s.pendingByKey, key)
		}
	}
}

// ListPendingApprovals returns pending approval requests, optionally limited
// to one user. It never includes secret values.
func (s *Service) ListPendingApprovals(userID string) []PendingApproval {
	s.approvalMu.Lock()
	defer s.approvalMu.Unlock()
	out := make([]PendingApproval, 0)
	for _, p := range s.pendingByID {
		if userID != "" && p.info.UserID != userID {
			continue
		}
		out = append(out, p.info)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].RequestedAt != out[j].RequestedAt {
			return out[i].RequestedAt < out[j].RequestedAt
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// GetPendingApproval returns one pending approval's metadata.
func (s *Service) GetPendingApproval(id string) (PendingApproval, bool) {
	s.approvalMu.Lock()
	defer s.approvalMu.Unlock()
	p, ok := s.pendingByID[id]
	if !ok {
		return PendingApproval{}, false
	}
	return p.info, true
}

// DecideApproval approves or rejects one pending request. An approved "once"
// request starts the bounded approval window; "always" approvals are one-shot
// because every use creates a new pending entry.
func (s *Service) DecideApproval(id string, approve bool) (PendingApproval, bool) {
	s.approvalMu.Lock()
	defer s.approvalMu.Unlock()
	p, ok := s.pendingByID[id]
	if !ok || p.decided {
		return PendingApproval{}, false
	}
	p.decided = true
	p.approved = approve
	close(p.done)
	if approve && p.info.Kind == "once" {
		s.grants[p.routeKey] = s.now().Add(s.approvalWindow)
	}
	delete(s.pendingByID, id)
	for key, existing := range s.pendingByKey {
		if existing == p {
			delete(s.pendingByKey, key)
		}
	}
	return p.info, true
}

// Invalidate drops cached approval grants for a user's secret after it is
// overwritten, disabled or deleted, so the next request asks again.
func (s *Service) Invalidate(userID, secretName string) {
	if userID == "" || secretName == "" {
		return
	}
	prefix := userID + "\x00" + secretName + "\x00"
	s.approvalMu.Lock()
	defer s.approvalMu.Unlock()
	for key := range s.grants {
		if strings.HasPrefix(key, prefix) {
			delete(s.grants, key)
		}
	}
}
