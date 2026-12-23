package server

import (
	"context"
	"net/http"
	"strings"

	"github.com/mijime-slops/niwari/internal/ids"
	"github.com/mijime-slops/niwari/internal/store"
)

// auditEntry is one audit row ready to render: stored IDs are replaced with
// the names an admin recognises.
type auditEntry struct {
	CreatedAt   int64
	ActorName   string
	Action      string
	ActionLabel string
	Tone        string
	TargetName  string
	TargetKind  string
	Detail      string
}

func (s *Server) auditEntries(r *http.Request, logs []store.AuditLog, users []store.User, instances []store.InstanceView) []auditEntry {
	usernames := make(map[string]string, len(users))
	for _, user := range users {
		usernames[user.ID] = user.Username
	}
	instanceLabels := make(map[string]string, len(instances))
	for _, instance := range instances {
		instanceLabels[instance.ID] = instance.Username + " / " + instance.Service
	}
	entries := make([]auditEntry, 0, len(logs))
	for _, log := range logs {
		actor := log.ActorName
		if actor == "" {
			actor = usernames[log.UserID]
		}
		if actor == "" {
			actor = log.UserID
		}
		kind := auditTargetKind(log.Action)
		target := log.TargetName
		if target == "" {
			switch kind {
			case "user":
				target = usernames[log.Target]
			case "instance":
				target = instanceLabels[log.Target]
			}
		}
		if target == "" {
			target = log.Target
		}
		detail := log.Detail
		if label, ok := instanceLabels[detail]; ok {
			detail = label
		}
		if detail == target || detail == log.Target {
			detail = ""
		}
		entries = append(entries, auditEntry{
			CreatedAt:   log.CreatedAt,
			ActorName:   actor,
			Action:      log.Action,
			ActionLabel: s.auditActionLabel(r, log.Action),
			Tone:        auditTone(log.Action),
			TargetName:  target,
			TargetKind:  kind,
			Detail:      detail,
		})
	}
	return entries
}

// accessEntries adapts access rows to the same table row shape as audit
// rows; actor names come from the users join and target names from the
// names captured when the request was logged.
func (s *Server) accessEntries(r *http.Request, logs []store.AccessLog, users []store.User, instances []store.InstanceView) []auditEntry {
	auditLogs := make([]store.AuditLog, len(logs))
	for i, log := range logs {
		auditLogs[i] = store.AuditLog(log)
	}
	return s.auditEntries(r, auditLogs, users, instances)
}

// auditTargetKind says how the target should be presented. The stored target
// is an ID for user and instance actions and free text for the rest.
func auditTargetKind(action string) string {
	switch {
	case strings.HasPrefix(action, "instance_"), action == "shell_exec", strings.HasPrefix(action, "transfer_"):
		return "instance"
	case action == "csrf_reject":
		return "path"
	case strings.HasPrefix(action, "user_"),
		strings.HasPrefix(action, "secret_register"), strings.HasPrefix(action, "secret_overwrite"),
		action == "secret_disable", action == "secret_enable", action == "secret_delete",
		action == "secret_approval_approve", action == "secret_approval_reject",
		action == "login", action == "login_failed", action == "logout", action == "password_setup",
		action == "admin_instance_access", action == "admin_instance_access_end",
		action == "passkey_registered", action == "passkey_deleted", action == "passkey_login":
		return "user"
	case strings.HasPrefix(action, "role_"):
		return "role"
	}
	return ""
}

func auditTone(action string) string {
	switch action {
	case "user_disable", "user_delete", "instance_delete", "instance_retention_delete", "transfer_delete", "csrf_reject", "login_failed", "basic_auth_rejected", "passkey_deleted", "role_delete", "secret_delete", "secret_proxy_denied", "secret_approval_reject", "api_token_revoke", "api_token_delete":
		return "danger"
	case "user_create", "instance_start", "admin_instance_access", "passkey_registered", "role_create", "user_permissions_update", "user_budget_update", "secret_register", "secret_overwrite", "secret_approval_approve", "api_token_create":
		return "accent"
	}
	return ""
}

func (s *Server) auditActionLabel(r *http.Request, action string) string {
	key := "audit.action." + action
	if label := s.tr(r, key); label != key {
		return label
	}
	return action
}

// instanceAuditTarget resolves the "user / service" label used in audit rows.
// A failed lookup is not an error: the surrounding action still succeeds.
func (s *Server) instanceAuditTarget(ctx context.Context, id string) string {
	view, err := s.store.GetInstanceView(ctx, id)
	if err != nil {
		return ""
	}
	return view.Username + " / " + view.Service
}

func (s *Server) audit(ctx context.Context, userID, action, target, targetName, detail string) error {
	id, err := ids.New("aud")
	if err != nil {
		return err
	}
	return s.store.AddAudit(ctx, store.AuditLog{ID: id, UserID: userID, Action: action, Target: target, TargetName: targetName, Detail: detail})
}

// sanitizeAccessDetail removes control characters and bounds the detail
// column before it reaches the access table.
func sanitizeAccessDetail(detail string) string {
	detail = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, detail)
	if len(detail) > 300 {
		detail = detail[:300]
	}
	return detail
}

// access writes an access-log row. It never stores request bodies, headers,
// cookies, query strings, credentials or secret values.
func (s *Server) access(ctx context.Context, userID, action, target, targetName, detail string) error {
	id, err := ids.New("acc")
	if err != nil {
		return err
	}
	return s.store.AddAccess(ctx, store.AccessLog{ID: id, UserID: userID, Action: action, Target: target, TargetName: targetName, Detail: sanitizeAccessDetail(detail)})
}
