package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/ids"
	"github.com/mijime-slops/niwari/internal/runtime"
	"github.com/mijime-slops/niwari/internal/store"
)

func (s *Server) handleAdmin(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	data := s.viewDataFor(r, session)
	data.Flash = r.URL.Query().Get("flash")
	s.fillAdmin(r, &data)
	s.render(w, r, http.StatusOK, "admin.html", data)
}

// fillAdmin loads the admin page's lists and resolves the audit log's stored
// IDs to the names shown in the audit section.
func (s *Server) fillAdmin(r *http.Request, data *viewData) {
	ctx := r.Context()
	data.Users, _ = s.store.ListUsers(ctx)
	data.Instances, _ = s.store.ListInstanceViews(ctx)
	keys, _ := s.store.ListUserLLMKeys(ctx)
	data.Usage = s.accountUsageFor(ctx, data.Users, data.Instances, keys)
	logs, _ := s.store.ListAudit(ctx, 50)
	data.Audit = s.auditEntries(r, logs, data.Users, data.Instances)
}

// handleAdminUser renders one account's detail page: everything about that
// account — its instances, its LLM budget, its audit trail, and every admin
// action — in one place, so the list page can stay a lean overview.
func (s *Server) handleAdminUser(w http.ResponseWriter, r *http.Request) {
	user, err := s.store.GetUser(r.Context(), r.PathValue("id"))
	if err != nil {
		s.adminError(w, r, "admin.error.user_not_found")
		return
	}
	session := sessionFrom(r)
	data := s.viewDataFor(r, session)
	data.Flash = r.URL.Query().Get("flash")
	s.fillAdminUser(r, &data, &user)
	s.render(w, r, http.StatusOK, "admin_user.html", data)
}

// fillAdminUser loads the detail page's per-account rows.
func (s *Server) fillAdminUser(r *http.Request, data *viewData, user *store.User) {
	ctx := r.Context()
	data.AdminUser = user
	data.UserInstances, _ = s.store.ListInstanceViewsByUser(ctx, user.ID)
	keys, _ := s.store.ListUserLLMKeys(ctx)
	usage := s.accountUsageFor(ctx, []store.User{*user}, data.UserInstances, keys)
	if len(usage) > 0 {
		data.UserUsage = &usage[0]
	}
	users, _ := s.store.ListUsers(ctx)
	logs, _ := s.store.ListAuditByUser(ctx, user.ID, 50)
	data.UserAudit = s.auditEntries(r, logs, users, data.UserInstances)
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	username := strings.TrimSpace(r.FormValue("username"))
	role := r.FormValue("role")
	if err := auth.ValidateUsername(username); err != nil {
		s.adminError(w, r, "admin.error.invalid_username")
		return
	}
	if role != auth.RoleAdmin && role != auth.RoleMember {
		s.adminError(w, r, "admin.error.invalid_role")
		return
	}
	id, err := ids.New("usr")
	if err != nil {
		s.adminError(w, r, "admin.error.create_user_id")
		return
	}
	user, err := s.store.CreateUser(r.Context(), store.User{ID: id, Username: username, Role: role, Status: auth.StatusInvited, MustChangePassword: true})
	if errors.Is(err, store.ErrConflict) {
		s.adminError(w, r, "admin.error.username_exists")
		return
	}
	if err != nil {
		s.adminError(w, r, "admin.error.create_user")
		return
	}
	setupURL, err := s.newSetupURL(r.Context(), user)
	if err != nil {
		s.adminError(w, r, "admin.error.create_setup_url")
		return
	}
	actor := sessionFrom(r)
	_ = s.audit(r.Context(), actor.UserID, "user_create", user.ID, user.Username, "")
	s.renderAdmin(w, r, "admin.flash.user_created", setupURL)
}

func (s *Server) handleUserSetup(w http.ResponseWriter, r *http.Request) {
	user, err := s.store.GetUser(r.Context(), r.PathValue("id"))
	if err != nil {
		s.adminError(w, r, "admin.error.user_not_found")
		return
	}
	if user.Status == auth.StatusDisabled {
		s.adminError(w, r, "admin.error.disabled_setup")
		return
	}
	setupURL, err := s.newSetupURL(r.Context(), user)
	if err != nil {
		s.adminError(w, r, "admin.error.create_setup_url")
		return
	}
	actor := sessionFrom(r)
	_ = s.audit(r.Context(), actor.UserID, "user_setup_url", user.ID, user.Username, "")
	if r.FormValue("view") == "user" {
		s.renderAdminUser(w, r, "admin.flash.setup_reissued", setupURL, user.ID)
		return
	}
	s.renderAdmin(w, r, "admin.flash.setup_reissued", setupURL)
}

func (s *Server) newSetupURL(ctx context.Context, user store.User) (string, error) {
	token, err := auth.RandomToken(32)
	if err != nil {
		return "", err
	}
	id, err := ids.New("set")
	if err != nil {
		return "", err
	}
	if err := s.store.CreateSetupToken(ctx, store.SetupToken{ID: id, UserID: user.ID, TokenHash: auth.HashToken(token), ExpiresAt: time.Now().Add(s.cfg.SetupTTL).Unix()}); err != nil {
		return "", err
	}
	return strings.TrimRight(s.cfg.BaseURL, "/") + "/niwari/setup?token=" + url.QueryEscape(token), nil
}

func (s *Server) handleUserDisable(w http.ResponseWriter, r *http.Request) {
	userID := r.PathValue("id")
	actor := sessionFrom(r)
	if actor.UserID == userID {
		s.adminError(w, r, "admin.error.self_disable")
		return
	}
	user, err := s.store.GetUser(r.Context(), userID)
	if err != nil {
		s.adminError(w, r, "admin.error.user_not_found")
		return
	}
	if err := s.store.DisableUser(r.Context(), userID); err != nil {
		s.adminError(w, r, "admin.error.disable_user")
		return
	}
	s.closeUserConnections(userID)
	instances, _ := s.store.ListInstancesByUser(r.Context(), userID)
	for _, instance := range instances {
		_ = s.manager.StopForced(r.Context(), instance.ID)
	}
	if err := s.manager.DisableLLMKey(r.Context(), userID); err != nil {
		s.log.Warn("disable user LLM key failed", "user", userID, "error", err)
	}
	_ = s.audit(r.Context(), actor.UserID, "user_disable", userID, user.Username, "")
	if r.FormValue("view") == "user" {
		s.renderAdminUser(w, r, "admin.flash.user_disabled", "", userID)
		return
	}
	s.renderAdmin(w, r, "admin.flash.user_disabled", "")
}

func (s *Server) handleUserEnable(w http.ResponseWriter, r *http.Request) {
	userID := r.PathValue("id")
	user, err := s.store.GetUser(r.Context(), userID)
	if err != nil {
		s.adminError(w, r, "admin.error.user_not_found")
		return
	}
	status := auth.StatusActive
	message := "admin.flash.user_enabled"
	if user.PasswordHash == "" {
		status = auth.StatusInvited
		message = "admin.flash.user_invited"
	}
	if err := s.store.SetUserStatus(r.Context(), userID, status); err != nil {
		s.adminError(w, r, "admin.error.enable_user")
		return
	}
	if err := s.manager.EnableLLMKey(r.Context(), userID); err != nil {
		s.log.Warn("enable user LLM key failed", "user", userID, "error", err)
	}
	actor := sessionFrom(r)
	_ = s.audit(r.Context(), actor.UserID, "user_enable", userID, user.Username, "")
	if r.FormValue("view") == "user" {
		s.renderAdminUser(w, r, message, "", userID)
		return
	}
	s.renderAdmin(w, r, message, "")
}

func (s *Server) handleUserDelete(w http.ResponseWriter, r *http.Request) {
	userID := r.PathValue("id")
	actor := sessionFrom(r)
	if actor.UserID == userID {
		s.adminError(w, r, "admin.error.self_delete")
		return
	}
	user, err := s.store.GetUser(r.Context(), userID)
	if err != nil {
		s.adminError(w, r, "admin.error.user_not_found")
		return
	}
	// Check the guard before any destructive external step, so a refused
	// deletion leaves the account completely untouched.
	if user.Role == auth.RoleAdmin {
		others, err := s.store.CountAdminsExcluding(r.Context(), userID)
		if err != nil {
			s.adminError(w, r, "admin.error.delete_user", err)
			return
		}
		if others == 0 {
			s.adminError(w, r, "admin.error.last_admin")
			return
		}
	}

	// Close proxied connections first so the instance can be stopped even
	// while a browser is still attached.
	s.closeUserConnections(userID)
	instances, err := s.store.ListInstancesByUser(r.Context(), userID)
	if err != nil {
		s.adminError(w, r, "admin.error.delete_user", err)
		return
	}
	for _, instance := range instances {
		if instance.State == string(runtime.StatusRunning) {
			if err := s.manager.StopForced(r.Context(), instance.ID); err != nil {
				s.adminError(w, r, "admin.error.delete_user", fmt.Errorf("stop instance %s: %w", instance.ID, err))
				return
			}
		}
		// Delete removes the container, network, volume and config files, then
		// the instance row. A failure leaves the user record in place so the
		// same request can be retried.
		if err := s.manager.Delete(r.Context(), instance.ID); err != nil {
			s.adminError(w, r, "admin.error.delete_user", fmt.Errorf("remove instance %s: %w", instance.ID, err))
			return
		}
	}

	// Shared-key deployments no-op here; per-user backends revoke the key and
	// remove the remote user/budget before local rows are touched.
	if err := s.manager.DeleteLLMKey(r.Context(), userID); err != nil {
		s.adminError(w, r, "admin.error.delete_user", fmt.Errorf("revoke LLM key: %w", err))
		return
	}

	// The user record is deleted last, only after every external resource is
	// gone. The transaction also removes passkeys, ceremonies, sessions, setup
	// tokens, stored LLM keys and any leftover instance rows.
	if err := s.store.DeleteUser(r.Context(), userID); err != nil {
		s.adminError(w, r, "admin.error.delete_user", err)
		return
	}
	if err := s.audit(r.Context(), actor.UserID, "user_delete", userID, user.Username, ""); err != nil {
		s.log.Warn("write user delete audit entry failed", "user", userID, "error", err)
	}
	s.renderAdmin(w, r, "admin.flash.user_deleted", "")
}

func (s *Server) handleInstanceStart(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.manager.Start(r.Context(), id); err != nil {
		s.adminError(w, r, "admin.error.start_failed", err)
		return
	}
	actor := sessionFrom(r)
	_ = s.audit(r.Context(), actor.UserID, "instance_start", id, s.instanceAuditTarget(r.Context(), id), "")
	s.renderAdminAfterInstance(w, r, "admin.flash.instance_started", id)
}

func (s *Server) handleInstanceStop(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.manager.Stop(r.Context(), id); err != nil {
		s.adminError(w, r, "admin.error.stop_failed", err)
		return
	}
	actor := sessionFrom(r)
	_ = s.audit(r.Context(), actor.UserID, "instance_stop", id, s.instanceAuditTarget(r.Context(), id), "")
	s.renderAdminAfterInstance(w, r, "admin.flash.instance_stopped", id)
}

func (s *Server) handleInstanceDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	// Capture the label and the owning account before the row disappears; the
	// audit entry and the response page must both stay meaningful afterwards.
	targetName := s.instanceAuditTarget(r.Context(), id)
	owner := ""
	if view, err := s.store.GetInstanceView(r.Context(), id); err == nil {
		owner = view.UserID
	}
	if err := s.manager.Delete(r.Context(), id); err != nil {
		s.adminError(w, r, "admin.error.delete_failed", err)
		return
	}
	actor := sessionFrom(r)
	_ = s.audit(r.Context(), actor.UserID, "instance_delete", id, targetName, "")
	if owner != "" && r.FormValue("view") == "user" {
		s.renderAdminUser(w, r, "admin.flash.instance_deleted", "", owner)
		return
	}
	s.renderAdmin(w, r, "admin.flash.instance_deleted", "")
}

// renderAdminAfterInstance answers an instance action from the account page
// by re-rendering that account, so the admin stays where the button was.
func (s *Server) renderAdminAfterInstance(w http.ResponseWriter, r *http.Request, flashKey, instanceID string) {
	if r.FormValue("view") != "user" {
		s.renderAdmin(w, r, flashKey, "")
		return
	}
	view, err := s.store.GetInstanceView(r.Context(), instanceID)
	if err != nil {
		s.renderAdmin(w, r, flashKey, "")
		return
	}
	s.renderAdminUser(w, r, flashKey, "", view.UserID)
}

// handleInstanceAccess lets an admin proxy another user's container. The
// session keeps acting as the admin for authorization and auditing, while
// service resolution and acquisition use the target user.
func (s *Server) handleInstanceAccess(w http.ResponseWriter, r *http.Request) {
	instance, err := s.store.GetInstance(r.Context(), r.PathValue("id"))
	if err != nil {
		s.adminError(w, r, "admin.error.instance_not_found")
		return
	}
	target, err := s.store.GetUser(r.Context(), instance.UserID)
	if err != nil {
		s.adminError(w, r, "admin.error.user_not_found")
		return
	}
	if target.Status != auth.StatusActive {
		s.adminError(w, r, "admin.error.inactive_target")
		return
	}
	service, err := s.store.GetService(r.Context(), instance.ServiceID)
	if err != nil {
		s.adminError(w, r, "admin.error.service_not_found")
		return
	}
	session := sessionFrom(r)
	if target.ID == session.UserID {
		// Opening one's own instance is a normal service entry, not view-as.
		_ = s.store.SetSessionViewAs(r.Context(), session.ID, "", "")
		http.Redirect(w, r, s.serviceEntry(service.Name), http.StatusSeeOther)
		return
	}
	if err := s.store.SetSessionViewAs(r.Context(), session.ID, target.ID, service.Name); err != nil {
		s.log.Error("set view-as failed", "admin", session.UserID, "target", target.ID, "error", err)
		s.adminError(w, r, "admin.error.access_start")
		return
	}
	_ = s.audit(r.Context(), session.UserID, "admin_instance_access", target.ID, target.Username, service.Name)
	http.Redirect(w, r, s.serviceEntry(service.Name), http.StatusSeeOther)
}

// serviceEntry is the URL that opens a service for the session's effective
// user: "/" for root services, the mount path otherwise.
func (s *Server) serviceEntry(name string) string {
	if def, ok := s.cfg.ServiceByName(name); ok && def.Path != "/" {
		return def.Path
	}
	return "/"
}

func (s *Server) handleInstanceAccessExit(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	target := session.ViewAsUserID
	targetName := ""
	if session.ViewAsUser != nil {
		targetName = session.ViewAsUser.Username
	} else if target != "" {
		if user, err := s.store.GetUser(r.Context(), target); err == nil {
			targetName = user.Username
		}
	}
	if err := s.store.SetSessionViewAs(r.Context(), session.ID, "", ""); err != nil {
		s.log.Error("clear view-as failed", "admin", session.UserID, "error", err)
		s.adminError(w, r, "admin.error.access_end")
		return
	}
	if target != "" {
		_ = s.audit(r.Context(), session.UserID, "admin_instance_access_end", target, targetName, "")
	}
	http.Redirect(w, r, "/niwari/admin", http.StatusSeeOther)
}

func (s *Server) adminError(w http.ResponseWriter, r *http.Request, key string, args ...any) {
	data := s.viewDataFor(r, sessionFrom(r))
	data.Error = s.tr(r, key, args...)
	s.render(w, r, http.StatusBadRequest, "error.html", data)
}

func (s *Server) renderAdmin(w http.ResponseWriter, r *http.Request, flashKey, setupURL string) {
	session := sessionFrom(r)
	data := s.viewDataFor(r, session)
	data.Flash = s.tr(r, flashKey)
	data.SetupURL = setupURL
	s.fillAdmin(r, &data)
	s.render(w, r, http.StatusOK, "admin.html", data)
}

// renderAdminUser re-renders the account detail page after an action taken
// there. An account that no longer exists (for example one deleted by
// another admin meanwhile) falls back to the list page.
func (s *Server) renderAdminUser(w http.ResponseWriter, r *http.Request, flashKey, setupURL, userID string) {
	user, err := s.store.GetUser(r.Context(), userID)
	if err != nil {
		s.renderAdmin(w, r, flashKey, "")
		return
	}
	session := sessionFrom(r)
	data := s.viewDataFor(r, session)
	data.Flash = s.tr(r, flashKey)
	data.SetupURL = setupURL
	s.fillAdminUser(r, &data, &user)
	s.render(w, r, http.StatusOK, "admin_user.html", data)
}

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

// auditTargetKind says how the target should be presented. The stored target
// is an ID for user and instance actions and free text for the rest.
func auditTargetKind(action string) string {
	switch {
	case strings.HasPrefix(action, "instance_"), action == "shell_exec", strings.HasPrefix(action, "transfer_"):
		return "instance"
	case action == "csrf_reject":
		return "path"
	case strings.HasPrefix(action, "user_"),
		action == "login", action == "logout", action == "password_setup",
		action == "admin_instance_access", action == "admin_instance_access_end",
		action == "passkey_registered", action == "passkey_deleted", action == "passkey_login":
		return "user"
	}
	return ""
}

func auditTone(action string) string {
	switch action {
	case "user_disable", "user_delete", "instance_delete", "transfer_delete", "csrf_reject", "passkey_deleted":
		return "danger"
	case "user_create", "instance_start", "admin_instance_access", "passkey_registered":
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
