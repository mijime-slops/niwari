package server

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/ids"
	"github.com/mijime-slops/niwari/internal/store"
)

func (s *Server) handleAdmin(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	data := s.viewDataFor(r, session)
	data.Flash = r.URL.Query().Get("flash")
	data.Users, _ = s.store.ListUsers(r.Context())
	data.Instances, _ = s.store.ListInstanceViews(r.Context())
	data.Audit, _ = s.store.ListAudit(r.Context(), 50)
	s.render(w, r, http.StatusOK, "admin.html", data)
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
	_ = s.audit(r.Context(), actor.UserID, "user_create", user.ID, username)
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
	_ = s.audit(r.Context(), actor.UserID, "user_setup_url", user.ID, user.Username)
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
	_ = s.audit(r.Context(), actor.UserID, "user_disable", userID, "")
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
	_ = s.audit(r.Context(), actor.UserID, "user_enable", userID, "")
	s.renderAdmin(w, r, message, "")
}

func (s *Server) handleInstanceStart(w http.ResponseWriter, r *http.Request) {
	if err := s.manager.Start(r.Context(), r.PathValue("id")); err != nil {
		s.adminError(w, r, "admin.error.start_failed", err)
		return
	}
	actor := sessionFrom(r)
	_ = s.audit(r.Context(), actor.UserID, "instance_start", r.PathValue("id"), "")
	s.renderAdmin(w, r, "admin.flash.instance_started", "")
}

func (s *Server) handleInstanceStop(w http.ResponseWriter, r *http.Request) {
	if err := s.manager.Stop(r.Context(), r.PathValue("id")); err != nil {
		s.adminError(w, r, "admin.error.stop_failed", err)
		return
	}
	actor := sessionFrom(r)
	_ = s.audit(r.Context(), actor.UserID, "instance_stop", r.PathValue("id"), "")
	s.renderAdmin(w, r, "admin.flash.instance_stopped", "")
}

func (s *Server) handleInstanceDelete(w http.ResponseWriter, r *http.Request) {
	if err := s.manager.Delete(r.Context(), r.PathValue("id")); err != nil {
		s.adminError(w, r, "admin.error.delete_failed", err)
		return
	}
	actor := sessionFrom(r)
	_ = s.audit(r.Context(), actor.UserID, "instance_delete", r.PathValue("id"), "")
	s.renderAdmin(w, r, "admin.flash.instance_deleted", "")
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
	_ = s.audit(r.Context(), session.UserID, "admin_instance_access", target.ID, instance.ID)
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
	if err := s.store.SetSessionViewAs(r.Context(), session.ID, "", ""); err != nil {
		s.log.Error("clear view-as failed", "admin", session.UserID, "error", err)
		s.adminError(w, r, "admin.error.access_end")
		return
	}
	if target != "" {
		_ = s.audit(r.Context(), session.UserID, "admin_instance_access_end", target, "")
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
	data.Users, _ = s.store.ListUsers(r.Context())
	data.Instances, _ = s.store.ListInstanceViews(r.Context())
	data.Audit, _ = s.store.ListAudit(r.Context(), 50)
	s.render(w, r, http.StatusOK, "admin.html", data)
}

func (s *Server) audit(ctx context.Context, userID, action, target, detail string) error {
	id, err := ids.New("aud")
	if err != nil {
		return err
	}
	return s.store.AddAudit(ctx, store.AuditLog{ID: id, UserID: userID, Action: action, Target: target, Detail: detail})
}
