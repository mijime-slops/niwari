package server

import (
	"context"
	"net/http"

	"github.com/mijime-slops/niwari/internal/perms"
	"github.com/mijime-slops/niwari/internal/store"
)

func (s *Server) handleAdmin(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	data := s.viewDataFor(r, session)
	data.Flash = s.translatedMessage(r, "flash")
	s.render(w, r, http.StatusOK, "admin.html", data)
}

func (s *Server) handleAdminUsers(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	data := s.viewDataFor(r, session)
	data.Flash = s.translatedMessage(r, "flash")
	s.fillAdminUsers(r, &data)
	s.render(w, r, http.StatusOK, "admin_users.html", data)
}

func (s *Server) handleAdminAudit(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	data := s.viewDataFor(r, session)
	data.Flash = s.translatedMessage(r, "flash")
	s.fillAdminAudit(r, &data)
	s.render(w, r, http.StatusOK, "admin_audit.html", data)
}

func (s *Server) handleAdminAccess(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	data := s.viewDataFor(r, session)
	data.Flash = s.translatedMessage(r, "flash")
	s.fillAdminAccess(r, &data)
	s.render(w, r, http.StatusOK, "admin_access.html", data)
}

// fillAdminUsers loads the admin user list rows. The caller's permissions
// decide whether the list is loaded at all.
func (s *Server) fillAdminUsers(r *http.Request, data *viewData) {
	ctx := r.Context()
	session := sessionFrom(r)
	if !sessionCanAny(session, perms.UserRead, perms.UserManage, perms.RoleManage, perms.SecretAdmin) {
		return
	}
	data.Users, _ = s.store.ListUsers(ctx)
	data.Instances, _ = s.store.ListInstanceViews(ctx)
	data.UserRows = adminUserRows(data.Users, data.Instances)
}

// fillAdminAudit loads the global audit log and resolves stored IDs to the
// names shown in its rows.
func (s *Server) fillAdminAudit(r *http.Request, data *viewData) {
	ctx, users, instances, ok := s.adminLogContext(r)
	if !ok {
		return
	}
	logs, _ := s.store.ListAudit(ctx, 50)
	data.Audit = s.auditEntries(r, logs, users, instances)
}

// fillAdminAccess loads the global access log and resolves stored IDs to the
// names shown in its rows. Access rows stay out of the audit page and vice versa.
func (s *Server) fillAdminAccess(r *http.Request, data *viewData) {
	ctx, users, instances, ok := s.adminLogContext(r)
	if !ok {
		return
	}
	logs, _ := s.store.ListAccess(ctx, 50)
	data.Access = s.accessEntries(r, logs, users, instances)
}

// adminLogContext resolves the account and instance name sources shared by the
// audit and access log pages. ok is false when the actor cannot view logs.
func (s *Server) adminLogContext(r *http.Request) (context.Context, []store.User, []store.InstanceView, bool) {
	session := sessionFrom(r)
	if !sessionCan(session, perms.LogsView) {
		return nil, nil, nil, false
	}
	ctx := r.Context()
	var users []store.User
	var instances []store.InstanceView
	if sessionCanAny(session, perms.UserRead, perms.UserManage, perms.RoleManage, perms.SecretAdmin) {
		users, _ = s.store.ListUsers(ctx)
		instances, _ = s.store.ListInstanceViews(ctx)
	}
	return ctx, users, instances, true
}

func (s *Server) adminError(w http.ResponseWriter, r *http.Request, key string, args ...any) {
	data := s.viewDataFor(r, sessionFrom(r))
	data.Error = s.tr(r, key, args...)
	s.render(w, r, http.StatusBadRequest, "error.html", data)
}

// permissionDeniedPage renders the standard 403 page.
func (s *Server) permissionDeniedPage(w http.ResponseWriter, r *http.Request) {
	data := s.viewDataFor(r, sessionFrom(r))
	data.Error = s.tr(r, "error.permission_denied")
	s.render(w, r, http.StatusForbidden, "error.html", data)
}

func (s *Server) renderAdmin(w http.ResponseWriter, r *http.Request, flashKey, setupURL string) {
	session := sessionFrom(r)
	data := s.viewDataFor(r, session)
	data.Flash = s.tr(r, flashKey)
	data.SetupURL = setupURL
	s.fillAdminUsers(r, &data)
	s.render(w, r, http.StatusOK, "admin_users.html", data)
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
