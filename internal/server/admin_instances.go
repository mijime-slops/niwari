package server

import (
	"context"
	"net/http"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/perms"
	"github.com/mijime-slops/niwari/internal/store"
)

func (s *Server) handleInstanceStart(w http.ResponseWriter, r *http.Request) {
	s.handleInstanceLifecycle(w, r, s.manager.Start, "instance_start", "admin.flash.instance_started", "admin.error.start_failed")
}

func (s *Server) handleInstanceStop(w http.ResponseWriter, r *http.Request) {
	s.handleInstanceLifecycle(w, r, s.manager.Stop, "instance_stop", "admin.flash.instance_stopped", "admin.error.stop_failed")
}

func (s *Server) handleInstanceLifecycle(w http.ResponseWriter, r *http.Request, action func(context.Context, string) error, auditAction, flashKey, errorKey string) {
	id := r.PathValue("id")
	if _, ok := s.instanceForActor(w, r, id); !ok {
		return
	}
	if err := action(r.Context(), id); err != nil {
		s.adminError(w, r, errorKey, err)
		return
	}
	actor := sessionFrom(r)
	_ = s.audit(r.Context(), actor.UserID, auditAction, id, s.instanceAuditTarget(r.Context(), id), "")
	s.renderAdminAfterInstance(w, r, flashKey, id)
}

func (s *Server) handleInstanceDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := s.instanceForActor(w, r, id); !ok {
		return
	}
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
	session := sessionFrom(r)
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
	if target.ID != session.UserID && !sessionCan(session, perms.UserRead) {
		s.permissionDeniedPage(w, r)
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

// instanceForActor loads an instance and checks that the actor may operate on
// it. A user who can read users may act on anybody's instance; otherwise the
// instance must belong to the actor. This keeps a custom role that only holds
// instance.start from reaching another account's containers by guessing IDs.
func (s *Server) instanceForActor(w http.ResponseWriter, r *http.Request, id string) (store.InstanceView, bool) {
	view, err := s.store.GetInstanceView(r.Context(), id)
	if err != nil {
		s.adminError(w, r, "admin.error.instance_not_found")
		return view, false
	}
	session := sessionFrom(r)
	if view.UserID != session.UserID && !sessionCan(session, perms.UserRead) {
		s.permissionDeniedPage(w, r)
		return view, false
	}
	return view, true
}
