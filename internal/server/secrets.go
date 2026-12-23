package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/mijime-slops/niwari/internal/ids"
	"github.com/mijime-slops/niwari/internal/perms"
	"github.com/mijime-slops/niwari/internal/secretproxy"
	"github.com/mijime-slops/niwari/internal/store"
)

// SetSecretProxy connects the niwac proxy so the web UI can list and decide
// pending approvals. A nil proxy simply shows no pending requests.
func (s *Server) SetSecretProxy(proxy *secretproxy.Service) {
	s.secretProxy = proxy
}

// secretRow is one secret's metadata for display. It deliberately has no
// field for the stored value or ciphertext.
type secretRow struct {
	Name              string `json:"name"`
	Kind              string `json:"kind"`
	RegisteredByName  string `json:"registered_by_name,omitempty"`
	RegisteredByAdmin bool   `json:"registered_by_admin"`
	Disabled          bool   `json:"disabled"`
	CreatedAt         int64  `json:"created_at"`
	UpdatedAt         int64  `json:"updated_at"`
}

// approvalRow is one pending proxy approval with the target username
// resolved for administrators.
type approvalRow struct {
	ID          string `json:"id"`
	UserID      string `json:"user_id"`
	Username    string `json:"username"`
	Secret      string `json:"secret"`
	Host        string `json:"host"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	Kind        string `json:"kind"`
	RequestedAt int64  `json:"requested_at"`
	ExpiresAt   int64  `json:"expires_at"`
}

func (s *Server) secretRows(ctx context.Context, secrets []store.UserSecret) []secretRow {
	users, _ := s.store.ListUsers(ctx)
	names := make(map[string]string, len(users))
	for _, user := range users {
		names[user.ID] = user.Username
	}
	rows := make([]secretRow, 0, len(secrets))
	for _, secret := range secrets {
		rows = append(rows, secretRow{
			Name: secret.Name, Kind: secret.Kind,
			RegisteredByName:  names[secret.RegisteredBy],
			RegisteredByAdmin: secret.RegisteredByAdmin,
			Disabled:          secret.Disabled,
			CreatedAt:         secret.CreatedAt, UpdatedAt: secret.UpdatedAt,
		})
	}
	return rows
}

func (s *Server) approvalRows(ctx context.Context, pending []secretproxy.PendingApproval) []approvalRow {
	users, _ := s.store.ListUsers(ctx)
	names := make(map[string]string, len(users))
	for _, user := range users {
		names[user.ID] = user.Username
	}
	rows := make([]approvalRow, 0, len(pending))
	for _, p := range pending {
		name := names[p.UserID]
		if name == "" {
			name = p.UserID
		}
		rows = append(rows, approvalRow{
			ID: p.ID, UserID: p.UserID, Username: name, Secret: p.Secret,
			Host: p.Host, Method: p.Method, Path: p.Path, Kind: p.Kind,
			RequestedAt: p.RequestedAt, ExpiresAt: p.ExpiresAt,
		})
	}
	return rows
}

// translatedMessage translates a query-string message key when it exists in
// the catalog, otherwise returns an empty string. This keeps arbitrary text
// from being reflected through ?flash=/?error=.
func (s *Server) translatedMessage(r *http.Request, param string) string {
	key := strings.TrimSpace(r.URL.Query().Get(param))
	if key == "" {
		return ""
	}
	if text := s.tr(r, key); text != key {
		return text
	}
	return ""
}

func (s *Server) secretsData(r *http.Request) viewData {
	session := sessionFrom(r)
	data := s.viewDataFor(r, session)
	data.Flash = s.translatedMessage(r, "flash")
	if sessionCan(session, perms.SecretRead) {
		secrets, err := s.store.ListUserSecrets(r.Context(), session.UserID)
		if err != nil {
			s.log.Warn("list user secrets failed", "user", session.UserID, "error", err)
		} else {
			data.Secrets = s.secretRows(r.Context(), secrets)
		}
	}
	// The home screen only shows the caller's own pending approvals even for
	// secret.admin; global approvals live under /niwari/admin/approvals.
	var pending []secretproxy.PendingApproval
	if s.secretProxy != nil && sessionCanAny(session, perms.SecretRead, perms.SecretUpdate, perms.SecretAdmin) {
		pending = s.secretProxy.ListPendingApprovals(session.UserID)
	}
	data.PendingApprovals = s.approvalRows(r.Context(), pending)
	return data
}

func (s *Server) renderDataError(w http.ResponseWriter, r *http.Request, status int, name string, data viewData, key string) {
	data.Error = s.tr(r, key)
	s.render(w, r, status, name, data)
}

func (s *Server) renderSecretsError(w http.ResponseWriter, r *http.Request, status int, key string) {
	s.renderDataError(w, r, status, "secrets.html", s.secretsData(r), key)
}

func (s *Server) handleSecretsPage(w http.ResponseWriter, r *http.Request) {
	data := s.secretsData(r)
	s.render(w, r, http.StatusOK, "secrets.html", data)
}

// adminApprovalsData loads every pending proxy approval for secret.admin.
func (s *Server) adminApprovalsData(r *http.Request) viewData {
	session := sessionFrom(r)
	data := s.viewDataFor(r, session)
	data.Flash = s.translatedMessage(r, "flash")
	var pending []secretproxy.PendingApproval
	if s.secretProxy != nil {
		pending = s.secretProxy.ListPendingApprovals("")
	}
	data.PendingApprovals = s.approvalRows(r.Context(), pending)
	return data
}

func (s *Server) renderAdminApprovalsError(w http.ResponseWriter, r *http.Request, status int, key string) {
	s.renderDataError(w, r, status, "admin_approvals.html", s.adminApprovalsData(r), key)
}

func (s *Server) handleAdminApprovals(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusOK, "admin_approvals.html", s.adminApprovalsData(r))
}

// parseSecretForm reads and validates a registration submission. The secret
// value is never logged or echoed in an error.
func parseSecretForm(r *http.Request) (name, kind, value, errorKey string) {
	name = strings.TrimSpace(r.FormValue("name"))
	if !secretproxy.ValidSecretName(name) {
		return "", "", "", "secrets.error.name_invalid"
	}
	kind = strings.ToLower(strings.TrimSpace(r.FormValue("kind")))
	if kind == "" {
		kind = secretproxy.DefaultSecretKind
	}
	if kind != secretproxy.DefaultSecretKind {
		return "", "", "", "secrets.error.kind_invalid"
	}
	value = r.FormValue("value")
	if err := secretproxy.ValidateSecretValue(value); err != nil {
		return "", "", "", "secrets.error.value_invalid"
	}
	return name, kind, value, ""
}

// putSecret encrypts and stores one secret for target, records the audit
// event without the value, and clears any cached approval grant so the new
// value asks for approval again.
func (s *Server) putSecret(ctx context.Context, actor, target store.User, name, kind, value string) (overwritten bool, err error) {
	if _, getErr := s.store.GetUserSecret(ctx, target.ID, name); getErr == nil {
		overwritten = true
	} else if !errors.Is(getErr, store.ErrNotFound) {
		return false, getErr
	}
	encrypted, err := s.manager.EncryptSecret(value)
	if err != nil {
		return false, err
	}
	id, err := ids.New("sec")
	if err != nil {
		return false, err
	}
	registeredByAdmin := actor.ID != target.ID
	if _, err := s.store.PutUserSecret(ctx, store.UserSecret{
		ID: id, UserID: target.ID, Name: name, Kind: kind, ValueEnc: encrypted,
		RegisteredBy: actor.ID, RegisteredByAdmin: registeredByAdmin,
	}); err != nil {
		return false, err
	}
	if s.secretProxy != nil {
		s.secretProxy.Invalidate(target.ID, name)
	}
	provenance := "self"
	if registeredByAdmin {
		provenance = "admin"
	}
	action := "secret_register"
	if overwritten {
		action = "secret_overwrite"
	}
	_ = s.audit(ctx, actor.ID, action, target.ID, target.Username,
		fmt.Sprintf("secret=%s; kind=%s; registered_by=%s", name, kind, provenance))
	return overwritten, nil
}

func (s *Server) handleSecretRegisterSelf(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	name, kind, value, errorKey := parseSecretForm(r)
	if errorKey != "" {
		s.renderSecretsError(w, r, http.StatusBadRequest, errorKey)
		return
	}
	_, err := s.putSecret(r.Context(), session.User, session.User, name, kind, value)
	if err != nil {
		s.log.Warn("register secret failed", "user", session.UserID, "name", name, "error", err)
		s.renderSecretsError(w, r, http.StatusInternalServerError, "secrets.error.save_failed")
		return
	}
	http.Redirect(w, r, "/niwari/home/secrets?flash=secrets.flash.registered", http.StatusSeeOther)
}

func (s *Server) setSecretDisabledSelf(w http.ResponseWriter, r *http.Request, disabled bool) {
	session := sessionFrom(r)
	name := strings.TrimSpace(r.PathValue("name"))
	if !secretproxy.ValidSecretName(name) {
		s.renderSecretsError(w, r, http.StatusBadRequest, "secrets.error.not_found")
		return
	}
	if err := s.store.SetUserSecretDisabled(r.Context(), session.UserID, name, disabled); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.renderSecretsError(w, r, http.StatusNotFound, "secrets.error.not_found")
			return
		}
		s.renderSecretsError(w, r, http.StatusInternalServerError, "secrets.error.operation_failed")
		return
	}
	if s.secretProxy != nil {
		s.secretProxy.Invalidate(session.UserID, name)
	}
	action, flash := "secret_disable", "secrets.flash.disabled"
	if !disabled {
		action, flash = "secret_enable", "secrets.flash.enabled"
	}
	_ = s.audit(r.Context(), session.UserID, action, session.UserID, session.User.Username, "secret="+name)
	http.Redirect(w, r, "/niwari/home/secrets?flash="+flash, http.StatusSeeOther)
}

func (s *Server) handleSecretDisableSelf(w http.ResponseWriter, r *http.Request) {
	s.setSecretDisabledSelf(w, r, true)
}

func (s *Server) handleSecretEnableSelf(w http.ResponseWriter, r *http.Request) {
	s.setSecretDisabledSelf(w, r, false)
}

func (s *Server) handleSecretDeleteSelf(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	name := strings.TrimSpace(r.PathValue("name"))
	if !secretproxy.ValidSecretName(name) {
		s.renderSecretsError(w, r, http.StatusBadRequest, "secrets.error.not_found")
		return
	}
	if err := s.store.DeleteUserSecret(r.Context(), session.UserID, name); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.renderSecretsError(w, r, http.StatusNotFound, "secrets.error.not_found")
			return
		}
		s.renderSecretsError(w, r, http.StatusInternalServerError, "secrets.error.operation_failed")
		return
	}
	if s.secretProxy != nil {
		s.secretProxy.Invalidate(session.UserID, name)
	}
	_ = s.audit(r.Context(), session.UserID, "secret_delete", session.UserID, session.User.Username, "secret="+name)
	http.Redirect(w, r, "/niwari/home/secrets?flash=secrets.flash.deleted", http.StatusSeeOther)
}

func (s *Server) decideApproval(w http.ResponseWriter, r *http.Request, approve, admin bool) {
	session := sessionFrom(r)
	renderError := func(status int, key string) {
		if admin {
			s.renderAdminApprovalsError(w, r, status, key)
			return
		}
		s.renderSecretsError(w, r, status, key)
	}
	if s.secretProxy == nil {
		renderError(http.StatusNotFound, "secrets.error.approval_not_found")
		return
	}
	id := r.PathValue("id")
	pending, ok := s.secretProxy.GetPendingApproval(id)
	if !ok {
		renderError(http.StatusNotFound, "secrets.error.approval_not_found")
		return
	}
	if admin {
		// The admin route is gated on secret.admin; check again in the
		// handler so the scope cannot be widened by routing changes.
		if !sessionCan(session, perms.SecretAdmin) {
			s.permissionDeniedPage(w, r)
			return
		}
	} else if pending.UserID != session.UserID {
		// The home route never allows deciding another user's approval.
		s.permissionDeniedPage(w, r)
		return
	}
	if _, ok := s.secretProxy.DecideApproval(id, approve); !ok {
		renderError(http.StatusNotFound, "secrets.error.approval_not_found")
		return
	}
	action, flash := "secret_approval_reject", "secrets.flash.rejected"
	if approve {
		action, flash = "secret_approval_approve", "secrets.flash.approved"
	}
	targetName := pending.UserID
	if target, err := s.store.GetUser(r.Context(), pending.UserID); err == nil {
		targetName = target.Username
	}
	_ = s.audit(r.Context(), session.UserID, action, pending.UserID, targetName,
		fmt.Sprintf("secret=%s; host=%s; method=%s; path=%s", pending.Secret, pending.Host, pending.Method, pending.Path))
	if admin {
		http.Redirect(w, r, "/niwari/admin/approvals?flash="+flash, http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/niwari/home/secrets?flash="+flash, http.StatusSeeOther)
}

func (s *Server) handleApprovalApprove(w http.ResponseWriter, r *http.Request) {
	s.decideApproval(w, r, true, false)
}

func (s *Server) handleApprovalReject(w http.ResponseWriter, r *http.Request) {
	s.decideApproval(w, r, false, false)
}

func (s *Server) handleAdminApprovalApprove(w http.ResponseWriter, r *http.Request) {
	s.decideApproval(w, r, true, true)
}

func (s *Server) handleAdminApprovalReject(w http.ResponseWriter, r *http.Request) {
	s.decideApproval(w, r, false, true)
}

// ---------- Initial environment variables (self-service) ----------

func (s *Server) envData(r *http.Request) viewData {
	session := sessionFrom(r)
	data := s.viewDataFor(r, session)
	data.Flash = s.translatedMessage(r, "flash")
	vars, err := s.store.ListUserEnvVars(r.Context(), session.UserID)
	if err != nil {
		s.log.Warn("list user environment failed", "user", session.UserID, "error", err)
	} else {
		data.EnvVars = vars
	}
	return data
}

func (s *Server) renderEnvError(w http.ResponseWriter, r *http.Request, status int, key string) {
	s.renderDataError(w, r, status, "env.html", s.envData(r), key)
}

func (s *Server) handleEnvPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusOK, "env.html", s.envData(r))
}

func (s *Server) handleEnvSaveSelf(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	key := strings.TrimSpace(r.FormValue("key"))
	value := r.FormValue("value")
	if err := secretproxy.ValidateUserEnvKey(key); err != nil {
		s.renderEnvError(w, r, http.StatusBadRequest, "env.error.key_invalid")
		return
	}
	if err := secretproxy.ValidateUserEnvValue(value); err != nil {
		s.renderEnvError(w, r, http.StatusBadRequest, "env.error.value_invalid")
		return
	}
	if err := s.store.PutUserEnvVar(r.Context(), store.UserEnvVar{UserID: session.UserID, Key: key, Value: value, UpdatedBy: session.UserID}); err != nil {
		s.log.Warn("save user environment failed", "user", session.UserID, "key", key, "error", err)
		s.renderEnvError(w, r, http.StatusInternalServerError, "env.error.save_failed")
		return
	}
	_ = s.audit(r.Context(), session.UserID, "user_env_update", session.UserID, session.User.Username, "key="+key)
	http.Redirect(w, r, "/niwari/home/env?flash=env.flash.saved", http.StatusSeeOther)
}

func (s *Server) handleEnvDeleteSelf(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	key := strings.TrimSpace(r.PathValue("key"))
	if err := s.store.DeleteUserEnvVar(r.Context(), session.UserID, key); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.renderEnvError(w, r, http.StatusNotFound, "env.error.key_not_found")
			return
		}
		s.renderEnvError(w, r, http.StatusInternalServerError, "env.error.delete_failed")
		return
	}
	_ = s.audit(r.Context(), session.UserID, "user_env_delete", session.UserID, session.User.Username, "key="+key)
	http.Redirect(w, r, "/niwari/home/env?flash=env.flash.deleted", http.StatusSeeOther)
}

// ---------- Administrator actions on another user's account ----------

func (s *Server) renderAdminUserError(w http.ResponseWriter, r *http.Request, status int, userID, key string) {
	user, err := s.store.GetUser(r.Context(), userID)
	if err != nil {
		s.adminError(w, r, "admin.error.user_not_found")
		return
	}
	data := s.viewDataFor(r, sessionFrom(r))
	data.Error = s.tr(r, key)
	s.fillAdminUser(r, &data, &user)
	s.render(w, r, status, "admin_user.html", data)
}

func (s *Server) handleAdminSecretRegister(w http.ResponseWriter, r *http.Request) {
	actor := sessionFrom(r)
	target, err := s.store.GetUser(r.Context(), r.PathValue("id"))
	if err != nil {
		s.adminError(w, r, "admin.error.user_not_found")
		return
	}
	name, kind, value, errorKey := parseSecretForm(r)
	if errorKey != "" {
		s.renderAdminUserError(w, r, http.StatusBadRequest, target.ID, errorKey)
		return
	}
	if _, err := s.putSecret(r.Context(), actor.User, target, name, kind, value); err != nil {
		s.log.Warn("admin register secret failed", "actor", actor.UserID, "target", target.ID, "name", name, "error", err)
		s.renderAdminUserError(w, r, http.StatusInternalServerError, target.ID, "secrets.error.save_failed")
		return
	}
	s.renderAdminUser(w, r, "secrets.flash.registered", "", target.ID)
}

func (s *Server) adminSetSecretDisabled(w http.ResponseWriter, r *http.Request, disabled bool) {
	actor := sessionFrom(r)
	target, err := s.store.GetUser(r.Context(), r.PathValue("id"))
	if err != nil {
		s.adminError(w, r, "admin.error.user_not_found")
		return
	}
	name := strings.TrimSpace(r.PathValue("name"))
	if !secretproxy.ValidSecretName(name) {
		s.renderAdminUserError(w, r, http.StatusBadRequest, target.ID, "secrets.error.not_found")
		return
	}
	if err := s.store.SetUserSecretDisabled(r.Context(), target.ID, name, disabled); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.renderAdminUserError(w, r, http.StatusNotFound, target.ID, "secrets.error.not_found")
			return
		}
		s.renderAdminUserError(w, r, http.StatusInternalServerError, target.ID, "secrets.error.operation_failed")
		return
	}
	if s.secretProxy != nil {
		s.secretProxy.Invalidate(target.ID, name)
	}
	action, flash := "secret_disable", "secrets.flash.disabled"
	if !disabled {
		action, flash = "secret_enable", "secrets.flash.enabled"
	}
	_ = s.audit(r.Context(), actor.UserID, action, target.ID, target.Username, "secret="+name+"; by=admin")
	s.renderAdminUser(w, r, flash, "", target.ID)
}

func (s *Server) handleAdminSecretDisable(w http.ResponseWriter, r *http.Request) {
	s.adminSetSecretDisabled(w, r, true)
}

func (s *Server) handleAdminSecretEnable(w http.ResponseWriter, r *http.Request) {
	s.adminSetSecretDisabled(w, r, false)
}

func (s *Server) handleAdminSecretDelete(w http.ResponseWriter, r *http.Request) {
	actor := sessionFrom(r)
	target, err := s.store.GetUser(r.Context(), r.PathValue("id"))
	if err != nil {
		s.adminError(w, r, "admin.error.user_not_found")
		return
	}
	name := strings.TrimSpace(r.PathValue("name"))
	if !secretproxy.ValidSecretName(name) {
		s.renderAdminUserError(w, r, http.StatusBadRequest, target.ID, "secrets.error.not_found")
		return
	}
	if err := s.store.DeleteUserSecret(r.Context(), target.ID, name); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.renderAdminUserError(w, r, http.StatusNotFound, target.ID, "secrets.error.not_found")
			return
		}
		s.renderAdminUserError(w, r, http.StatusInternalServerError, target.ID, "secrets.error.operation_failed")
		return
	}
	if s.secretProxy != nil {
		s.secretProxy.Invalidate(target.ID, name)
	}
	_ = s.audit(r.Context(), actor.UserID, "secret_delete", target.ID, target.Username, "secret="+name+"; by=admin")
	s.renderAdminUser(w, r, "secrets.flash.deleted", "", target.ID)
}

func (s *Server) handleAdminEnvDelete(w http.ResponseWriter, r *http.Request) {
	actor := sessionFrom(r)
	target, err := s.store.GetUser(r.Context(), r.PathValue("id"))
	if err != nil {
		s.adminError(w, r, "admin.error.user_not_found")
		return
	}
	key := strings.TrimSpace(r.PathValue("key"))
	if err := s.store.DeleteUserEnvVar(r.Context(), target.ID, key); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.renderAdminUserError(w, r, http.StatusNotFound, target.ID, "env.error.key_not_found")
			return
		}
		s.renderAdminUserError(w, r, http.StatusInternalServerError, target.ID, "env.error.delete_failed")
		return
	}
	_ = s.audit(r.Context(), actor.UserID, "user_env_delete", target.ID, target.Username, "key="+key+"; by=admin")
	s.renderAdminUser(w, r, "env.flash.deleted", "", target.ID)
}
