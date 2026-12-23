package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"

	"github.com/mijime-slops/niwari/internal/perms"
	"github.com/mijime-slops/niwari/internal/secretproxy"
	"github.com/mijime-slops/niwari/internal/store"
)

// apiBodyLimit caps JSON request bodies for the small /niwari/api/* controls.
// Secret values are validated separately and fit comfortably.
const apiBodyLimit = 1 << 20

// handleAPIStatus reports the authenticated identity and the gateway features
// the CLI can use. It never reveals token values or other accounts.
func (s *Server) handleAPIStatus(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	permissions := make([]string, 0, len(session.Permissions))
	for id, allowed := range session.Permissions {
		if allowed {
			permissions = append(permissions, id)
		}
	}
	sort.Strings(permissions)
	authMode := "session"
	if session.AuthViaToken {
		authMode = "token"
	}
	writeJSONValue(w, http.StatusOK, map[string]any{
		"url":            s.cfg.BaseURL,
		"auth":           authMode,
		"deploy_enabled": s.deployClient != nil,
		"user": map[string]any{
			"id":       session.UserID,
			"username": session.User.Username,
			"role":     session.User.Role,
			"roles":    session.RoleNames,
		},
		"permissions": permissions,
	})
}

// ---------- Secrets API ----------

func (s *Server) handleAPISecretList(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	secrets, err := s.store.ListUserSecrets(r.Context(), session.UserID)
	if err != nil {
		s.log.Warn("api list user secrets failed", "user", session.UserID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, s.tr(r, "secrets.error.operation_failed"))
		return
	}
	writeJSONValue(w, http.StatusOK, map[string]any{"secrets": s.secretRows(r.Context(), secrets)})
}

type apiSecretInput struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

func (s *Server) handleAPISecretSet(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	name := strings.TrimSpace(r.PathValue("name"))
	if !secretproxy.ValidSecretName(name) {
		writeJSONError(w, http.StatusBadRequest, s.tr(r, "secrets.error.name_invalid"))
		return
	}
	var input apiSecretInput
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, apiBodyLimit))
	if err := decoder.Decode(&input); err != nil {
		writeJSONError(w, http.StatusBadRequest, s.tr(r, "error.invalid_request"))
		return
	}
	kind := strings.ToLower(strings.TrimSpace(input.Kind))
	if kind == "" {
		kind = secretproxy.DefaultSecretKind
	}
	if kind != secretproxy.DefaultSecretKind {
		writeJSONError(w, http.StatusBadRequest, s.tr(r, "secrets.error.kind_invalid"))
		return
	}
	if err := secretproxy.ValidateSecretValue(input.Value); err != nil {
		writeJSONError(w, http.StatusBadRequest, s.tr(r, "secrets.error.value_invalid"))
		return
	}
	overwritten, err := s.putSecret(r.Context(), session.User, session.User, name, kind, input.Value)
	if err != nil {
		s.log.Warn("api register secret failed", "user", session.UserID, "name", name, "error", err)
		writeJSONError(w, http.StatusInternalServerError, s.tr(r, "secrets.error.save_failed"))
		return
	}
	writeJSONValue(w, http.StatusOK, map[string]any{
		"name": name, "kind": kind, "overwritten": overwritten,
	})
}

func storeDeleteError(err error, notFoundKey, failedKey string) (int, string) {
	if errors.Is(err, store.ErrNotFound) {
		return http.StatusNotFound, notFoundKey
	}
	return http.StatusInternalServerError, failedKey
}

func (s *Server) handleAPISecretDelete(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	name := strings.TrimSpace(r.PathValue("name"))
	if !secretproxy.ValidSecretName(name) {
		writeJSONError(w, http.StatusBadRequest, s.tr(r, "secrets.error.name_invalid"))
		return
	}
	if err := s.store.DeleteUserSecret(r.Context(), session.UserID, name); err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			s.log.Warn("api delete user secret failed", "user", session.UserID, "name", name, "error", err)
		}
		status, key := storeDeleteError(err, "secrets.error.not_found", "secrets.error.operation_failed")
		writeJSONError(w, status, s.tr(r, key))
		return
	}
	if s.secretProxy != nil {
		s.secretProxy.Invalidate(session.UserID, name)
	}
	_ = s.audit(r.Context(), session.UserID, "secret_delete", session.UserID, session.User.Username, "secret="+name)
	writeJSONValue(w, http.StatusOK, map[string]any{"name": name, "deleted": true})
}

// ---------- Initial environment API ----------

type apiEnvVar struct {
	Key       string `json:"key"`
	Value     string `json:"value"`
	UpdatedAt int64  `json:"updated_at"`
}

func (s *Server) handleAPIEnvList(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	vars, err := s.store.ListUserEnvVars(r.Context(), session.UserID)
	if err != nil {
		s.log.Warn("api list user environment failed", "user", session.UserID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, s.tr(r, "env.error.delete_failed"))
		return
	}
	out := make([]apiEnvVar, 0, len(vars))
	for _, v := range vars {
		out = append(out, apiEnvVar{Key: v.Key, Value: v.Value, UpdatedAt: v.UpdatedAt})
	}
	writeJSONValue(w, http.StatusOK, map[string]any{"env": out})
}

func (s *Server) handleAPIEnvSet(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	key := r.PathValue("key")
	if err := secretproxy.ValidateUserEnvKey(key); err != nil {
		writeJSONError(w, http.StatusBadRequest, s.tr(r, "env.error.key_invalid"))
		return
	}
	var input struct {
		Value string `json:"value"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, apiBodyLimit))
	if err := decoder.Decode(&input); err != nil {
		writeJSONError(w, http.StatusBadRequest, s.tr(r, "error.invalid_request"))
		return
	}
	if err := secretproxy.ValidateUserEnvValue(input.Value); err != nil {
		writeJSONError(w, http.StatusBadRequest, s.tr(r, "env.error.value_invalid"))
		return
	}
	if err := s.store.PutUserEnvVar(r.Context(), store.UserEnvVar{
		UserID: session.UserID, Key: key, Value: input.Value, UpdatedBy: session.UserID,
	}); err != nil {
		s.log.Warn("api save user environment failed", "user", session.UserID, "key", key, "error", err)
		writeJSONError(w, http.StatusInternalServerError, s.tr(r, "env.error.save_failed"))
		return
	}
	_ = s.audit(r.Context(), session.UserID, "user_env_update", session.UserID, session.User.Username, "key="+key)
	writeJSONValue(w, http.StatusOK, map[string]any{"key": key, "value": input.Value})
}

func (s *Server) handleAPIEnvDelete(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	key := r.PathValue("key")
	if err := secretproxy.ValidateUserEnvKey(key); err != nil {
		writeJSONError(w, http.StatusBadRequest, s.tr(r, "env.error.key_invalid"))
		return
	}
	if err := s.store.DeleteUserEnvVar(r.Context(), session.UserID, key); err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			s.log.Warn("api delete user environment failed", "user", session.UserID, "key", key, "error", err)
		}
		status, errorKey := storeDeleteError(err, "env.error.key_not_found", "env.error.delete_failed")
		writeJSONError(w, status, s.tr(r, errorKey))
		return
	}
	_ = s.audit(r.Context(), session.UserID, "user_env_delete", session.UserID, session.User.Username, "key="+key)
	writeJSONValue(w, http.StatusOK, map[string]any{"key": key, "deleted": true})
}

// ---------- Secret-proxy approvals API ----------

func (s *Server) handleAPIApprovals(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	if !sessionCanAny(session, perms.SecretRead, perms.SecretUpdate, perms.SecretAdmin) {
		writeJSONError(w, http.StatusForbidden, s.tr(r, "error.permission_denied"))
		return
	}
	var pending []secretproxy.PendingApproval
	if s.secretProxy != nil {
		scopeUser := session.UserID
		if sessionCan(session, perms.SecretAdmin) {
			scopeUser = ""
		}
		pending = s.secretProxy.ListPendingApprovals(scopeUser)
	}
	writeJSONValue(w, http.StatusOK, map[string]any{"approvals": s.approvalRows(r.Context(), pending)})
}

func (s *Server) decideAPIApproval(w http.ResponseWriter, r *http.Request, approve bool) {
	session := sessionFrom(r)
	if s.secretProxy == nil {
		writeJSONError(w, http.StatusNotFound, s.tr(r, "secrets.error.approval_not_found"))
		return
	}
	id := r.PathValue("id")
	pending, ok := s.secretProxy.GetPendingApproval(id)
	if !ok {
		writeJSONError(w, http.StatusNotFound, s.tr(r, "secrets.error.approval_not_found"))
		return
	}
	if !sessionCan(session, perms.SecretAdmin) {
		if !sessionCan(session, perms.SecretUpdate) || pending.UserID != session.UserID {
			writeJSONError(w, http.StatusForbidden, s.tr(r, "error.permission_denied"))
			return
		}
	}
	if _, ok := s.secretProxy.DecideApproval(id, approve); !ok {
		writeJSONError(w, http.StatusNotFound, s.tr(r, "secrets.error.approval_not_found"))
		return
	}
	action := "secret_approval_reject"
	if approve {
		action = "secret_approval_approve"
	}
	targetName := pending.UserID
	if target, err := s.store.GetUser(r.Context(), pending.UserID); err == nil {
		targetName = target.Username
	}
	_ = s.audit(r.Context(), session.UserID, action, pending.UserID, targetName,
		"secret="+pending.Secret+"; host="+pending.Host+"; method="+pending.Method+"; path="+pending.Path)
	writeJSONValue(w, http.StatusOK, map[string]any{"id": pending.ID, "approved": approve})
}

func (s *Server) handleAPIApprovalApprove(w http.ResponseWriter, r *http.Request) {
	s.decideAPIApproval(w, r, true)
}

func (s *Server) handleAPIApprovalReject(w http.ResponseWriter, r *http.Request) {
	s.decideAPIApproval(w, r, false)
}
