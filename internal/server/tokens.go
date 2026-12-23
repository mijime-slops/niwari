package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/ids"
	"github.com/mijime-slops/niwari/internal/perms"
	"github.com/mijime-slops/niwari/internal/store"
)

// apiTokenNameMax keeps token labels readable in the settings list and audit
// rows. Control characters are rejected so a label cannot spoof another row.
const apiTokenNameMax = 80

const (
	tokenExpiryUnlimited = "unlimited"
	tokenExpiry30Days    = "30d"
	tokenExpiry90Days    = "90d"
)

func validAPITokenName(name string) bool {
	if name == "" || len(name) > apiTokenNameMax || !utf8.ValidString(name) {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// parseTokenExpiry accepts the small fixed set offered by the UI and CLI.
// Empty means unlimited, which preserves the behaviour of tokens issued
// before expiration existed.
func parseTokenExpiry(raw string) (time.Duration, string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", tokenExpiryUnlimited:
		return 0, tokenExpiryUnlimited, true
	case tokenExpiry30Days:
		return 30 * 24 * time.Hour, tokenExpiry30Days, true
	case tokenExpiry90Days:
		return 90 * 24 * time.Hour, tokenExpiry90Days, true
	default:
		return 0, "", false
	}
}

// apiTokenRow is token metadata for the settings/admin pages and JSON APIs.
// It never includes the stored hash or the one-time plaintext value.
type apiTokenRow struct {
	ID            string `json:"id"`
	UserID        string `json:"user_id"`
	Name          string `json:"name"`
	Status        string `json:"status"`
	CreatedAt     int64  `json:"created_at"`
	LastUsedAt    int64  `json:"last_used_at"`
	RevokedAt     int64  `json:"revoked_at,omitempty"`
	ExpiresAt     int64  `json:"expires_at,omitempty"`
	IssuedBy      string `json:"issued_by,omitempty"`
	IssuedByID    string `json:"issued_by_id,omitempty"`
	IssuedByAdmin bool   `json:"issued_by_admin"`
	RemainingDays int    `json:"remaining_days,omitempty"`
	Expired       bool   `json:"expired,omitempty"`
}

// Active reports whether the token can currently authenticate.
func (r apiTokenRow) Active() bool { return r.Status == "active" }

// Inactive reports whether the token is revoked or expired and may therefore
// be deleted from the list.
func (r apiTokenRow) Inactive() bool { return !r.Active() }

// tokenRows resolves owner/issuer names and computes status and remaining
// days for display. A missing user name falls back to the recorded ID.
func (s *Server) tokenRows(ctx context.Context, tokens []store.APIToken) []apiTokenRow {
	users, _ := s.store.ListUsers(ctx)
	names := make(map[string]string, len(users))
	for _, user := range users {
		names[user.ID] = user.Username
	}
	nowTS := time.Now().Unix()
	rows := make([]apiTokenRow, 0, len(tokens))
	for _, token := range tokens {
		row := apiTokenRow{
			ID: token.ID, UserID: token.UserID, Name: token.Name,
			Status: "active", CreatedAt: token.CreatedAt,
			LastUsedAt: token.LastUsedAt, RevokedAt: token.RevokedAt,
			ExpiresAt: token.ExpiresAt, IssuedByAdmin: token.CreatedByAdmin,
		}
		if token.RevokedAt != 0 {
			row.Status = "revoked"
		} else if token.ExpiresAt > 0 && token.ExpiresAt <= nowTS {
			row.Status = "expired"
			row.Expired = true
		}
		if token.ExpiresAt > 0 && token.ExpiresAt > nowTS {
			remaining := token.ExpiresAt - nowTS
			row.RemainingDays = int((remaining + 24*60*60 - 1) / (24 * 60 * 60))
		}
		if token.CreatedByAdmin {
			row.IssuedByID = token.CreatedBy
			row.IssuedBy = names[token.CreatedBy]
			if row.IssuedBy == "" {
				row.IssuedBy = token.CreatedBy
			}
		} else {
			row.IssuedByID = token.UserID
			row.IssuedBy = names[token.UserID]
			if row.IssuedBy == "" {
				row.IssuedBy = token.UserID
			}
		}
		rows = append(rows, row)
	}
	return rows
}

// createAPIToken issues a token for target. actor is recorded as the issuer
// and flagged when it differs from the target, mirroring secret provenance.
// The plaintext value is returned once and only its hash is stored.
func (s *Server) createAPIToken(ctx context.Context, actor, target store.User, name, expiryRaw string) (string, store.APIToken, string, error) {
	name = strings.TrimSpace(name)
	if !validAPITokenName(name) {
		return "", store.APIToken{}, "settings.tokens.error.name_invalid", nil
	}
	duration, expiryLabel, ok := parseTokenExpiry(expiryRaw)
	if !ok {
		return "", store.APIToken{}, "tokens.error.expiry_invalid", nil
	}
	value, err := auth.RandomToken(32)
	if err != nil {
		return "", store.APIToken{}, "", err
	}
	id, err := ids.New("tok")
	if err != nil {
		return "", store.APIToken{}, "", err
	}
	nowTS := time.Now().Unix()
	var expiresAt int64
	if duration > 0 {
		expiresAt = nowTS + int64(duration/time.Second)
	}
	token := store.APIToken{
		ID: id, UserID: target.ID, Name: name,
		TokenHash: auth.HashToken(value), CreatedAt: nowTS,
		ExpiresAt: expiresAt, CreatedBy: actor.ID,
		CreatedByAdmin: actor.ID != target.ID,
	}
	if err := s.store.CreateAPIToken(ctx, token); err != nil {
		return "", store.APIToken{}, "", err
	}
	detail := fmt.Sprintf("issued_by=%s; for=%s; expires=%s", actor.Username, target.Username, expiryLabel)
	_ = s.audit(ctx, actor.ID, "api_token_create", token.ID, name, detail)
	return value, token, "", nil
}

// mutateAPIToken loads a token owned by target, applies one state change and
// records the shared provenance audit detail.
func (s *Server) mutateAPIToken(ctx context.Context, actor, target store.User, id, auditAction string, mutate func(context.Context, string, string) error) (store.APIToken, error) {
	token, err := s.store.GetAPIToken(ctx, target.ID, id)
	if err != nil {
		return store.APIToken{}, err
	}
	if err := mutate(ctx, target.ID, id); err != nil {
		return store.APIToken{}, err
	}
	detail := fmt.Sprintf("issued_by=%s; for=%s", actor.Username, target.Username)
	_ = s.audit(ctx, actor.ID, auditAction, token.ID, token.Name, detail)
	return token, nil
}

// revokeAPIToken disables a token owned by target. The record stays visible
// so the list can show the revoked state and allow later deletion.
func (s *Server) revokeAPIToken(ctx context.Context, actor, target store.User, id string) (store.APIToken, error) {
	return s.mutateAPIToken(ctx, actor, target, id, "api_token_revoke", s.store.RevokeAPIToken)
}

// deleteAPIToken removes an inactive token record owned by target. Active
// tokens must be revoked first (store.ErrTokenActive).
func (s *Server) deleteAPIToken(ctx context.Context, actor, target store.User, id string) (store.APIToken, error) {
	return s.mutateAPIToken(ctx, actor, target, id, "api_token_delete", s.store.DeleteAPIToken)
}

func tokenDeleteErrorKey(err error) string {
	switch {
	case errors.Is(err, store.ErrTokenActive):
		return "tokens.error.active"
	case errors.Is(err, store.ErrNotFound):
		return "settings.tokens.error.not_found"
	default:
		return "tokens.error.delete_failed"
	}
}

// settingsData loads the settings page: flash message, passkeys and the
// caller's own API tokens (including ones an administrator issued for them).
// Token hashes are never selected; only metadata is rendered.
func (s *Server) settingsData(r *http.Request) viewData {
	session := sessionFrom(r)
	data := s.viewDataFor(r, session)
	data.Flash = s.translatedMessage(r, "flash")
	if s.webauthn != nil {
		data.Passkeys, _ = s.store.ListWebAuthnCredentialsByUser(r.Context(), session.UserID)
	}
	tokens, err := s.store.ListAPITokensByUser(r.Context(), session.UserID)
	if err != nil {
		s.log.Warn("list api tokens failed", "user", session.UserID, "error", err)
	} else {
		data.APITokens = s.tokenRows(r.Context(), tokens)
	}
	return data
}

// handleTokenCreate issues a new API token for the signed-in user. The
// plaintext value is placed in the response once and is never stored or
// logged; only its SHA-256 hash goes into the database.
func (s *Server) handleTokenCreate(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	if err := r.ParseForm(); err != nil {
		data := s.settingsData(r)
		data.Error = s.tr(r, "error.invalid_request")
		s.render(w, r, http.StatusBadRequest, "settings.html", data)
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	if !validAPITokenName(name) {
		data := s.settingsData(r)
		data.Error = s.tr(r, "settings.tokens.error.name_invalid")
		s.render(w, r, http.StatusBadRequest, "settings.html", data)
		return
	}
	value, token, errKey, err := s.createAPIToken(r.Context(), session.User, session.User, name, r.FormValue("expiry"))
	if errKey != "" {
		data := s.settingsData(r)
		data.Error = s.tr(r, errKey)
		s.render(w, r, http.StatusBadRequest, "settings.html", data)
		return
	}
	if err != nil {
		s.log.Warn("create api token failed", "user", session.UserID, "error", err)
		data := s.settingsData(r)
		data.Error = s.tr(r, "settings.tokens.error.create_failed")
		s.render(w, r, http.StatusInternalServerError, "settings.html", data)
		return
	}
	data := s.settingsData(r)
	data.Flash = s.tr(r, "settings.tokens.created")
	data.NewToken = value
	data.NewTokenName = token.Name
	s.render(w, r, http.StatusOK, "settings.html", data)
}

// handleTokenRevoke revokes one of the caller's own tokens. A token belonging
// to another account is indistinguishable from a missing one.
func (s *Server) handleTokenRevoke(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	id := strings.TrimSpace(r.PathValue("id"))
	if _, err := s.revokeAPIToken(r.Context(), session.User, session.User, id); err != nil {
		s.log.Warn("revoke api token failed", "user", session.UserID, "token", id, "error", err)
		data := s.settingsData(r)
		status := http.StatusInternalServerError
		key := "settings.tokens.error.revoke_failed"
		if errors.Is(err, store.ErrNotFound) {
			status = http.StatusNotFound
			key = "settings.tokens.error.not_found"
		}
		data.Error = s.tr(r, key)
		s.render(w, r, status, "settings.html", data)
		return
	}
	http.Redirect(w, r, "/niwari/home/settings?flash=settings.tokens.revoked", http.StatusSeeOther)
}

// handleTokenDelete removes one of the caller's own inactive tokens. Active
// tokens are refused so delete stays distinct from revoke.
func (s *Server) handleTokenDelete(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	id := strings.TrimSpace(r.PathValue("id"))
	if _, err := s.deleteAPIToken(r.Context(), session.User, session.User, id); err != nil {
		s.log.Warn("delete api token failed", "user", session.UserID, "token", id, "error", err)
		data := s.settingsData(r)
		status := http.StatusInternalServerError
		if errors.Is(err, store.ErrNotFound) {
			status = http.StatusNotFound
		} else if errors.Is(err, store.ErrTokenActive) {
			status = http.StatusConflict
		}
		data.Error = s.tr(r, tokenDeleteErrorKey(err))
		s.render(w, r, status, "settings.html", data)
		return
	}
	http.Redirect(w, r, "/niwari/home/settings?flash=tokens.flash.deleted", http.StatusSeeOther)
}

// ---------- Administrator token management ----------

// renderAdminUserIssuedToken re-renders the detail page with the plaintext
// token shown once, like the owner's settings issuance.
func (s *Server) renderAdminUserIssuedToken(w http.ResponseWriter, r *http.Request, flashKey, value, name, userID string) {
	user, err := s.store.GetUser(r.Context(), userID)
	if err != nil {
		s.renderAdmin(w, r, flashKey, "")
		return
	}
	session := sessionFrom(r)
	data := s.viewDataFor(r, session)
	data.Flash = s.tr(r, flashKey)
	data.AdminNewToken = value
	data.AdminNewTokenName = name
	s.fillAdminUser(r, &data, &user)
	s.render(w, r, http.StatusOK, "admin_user.html", data)
}

func (s *Server) handleAdminTokenCreate(w http.ResponseWriter, r *http.Request) {
	actor := sessionFrom(r)
	target, err := s.store.GetUser(r.Context(), r.PathValue("id"))
	if err != nil {
		s.adminError(w, r, "admin.error.user_not_found")
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderAdminUserError(w, r, http.StatusBadRequest, target.ID, "error.invalid_request")
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	if !validAPITokenName(name) {
		s.renderAdminUserError(w, r, http.StatusBadRequest, target.ID, "settings.tokens.error.name_invalid")
		return
	}
	value, token, errKey, err := s.createAPIToken(r.Context(), actor.User, target, name, r.FormValue("expiry"))
	if errKey != "" {
		s.renderAdminUserError(w, r, http.StatusBadRequest, target.ID, errKey)
		return
	}
	if err != nil {
		s.log.Warn("admin issue api token failed", "actor", actor.UserID, "target", target.ID, "error", err)
		s.renderAdminUserError(w, r, http.StatusInternalServerError, target.ID, "settings.tokens.error.create_failed")
		return
	}
	s.renderAdminUserIssuedToken(w, r, "admin.user.tokens.issued", value, token.Name, target.ID)
}

func (s *Server) handleAdminTokenRevoke(w http.ResponseWriter, r *http.Request) {
	actor := sessionFrom(r)
	target, err := s.store.GetUser(r.Context(), r.PathValue("id"))
	if err != nil {
		s.adminError(w, r, "admin.error.user_not_found")
		return
	}
	id := strings.TrimSpace(r.PathValue("tokenID"))
	if _, err := s.revokeAPIToken(r.Context(), actor.User, target, id); err != nil {
		s.log.Warn("admin revoke api token failed", "actor", actor.UserID, "target", target.ID, "token", id, "error", err)
		status := http.StatusInternalServerError
		key := "settings.tokens.error.revoke_failed"
		if errors.Is(err, store.ErrNotFound) {
			status = http.StatusNotFound
			key = "settings.tokens.error.not_found"
		}
		s.renderAdminUserError(w, r, status, target.ID, key)
		return
	}
	s.renderAdminUser(w, r, "settings.tokens.revoked", "", target.ID)
}

func (s *Server) handleAdminTokenDelete(w http.ResponseWriter, r *http.Request) {
	actor := sessionFrom(r)
	target, err := s.store.GetUser(r.Context(), r.PathValue("id"))
	if err != nil {
		s.adminError(w, r, "admin.error.user_not_found")
		return
	}
	id := strings.TrimSpace(r.PathValue("tokenID"))
	if _, err := s.deleteAPIToken(r.Context(), actor.User, target, id); err != nil {
		s.log.Warn("admin delete api token failed", "actor", actor.UserID, "target", target.ID, "token", id, "error", err)
		status := http.StatusInternalServerError
		if errors.Is(err, store.ErrNotFound) {
			status = http.StatusNotFound
		} else if errors.Is(err, store.ErrTokenActive) {
			status = http.StatusConflict
		}
		s.renderAdminUserError(w, r, status, target.ID, tokenDeleteErrorKey(err))
		return
	}
	s.renderAdminUser(w, r, "tokens.flash.deleted", "", target.ID)
}

// ---------- Token JSON API ----------

// resolveTokenTarget returns the signed-in user when username is empty, or
// the named account when the caller holds user.manage. Permission is checked
// before looking up the target so callers cannot probe accounts.
func (s *Server) resolveTokenTarget(w http.ResponseWriter, r *http.Request, username string) (store.User, bool) {
	session := sessionFrom(r)
	username = strings.TrimSpace(username)
	if username == "" {
		username = strings.TrimSpace(r.URL.Query().Get("user"))
	}
	if username == "" {
		return session.User, true
	}
	if !sessionCan(session, perms.UserManage) {
		writeJSONError(w, http.StatusForbidden, s.tr(r, "error.permission_denied"))
		return store.User{}, false
	}
	target, err := s.store.GetUserByUsername(r.Context(), username)
	if errors.Is(err, store.ErrNotFound) {
		writeJSONError(w, http.StatusNotFound, s.tr(r, "admin.error.user_not_found"))
		return store.User{}, false
	}
	if err != nil {
		s.log.Warn("resolve api token target failed", "actor", session.UserID, "target", username, "error", err)
		writeJSONError(w, http.StatusInternalServerError, s.tr(r, "admin.error.user_not_found"))
		return store.User{}, false
	}
	return target, true
}

func (s *Server) handleAPITokenList(w http.ResponseWriter, r *http.Request) {
	target, ok := s.resolveTokenTarget(w, r, "")
	if !ok {
		return
	}
	tokens, err := s.store.ListAPITokensByUser(r.Context(), target.ID)
	if err != nil {
		s.log.Warn("api list tokens failed", "user", target.ID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, s.tr(r, "settings.tokens.error.create_failed"))
		return
	}
	writeJSONValue(w, http.StatusOK, map[string]any{
		"user_id":  target.ID,
		"username": target.Username,
		"tokens":   s.tokenRows(r.Context(), tokens),
	})
}

func (s *Server) handleAPITokenCreate(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	var input struct {
		Name   string `json:"name"`
		Expiry string `json:"expiry"`
		User   string `json:"user"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, apiBodyLimit))
	if err := decoder.Decode(&input); err != nil {
		writeJSONError(w, http.StatusBadRequest, s.tr(r, "error.invalid_request"))
		return
	}
	target, ok := s.resolveTokenTarget(w, r, input.User)
	if !ok {
		return
	}
	value, token, errKey, err := s.createAPIToken(r.Context(), session.User, target, input.Name, input.Expiry)
	if errKey != "" {
		writeJSONError(w, http.StatusBadRequest, s.tr(r, errKey))
		return
	}
	if err != nil {
		s.log.Warn("api create token failed", "actor", session.UserID, "target", target.ID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, s.tr(r, "settings.tokens.error.create_failed"))
		return
	}
	row := s.tokenRows(r.Context(), []store.APIToken{token})
	meta := apiTokenRow{ID: token.ID, UserID: token.UserID, Name: token.Name, Status: "active", CreatedAt: token.CreatedAt, ExpiresAt: token.ExpiresAt, IssuedBy: target.Username, IssuedByID: session.UserID, IssuedByAdmin: token.CreatedByAdmin}
	if len(row) == 1 {
		meta = row[0]
	}
	writeJSONValue(w, http.StatusCreated, map[string]any{
		"token":           value,
		"id":              meta.ID,
		"name":            meta.Name,
		"user_id":         meta.UserID,
		"username":        target.Username,
		"status":          meta.Status,
		"issued_by":       meta.IssuedBy,
		"issued_by_id":    meta.IssuedByID,
		"issued_by_admin": meta.IssuedByAdmin,
		"created_at":      meta.CreatedAt,
		"expires_at":      meta.ExpiresAt,
		"remaining_days":  meta.RemainingDays,
	})
}

func (s *Server) handleAPITokenRevoke(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	target, ok := s.resolveTokenTarget(w, r, "")
	if !ok {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	token, err := s.revokeAPIToken(r.Context(), session.User, target, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, s.tr(r, "settings.tokens.error.not_found"))
			return
		}
		s.log.Warn("api revoke token failed", "actor", session.UserID, "target", target.ID, "token", id, "error", err)
		writeJSONError(w, http.StatusInternalServerError, s.tr(r, "settings.tokens.error.revoke_failed"))
		return
	}
	writeJSONValue(w, http.StatusOK, map[string]any{
		"id": token.ID, "name": token.Name, "revoked": true,
	})
}

func (s *Server) handleAPITokenDelete(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	target, ok := s.resolveTokenTarget(w, r, "")
	if !ok {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	token, err := s.deleteAPIToken(r.Context(), session.User, target, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, s.tr(r, "settings.tokens.error.not_found"))
			return
		}
		if errors.Is(err, store.ErrTokenActive) {
			writeJSONError(w, http.StatusConflict, s.tr(r, "tokens.error.active"))
			return
		}
		s.log.Warn("api delete token failed", "actor", session.UserID, "target", target.ID, "token", id, "error", err)
		writeJSONError(w, http.StatusInternalServerError, s.tr(r, "tokens.error.delete_failed"))
		return
	}
	writeJSONValue(w, http.StatusOK, map[string]any{
		"id": token.ID, "name": token.Name, "deleted": true,
	})
}
