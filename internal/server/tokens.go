package server

import (
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/ids"
	"github.com/mijime-slops/niwari/internal/store"
)

// apiTokenNameMax keeps token labels readable in the settings list and audit
// rows. Control characters are rejected so a label cannot spoof another row.
const apiTokenNameMax = 80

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

// settingsData loads the settings page: flash message, passkeys and the
// caller's own API tokens. Token hashes are never selected; only metadata is
// rendered.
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
		data.APITokens = tokens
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
	value, err := auth.RandomToken(32)
	if err != nil {
		s.log.Warn("generate api token failed", "user", session.UserID, "error", err)
		data := s.settingsData(r)
		data.Error = s.tr(r, "settings.tokens.error.create_failed")
		s.render(w, r, http.StatusInternalServerError, "settings.html", data)
		return
	}
	id, err := ids.New("tok")
	if err != nil {
		s.log.Warn("generate api token id failed", "user", session.UserID, "error", err)
		data := s.settingsData(r)
		data.Error = s.tr(r, "settings.tokens.error.create_failed")
		s.render(w, r, http.StatusInternalServerError, "settings.html", data)
		return
	}
	token := store.APIToken{
		ID: id, UserID: session.UserID, Name: name,
		TokenHash: auth.HashToken(value), CreatedAt: time.Now().Unix(),
	}
	if err := s.store.CreateAPIToken(r.Context(), token); err != nil {
		s.log.Warn("create api token failed", "user", session.UserID, "error", err)
		data := s.settingsData(r)
		data.Error = s.tr(r, "settings.tokens.error.create_failed")
		s.render(w, r, http.StatusInternalServerError, "settings.html", data)
		return
	}
	_ = s.audit(r.Context(), session.UserID, "api_token_create", id, name, "")
	data := s.settingsData(r)
	data.Flash = s.tr(r, "settings.tokens.created")
	data.NewToken = value
	data.NewTokenName = name
	s.render(w, r, http.StatusOK, "settings.html", data)
}

// handleTokenRevoke revokes one of the caller's own tokens. A token belonging
// to another account is indistinguishable from a missing one.
func (s *Server) handleTokenRevoke(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	id := strings.TrimSpace(r.PathValue("id"))
	name := ""
	if tokens, err := s.store.ListAPITokensByUser(r.Context(), session.UserID); err == nil {
		for _, token := range tokens {
			if token.ID == id {
				name = token.Name
				break
			}
		}
	}
	if err := s.store.RevokeAPIToken(r.Context(), session.UserID, id); err != nil {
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
	_ = s.audit(r.Context(), session.UserID, "api_token_revoke", id, name, "")
	http.Redirect(w, r, "/niwari/home/settings?flash=settings.tokens.revoked", http.StatusSeeOther)
}
