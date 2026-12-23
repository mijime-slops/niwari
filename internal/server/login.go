package server

import (
	"net/http"
	"strings"

	"github.com/mijime-slops/niwari/internal/auth"
)

func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if _, err := s.currentSession(r); err == nil {
		http.Redirect(w, r, "/niwari/home", http.StatusSeeOther)
		return
	}
	s.render(w, r, http.StatusOK, "login.html", viewData{PasskeyEnabled: s.webauthn != nil})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.render(w, r, http.StatusBadRequest, "login.html", viewData{PasskeyEnabled: s.webauthn != nil, Error: s.tr(r, "error.invalid_request")})
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")
	ip := s.clientIP(r)
	if !s.allowLogin(ip + "|" + strings.ToLower(username)) {
		s.auditLoginFailed(r, username, "rate_limited")
		s.render(w, r, http.StatusTooManyRequests, "login.html", viewData{PasskeyEnabled: s.webauthn != nil, Error: s.tr(r, "error.too_many_attempts")})
		return
	}
	user, lookupErr := s.store.GetUserByUsername(r.Context(), username)
	hash := s.dummyHash
	if lookupErr == nil && user.PasswordHash != "" {
		hash = user.PasswordHash
	}
	verified := auth.VerifyPassword(password, hash)
	if lookupErr != nil || user.Status != auth.StatusActive || !verified {
		s.auditLoginFailed(r, username, "invalid_credentials")
		s.render(w, r, http.StatusUnauthorized, "login.html", viewData{PasskeyEnabled: s.webauthn != nil, Error: s.tr(r, "error.invalid_credentials")})
		return
	}
	if err := s.issueSession(w, r, user); err != nil {
		s.render(w, r, http.StatusInternalServerError, "error.html", viewData{Error: s.tr(r, "error.session_create")})
		return
	}
	_ = s.audit(r.Context(), user.ID, "login", user.Username, user.Username, "")
	http.Redirect(w, r, "/niwari/home", http.StatusSeeOther)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if session, err := s.currentSession(r); err == nil {
		if !s.csrfOK(r, session) {
			http.Error(w, "invalid CSRF token", http.StatusForbidden)
			return
		}
		s.closeUserConnections(session.UserID)
		_ = s.store.DeleteSession(r.Context(), session.ID)
		_ = s.audit(r.Context(), session.UserID, "logout", session.User.Username, session.User.Username, "")
	}
	s.clearServiceCookies(w, r)
	s.clearSession(w)
	http.Redirect(w, r, "/niwari/login", http.StatusSeeOther)
}

func (s *Server) handleSetupPage(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	if token == "" {
		s.render(w, r, http.StatusBadRequest, "error.html", viewData{Error: s.tr(r, "error.setup_token_missing")})
		return
	}
	setup, err := s.store.GetSetupToken(r.Context(), auth.HashToken(token))
	if err != nil {
		s.render(w, r, http.StatusBadRequest, "error.html", viewData{Error: s.tr(r, "error.setup_invalid")})
		return
	}
	s.render(w, r, http.StatusOK, "setup.html", viewData{Username: setup.Username, Token: token})
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.render(w, r, http.StatusBadRequest, "error.html", viewData{Error: s.tr(r, "error.invalid_request")})
		return
	}
	token := r.FormValue("token")
	password := r.FormValue("password")
	if password != r.FormValue("confirm") {
		s.render(w, r, http.StatusBadRequest, "setup.html", viewData{Username: "", Token: token, Error: s.tr(r, "error.password_mismatch")})
		return
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		s.render(w, r, http.StatusBadRequest, "setup.html", viewData{Token: token, Error: s.tr(r, "setup.error.password")})
		return
	}
	userID, err := s.store.ConsumeSetupToken(r.Context(), auth.HashToken(token), hash)
	if err != nil {
		s.render(w, r, http.StatusBadRequest, "error.html", viewData{Error: s.tr(r, "error.setup_invalid")})
		return
	}
	targetName := ""
	if user, err := s.store.GetUser(r.Context(), userID); err == nil {
		targetName = user.Username
	}
	_ = s.audit(r.Context(), userID, "password_setup", userID, targetName, "")
	http.Redirect(w, r, "/niwari/login", http.StatusSeeOther)
}
