package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/config"
	"github.com/mijime-slops/niwari/internal/ids"
	"github.com/mijime-slops/niwari/internal/perms"
	"github.com/mijime-slops/niwari/internal/store"
)

func (s *Server) currentSession(r *http.Request) (*store.Session, error) {
	if hasAuthHeader(r) {
		return s.sessionFromToken(r)
	}
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		for _, name := range legacySessionCookieNames {
			if cookie, err = r.Cookie(name); err == nil {
				break
			}
		}
	}
	if err != nil {
		return nil, store.ErrNotFound
	}
	session, err := s.store.GetSessionByTokenHash(r.Context(), auth.HashToken(cookie.Value))
	if err != nil {
		return nil, err
	}
	if session.User.Status != auth.StatusActive {
		return nil, store.ErrSessionExpired
	}
	s.resolveAccess(r.Context(), &session)
	s.resolveViewAs(r.Context(), &session)
	return &session, nil
}

// hasAuthHeader reports whether the request carries an Authorization header.
// A present header selects token authentication instead of the session cookie,
// even when malformed, so a bad token is never silently ignored.
func hasAuthHeader(r *http.Request) bool {
	return strings.TrimSpace(r.Header.Get("Authorization")) != ""
}

// sessionFromToken authenticates a Bearer API token. The token resolves to its
// issuing user; permissions are recomputed from that user's current roles and
// overrides on every request, so revoking access or disabling the user also
// narrows or stops existing tokens. Tokens have no CSRF token and are marked
// AuthViaToken so CSRF checks are skipped only for this path.
func (s *Server) sessionFromToken(r *http.Request) (*store.Session, error) {
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	scheme, value, ok := strings.Cut(header, " ")
	value = strings.TrimSpace(value)
	if !ok || !strings.EqualFold(scheme, "Bearer") || value == "" {
		return nil, store.ErrInvalidToken
	}
	token, err := s.store.GetAPITokenByTokenHash(r.Context(), auth.HashToken(value))
	if err != nil {
		return nil, store.ErrInvalidToken
	}
	user, err := s.store.GetUser(r.Context(), token.UserID)
	if err != nil || user.Status != auth.StatusActive {
		return nil, store.ErrInvalidToken
	}
	s.touchAPIToken(r, token)
	session := &store.Session{
		ID: "api_" + token.ID, UserID: user.ID, User: user, AuthViaToken: true,
	}
	s.resolveAccess(r.Context(), session)
	return session, nil
}

// touchAPIToken updates the token's last-used timestamp at most once a minute.
func (s *Server) touchAPIToken(r *http.Request, token store.APIToken) {
	nowTS := time.Now().Unix()
	if token.LastUsedAt == 0 || nowTS-token.LastUsedAt >= 60 {
		if err := s.store.TouchAPIToken(r.Context(), token.ID, nowTS); err != nil {
			s.log.Warn("touch api token failed", "token", token.ID, "error", err)
		}
	}
}

// resolveViewAs loads the target of an admin's "view as" session. If the
// actor is no longer allowed to view other containers or the target is gone or
// disabled, the override is cleared so the session falls back to the actor.
func (s *Server) resolveViewAs(ctx context.Context, session *store.Session) {
	if session.ViewAsUserID == "" {
		return
	}
	if !sessionCan(session, perms.InstanceAccess) {
		_ = s.store.SetSessionViewAs(ctx, session.ID, "", "")
		session.ViewAsUserID, session.ViewAsService = "", ""
		return
	}
	target, err := s.store.GetUser(ctx, session.ViewAsUserID)
	if err != nil || target.Status != auth.StatusActive {
		_ = s.store.SetSessionViewAs(ctx, session.ID, "", "")
		session.ViewAsUserID, session.ViewAsService = "", ""
		return
	}
	session.ViewAsUser = &target
}

// effectiveUser is the user whose containers the session proxies: the admin's
// view-as target while one is active, otherwise the session's own user.
func effectiveUser(session *store.Session) *store.User {
	if session.ViewAsUser != nil {
		return session.ViewAsUser
	}
	return &session.User
}

// viewDataFor seeds a page with the actor, CSRF token and any active view-as
// target so the shared layout can show who is being viewed.
func (s *Server) viewDataFor(r *http.Request, session *store.Session) viewData {
	data := viewData{
		User:           &session.User,
		CSRF:           csrfField(session.CSRFToken),
		CSRFToken:      session.CSRFToken,
		PasskeyEnabled: s.webauthn != nil,
		DeployEnabled:  s.deployClient != nil,
		Lang:           languageFrom(r),
	}
	data.CanSecretRead = sessionCan(session, perms.SecretRead)
	data.CanSecretUpdate = sessionCan(session, perms.SecretUpdate)
	data.CanSecretDelete = sessionCan(session, perms.SecretDelete)
	data.CanSecretAdmin = sessionCan(session, perms.SecretAdmin)
	data.NavSecrets = data.CanSecretRead || data.CanSecretUpdate || data.CanSecretDelete || data.CanSecretAdmin
	data.CanUserRead = sessionCan(session, perms.UserRead)
	data.CanUserManage = sessionCan(session, perms.UserManage)
	data.CanRoleManage = sessionCan(session, perms.RoleManage)
	data.CanLogsView = sessionCan(session, perms.LogsView)
	data.CanTransfer = sessionCan(session, perms.TransferList)
	data.CanTransferUpload = sessionCan(session, perms.TransferUpload)
	data.CanTransferDownload = sessionCan(session, perms.TransferDownload)
	data.CanTransferDelete = sessionCan(session, perms.TransferDelete)
	data.CanDeployRequest = sessionCan(session, perms.DeployRequest)
	data.CanDeployApprove = sessionCan(session, perms.DeployApprove)
	data.CanDeployExecute = sessionCan(session, perms.DeployExecute)
	data.CanDeployRollback = sessionCan(session, perms.DeployRollback)
	data.CanInstanceStart = sessionCan(session, perms.InstanceStart)
	data.CanInstanceStop = sessionCan(session, perms.InstanceStop)
	data.CanInstanceDelete = sessionCan(session, perms.InstanceDelete)
	data.CanInstanceAccess = sessionCan(session, perms.InstanceAccess)
	data.NavAdmin = sessionCanAdminArea(session)
	data.NavDeploy = s.deployClient != nil && (data.CanDeployRequest || data.CanDeployApprove || data.CanDeployExecute || data.CanDeployRollback || data.CanLogsView)
	if session.ViewAsUser != nil {
		data.ViewAs = session.ViewAsUser
		data.ViewAsService = session.ViewAsService
	}
	return data
}

func (s *Server) setSession(w http.ResponseWriter, session store.Session, token string) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookieName, Value: token, Path: "/", HttpOnly: true, Secure: s.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode, MaxAge: int(s.cfg.SessionTTL.Seconds()), Expires: time.Now().Add(s.cfg.SessionTTL),
	})
	for _, name := range legacySessionCookieNames {
		http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, Expires: time.Unix(1, 0), HttpOnly: true, Secure: s.cfg.CookieSecure, SameSite: http.SameSiteLaxMode})
	}
}

func (s *Server) clearSession(w http.ResponseWriter) {
	for _, name := range append([]string{sessionCookieName}, legacySessionCookieNames...) {
		http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, Expires: time.Unix(1, 0), HttpOnly: true, Secure: s.cfg.CookieSecure, SameSite: http.SameSiteLaxMode})
	}
}

// clearServiceCookies invalidates the cookies of every token-auth service on
// logout so a stale browser cannot keep using a stopped backend.
func (s *Server) clearServiceCookies(w http.ResponseWriter, r *http.Request) {
	for _, def := range s.cfg.Services {
		if def.Auth != config.ServiceAuthToken {
			continue
		}
		for _, cookie := range r.Cookies() {
			if strings.HasPrefix(cookie.Name, def.AuthCookiePrefix()) {
				http.SetCookie(w, &http.Cookie{Name: cookie.Name, Value: "", Path: def.Path, MaxAge: -1, Expires: time.Unix(1, 0), HttpOnly: true, Secure: s.cfg.CookieSecure, SameSite: http.SameSiteStrictMode})
			}
		}
	}
}

func (s *Server) requireUser(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session, err := s.currentSession(r)
		if err != nil {
			if hasAuthHeader(r) {
				writeUnauthorized(w)
				return
			}
			http.Redirect(w, r, "/niwari/login", http.StatusSeeOther)
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), sessionKey{}, session))
		next(w, r)
	}
}

// requireAPIUser is the JSON-only authentication gate for the /niwari/api/*
// endpoints. Unlike requireUser it never redirects to the login page, so CLI
// and agent clients always receive a machine-readable 401.
func (s *Server) requireAPIUser(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session, err := s.currentSession(r)
		if err != nil {
			writeUnauthorized(w)
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), sessionKey{}, session))
		next(w, r)
	}
}

// requireProxyUser gates the reverse proxy to OpenCode and DSH. Browser
// navigations without a session land on the login page, while API clients
// (fetch/XHR/curl) get a JSON 401 instead of an HTML redirect. HTTP Basic
// with an API token as password is accepted here (and only on proxy routes);
// account passwords never authenticate.
func (s *Server) requireProxyUser(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if isBasicAuthRequest(r) {
			session, service, err := s.sessionFromBasicAuth(r)
			if err != nil {
				s.log.Warn("basic auth failed", "remote", s.clientIP(r), "method", r.Method, "path", r.URL.Path)
				s.auditBasicRejected(r)
				writeUnauthorized(w)
				return
			}
			ctx := context.WithValue(r.Context(), sessionKey{}, session)
			if service != "" {
				ctx = context.WithValue(ctx, basicServiceKey{}, service)
			}
			next(w, r.WithContext(ctx))
			return
		}
		session, err := s.currentSession(r)
		if err != nil {
			if isNavigation(r) && !hasAuthHeader(r) {
				http.Redirect(w, r, "/niwari/login", http.StatusSeeOther)
				return
			}
			writeUnauthorized(w)
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), sessionKey{}, session))
		next(w, r)
	}
}

func writeUnauthorized(w http.ResponseWriter) {
	writeJSONError(w, http.StatusUnauthorized, "authentication required")
}

func writeJSONError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
}

// isNavigation reports whether the request looks like a browser page load
// rather than an API call. Modern browsers always send Sec-Fetch-Mode; for
// clients without it the Accept header decides.
func isNavigation(r *http.Request) bool {
	if mode := strings.TrimSpace(r.Header.Get("Sec-Fetch-Mode")); mode != "" {
		return strings.EqualFold(mode, "navigate")
	}
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

// redirectLegacy sends old gateway paths to their new home under /niwari.
func redirectLegacy(w http.ResponseWriter, r *http.Request) {
	target := "/niwari" + r.URL.Path
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	status := http.StatusTemporaryRedirect
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		status = http.StatusSeeOther
	}
	http.Redirect(w, r, target, status)
}

// csrfOK accepts token-authenticated requests without a CSRF token (the
// Authorization header is not attached automatically by browsers) and verifies
// the session token for cookie-authenticated requests. FormValue probes the
// request body for form CSRF tokens.
func (s *Server) csrfOK(r *http.Request, session *store.Session) bool {
	if session != nil && session.AuthViaToken {
		return true
	}
	return s.validCSRF(r, session.CSRFToken)
}

// csrfHeaderOK is the header-only variant for raw-body routes such as
// transfer uploads: FormValue would consume a multipart body before the
// handler streams it. Token-authenticated requests still skip the check.
func (s *Server) csrfHeaderOK(r *http.Request, session *store.Session) bool {
	if session != nil && session.AuthViaToken {
		return true
	}
	return subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(session.CSRFToken)) == 1
}

// wantsJSONError reports whether an error from a shared HTML form route should
// be returned as JSON. Token-authenticated requests always get JSON; browser
// requests keep their existing error page unless they explicitly ask for JSON.
func wantsJSONError(r *http.Request, session *store.Session) bool {
	if session != nil && session.AuthViaToken {
		return true
	}
	if wantsDeployJSON(r) {
		return true
	}
	contentType := strings.ToLower(r.Header.Get("Content-Type"))
	return strings.HasPrefix(contentType, "application/json")
}

// requireCSRF guards a POST from an authenticated user. It is the
// non-permission-specific counterpart of requirePermissionCSRF and answers
// JSON because the passkey endpoints are called from fetch().
func (s *Server) requireCSRF(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session := sessionFrom(r)
		if !s.csrfOK(r, session) {
			s.log.Warn("csrf validation failed", "user", session.User.Username, "user_id", session.UserID, "method", r.Method, "path", r.URL.Path, "remote", s.clientIP(r), "has_csrf", r.FormValue("csrf") != "")
			_ = s.audit(r.Context(), session.UserID, "csrf_reject", r.URL.Path, "", "")
			if isNavigation(r) && !wantsJSONError(r, session) {
				data := s.viewDataFor(r, session)
				data.Error = s.tr(r, "error.csrf_invalid")
				s.render(w, r, http.StatusForbidden, "error.html", data)
				return
			}
			writeJSONError(w, http.StatusForbidden, s.tr(r, "error.csrf_invalid"))
			return
		}
		next(w, r)
	}
}

type sessionKey struct{}

func sessionFrom(r *http.Request) *store.Session {
	return r.Context().Value(sessionKey{}).(*store.Session)
}

func (s *Server) validCSRF(r *http.Request, expected string) bool {
	got := r.FormValue("csrf")
	if got == "" {
		got = r.Header.Get("X-CSRF-Token")
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(expected)) == 1
}

// auditLoginFailed records an unsuccessful password login without storing
// the submitted password. The attempted username is the target, not an
// authenticated actor; only the reason and client address go in detail.
func (s *Server) auditLoginFailed(r *http.Request, username, reason string) {
	username = sanitizeAccessDetail(username)
	_ = s.audit(r.Context(), "", "login_failed", username, username, fmt.Sprintf("reason=%s; remote=%s", reason, s.clientIP(r)))
}

// issueSession mints the niwari_session cookie and records the login time. The
// password and passkey login paths both end here so a session looks identical
// whichever method was used.
func (s *Server) issueSession(w http.ResponseWriter, r *http.Request, user store.User) error {
	token, err := auth.RandomToken(32)
	if err != nil {
		return err
	}
	csrf, err := auth.RandomToken(24)
	if err != nil {
		return err
	}
	id, err := ids.New("ses")
	if err != nil {
		return err
	}
	now := time.Now()
	session := store.Session{ID: id, UserID: user.ID, TokenHash: auth.HashToken(token), CSRFToken: csrf, CreatedAt: now.Unix(), ExpiresAt: now.Add(s.cfg.SessionTTL).Unix(), LastSeenAt: now.Unix()}
	if err := s.store.CreateSession(r.Context(), session); err != nil {
		return err
	}
	_ = s.store.TouchLogin(r.Context(), user.ID)
	s.setSession(w, session, token)
	return nil
}

func (s *Server) allowLogin(key string) bool {
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	now := time.Now()
	if len(s.rate) > 1000 {
		for existingKey, entry := range s.rate {
			if now.After(entry.Reset) {
				delete(s.rate, existingKey)
			}
		}
	}
	entry := s.rate[key]
	if entry == nil || now.After(entry.Reset) {
		s.rate[key] = &rateEntry{Count: 1, Reset: now.Add(time.Minute)}
		return true
	}
	entry.Count++
	return entry.Count <= 8
}
