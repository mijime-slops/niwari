package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/ids"
	"github.com/mijime-slops/niwari/internal/store"
)

const (
	// passkeyCookieName carries the random, opaque token that identifies the
	// in-flight ceremony row. The browser never sees the SessionData itself.
	passkeyCookieName = "niwari_passkey"
	// passkeyCookiePath keeps the ceremony cookie away from every other page.
	passkeyCookiePath = "/niwari/passkey"
	// passkeyCeremonyTTL bounds how long a begin response stays usable.
	passkeyCeremonyTTL = 5 * time.Minute
	// passkeyBodyLimit caps the finish payload, which is a few KiB in practice.
	passkeyBodyLimit = 1 << 20

	passkeyKindRegister = "register"
	passkeyKindLogin    = "login"
)

// passkeyUser adapts a Niwari account to webauthn.User. The WebAuthn user
// handle is the existing Niwari user ID, as required by the deployment.
type passkeyUser struct {
	id          string
	username    string
	credentials []webauthn.Credential
}

func (u *passkeyUser) WebAuthnID() []byte                         { return []byte(u.id) }
func (u *passkeyUser) WebAuthnName() string                       { return u.username }
func (u *passkeyUser) WebAuthnDisplayName() string                { return u.username }
func (u *passkeyUser) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

// passkeyUserFor loads a user's stored credentials and converts them into the
// library's representation.
func (s *Server) passkeyUserFor(ctx context.Context, user store.User) (*passkeyUser, error) {
	stored, err := s.store.ListWebAuthnCredentialsByUser(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	credentials := make([]webauthn.Credential, 0, len(stored))
	for _, credential := range stored {
		credentials = append(credentials, libraryCredential(credential))
	}
	return &passkeyUser{id: user.ID, username: user.Username, credentials: credentials}, nil
}

func libraryCredential(credential store.WebAuthnCredential) webauthn.Credential {
	transports := make([]protocol.AuthenticatorTransport, 0, len(credential.Transports))
	for _, transport := range credential.Transports {
		transports = append(transports, protocol.AuthenticatorTransport(transport))
	}
	return webauthn.Credential{
		ID:              credential.CredentialID,
		PublicKey:       credential.PublicKey,
		AttestationType: credential.AttestationType,
		Transport:       transports,
		Flags:           webauthn.NewCredentialFlags(protocol.AuthenticatorFlags(credential.Flags)),
		Authenticator:   webauthn.Authenticator{SignCount: credential.SignCount},
	}
}

// handlePasskeyRegisterBegin starts a registration ceremony for the signed-in
// user. Existing credentials are excluded automatically by the library.
func (s *Server) handlePasskeyRegisterBegin(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	user, err := s.passkeyUserFor(r.Context(), session.User)
	if err != nil {
		s.log.Error("load passkey registration user", "user", session.UserID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, s.tr(r, "error.passkey_generic"))
		return
	}
	creation, sessionData, err := s.webauthn.BeginRegistration(user)
	if err != nil {
		s.log.Error("begin passkey registration", "user", session.UserID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, s.tr(r, "error.passkey_generic"))
		return
	}
	if err := s.storePasskeyCeremony(r.Context(), w, session.UserID, passkeyKindRegister, sessionData); err != nil {
		s.log.Error("store passkey registration ceremony", "user", session.UserID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, s.tr(r, "error.passkey_generic"))
		return
	}
	writeJSONValue(w, http.StatusOK, creation)
}

// registerFinishPayload wraps the credential with the password re-entry and
// the display name so the browser sends one request.
type registerFinishPayload struct {
	Password   string          `json:"password"`
	Name       string          `json:"name"`
	Credential json.RawMessage `json:"credential"`
}

// handlePasskeyRegisterFinish validates the password re-entry and completes
// the registration ceremony. Once the password check passes the ceremony row
// is consumed even if verification then fails.
func (s *Server) handlePasskeyRegisterFinish(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	var payload registerFinishPayload
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, passkeyBodyLimit))
	if err := decoder.Decode(&payload); err != nil || len(payload.Credential) == 0 {
		s.clearPasskeyCookie(w)
		writeJSONError(w, http.StatusBadRequest, s.tr(r, "error.invalid_request"))
		return
	}
	if !s.allowLogin(s.clientIP(r) + "|passkey-register|" + session.UserID) {
		s.clearPasskeyCookie(w)
		writeJSONError(w, http.StatusTooManyRequests, s.tr(r, "error.too_many_attempts"))
		return
	}
	if session.User.PasswordHash == "" || !auth.VerifyPassword(payload.Password, session.User.PasswordHash) {
		s.clearPasskeyCookie(w)
		writeJSONError(w, http.StatusForbidden, s.tr(r, "error.invalid_credentials"))
		return
	}
	sessionData, err := s.takePasskeyCeremony(r, w, passkeyKindRegister, session.UserID)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, s.tr(r, "error.passkey_ceremony"))
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(payload.Credential)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, s.tr(r, "error.passkey_ceremony"))
		return
	}
	user, err := s.passkeyUserFor(r.Context(), session.User)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, s.tr(r, "error.passkey_generic"))
		return
	}
	credential, err := s.webauthn.CreateCredential(user, sessionData, parsed)
	if err != nil {
		s.log.Warn("passkey registration verification failed", "user", session.UserID, "error", err)
		writeJSONError(w, http.StatusBadRequest, s.tr(r, "error.passkey_ceremony"))
		return
	}
	displayName := passkeyDisplayName(payload.Name)
	id, err := ids.New("wak")
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, s.tr(r, "error.passkey_generic"))
		return
	}
	_, err = s.store.CreateWebAuthnCredential(r.Context(), store.WebAuthnCredential{
		ID:              id,
		UserID:          session.UserID,
		CredentialID:    credential.ID,
		PublicKey:       credential.PublicKey,
		AttestationType: credential.AttestationType,
		Transports:      transportStrings(credential.Transport),
		Flags:           uint32(credential.Flags.ProtocolValue()),
		SignCount:       credential.Authenticator.SignCount,
		DisplayName:     displayName,
	})
	if errors.Is(err, store.ErrConflict) {
		writeJSONError(w, http.StatusConflict, s.tr(r, "error.passkey_exists"))
		return
	}
	if err != nil {
		s.log.Error("store passkey credential", "user", session.UserID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, s.tr(r, "error.passkey_generic"))
		return
	}
	_ = s.audit(r.Context(), session.UserID, "passkey_registered", session.UserID, session.User.Username, displayName)
	writeJSONValue(w, http.StatusOK, map[string]string{
		"ok":       "true",
		"redirect": "/niwari/home/settings?flash=" + url.QueryEscape(s.tr(r, "home.passkey.registered")),
	})
}

// handlePasskeyLoginBegin starts a discoverable (usernameless) login. The
// rate limit mirrors the password login: attempts are keyed by client IP.
func (s *Server) handlePasskeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	if !s.allowLogin(s.clientIP(r) + "|passkey") {
		writeJSONError(w, http.StatusTooManyRequests, s.tr(r, "error.too_many_attempts"))
		return
	}
	assertion, sessionData, err := s.webauthn.BeginDiscoverableLogin()
	if err != nil {
		s.log.Error("begin passkey login", "error", err)
		writeJSONError(w, http.StatusInternalServerError, s.tr(r, "error.passkey_generic"))
		return
	}
	if err := s.storePasskeyCeremony(r.Context(), w, "", passkeyKindLogin, sessionData); err != nil {
		s.log.Error("store passkey login ceremony", "error", err)
		writeJSONError(w, http.StatusInternalServerError, s.tr(r, "error.passkey_generic"))
		return
	}
	writeJSONValue(w, http.StatusOK, assertion)
}

// handlePasskeyLoginFinish verifies the assertion, updates the stored counter
// and then joins the same session-issuing path as password login.
func (s *Server) handlePasskeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	sessionData, err := s.takePasskeyCeremony(r, w, passkeyKindLogin, "")
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, s.tr(r, "error.passkey_ceremony"))
		return
	}
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		credential, err := s.store.GetWebAuthnCredentialByCredentialID(r.Context(), rawID)
		if err != nil {
			return nil, err
		}
		// The user handle is the Niwari user ID handed out at registration.
		if !bytes.Equal(userHandle, []byte(credential.UserID)) {
			return nil, store.ErrNotFound
		}
		user, err := s.store.GetUser(r.Context(), credential.UserID)
		if err != nil {
			return nil, err
		}
		if user.Status != auth.StatusActive {
			return nil, store.ErrNotFound
		}
		return s.passkeyUserFor(r.Context(), user)
	}
	authenticated, credential, err := s.webauthn.FinishPasskeyLogin(handler, sessionData, r)
	if err != nil {
		s.log.Warn("passkey login verification failed", "error", err)
		writeJSONError(w, http.StatusUnauthorized, s.tr(r, "error.passkey_login"))
		return
	}
	// A signature counter that did not advance indicates a cloned
	// authenticator. Treat it as a failed login and leave the stored counter
	// untouched rather than letting the clone in.
	if credential.Authenticator.CloneWarning {
		writeJSONError(w, http.StatusUnauthorized, s.tr(r, "error.passkey_login"))
		return
	}
	passkeyAuth, ok := authenticated.(*passkeyUser)
	if !ok {
		writeJSONError(w, http.StatusUnauthorized, s.tr(r, "error.passkey_login"))
		return
	}
	user, err := s.store.GetUser(r.Context(), passkeyAuth.id)
	if err != nil || user.Status != auth.StatusActive {
		writeJSONError(w, http.StatusUnauthorized, s.tr(r, "error.passkey_login"))
		return
	}
	if err := s.store.UpdateWebAuthnCredentialUsage(r.Context(), credential.ID, credential.Authenticator.SignCount, uint32(credential.Flags.ProtocolValue()), time.Now().Unix()); err != nil {
		s.log.Error("update passkey usage", "user", user.ID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, s.tr(r, "error.passkey_generic"))
		return
	}
	if err := s.issueSession(w, r, user); err != nil {
		s.log.Error("issue passkey session", "user", user.ID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, s.tr(r, "error.session_create"))
		return
	}
	_ = s.audit(r.Context(), user.ID, "passkey_login", user.Username, user.Username, "")
	writeJSONValue(w, http.StatusOK, map[string]string{"ok": "true", "redirect": "/niwari/home"})
}

// handlePasskeyDelete removes one of the caller's own passkeys after a password
// re-entry. The credential lookup is scoped by user ID.
func (s *Server) handlePasskeyDelete(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	if !s.allowLogin(s.clientIP(r) + "|passkey-delete|" + session.UserID) {
		data := s.viewDataFor(r, session)
		data.Error = s.tr(r, "error.too_many_attempts")
		s.render(w, r, http.StatusTooManyRequests, "error.html", data)
		return
	}
	if session.User.PasswordHash == "" || !auth.VerifyPassword(r.FormValue("password"), session.User.PasswordHash) {
		s.clearPasskeyCookie(w)
		data := s.viewDataFor(r, session)
		data.Error = s.tr(r, "error.invalid_credentials")
		s.render(w, r, http.StatusForbidden, "error.html", data)
		return
	}
	credential, err := s.store.GetWebAuthnCredential(r.Context(), r.PathValue("id"))
	if err != nil || credential.UserID != session.UserID {
		data := s.viewDataFor(r, session)
		data.Error = s.tr(r, "error.passkey_not_found")
		s.render(w, r, http.StatusNotFound, "error.html", data)
		return
	}
	if err := s.store.DeleteWebAuthnCredential(r.Context(), credential.ID, session.UserID); err != nil {
		s.log.Error("delete passkey", "user", session.UserID, "error", err)
		data := s.viewDataFor(r, session)
		data.Error = s.tr(r, "error.passkey_generic")
		s.render(w, r, http.StatusInternalServerError, "error.html", data)
		return
	}
	_ = s.audit(r.Context(), session.UserID, "passkey_deleted", session.UserID, session.User.Username, credential.DisplayName)
	http.Redirect(w, r, "/niwari/home/settings?flash="+url.QueryEscape(s.tr(r, "home.passkey.deleted")), http.StatusSeeOther)
}

// storePasskeyCeremony mints a random cookie token, stores the serialized
// ceremony state under its hash and puts the raw token in an HttpOnly cookie.
func (s *Server) storePasskeyCeremony(ctx context.Context, w http.ResponseWriter, userID, kind string, sessionData *webauthn.SessionData) error {
	raw, err := json.Marshal(sessionData)
	if err != nil {
		return err
	}
	token, err := auth.RandomToken(32)
	if err != nil {
		return err
	}
	expires := time.Now().Add(passkeyCeremonyTTL)
	if err := s.store.CreateWebAuthnCeremony(ctx, store.WebAuthnCeremony{
		TokenHash:   auth.HashToken(token),
		UserID:      userID,
		Kind:        kind,
		SessionData: raw,
		ExpiresAt:   expires.Unix(),
	}); err != nil {
		return err
	}
	s.setPasskeyCookie(w, token, expires)
	return nil
}

// takePasskeyCeremony consumes the ceremony named by the cookie. The cookie is
// always cleared, so a failed finish cannot be retried against stale state.
func (s *Server) takePasskeyCeremony(r *http.Request, w http.ResponseWriter, kind, userID string) (webauthn.SessionData, error) {
	var sessionData webauthn.SessionData
	cookie, err := r.Cookie(passkeyCookieName)
	s.clearPasskeyCookie(w)
	if err != nil || cookie.Value == "" {
		return sessionData, store.ErrInvalidToken
	}
	tokenHash := auth.HashToken(cookie.Value)
	ceremony, err := s.store.ConsumeWebAuthnCeremony(r.Context(), tokenHash)
	if err != nil {
		return sessionData, err
	}
	if ceremony.Kind != kind {
		return sessionData, store.ErrInvalidToken
	}
	if kind == passkeyKindRegister && ceremony.UserID != userID {
		return sessionData, store.ErrInvalidToken
	}
	if err := json.Unmarshal(ceremony.SessionData, &sessionData); err != nil {
		return sessionData, store.ErrInvalidToken
	}
	return sessionData, nil
}

func (s *Server) setPasskeyCookie(w http.ResponseWriter, token string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name: passkeyCookieName, Value: token, Path: passkeyCookiePath,
		HttpOnly: true, Secure: s.cfg.CookieSecure, SameSite: http.SameSiteLaxMode,
		MaxAge: int(passkeyCeremonyTTL.Seconds()), Expires: expires,
	})
}

func (s *Server) clearPasskeyCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: passkeyCookieName, Value: "", Path: passkeyCookiePath,
		MaxAge: -1, Expires: time.Unix(1, 0), HttpOnly: true, Secure: s.cfg.CookieSecure, SameSite: http.SameSiteLaxMode,
	})
}

// passkeyDisplayName bounds a user-supplied label and gives it a default.
func passkeyDisplayName(name string) string {
	name = strings.TrimSpace(strings.NewReplacer("\r", " ", "\n", " ").Replace(name))
	if name == "" {
		return "Passkey"
	}
	if utf8.RuneCountInString(name) > 64 {
		name = string([]rune(name)[:64])
	}
	return name
}

func transportStrings(transports []protocol.AuthenticatorTransport) []string {
	out := make([]string, 0, len(transports))
	for _, transport := range transports {
		out = append(out, string(transport))
	}
	return out
}

func writeJSONValue(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
