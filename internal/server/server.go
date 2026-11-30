package server

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/config"
	"github.com/mijime-slops/niwari/internal/ids"
	"github.com/mijime-slops/niwari/internal/manager"
	"github.com/mijime-slops/niwari/internal/store"
)

//go:embed templates/*.html static/*
var assets embed.FS

type Server struct {
	cfg     config.Config
	store   *store.DB
	manager *manager.Manager
	log     *slog.Logger
	tmpl    map[string]*template.Template

	rateMu sync.Mutex
	rate   map[string]*rateEntry
	http   *http.Server
}

type rateEntry struct {
	Count int
	Reset time.Time
}

type viewData struct {
	User      *store.User
	CSRF      template.HTML
	Flash     string
	Error     string
	Username  string
	Token     string
	Users     []store.User
	Instances []store.InstanceView
	Audit     []store.AuditLog
	SetupURL  string
}

func New(cfg config.Config, db *store.DB, m *manager.Manager, logger *slog.Logger) (*Server, error) {
	funcs := template.FuncMap{
		"time": func(unix int64) string {
			if unix == 0 {
				return "—"
			}
			return time.Unix(unix, 0).Local().Format("2006-01-02 15:04")
		},
	}
	templates := make(map[string]*template.Template)
	for _, name := range []string{"login.html", "setup.html", "home.html", "admin.html", "error.html"} {
		tmpl, err := template.New("root").Funcs(funcs).ParseFS(assets, "templates/base.html", "templates/"+name)
		if err != nil {
			return nil, fmt.Errorf("parse template %s: %w", name, err)
		}
		templates[name] = tmpl
	}
	static, err := fs.Sub(assets, "static")
	if err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg, store: db, manager: m, log: logger, tmpl: templates, rate: make(map[string]*rateEntry)}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(static))))
	mux.HandleFunc("GET /login", s.handleLoginPage)
	mux.HandleFunc("POST /login", s.handleLogin)
	mux.HandleFunc("POST /logout", s.handleLogout)
	mux.HandleFunc("GET /setup", s.handleSetupPage)
	mux.HandleFunc("POST /setup", s.handleSetup)
	mux.HandleFunc("GET /admin", s.requireAdmin(s.handleAdmin))
	mux.HandleFunc("GET /admin/", s.requireAdmin(s.handleAdmin))
	mux.HandleFunc("POST /admin/users", s.requireAdmin(s.handleCreateUser))
	mux.HandleFunc("POST /admin/users/{id}/setup", s.requireAdmin(s.handleUserSetup))
	mux.HandleFunc("POST /admin/users/{id}/disable", s.requireAdmin(s.handleUserDisable))
	mux.HandleFunc("POST /admin/users/{id}/enable", s.requireAdmin(s.handleUserEnable))
	mux.HandleFunc("POST /admin/instances/{id}/start", s.requireAdmin(s.handleInstanceStart))
	mux.HandleFunc("POST /admin/instances/{id}/stop", s.requireAdmin(s.handleInstanceStop))
	mux.HandleFunc("POST /admin/instances/{id}/delete", s.requireAdmin(s.handleInstanceDelete))
	mux.HandleFunc("/", s.requireUser(s.handleProxy))
	s.http = &http.Server{
		Addr: cfg.ListenAddr, Handler: securityHeaders(mux),
		ReadHeaderTimeout: 15 * time.Second, IdleTimeout: 120 * time.Second,
	}
	return s, nil
}

func (s *Server) ListenAndServe() error {
	s.log.Info("gateway listening", "address", s.cfg.ListenAddr, "base_url", s.cfg.BaseURL)
	err := s.http.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (s *Server) Shutdown(ctx context.Context) error { return s.http.Shutdown(ctx) }

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "same-origin")
		if isGatewayPage(r.URL.Path) {
			w.Header().Set("X-Frame-Options", "DENY")
			w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
		}
		next.ServeHTTP(w, r)
	})
}

func isGatewayPage(path string) bool {
	return path == "/healthz" || path == "/login" || path == "/setup" || path == "/logout" || strings.HasPrefix(path, "/admin") || strings.HasPrefix(path, "/static/")
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}

func (s *Server) render(w http.ResponseWriter, status int, name string, data viewData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := s.tmpl[name].ExecuteTemplate(w, "base", data); err != nil {
		s.log.Error("render template", "template", name, "error", err)
	}
}

func csrfField(token string) template.HTML {
	return template.HTML(`<input type="hidden" name="csrf" value="` + template.HTMLEscapeString(token) + `">`)
}

func (s *Server) currentSession(r *http.Request) (*store.Session, error) {
	cookie, err := r.Cookie("ocg_session")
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
	return &session, nil
}

func (s *Server) setSession(w http.ResponseWriter, session store.Session, token string) {
	http.SetCookie(w, &http.Cookie{
		Name: "ocg_session", Value: token, Path: "/", HttpOnly: true, Secure: s.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode, MaxAge: int(s.cfg.SessionTTL.Seconds()), Expires: time.Now().Add(s.cfg.SessionTTL),
	})
}

func (s *Server) clearSession(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: "ocg_session", Value: "", Path: "/", MaxAge: -1, Expires: time.Unix(1, 0), HttpOnly: true, Secure: s.cfg.CookieSecure, SameSite: http.SameSiteLaxMode})
}

func (s *Server) requireUser(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session, err := s.currentSession(r)
		if err != nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), sessionKey{}, session))
		next(w, r)
	}
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return s.requireUser(func(w http.ResponseWriter, r *http.Request) {
		session := r.Context().Value(sessionKey{}).(*store.Session)
		if session.User.Role != auth.RoleAdmin {
			s.render(w, http.StatusForbidden, "error.html", viewData{User: &session.User, CSRF: csrfField(session.CSRFToken), Error: "管理者権限が必要です"})
			return
		}
		if r.Method == http.MethodPost && !s.validCSRF(r, session.CSRFToken) {
			s.log.Warn("csrf validation failed", "user", session.User.Username, "method", r.Method, "path", r.URL.Path, "has_csrf", r.FormValue("csrf") != "")
			s.render(w, http.StatusForbidden, "error.html", viewData{User: &session.User, CSRF: csrfField(session.CSRFToken), Error: "CSRFトークンが無効です"})
			return
		}
		next(w, r)
	})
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

func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if _, err := s.currentSession(r); err == nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.render(w, http.StatusOK, "login.html", viewData{})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.render(w, http.StatusBadRequest, "login.html", viewData{Error: "不正なリクエストです"})
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")
	ip := clientIP(r)
	if !s.allowLogin(ip + "|" + strings.ToLower(username)) {
		s.render(w, http.StatusTooManyRequests, "login.html", viewData{Error: "試行回数が多すぎます。しばらく待ってください。"})
		return
	}
	user, err := s.store.GetUserByUsername(r.Context(), username)
	if err != nil || user.Status != auth.StatusActive || !auth.VerifyPassword(password, user.PasswordHash) {
		s.render(w, http.StatusUnauthorized, "login.html", viewData{Error: "ユーザー名またはパスワードが違います"})
		return
	}
	token, err := auth.RandomToken(32)
	if err != nil {
		s.render(w, http.StatusInternalServerError, "error.html", viewData{Error: "セッションを作成できませんでした"})
		return
	}
	csrf, err := auth.RandomToken(24)
	if err != nil {
		s.render(w, http.StatusInternalServerError, "error.html", viewData{Error: "セッションを作成できませんでした"})
		return
	}
	id, err := ids.New("ses")
	if err != nil {
		s.render(w, http.StatusInternalServerError, "error.html", viewData{Error: "セッションを作成できませんでした"})
		return
	}
	now := time.Now()
	session := store.Session{ID: id, UserID: user.ID, TokenHash: auth.HashToken(token), CSRFToken: csrf, CreatedAt: now.Unix(), ExpiresAt: now.Add(s.cfg.SessionTTL).Unix(), LastSeenAt: now.Unix()}
	if err := s.store.CreateSession(r.Context(), session); err != nil {
		s.render(w, http.StatusInternalServerError, "error.html", viewData{Error: "セッションを作成できませんでした"})
		return
	}
	_ = s.store.TouchLogin(r.Context(), user.ID)
	_ = s.audit(r.Context(), user.ID, "login", user.Username, "")
	s.setSession(w, session, token)
	http.Redirect(w, r, "/", http.StatusSeeOther)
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

func clientIP(r *http.Request) string {
	if forwarded := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-For"), ",")[0]); forwarded != "" {
		return forwarded
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if session, err := s.currentSession(r); err == nil {
		if !s.validCSRF(r, session.CSRFToken) {
			http.Error(w, "invalid CSRF token", http.StatusForbidden)
			return
		}
		_ = s.store.DeleteSession(r.Context(), session.ID)
		_ = s.audit(r.Context(), session.UserID, "logout", session.User.Username, "")
	}
	s.clearSession(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) handleSetupPage(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	if token == "" {
		s.render(w, http.StatusBadRequest, "error.html", viewData{Error: "設定トークンがありません"})
		return
	}
	setup, err := s.store.GetSetupToken(r.Context(), auth.HashToken(token))
	if err != nil {
		s.render(w, http.StatusBadRequest, "error.html", viewData{Error: "設定URLが無効または期限切れです"})
		return
	}
	s.render(w, http.StatusOK, "setup.html", viewData{Username: setup.Username, Token: token})
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.render(w, http.StatusBadRequest, "error.html", viewData{Error: "不正なリクエストです"})
		return
	}
	token := r.FormValue("token")
	password := r.FormValue("password")
	if password != r.FormValue("confirm") {
		s.render(w, http.StatusBadRequest, "setup.html", viewData{Username: "", Token: token, Error: "パスワードが一致しません"})
		return
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		s.render(w, http.StatusBadRequest, "setup.html", viewData{Token: token, Error: err.Error()})
		return
	}
	userID, err := s.store.ConsumeSetupToken(r.Context(), auth.HashToken(token), hash)
	if err != nil {
		s.render(w, http.StatusBadRequest, "error.html", viewData{Error: "設定URLが無効または期限切れです"})
		return
	}
	_ = s.audit(r.Context(), userID, "password_setup", userID, "")
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) handleAdmin(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	data := viewData{User: &session.User, CSRF: csrfField(session.CSRFToken), Flash: r.URL.Query().Get("flash")}
	data.Users, _ = s.store.ListUsers(r.Context())
	data.Instances, _ = s.store.ListInstanceViews(r.Context())
	data.Audit, _ = s.store.ListAudit(r.Context(), 50)
	s.render(w, http.StatusOK, "admin.html", data)
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	username := strings.TrimSpace(r.FormValue("username"))
	role := r.FormValue("role")
	if err := auth.ValidateUsername(username); err != nil {
		s.adminError(w, r, err.Error())
		return
	}
	if role != auth.RoleAdmin && role != auth.RoleMember {
		s.adminError(w, r, "権限が無効です")
		return
	}
	id, err := ids.New("usr")
	if err != nil {
		s.adminError(w, r, "ユーザーIDを作成できませんでした")
		return
	}
	user, err := s.store.CreateUser(r.Context(), store.User{ID: id, Username: username, Role: role, Status: auth.StatusInvited, MustChangePassword: true})
	if errors.Is(err, store.ErrConflict) {
		s.adminError(w, r, "そのユーザー名は既に存在します")
		return
	}
	if err != nil {
		s.adminError(w, r, "ユーザーを作成できませんでした")
		return
	}
	setupURL, err := s.newSetupURL(r.Context(), user)
	if err != nil {
		s.adminError(w, r, "設定URLを作成できませんでした")
		return
	}
	actor := sessionFrom(r)
	_ = s.audit(r.Context(), actor.UserID, "user_create", user.ID, username)
	s.renderAdmin(w, r, "ユーザーを作成しました", setupURL)
}

func (s *Server) handleUserSetup(w http.ResponseWriter, r *http.Request) {
	user, err := s.store.GetUser(r.Context(), r.PathValue("id"))
	if err != nil {
		s.adminError(w, r, "ユーザーが見つかりません")
		return
	}
	if user.Status == auth.StatusDisabled {
		s.adminError(w, r, "無効なユーザーには設定URLを発行できません。先に有効化してください")
		return
	}
	setupURL, err := s.newSetupURL(r.Context(), user)
	if err != nil {
		s.adminError(w, r, "設定URLを作成できませんでした")
		return
	}
	actor := sessionFrom(r)
	_ = s.audit(r.Context(), actor.UserID, "user_setup_url", user.ID, user.Username)
	s.renderAdmin(w, r, "設定URLを再発行しました", setupURL)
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
	return strings.TrimRight(s.cfg.BaseURL, "/") + "/setup?token=" + url.QueryEscape(token), nil
}

func (s *Server) handleUserDisable(w http.ResponseWriter, r *http.Request) {
	userID := r.PathValue("id")
	actor := sessionFrom(r)
	if actor.UserID == userID {
		s.adminError(w, r, "自分自身を無効化することはできません")
		return
	}
	if err := s.store.DisableUser(r.Context(), userID); err != nil {
		s.adminError(w, r, "ユーザーを無効化できませんでした")
		return
	}
	instances, _ := s.store.ListInstancesByUser(r.Context(), userID)
	for _, instance := range instances {
		_ = s.manager.StopForced(r.Context(), instance.ID)
	}
	_ = s.audit(r.Context(), actor.UserID, "user_disable", userID, "")
	s.renderAdmin(w, r, "ユーザーを無効化しました", "")
}

func (s *Server) handleUserEnable(w http.ResponseWriter, r *http.Request) {
	userID := r.PathValue("id")
	user, err := s.store.GetUser(r.Context(), userID)
	if err != nil {
		s.adminError(w, r, "ユーザーが見つかりません")
		return
	}
	status := auth.StatusActive
	message := "ユーザーを有効化しました"
	if user.PasswordHash == "" {
		status = auth.StatusInvited
		message = "ユーザーをinvited状態に戻しました。初期設定URLを発行してください"
	}
	if err := s.store.SetUserStatus(r.Context(), userID, status); err != nil {
		s.adminError(w, r, "ユーザーを有効化できませんでした")
		return
	}
	actor := sessionFrom(r)
	_ = s.audit(r.Context(), actor.UserID, "user_enable", userID, "")
	s.renderAdmin(w, r, message, "")
}

func (s *Server) handleInstanceStart(w http.ResponseWriter, r *http.Request) {
	if err := s.manager.Start(r.Context(), r.PathValue("id")); err != nil {
		s.adminError(w, r, "起動に失敗しました: "+err.Error())
		return
	}
	actor := sessionFrom(r)
	_ = s.audit(r.Context(), actor.UserID, "instance_start", r.PathValue("id"), "")
	s.renderAdmin(w, r, "インスタンスを起動しました", "")
}

func (s *Server) handleInstanceStop(w http.ResponseWriter, r *http.Request) {
	if err := s.manager.Stop(r.Context(), r.PathValue("id")); err != nil {
		s.adminError(w, r, "停止に失敗しました: "+err.Error())
		return
	}
	actor := sessionFrom(r)
	_ = s.audit(r.Context(), actor.UserID, "instance_stop", r.PathValue("id"), "")
	s.renderAdmin(w, r, "インスタンスを停止しました", "")
}

func (s *Server) handleInstanceDelete(w http.ResponseWriter, r *http.Request) {
	if err := s.manager.Delete(r.Context(), r.PathValue("id")); err != nil {
		s.adminError(w, r, "削除に失敗しました: "+err.Error())
		return
	}
	actor := sessionFrom(r)
	_ = s.audit(r.Context(), actor.UserID, "instance_delete", r.PathValue("id"), "")
	s.renderAdmin(w, r, "インスタンスとVolumeを削除しました", "")
}

func (s *Server) adminError(w http.ResponseWriter, r *http.Request, message string) {
	s.render(w, http.StatusBadRequest, "error.html", viewData{User: &sessionFrom(r).User, CSRF: csrfField(sessionFrom(r).CSRFToken), Error: message})
}

func (s *Server) renderAdmin(w http.ResponseWriter, r *http.Request, flash, setupURL string) {
	session := sessionFrom(r)
	data := viewData{User: &session.User, CSRF: csrfField(session.CSRFToken), Flash: flash, SetupURL: setupURL}
	data.Users, _ = s.store.ListUsers(r.Context())
	data.Instances, _ = s.store.ListInstanceViews(r.Context())
	data.Audit, _ = s.store.ListAudit(r.Context(), 50)
	s.render(w, http.StatusOK, "admin.html", data)
}

func (s *Server) audit(ctx context.Context, userID, action, target, detail string) error {
	id, err := ids.New("aud")
	if err != nil {
		return err
	}
	return s.store.AddAudit(ctx, store.AuditLog{ID: id, UserID: userID, Action: action, Target: target, Detail: detail})
}

func (s *Server) handleProxy(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	trackActive := !isEventStream(r.URL.Path)
	lease, err := s.manager.Acquire(r.Context(), session.UserID, "opencode", trackActive)
	if err != nil {
		s.log.Warn("acquire instance failed", "user", session.UserID, "error", err)
		s.render(w, http.StatusServiceUnavailable, "error.html", viewData{User: &session.User, Error: "OpenCodeを起動できませんでした。管理者にお問い合わせください。"})
		return
	}
	defer lease.Release()
	target := &url.URL{Scheme: "http", Host: lease.Endpoint}
	proxy := httputil.NewSingleHostReverseProxy(target)
	originalDirector := proxy.Director
	proxy.Director = func(req *http.Request) {
		originalDirector(req)
		req.Host = r.Host
		filterCookies(req.Header)
		req.Header.Del("Authorization")
		req.Header.Del("X-CSRF-Token")
		req.SetBasicAuth("opencode", lease.Password)
		req.Header.Set("X-Forwarded-Host", r.Host)
		req.Header.Set("X-Forwarded-Proto", forwardedProto(r))
	}
	proxy.FlushInterval = -1
	proxy.Transport = internalTransport()
	proxy.ModifyResponse = func(resp *http.Response) error {
		filterSetCookie(resp.Header)
		return nil
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		s.log.Warn("proxy error", "user", session.UserID, "instance", lease.Instance.ID, "error", err)
		s.manager.Invalidate(lease.Instance.ID)
		http.Error(w, "OpenCode backend is unavailable", http.StatusBadGateway)
	}
	proxy.ServeHTTP(w, r)
}

func internalTransport() *http.Transport {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return transport
}

func filterCookies(header http.Header) {
	values := header.Values("Cookie")
	if len(values) == 0 {
		return
	}
	kept := make([]string, 0, len(values))
	for _, value := range values {
		for _, part := range strings.Split(value, ";") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			name := strings.TrimSpace(strings.SplitN(part, "=", 2)[0])
			if name != "ocg_session" {
				kept = append(kept, part)
			}
		}
	}
	header.Del("Cookie")
	if len(kept) > 0 {
		header.Set("Cookie", strings.Join(kept, "; "))
	}
}

func filterSetCookie(header http.Header) {
	values := header.Values("Set-Cookie")
	if len(values) == 0 {
		return
	}
	kept := make([]string, 0, len(values))
	for _, value := range values {
		name := strings.TrimSpace(strings.SplitN(value, "=", 2)[0])
		if name != "ocg_session" {
			kept = append(kept, value)
		}
	}
	header.Del("Set-Cookie")
	for _, value := range kept {
		header.Add("Set-Cookie", value)
	}
}

func isEventStream(path string) bool {
	return path == "/api/event" || path == "/global/event" || strings.HasPrefix(path, "/api/event/")
}

func forwardedProto(r *http.Request) string {
	if r.TLS != nil {
		return "https"
	}
	if proto := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]); proto != "" {
		return proto
	}
	return "http"
}
