package server

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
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

const sessionCookieName = "niwari_session"

// serviceHeader selects the backend for root-fallback requests. It exists
// for API/automation clients; browsers use the alias entries instead.
const serviceHeader = "X-Niwari-Service"

// rootServiceWorkerPath is where a root service's PWA registers its service
// worker. Such a worker gets scope "/" and answers every navigation on the
// origin with the service's app shell, which hides the gateway's own pages.
const rootServiceWorkerPath = "/sw.js"

// rootServiceWorker is served at rootServiceWorkerPath instead of the root
// service's own worker. It activates immediately, registers no fetch handler
// and therefore lets every navigation reach the network. The point is not to
// cache, only to stop another worker from owning the origin.
const rootServiceWorker = `self.addEventListener("install", () => self.skipWaiting())
self.addEventListener("activate", (event) => event.waitUntil(self.clients.claim()))
`

var legacySessionCookieNames = []string{"ocg_session"}

type Server struct {
	cfg     config.Config
	store   *store.DB
	manager *manager.Manager
	log     *slog.Logger
	tmpl    map[string]*template.Template

	rateMu sync.Mutex
	rate   map[string]*rateEntry
	http   *http.Server

	// otariProxy serves the Otari dashboard on its own listener so the
	// dashboard's absolute /assets and /api/v1 paths keep working; nil when
	// NIWARI_OTARI_PROXY_ADDR is unset.
	otariOrigin *url.URL
	otariProxy  *http.Server

	connectionsMu sync.Mutex
	connections   map[string]map[*connectionTracker]struct{}
}

type connectionTracker struct {
	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	server *Server
	userID string
	closed bool
}

type rateEntry struct {
	Count int
	Reset time.Time
}

type serviceLink struct {
	Title       string
	Description string
	Path        string // entry URL: alias for root services, mount for path services
	IsDefault   bool
}

type viewData struct {
	User          *store.User
	CSRF          template.HTML
	Flash         string
	Error         string
	Username      string
	Token         string
	Users         []store.User
	Instances     []store.InstanceView
	Audit         []store.AuditLog
	SetupURL      string
	Services      []serviceLink
	ViewAs        *store.User
	ViewAsService string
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
	s := &Server{cfg: cfg, store: db, manager: m, log: logger, tmpl: templates, rate: make(map[string]*rateEntry), connections: make(map[string]map[*connectionTracker]struct{})}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /niwari/healthz", s.handleHealth)
	mux.Handle("GET /niwari/static/", http.StripPrefix("/niwari/static/", http.FileServer(http.FS(static))))
	mux.HandleFunc("GET /niwari", s.requireUser(s.handleGatewayIndex))
	mux.HandleFunc("GET /niwari/{rest...}", s.requireUser(s.handleGatewayIndex))
	mux.HandleFunc("GET /niwari/login", s.handleLoginPage)
	mux.HandleFunc("POST /niwari/login", s.handleLogin)
	mux.HandleFunc("POST /niwari/logout", s.handleLogout)
	mux.HandleFunc("GET /niwari/home", s.requireUser(s.handleHome))
	mux.HandleFunc("GET /niwari/setup", s.handleSetupPage)
	mux.HandleFunc("POST /niwari/setup", s.handleSetup)
	mux.HandleFunc("GET /niwari/admin", s.requireAdmin(s.handleAdmin))
	mux.HandleFunc("GET /niwari/admin/", s.requireAdmin(s.handleAdmin))
	mux.HandleFunc("POST /niwari/admin/users", s.requireAdmin(s.handleCreateUser))
	mux.HandleFunc("POST /niwari/admin/users/{id}/setup", s.requireAdmin(s.handleUserSetup))
	mux.HandleFunc("POST /niwari/admin/users/{id}/disable", s.requireAdmin(s.handleUserDisable))
	mux.HandleFunc("POST /niwari/admin/users/{id}/enable", s.requireAdmin(s.handleUserEnable))
	mux.HandleFunc("POST /niwari/admin/instances/{id}/start", s.requireAdmin(s.handleInstanceStart))
	mux.HandleFunc("POST /niwari/admin/instances/{id}/stop", s.requireAdmin(s.handleInstanceStop))
	mux.HandleFunc("POST /niwari/admin/instances/{id}/delete", s.requireAdmin(s.handleInstanceDelete))
	mux.HandleFunc("POST /niwari/admin/instances/{id}/access", s.requireAdmin(s.handleInstanceAccess))
	mux.HandleFunc("POST /niwari/admin/access/exit", s.requireAdmin(s.handleInstanceAccessExit))
	// Legacy gateway paths keep working through redirects so existing
	// bookmarks and already-handed-out setup links survive the move.
	legacy := http.HandlerFunc(redirectLegacy)
	mux.Handle("/login", legacy)
	mux.Handle("/home", legacy)
	mux.Handle("/setup", legacy)
	mux.Handle("/admin", legacy)
	mux.Handle("/admin/{rest...}", legacy)
	mux.Handle("/static/{rest...}", legacy)
	// Services from the configuration: root services share "/" and are
	// resolved per session; path services get their own mount. Aliases of
	// root services switch the user's default, aliases of path services
	// redirect into the mount.
	rootRegistered := false
	for _, def := range s.cfg.Services {
		def := def
		if def.Path == "/" {
			if !rootRegistered {
				mux.HandleFunc("/", s.requireProxyUser(s.handleProxy))
				mux.HandleFunc("GET "+rootServiceWorkerPath, s.handleRootServiceWorker)
				rootRegistered = true
			}
			for _, alias := range def.Aliases {
				mux.HandleFunc("GET "+alias, s.requireUser(s.handleRootSwitch(def)))
				mux.HandleFunc("GET "+alias+"/{rest...}", s.requireUser(s.handleRootSwitch(def)))
			}
			continue
		}
		mux.HandleFunc("GET "+def.StripPrefix(), s.requireUser(s.handleServiceEntry(def.Path)))
		mux.HandleFunc(def.Path, s.requireProxyUser(s.handleProxy))
		for _, alias := range def.Aliases {
			mux.HandleFunc("GET "+alias, s.requireUser(s.handleServiceAlias(def.Path)))
			mux.HandleFunc("GET "+alias+"/{rest...}", s.requireUser(s.handleServiceAlias(def.Path)))
		}
	}
	if cfg.OtariProxyAddr != "" {
		originRaw, err := cfg.EffectiveOtariOriginURL()
		if err != nil {
			return nil, err
		}
		origin, err := parseOtariOrigin(originRaw)
		if err != nil {
			return nil, err
		}
		s.otariOrigin = origin
		otariMux := http.NewServeMux()
		otariMux.HandleFunc("/", s.requireOtariAdmin(s.handleOtariProxy))
		s.otariProxy = &http.Server{
			Addr:              cfg.OtariProxyAddr,
			Handler:           otariMux,
			ReadHeaderTimeout: 15 * time.Second,
			IdleTimeout:       120 * time.Second,
		}
	}
	s.http = &http.Server{
		Addr: cfg.ListenAddr, Handler: securityHeaders(mux),
		ReadHeaderTimeout: 15 * time.Second, IdleTimeout: 120 * time.Second,
	}
	return s, nil
}

func (s *Server) ListenAndServe() error {
	s.log.Info("gateway listening", "address", s.cfg.ListenAddr, "base_url", s.cfg.BaseURL)
	if s.otariProxy != nil {
		listener, err := net.Listen("tcp", s.otariProxy.Addr)
		if err != nil {
			return fmt.Errorf("listen otari dashboard proxy: %w", err)
		}
		s.log.Info("otari dashboard proxy listening", "address", s.otariProxy.Addr, "upstream", s.otariOrigin.String(), "note", "Niwari administrator access only")
		go func() {
			if err := s.otariProxy.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
				s.log.Error("otari dashboard proxy stopped", "error", err)
			}
		}()
	}
	err := s.http.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (s *Server) Shutdown(ctx context.Context) error {
	s.closeUserConnections("*")
	if s.otariProxy != nil {
		if err := s.otariProxy.Shutdown(ctx); err != nil {
			s.log.Warn("otari dashboard proxy shutdown failed", "error", err)
		}
	}
	return s.http.Shutdown(ctx)
}

func (s *Server) trackConnections(userID string) *connectionTracker {
	tracker := &connectionTracker{conns: make(map[net.Conn]struct{}), server: s, userID: userID}
	s.connectionsMu.Lock()
	if s.connections[userID] == nil {
		s.connections[userID] = make(map[*connectionTracker]struct{})
	}
	s.connections[userID][tracker] = struct{}{}
	s.connectionsMu.Unlock()
	return tracker
}

func (t *connectionTracker) add(conn net.Conn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		_ = conn.Close()
		return
	}
	t.conns[conn] = struct{}{}
}

func (t *connectionTracker) remove(conn net.Conn) {
	t.mu.Lock()
	delete(t.conns, conn)
	empty := len(t.conns) == 0
	t.mu.Unlock()
	if empty {
		t.close()
	}
}

func (t *connectionTracker) setDeadline(deadline time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for conn := range t.conns {
		_ = conn.SetDeadline(deadline)
	}
}

func (t *connectionTracker) close() {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	t.closed = true
	conns := make([]net.Conn, 0, len(t.conns))
	for conn := range t.conns {
		conns = append(conns, conn)
	}
	t.conns = make(map[net.Conn]struct{})
	t.mu.Unlock()
	for _, conn := range conns {
		_ = conn.Close()
	}
	t.server.connectionsMu.Lock()
	delete(t.server.connections[t.userID], t)
	if len(t.server.connections[t.userID]) == 0 {
		delete(t.server.connections, t.userID)
	}
	t.server.connectionsMu.Unlock()
}

type trackedConn struct {
	net.Conn
	tracker *connectionTracker
	once    sync.Once
}

func (c *trackedConn) Close() error {
	var err error
	c.once.Do(func() {
		err = c.Conn.Close()
		c.tracker.remove(c)
	})
	return err
}

func (s *Server) closeUserConnections(userID string) {
	s.connectionsMu.Lock()
	trackers := make([]*connectionTracker, 0)
	if userID == "*" {
		for _, userTrackers := range s.connections {
			for tracker := range userTrackers {
				trackers = append(trackers, tracker)
			}
		}
	} else {
		for tracker := range s.connections[userID] {
			trackers = append(trackers, tracker)
		}
	}
	s.connectionsMu.Unlock()
	for _, tracker := range trackers {
		tracker.close()
	}
}

func (s *Server) trackedTransport(userID string) (*http.Transport, *connectionTracker) {
	transport := internalTransport()
	tracker := s.trackConnections(userID)
	baseDial := transport.DialContext
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := baseDial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		tracked := &trackedConn{Conn: conn, tracker: tracker}
		tracker.add(tracked)
		return tracked, nil
	}
	return transport, tracker
}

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
	return path == "/healthz" || path == "/niwari/healthz" || path == "/niwari/login" || path == "/niwari/setup" || path == "/niwari/logout" || path == "/niwari/home" || strings.HasPrefix(path, "/niwari/admin") || strings.HasPrefix(path, "/niwari/static/")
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
	s.resolveViewAs(r.Context(), &session)
	return &session, nil
}

// resolveViewAs loads the target of an admin's "view as" session. If the
// actor is no longer an admin or the target is gone or disabled, the override
// is cleared so the session falls back to the actor.
func (s *Server) resolveViewAs(ctx context.Context, session *store.Session) {
	if session.ViewAsUserID == "" {
		return
	}
	if session.User.Role != auth.RoleAdmin {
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
func (s *Server) viewDataFor(session *store.Session) viewData {
	data := viewData{User: &session.User, CSRF: csrfField(session.CSRFToken)}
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
			http.Redirect(w, r, "/niwari/login", http.StatusSeeOther)
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), sessionKey{}, session))
		next(w, r)
	}
}

// requireProxyUser gates the reverse proxy to OpenCode and DSH. Browser
// navigations without a session land on the login page, while API clients
// (fetch/XHR/curl) get a JSON 401 instead of an HTML redirect.
func (s *Server) requireProxyUser(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session, err := s.currentSession(r)
		if err != nil {
			if isNavigation(r) {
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

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return s.requireUser(func(w http.ResponseWriter, r *http.Request) {
		session := r.Context().Value(sessionKey{}).(*store.Session)
		if session.User.Role != auth.RoleAdmin {
			data := s.viewDataFor(session)
			data.Error = "管理者権限が必要です"
			s.render(w, http.StatusForbidden, "error.html", data)
			return
		}
		if r.Method == http.MethodPost && !s.validCSRF(r, session.CSRFToken) {
			s.log.Warn("csrf validation failed", "user", session.User.Username, "user_id", session.UserID, "method", r.Method, "path", r.URL.Path, "remote", clientIP(r), "has_csrf", r.FormValue("csrf") != "")
			_ = s.audit(r.Context(), session.UserID, "csrf_reject", r.URL.Path, "")
			data := s.viewDataFor(session)
			data.Error = "CSRFトークンが無効です"
			s.render(w, http.StatusForbidden, "error.html", data)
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
		http.Redirect(w, r, "/niwari/home", http.StatusSeeOther)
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
	http.Redirect(w, r, "/niwari/home", http.StatusSeeOther)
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
		s.closeUserConnections(session.UserID)
		_ = s.store.DeleteSession(r.Context(), session.ID)
		_ = s.audit(r.Context(), session.UserID, "logout", session.User.Username, "")
	}
	s.clearServiceCookies(w, r)
	s.clearSession(w)
	http.Redirect(w, r, "/niwari/login", http.StatusSeeOther)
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
	http.Redirect(w, r, "/niwari/login", http.StatusSeeOther)
}

func (s *Server) handleAdmin(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	data := s.viewDataFor(session)
	data.Flash = r.URL.Query().Get("flash")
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
	return strings.TrimRight(s.cfg.BaseURL, "/") + "/niwari/setup?token=" + url.QueryEscape(token), nil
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
	s.closeUserConnections(userID)
	instances, _ := s.store.ListInstancesByUser(r.Context(), userID)
	for _, instance := range instances {
		_ = s.manager.StopForced(r.Context(), instance.ID)
	}
	if err := s.manager.DisableLLMKey(r.Context(), userID); err != nil {
		s.log.Warn("disable user LLM key failed", "user", userID, "error", err)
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
	if err := s.manager.EnableLLMKey(r.Context(), userID); err != nil {
		s.log.Warn("enable user LLM key failed", "user", userID, "error", err)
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

// handleInstanceAccess lets an admin proxy another user's container. The
// session keeps acting as the admin for authorization and auditing, while
// service resolution and acquisition use the target user.
func (s *Server) handleInstanceAccess(w http.ResponseWriter, r *http.Request) {
	instance, err := s.store.GetInstance(r.Context(), r.PathValue("id"))
	if err != nil {
		s.adminError(w, r, "インスタンスが見つかりません")
		return
	}
	target, err := s.store.GetUser(r.Context(), instance.UserID)
	if err != nil {
		s.adminError(w, r, "ユーザーが見つかりません")
		return
	}
	if target.Status != auth.StatusActive {
		s.adminError(w, r, "無効なユーザーのコンテナにはアクセスできません")
		return
	}
	service, err := s.store.GetService(r.Context(), instance.ServiceID)
	if err != nil {
		s.adminError(w, r, "サービスが見つかりません")
		return
	}
	session := sessionFrom(r)
	if target.ID == session.UserID {
		// Opening one's own instance is a normal service entry, not view-as.
		_ = s.store.SetSessionViewAs(r.Context(), session.ID, "", "")
		http.Redirect(w, r, s.serviceEntry(service.Name), http.StatusSeeOther)
		return
	}
	if err := s.store.SetSessionViewAs(r.Context(), session.ID, target.ID, service.Name); err != nil {
		s.log.Error("set view-as failed", "admin", session.UserID, "target", target.ID, "error", err)
		s.adminError(w, r, "コンテナへのアクセスを開始できませんでした")
		return
	}
	_ = s.audit(r.Context(), session.UserID, "admin_instance_access", target.ID, instance.ID)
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
	if err := s.store.SetSessionViewAs(r.Context(), session.ID, "", ""); err != nil {
		s.log.Error("clear view-as failed", "admin", session.UserID, "error", err)
		s.adminError(w, r, "コンテナへのアクセスを終了できませんでした")
		return
	}
	if target != "" {
		_ = s.audit(r.Context(), session.UserID, "admin_instance_access_end", target, "")
	}
	http.Redirect(w, r, "/niwari/admin", http.StatusSeeOther)
}

func (s *Server) adminError(w http.ResponseWriter, r *http.Request, message string) {
	data := s.viewDataFor(sessionFrom(r))
	data.Error = message
	s.render(w, http.StatusBadRequest, "error.html", data)
}

func (s *Server) renderAdmin(w http.ResponseWriter, r *http.Request, flash, setupURL string) {
	session := sessionFrom(r)
	data := s.viewDataFor(session)
	data.Flash = flash
	data.SetupURL = setupURL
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

func (s *Server) handleHome(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	data := s.viewDataFor(session)
	current := effectiveUser(session).DefaultRoot
	if current == "" {
		if def, ok := s.cfg.DefaultRoot(); ok {
			current = def.Name
		}
	}
	for _, def := range s.cfg.Services {
		if !def.Enabled {
			continue
		}
		if service, err := s.store.GetServiceByName(r.Context(), def.Name); err == nil && !service.Enabled {
			continue
		}
		entry := def.Path
		isDefault := false
		if def.RootCapable {
			if len(def.Aliases) == 0 {
				continue
			}
			entry = def.Aliases[0]
			isDefault = def.Name == current
		}
		data.Services = append(data.Services, serviceLink{Title: def.Title, Description: def.Description, Path: entry, IsDefault: isDefault})
	}
	s.render(w, http.StatusOK, "home.html", data)
}

func (s *Server) handleGatewayIndex(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/niwari/home", http.StatusSeeOther)
}

// handleServiceEntry redirects bare mount paths (/dsh) to their real form
// (/dsh/), matching how browsers normalize directory URLs.
func (s *Server) handleServiceEntry(path string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, path, http.StatusSeeOther)
	}
}

// handleServiceAlias redirects alias paths (/mirror, /mirror/x) to the
// service's real mount point (/mirror/, /mirror/x).
func (s *Server) handleServiceAlias(path string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, path+r.PathValue("rest"), http.StatusSeeOther)
	}
}

// handleRootSwitch makes a root service the user's default and drops the
// browser at "/", which now routes there. Root-service aliases are the
// entry points users click from the launcher.
func (s *Server) handleRootSwitch(def config.ServiceDef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session := sessionFrom(r)
		var err error
		if session.ViewAsUser != nil {
			// Keep the target's own preference intact: the switch only
			// changes which service this admin session is viewing.
			err = s.store.SetSessionViewAs(r.Context(), session.ID, session.ViewAsUserID, def.Name)
			session.ViewAsService = def.Name
		} else {
			err = s.store.SetUserDefaultRoot(r.Context(), session.UserID, def.Name)
		}
		if err != nil {
			s.log.Error("set default root failed", "user", session.UserID, "service", def.Name, "error", err)
			data := s.viewDataFor(session)
			data.Error = "既定サービスを変更できませんでした"
			s.render(w, http.StatusInternalServerError, "error.html", data)
			return
		}
		_ = s.audit(r.Context(), session.UserID, "root_switch", def.Name, "")
		http.Redirect(w, r, "/"+r.PathValue("rest"), http.StatusSeeOther)
	}
}

// resolveService maps a request to the service that should answer it.
// Path mounts always win. At the root, an explicit X-Niwari-Service header
// (API/automation) wins over the session user's default root, which falls
// back to the global root_default service. matchedMount reports whether the
// service was reached through its own path mount (and therefore expects its
// prefix stripped before forwarding).
func (s *Server) resolveService(r *http.Request, session *store.Session) (config.ServiceDef, string, bool, string) {
	path := r.URL.Path
	var best config.ServiceDef
	bestLen := -1
	trimmed := ""
	for _, def := range s.cfg.Services {
		if def.Path == "/" {
			continue
		}
		if len(def.Path) > bestLen && strings.HasPrefix(path, def.Path) {
			best, bestLen = def, len(def.Path)
			trimmed = strings.TrimPrefix(path, def.StripPrefix())
		}
	}
	if bestLen >= 0 {
		return best, trimmed, true, ""
	}
	// Root fallback. The header selects any enabled basic-auth service and
	// forwards the request path unchanged.
	if name := strings.TrimSpace(r.Header.Get(serviceHeader)); name != "" {
		def, ok := s.cfg.ServiceByName(name)
		if !ok {
			return config.ServiceDef{}, "", false, "unknown service " + name
		}
		if def.Auth != config.ServiceAuthBasic {
			return config.ServiceDef{}, "", false, "service " + name + " does not support header routing"
		}
		if !def.Enabled {
			return config.ServiceDef{}, "", false, "service " + name + " is disabled"
		}
		return def, path, false, ""
	}
	if session != nil && session.ViewAsUser != nil && session.ViewAsService != "" {
		// An admin opened a specific instance; keep routing the root to
		// that service while the view-as session is active.
		if def, ok := s.cfg.ServiceByName(session.ViewAsService); ok && def.RootCapable && def.Enabled {
			return def, path, false, ""
		}
	}
	if session != nil && effectiveUser(session).DefaultRoot != "" {
		if def, ok := s.cfg.ServiceByName(effectiveUser(session).DefaultRoot); ok && def.RootCapable && def.Enabled {
			return def, path, false, ""
		}
	}
	if def, ok := s.cfg.DefaultRoot(); ok {
		return def, path, false, ""
	}
	return config.ServiceDef{}, "", false, ""
}

// handleRootServiceWorker answers the PWA service worker URL of root services
// itself. A worker registered from "/sw.js" controls the whole origin, so a
// root service would otherwise serve its app shell for gateway pages such as
// /niwari/admin and /niwari/login. The stub keeps the registration valid and
// lets the next update check replace the service's worker.
func (s *Server) handleRootServiceWorker(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = io.WriteString(w, rootServiceWorker)
}

func (s *Server) handleProxy(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	def, trimmed, matchedMount, reason := s.resolveService(r, session)
	if reason != "" {
		writeJSONError(w, http.StatusBadRequest, reason)
		return
	}
	if def.Name == "" {
		writeJSONError(w, http.StatusNotFound, "no service is mounted here")
		return
	}
	trackActive := !isEventStream(trimmed)
	// An admin viewing another user's containers proxies as that user.
	proxyUser := effectiveUser(session)
	lease, err := s.manager.Acquire(r.Context(), proxyUser.ID, def.Name, trackActive)
	if err != nil {
		s.log.Warn("acquire instance failed", "user", proxyUser.ID, "actor", session.UserID, "service", def.Name, "error", err)
		data := s.viewDataFor(session)
		data.Error = def.Title + "を起動できませんでした。管理者にお問い合わせください。"
		s.render(w, http.StatusServiceUnavailable, "error.html", data)
		return
	}
	defer lease.Release()
	if def.Auth == config.ServiceAuthToken && r.Method == http.MethodGet && r.URL.Path == def.Path && r.URL.Query().Get("token") == "" && !hasLaunchCookie(r, def) {
		token, tokenErr := lease.EnsureToken(r.Context())
		if tokenErr != nil {
			s.log.Warn("get launch token failed", "user", proxyUser.ID, "actor", session.UserID, "instance", lease.Instance.ID, "error", tokenErr)
			data := s.viewDataFor(session)
			data.Error = def.Title + "を起動できませんでした。管理者にお問い合わせください。"
			s.render(w, http.StatusServiceUnavailable, "error.html", data)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		http.Redirect(w, r, def.Path+"?token="+url.QueryEscape(token), http.StatusSeeOther)
		return
	}
	target := &url.URL{Scheme: "http", Host: lease.Endpoint}
	proxy := httputil.NewSingleHostReverseProxy(target)
	originalDirector := proxy.Director
	proxy.Director = func(req *http.Request) {
		originalDirector(req)
		req.Host = r.Host
		s.filterCookies(req.Header, def)
		req.Header.Del("Authorization")
		req.Header.Del("X-CSRF-Token")
		req.Header.Del(serviceHeader)
		if def.Auth == config.ServiceAuthBasic {
			req.SetBasicAuth(def.Name, lease.Password)
		}
		req.Header.Set("X-Forwarded-Host", r.Host)
		req.Header.Set("X-Forwarded-Proto", forwardedProto(r))
		if s.cfg.ControlPanel && r.Method == http.MethodGet && isNavigation(r) {
			// The panel is injected into HTML navigations, which needs the
			// body uncompressed.
			req.Header.Set("Accept-Encoding", "identity")
		}
	}
	proxy.FlushInterval = -1
	transport, tracker := s.trackedTransport(session.UserID)
	defer tracker.close()
	proxy.Transport = transport
	rootFallback := trimmed == r.URL.Path
	secrets := s.responseSecrets(def, lease)
	proxy.ModifyResponse = func(resp *http.Response) error {
		// The backend's own auth stays invisible to the outside.
		resp.Header.Del("WWW-Authenticate")
		// Root responses depend on the caller (header selection, per-user
		// default root), so keep any cache honest about it.
		if rootFallback {
			resp.Header.Add("Vary", serviceHeader)
			resp.Header.Add("Vary", "Cookie")
		}
		filterSetCookie(resp.Header, def, s.cfg.CookieSecure || forwardedProto(r) == "https")
		if resp.StatusCode == http.StatusSwitchingProtocols {
			tracker.setDeadline(time.Unix(session.ExpiresAt, 0))
		}
		if def.Auth == config.ServiceAuthToken && resp.StatusCode == http.StatusUnauthorized && r.Method == http.MethodGet && r.URL.Path == def.Path {
			token, tokenErr := lease.RefreshToken(r.Context())
			if tokenErr != nil {
				return tokenErr
			}
			resp.Body.Close()
			resp.Body = io.NopCloser(strings.NewReader(""))
			resp.ContentLength = 0
			resp.Header.Del("Content-Type")
			resp.Header.Del("Content-Length")
			resp.StatusCode = http.StatusSeeOther
			resp.Status = "303 See Other"
			resp.Header.Set("Location", def.Path+"?token="+url.QueryEscape(token))
			resp.Header.Set("Cache-Control", "no-store")
			resp.Header.Set("Referrer-Policy", "no-referrer")
		}
		scrubSecrets(resp, secrets)
		if s.cfg.ControlPanel && r.Method == http.MethodGet && isNavigation(r) {
			injectControlPanel(resp, s.controlPanel(session))
		}
		return nil
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		s.log.Warn("proxy error", "user", session.UserID, "service", def.Name, "instance", lease.Instance.ID, "error", err)
		s.manager.Invalidate(lease.Instance.ID)
		http.Error(w, def.Title+" backend is unavailable", http.StatusBadGateway)
	}
	if matchedMount {
		http.StripPrefix(def.StripPrefix(), proxy).ServeHTTP(w, r)
		return
	}
	proxy.ServeHTTP(w, r)
}

func internalTransport() *http.Transport {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return transport
}

// filterCookies decides which client cookies reach a service container. The
// gateway session cookie never leaves, token-auth services only see their own
// auth cookies, and basic-auth services never see another service's auth
// cookies. Cookies of the Otari dashboard (acquired through the dashboard
// proxy listener on the same host) are gateway-internal and never reach a
// container either.
func (s *Server) filterCookies(header http.Header, def config.ServiceDef) {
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
			if name == sessionCookieName {
				continue
			}
			if strings.HasPrefix(name, "otari_") {
				continue
			}
			if def.Auth == config.ServiceAuthToken {
				if !strings.HasPrefix(name, def.AuthCookiePrefix()) {
					continue
				}
			} else {
				drop := false
				for _, other := range s.cfg.Services {
					if other.Auth == config.ServiceAuthToken && strings.HasPrefix(name, other.AuthCookiePrefix()) {
						drop = true
						break
					}
				}
				if drop {
					continue
				}
			}
			for _, legacy := range legacySessionCookieNames {
				if name == legacy {
					name = ""
					break
				}
			}
			if name != "" {
				kept = append(kept, part)
			}
		}
	}
	header.Del("Cookie")
	if len(kept) > 0 {
		header.Set("Cookie", strings.Join(kept, "; "))
	}
}

func hasLaunchCookie(r *http.Request, def config.ServiceDef) bool {
	for _, cookie := range r.Cookies() {
		if strings.HasPrefix(cookie.Name, def.AuthCookiePrefix()) {
			return true
		}
	}
	return false
}

func filterSetCookie(header http.Header, def config.ServiceDef, secure bool) {
	values := header.Values("Set-Cookie")
	if len(values) == 0 {
		return
	}
	kept := make([]string, 0, len(values))
	for _, value := range values {
		name := strings.TrimSpace(strings.SplitN(value, "=", 2)[0])
		if name == sessionCookieName || name == "ocg_session" {
			continue
		}
		if def.Auth == config.ServiceAuthToken && strings.HasPrefix(name, def.AuthCookiePrefix()) {
			parts := strings.Split(value, ";")
			rewritten := make([]string, 0, len(parts)+1)
			hasPath := false
			hasSecure := false
			for i, part := range parts {
				trimmed := strings.TrimSpace(part)
				lower := strings.ToLower(trimmed)
				if i == 0 {
					rewritten = append(rewritten, part)
					continue
				}
				if strings.HasPrefix(lower, "path=") {
					rewritten = append(rewritten, " Path="+def.Path)
					hasPath = true
				} else if strings.HasPrefix(lower, "secure=") || lower == "secure" {
					hasSecure = true
					rewritten = append(rewritten, part)
				} else {
					rewritten = append(rewritten, part)
				}
			}
			if !hasPath {
				rewritten = append(rewritten, " Path="+def.Path)
			}
			if secure && !hasSecure {
				rewritten = append(rewritten, " Secure")
			}
			value = strings.Join(rewritten, ";")
		}
		kept = append(kept, value)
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
