package server

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/mijime-slops/niwari/internal/config"
	"github.com/mijime-slops/niwari/internal/manager"
	"github.com/mijime-slops/niwari/internal/store"
	"github.com/mijime-slops/niwari/internal/telemetry"
)

type connectionTracker struct {
	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	server *Server
	userID string
	closed bool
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

// recordProxyAccess writes one access-log row for a request that reached the
// proxy after service resolution. Detail contains only the method, path,
// client address and result: no query string, headers, cookies or bodies.
func (s *Server) recordProxyAccess(r *http.Request, session *store.Session, def config.ServiceDef, result string) {
	_ = s.access(r.Context(), session.UserID, "proxy_access", def.Name, def.Title, s.requestAccessDetail(r, result))
}

func (s *Server) requestAccessDetail(r *http.Request, result string) string {
	return fmt.Sprintf("method=%s; path=%s; remote=%s; result=%s", r.Method, r.URL.Path, s.clientIP(r), result)
}

// recordProxyStreamOpen marks the start of a WebSocket or SSE stream. It is
// recorded once per connection-opening request, not per streamed event.
func (s *Server) recordProxyStreamOpen(r *http.Request, session *store.Session, def config.ServiceDef, kind string) {
	detail := fmt.Sprintf("stream=%s; method=%s; path=%s; remote=%s", kind, r.Method, r.URL.Path, s.clientIP(r))
	_ = s.access(r.Context(), session.UserID, "proxy_stream_open", def.Name, def.Title, detail)
}

// proxyStreamKind identifies a WebSocket upgrade or an SSE request. SSE is
// recognized by the known event paths and by an event-stream Accept header so
// upstream routes that choose SSE on Accept are still classified.
func proxyStreamKind(r *http.Request, trimmed string) string {
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
		return "websocket"
	}
	if isEventStream(trimmed) || strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/event-stream") {
		return "sse"
	}
	return ""
}

func (s *Server) handleProxy(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	def, trimmed, matchedMount, ok := s.authorizeProxyRequest(w, r, session)
	if !ok {
		return
	}
	streamKind := proxyStreamKind(r, trimmed)
	// Proxy services own no container; everything below is the per-instance
	// container flow.
	if def.Kind == config.ServiceKindProxy {
		if def.Enabled && streamKind != "" {
			s.recordProxyStreamOpen(r, session, def, streamKind)
		}
		s.handleServiceProxy(w, r, def, trimmed, matchedMount)
		return
	}
	s.handleContainerProxy(w, r, session, def, trimmed, matchedMount, streamKind)
}

// authorizeProxyRequest resolves the service for a proxy request and applies
// the access and permission gates. On denial it writes the response and
// reports ok=false; allowed requests are audited here.
func (s *Server) authorizeProxyRequest(w http.ResponseWriter, r *http.Request, session *store.Session) (config.ServiceDef, string, bool, bool) {
	def, trimmed, matchedMount, reason := s.resolveService(r, session)
	if reason != "" {
		if session.AuthViaBasic {
			s.auditBasicAccess(r, session, def, "rejected")
		}
		writeJSONError(w, http.StatusBadRequest, reason)
		return def, trimmed, matchedMount, false
	}
	if def.Name == "" {
		if session.AuthViaBasic {
			s.auditBasicAccess(r, session, def, "no_default_service")
			s.writeNoDefaultService(w, r, session)
			return def, trimmed, matchedMount, false
		}
		writeJSONError(w, http.StatusNotFound, "no service is mounted here")
		return def, trimmed, matchedMount, false
	}
	if !s.allowsService(session, def) {
		if session.AuthViaBasic {
			s.auditBasicAccess(r, session, def, "forbidden")
		}
		s.log.Warn("service permission denied", "user", session.User.Username, "user_id", session.UserID, "service", def.Name, "actor_roles", actorRoles(session), "method", r.Method, "path", r.URL.Path)
		if isNavigation(r) && !session.AuthViaBasic {
			data := s.viewDataFor(r, session)
			data.Error = s.tr(r, "error.service_forbidden", def.Title)
			s.render(w, r, http.StatusForbidden, "error.html", data)
			return def, trimmed, matchedMount, false
		}
		writeJSONError(w, http.StatusForbidden, s.tr(r, "error.service_forbidden", def.Title))
		return def, trimmed, matchedMount, false
	}
	result := "allowed"
	if !def.Enabled {
		result = "service_disabled"
	}
	if session.AuthViaBasic {
		s.auditBasicAccess(r, session, def, result)
	} else {
		s.recordProxyAccess(r, session, def, result)
	}
	return def, trimmed, matchedMount, true
}

func (s *Server) handleContainerProxy(w http.ResponseWriter, r *http.Request, session *store.Session, def config.ServiceDef, trimmed string, matchedMount bool, streamKind string) {
	trackActive := !isEventStream(trimmed)
	// An admin viewing another user's containers proxies as that user.
	proxyUser := effectiveUser(session)
	lease, err := s.manager.Acquire(r.Context(), proxyUser.ID, def.Name, trackActive)
	if err != nil {
		s.log.Warn("acquire instance failed", "user", proxyUser.ID, "actor", session.UserID, "service", def.Name, "error", err)
		s.writeProxyStartError(w, r, session, def)
		return
	}
	defer lease.Release()
	if def.Enabled && streamKind != "" {
		s.recordProxyStreamOpen(r, session, def, streamKind)
	}
	if !trackActive {
		// Event streams stay open without any other request, so keep
		// the activity clock moving while this one is in flight. The
		// stream still does not count as an active connection, so an
		// admin Stop is never blocked by it.
		go s.touchWhileStreaming(r.Context(), lease.Instance.ID)
	}
	if s.redirectTokenLaunch(w, r, session, def, lease) {
		return
	}
	injectPanel := s.cfg.ControlPanel && !session.AuthViaBasic && r.Method == http.MethodGet && isNavigation(r)
	target := &url.URL{Scheme: "http", Host: lease.Endpoint}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			// The backend sees the gateway's public host, as it did
			// under the Director version.
			pr.Out.Host = pr.In.Host
			s.filterCookies(pr.Out.Header, def)
			prepareProxyRequest(pr, injectPanel)
			if def.Auth == config.ServiceAuthBasic {
				pr.Out.SetBasicAuth(def.Name, lease.Password)
			}
		},
		FlushInterval: -1,
	}
	transport, tracker := s.trackedTransport(session.UserID)
	defer tracker.close()
	proxy.Transport = telemetry.HTTPTransport(transport)
	rootFallback := trimmed == r.URL.Path
	secrets := s.responseSecrets(def, lease)
	proxy.ModifyResponse = func(resp *http.Response) error {
		return s.containerProxyModifyResponse(resp, r, session, def, lease, tracker, injectPanel, rootFallback, secrets)
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		s.log.Warn("proxy error", "user", session.UserID, "service", def.Name, "instance", lease.Instance.ID, "error", err)
		s.manager.Invalidate(lease.Instance.ID)
		http.Error(w, def.Title+" backend is unavailable", http.StatusBadGateway)
	}
	serveReverseProxy(proxy, w, r, def, matchedMount)
}

// containerProxyModifyResponse rewrites a container backend response before
// it reaches the client.
func (s *Server) containerProxyModifyResponse(resp *http.Response, r *http.Request, session *store.Session, def config.ServiceDef, lease *manager.Lease, tracker *connectionTracker, injectPanel, rootFallback bool, secrets []string) error {
	// The backend's own auth stays invisible to the outside.
	resp.Header.Del("WWW-Authenticate")
	addProxyVary(resp, rootFallback)
	filterSetCookie(resp.Header, def, s.cfg.CookieSecure || forwardedProto(r) == "https")
	trackUpgradeDeadline(resp, session, tracker)
	if def.Auth == config.ServiceAuthToken && resp.StatusCode == http.StatusUnauthorized && r.Method == http.MethodGet && r.URL.Path == def.Path {
		if err := refreshContainerTokenResponse(resp, def, lease, r); err != nil {
			return err
		}
	}
	finishProxyResponse(resp, r, s, session, injectPanel, secrets)
	return nil
}

// refreshContainerTokenResponse turns a token service's expired-session 401
// into a redirect through the token launch exchange.
func refreshContainerTokenResponse(resp *http.Response, def config.ServiceDef, lease *manager.Lease, r *http.Request) error {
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
	return nil
}

// writeProxyStartError renders the shared service-start failure for Basic
// auth API clients and browser sessions.
func (s *Server) writeProxyStartError(w http.ResponseWriter, r *http.Request, session *store.Session, def config.ServiceDef) {
	if session.AuthViaBasic {
		writeJSONError(w, http.StatusServiceUnavailable, s.tr(r, "error.service_start", def.Title))
		return
	}
	data := s.viewDataFor(r, session)
	data.Error = s.tr(r, "error.service_start", def.Title)
	s.render(w, r, http.StatusServiceUnavailable, "error.html", data)
}

// redirectTokenLaunch starts a token service's launch-token exchange by
// redirecting the browser to the mount path with the one-time token. It
// reports true after writing the redirect or an error response.
func (s *Server) redirectTokenLaunch(w http.ResponseWriter, r *http.Request, session *store.Session, def config.ServiceDef, lease *manager.Lease) bool {
	if def.Auth != config.ServiceAuthToken || r.Method != http.MethodGet || r.URL.Path != def.Path || r.URL.Query().Get("token") != "" || hasLaunchCookie(r, def) {
		return false
	}
	token, tokenErr := lease.EnsureToken(r.Context())
	if tokenErr != nil {
		s.log.Warn("get launch token failed", "user", effectiveUser(session).ID, "actor", session.UserID, "instance", lease.Instance.ID, "error", tokenErr)
		s.writeProxyStartError(w, r, session, def)
		return true
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, def.Path+"?token="+url.QueryEscape(token), http.StatusSeeOther)
	return true
}

// prepareProxyRequest applies the gateway-edge request rewrite shared by the
// container and proxy-service forwarding paths.
func prepareProxyRequest(pr *httputil.ProxyRequest, injectPanel bool) {
	// Gateway credentials (session, Bearer, or Basic app token) never reach
	// the upstream; only a service's own injected credential does.
	pr.Out.Header.Del("Authorization")
	pr.Out.Header.Del("X-CSRF-Token")
	pr.Out.Header.Del(serviceHeader)
	// Unlike the Director path, this does not append to a client-supplied
	// X-Forwarded-For chain: the gateway is the edge, so the chain starts at
	// the direct client.
	pr.SetXForwarded()
	// SetXForwarded derives the scheme from the direct connection, which is
	// the local TLS terminator; keep honoring the forwarded scheme it reports.
	pr.Out.Header.Set("X-Forwarded-Proto", forwardedProto(pr.In))
	if injectPanel && pr.In.Method == http.MethodGet && isNavigation(pr.In) {
		// The panel is injected into HTML navigations, which needs the body
		// uncompressed.
		pr.Out.Header.Set("Accept-Encoding", "identity")
	}
}

func addProxyVary(resp *http.Response, rootFallback bool) {
	// Root responses depend on the caller (header selection, per-user default
	// root), so keep any cache honest about it.
	if rootFallback {
		resp.Header.Add("Vary", serviceHeader)
		resp.Header.Add("Vary", "Cookie")
	}
}

func trackUpgradeDeadline(resp *http.Response, session *store.Session, tracker *connectionTracker) {
	if resp.StatusCode == http.StatusSwitchingProtocols && session.ExpiresAt > 0 {
		tracker.setDeadline(time.Unix(session.ExpiresAt, 0))
	}
}

func finishProxyResponse(resp *http.Response, r *http.Request, s *Server, session *store.Session, injectPanel bool, secrets []string) {
	scrubSecrets(resp, secrets)
	if injectPanel {
		injectControlPanel(resp, s.controlPanel(session, languageFrom(r)))
	}
}

func serveReverseProxy(proxy *httputil.ReverseProxy, w http.ResponseWriter, r *http.Request, def config.ServiceDef, matchedMount bool) {
	if matchedMount {
		http.StripPrefix(def.StripPrefix(), proxy).ServeHTTP(w, r)
		return
	}
	proxy.ServeHTTP(w, r)
}

// handleServiceProxy forwards one request to a proxy-kind service's
// upstream. The gateway contributes its session and role gates and otherwise
// stays out of the way: the gateway's own cookies and CSRF token never
// leave, every other cookie (the upstream's own session above all) passes
// through untouched, and so do the upstream's Set-Cookie headers.
func (s *Server) handleServiceProxy(w http.ResponseWriter, r *http.Request, def config.ServiceDef, trimmed string, matchedMount bool) {
	session := sessionFrom(r)
	if !def.Enabled {
		s.log.Warn("disabled proxy service requested", "user", session.UserID, "service", def.Name)
		s.writeProxyStartError(w, r, session, def)
		return
	}
	if def.OtariDashboard {
		s.ensureOtariSession(w, r, def.Upstream)
	}
	injectPanel := s.cfg.ControlPanel && !session.AuthViaBasic && r.Method == http.MethodGet && isNavigation(r)
	target := &url.URL{Scheme: def.Upstream.Scheme, Host: def.Upstream.Host, Path: def.Upstream.Path}
	user, password, injectBasic := def.BasicCredential()
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			// SetURL joins the upstream's base path (if any) with the
			// mount-stripped request path. The outbound Host header keeps
			// the upstream's own host, as the old dashboard listener did:
			// the upstream is its own origin, not a backend generated for
			// the gateway's public host.
			pr.SetURL(target)
			proxyCookies(pr.Out.Header)
			prepareProxyRequest(pr, injectPanel)
			if injectBasic {
				pr.Out.SetBasicAuth(user, password)
			}
		},
		FlushInterval: -1,
	}
	transport, tracker := s.trackedTransport(session.UserID)
	defer tracker.close()
	proxy.Transport = telemetry.HTTPTransport(transport)
	rootFallback := trimmed == r.URL.Path
	secrets := proxyResponseSecrets(def)
	proxy.ModifyResponse = func(resp *http.Response) error {
		// An injected credential is the gateway's own; hide its challenge.
		// A service without one keeps its WWW-Authenticate so its sign-in
		// flow (the Otari dashboard's) still works.
		if injectBasic {
			resp.Header.Del("WWW-Authenticate")
		}
		addProxyVary(resp, rootFallback)
		trackUpgradeDeadline(resp, session, tracker)
		finishProxyResponse(resp, r, s, session, injectPanel, secrets)
		return nil
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		s.log.Warn("proxy service error", "user", session.UserID, "service", def.Name, "error", err)
		http.Error(w, def.Title+" upstream is unavailable", http.StatusBadGateway)
	}
	serveReverseProxy(proxy, w, r, def, matchedMount)
}

// proxyResponseSecrets lists the values the gateway itself hands to a proxy
// upstream: only the injected Basic password, when the service uses one. A
// backend that echoes it back in JSON must not reach the client's browser.
func proxyResponseSecrets(def config.ServiceDef) []string {
	_, password, ok := def.BasicCredential()
	if !ok || len(password) < minImplicitSecretLen {
		return nil
	}
	return secretSpellings(password)
}

// proxyCookies removes the gateway session cookies from a forwarded request;
// every other cookie (an upstream's own session above all) is passed through
// untouched.
func proxyCookies(header http.Header) {
	values := header.Values("Cookie")
	if len(values) == 0 {
		return
	}
	drop := map[string]bool{sessionCookieName: true}
	for _, name := range legacySessionCookieNames {
		drop[name] = true
	}
	kept := make([]string, 0, len(values))
	for _, value := range values {
		for _, part := range strings.Split(value, ";") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			name := strings.TrimSpace(strings.SplitN(part, "=", 2)[0])
			if !drop[name] {
				kept = append(kept, part)
			}
		}
	}
	header.Del("Cookie")
	if len(kept) > 0 {
		header.Set("Cookie", strings.Join(kept, "; "))
	}
}

// touchWhileStreaming bumps an instance's activity clock once a minute
// until the stream's request ends. touchActivity throttles the actual
// store writes to one per 30 seconds, so this stays cheap however long
// the stream runs.
func (s *Server) touchWhileStreaming(ctx context.Context, instanceID string) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			touchCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			s.manager.Touch(touchCtx, instanceID)
			cancel()
		}
	}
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
			if keepServiceCookie(part, def, s.cfg.Services) {
				kept = append(kept, part)
			}
		}
	}
	header.Del("Cookie")
	if len(kept) > 0 {
		header.Set("Cookie", strings.Join(kept, "; "))
	}
}

// keepServiceCookie reports whether one cookie pair may reach the service.
func keepServiceCookie(part string, def config.ServiceDef, services []config.ServiceDef) bool {
	name := strings.TrimSpace(strings.SplitN(part, "=", 2)[0])
	if name == sessionCookieName || name == languageCookieName || strings.HasPrefix(name, "otari_") {
		return false
	}
	if def.Auth == config.ServiceAuthToken {
		if !strings.HasPrefix(name, def.AuthCookiePrefix()) {
			return false
		}
	} else if matchesOtherTokenServiceCookie(name, services) {
		return false
	}
	return !isLegacySessionCookieName(name)
}

func matchesOtherTokenServiceCookie(name string, services []config.ServiceDef) bool {
	for _, other := range services {
		if other.Auth == config.ServiceAuthToken && strings.HasPrefix(name, other.AuthCookiePrefix()) {
			return true
		}
	}
	return false
}

func isLegacySessionCookieName(name string) bool {
	for _, legacy := range legacySessionCookieNames {
		if name == legacy {
			return true
		}
	}
	return false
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
		if name == sessionCookieName || name == languageCookieName || name == "ocg_session" {
			continue
		}
		if def.Auth == config.ServiceAuthToken && strings.HasPrefix(name, def.AuthCookiePrefix()) {
			value = rewriteTokenSetCookie(value, def, secure)
		}
		kept = append(kept, value)
	}
	header.Del("Set-Cookie")
	for _, value := range kept {
		header.Add("Set-Cookie", value)
	}
}

// rewriteTokenSetCookie scopes one token service cookie to its mount and
// upgrades it to Secure when the gateway is served over HTTPS.
func rewriteTokenSetCookie(value string, def config.ServiceDef, secure bool) string {
	parts := strings.Split(value, ";")
	rewritten := make([]string, 0, len(parts)+1)
	hasPath := false
	hasSecure := false
	for i, part := range parts {
		if i == 0 {
			rewritten = append(rewritten, part)
			continue
		}
		trimmed := strings.TrimSpace(part)
		lower := strings.ToLower(trimmed)
		switch {
		case strings.HasPrefix(lower, "path="):
			rewritten = append(rewritten, " Path="+def.Path)
			hasPath = true
		case strings.HasPrefix(lower, "secure=") || lower == "secure":
			hasSecure = true
			rewritten = append(rewritten, part)
		default:
			rewritten = append(rewritten, part)
		}
	}
	if !hasPath {
		rewritten = append(rewritten, " Path="+def.Path)
	}
	if secure && !hasSecure {
		rewritten = append(rewritten, " Secure")
	}
	return strings.Join(rewritten, ";")
}
