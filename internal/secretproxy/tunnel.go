package secretproxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

func parseConnectAuthority(authority string) (host, port string, err error) {
	authority = strings.TrimSpace(authority)
	if authority == "" {
		return "", "", fmt.Errorf("empty authority")
	}
	if h, p, splitErr := net.SplitHostPort(authority); splitErr == nil {
		host, port = h, p
	} else {
		host, port = authority, "443"
	}
	host = strings.Trim(host, "[]")
	if host == "" || strings.ContainsAny(host, " \t\r\n/") {
		return "", "", fmt.Errorf("invalid host")
	}
	n, convErr := strconv.Atoi(port)
	if convErr != nil || n <= 0 || n > 65535 {
		return "", "", fmt.Errorf("invalid port")
	}
	return strings.ToLower(host), port, nil
}

func (s *Service) routesForHost(host, port string) []Route {
	var routes []Route
	for _, route := range s.cfg.Routes {
		if route.MatchHost(host, port) {
			routes = append(routes, route)
		}
	}
	return routes
}

func (s *Service) handleConnect(w http.ResponseWriter, r *http.Request) {
	userID, ok := s.authenticate(r)
	if !ok {
		w.Header().Set("Proxy-Authenticate", `Basic realm="niwac"`)
		http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
		return
	}
	authority := r.Host
	if authority == "" && r.URL != nil {
		authority = r.URL.Host
	}
	host, port, err := parseConnectAuthority(authority)
	if err != nil {
		http.Error(w, "invalid CONNECT authority", http.StatusBadRequest)
		return
	}
	routes := s.routesForHost(host, port)
	if len(routes) == 0 {
		s.handlePassthrough(w, r, userID, host, port)
		return
	}
	cert, err := s.certForHost(host)
	if err != nil {
		http.Error(w, "niwac: certificate error", http.StatusInternalServerError)
		return
	}
	tlsConn, br, ok := establishConnectTLS(r.Context(), w, cert)
	if !ok {
		return
	}
	defer func() { _ = tlsConn.Close() }()
	connectTarget := net.JoinHostPort(host, port)
	for {
		_ = tlsConn.SetReadDeadline(time.Now().Add(5 * time.Minute))
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		setTunnelRequestHost(req, host, port, connectTarget)
		closeConn := s.handleTunnelRequest(r.Context(), tlsConn, req, userID, host, port, connectTarget, routes)
		_ = req.Body.Close()
		if closeConn || req.Close {
			return
		}
	}
}

func establishConnectTLS(ctx context.Context, w http.ResponseWriter, cert *tls.Certificate) (*tls.Conn, *bufio.Reader, bool) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "niwac: hijacking unsupported", http.StatusInternalServerError)
		return nil, nil, false
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return nil, nil, false
	}
	success := false
	defer func() {
		if !success {
			_ = conn.Close()
		}
	}()
	if _, err := rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return nil, nil, false
	}
	if err := rw.Flush(); err != nil {
		return nil, nil, false
	}
	base := conn
	if buffered := rw.Reader.Buffered(); buffered > 0 {
		prefix := make([]byte, buffered)
		if _, err := io.ReadFull(rw.Reader, prefix); err == nil {
			base = &prefixConn{Conn: conn, prefix: prefix}
		}
	}
	tlsConn := tls.Server(base, &tls.Config{
		Certificates: []tls.Certificate{*cert},
		NextProtos:   []string{"http/1.1"},
		MinVersion:   tls.VersionTLS12,
	})
	handshakeCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	err = tlsConn.HandshakeContext(handshakeCtx)
	cancel()
	if err != nil {
		return nil, nil, false
	}
	_ = tlsConn.SetDeadline(time.Time{})
	success = true
	return tlsConn, bufio.NewReader(tlsConn), true
}

func setTunnelRequestHost(req *http.Request, host, port, connectTarget string) {
	req.URL.Scheme = "https"
	req.URL.Host = connectTarget
	if req.Host == "" {
		if port == "443" {
			req.Host = host
		} else {
			req.Host = connectTarget
		}
	}
}

// handlePassthrough tunnels a CONNECT request for a host without a matching
// route. TLS is not terminated, so the upstream certificate reaches the client
// unchanged and only the target host/user are visible to the proxy.
func (s *Service) handlePassthrough(w http.ResponseWriter, r *http.Request, userID, host, port string) {
	target := net.JoinHostPort(host, port)
	if !s.cfg.AllowsPassthrough(host) {
		s.audit(r.Context(), userID, "secret_proxy_denied", target, target, "method=CONNECT; path=; status=403; reason=passthrough_denied")
		http.Error(w, "niwac: host is not allowed for passthrough", http.StatusForbidden)
		return
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	upstream, err := dialer.DialContext(r.Context(), "tcp", target)
	if err != nil {
		http.Error(w, "niwac: upstream connection failed", http.StatusBadGateway)
		return
	}
	defer upstream.Close()
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "niwac: hijacking unsupported", http.StatusInternalServerError)
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	if s.cfg.PassthroughAudit != PassthroughAuditNone {
		s.audit(r.Context(), userID, "secret_proxy_passthrough", target, target, "")
	}
	if _, err := rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if err := rw.Flush(); err != nil {
		return
	}
	var clientReader io.Reader = conn
	if buffered := rw.Reader.Buffered(); buffered > 0 {
		prefix := make([]byte, buffered)
		if _, err := io.ReadFull(rw.Reader, prefix); err != nil {
			return
		}
		clientReader = &prefixConn{Conn: conn, prefix: prefix}
	}
	relayTunnel(conn, clientReader, upstream)
}

// relayTunnel copies bytes in both directions until both halves close,
// preserving TCP half-close semantics for protocols inside the tunnel.
func relayTunnel(client net.Conn, clientReader io.Reader, upstream net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	halfClose := func(c net.Conn) {
		if tcp, ok := c.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
			return
		}
		_ = c.Close()
	}
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstream, clientReader)
		halfClose(upstream)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, upstream)
		halfClose(client)
	}()
	wg.Wait()
}

func tunnelAuditDetail(route Route, method, path string, status int, reason string) string {
	detail := fmt.Sprintf("secret=%s; method=%s; path=%s; status=%d", sanitizeDetail(route.Secret), method, path, status)
	if reason != "" {
		detail += "; reason=" + reason
	}
	return detail
}

// resolveTunnelRoute validates the tunneled request path and finds the first
// matching route and method. Denials audit and write a 403 response.
func (s *Service) resolveTunnelRoute(ctx context.Context, w io.Writer, userID, connectTarget, method, rawPath, path string, routes []Route) (Route, bool) {
	if !validRequestPath(rawPath) {
		s.audit(ctx, userID, "secret_proxy_denied", connectTarget, connectTarget, fmt.Sprintf("method=%s; path=%s; status=403; reason=invalid_path", method, path))
		_ = writeSimple(w, http.StatusForbidden, "niwac: request denied")
		return Route{}, false
	}
	for _, route := range routes {
		if route.MatchPath(rawPath) && route.MatchMethod(method) {
			return route, true
		}
	}
	s.audit(ctx, userID, "secret_proxy_denied", connectTarget, connectTarget, fmt.Sprintf("method=%s; path=%s; status=403; reason=no_route", method, path))
	_ = writeSimple(w, http.StatusForbidden, "niwac: request denied")
	return Route{}, false
}

// injectTunnelSecret loads the route's secret, waits for approval when the
// route asks for it, re-reads the secret after the wait, decrypts it and
// renders the configured header injection. Denials audit and write the error.
func (s *Service) injectTunnelSecret(ctx context.Context, w io.Writer, userID, connectTarget, method, path, rawPath string, route Route) (string, bool) {
	deny := func(status int, reason, message string) (string, bool) {
		s.audit(ctx, userID, "secret_request", connectTarget, connectTarget, tunnelAuditDetail(route, method, path, status, reason))
		_ = writeSimple(w, status, message)
		return "", false
	}
	if s.store == nil || s.cipher == nil {
		return deny(http.StatusForbidden, "secret_unavailable", "niwac: secret unavailable")
	}
	secret, err := s.store.GetUserSecretValue(ctx, userID, route.Secret)
	if err != nil || secret.Disabled {
		return deny(http.StatusForbidden, "secret_unavailable", "niwac: secret unavailable")
	}
	approved, reason := s.waitForApproval(ctx, userID, route, method, rawPath)
	if !approved {
		switch reason {
		case "timeout":
			return deny(http.StatusGatewayTimeout, "approval_timeout", "niwac: approval timed out")
		case "canceled":
			s.audit(ctx, userID, "secret_request", connectTarget, connectTarget, tunnelAuditDetail(route, method, path, 499, "client_canceled"))
			return "", false
		default:
			return deny(http.StatusForbidden, "approval_denied", "niwac: approval denied")
		}
	}
	// Reload after the wait: the secret may have been overwritten, disabled
	// or deleted while the request was waiting for human approval.
	secret, err = s.store.GetUserSecretValue(ctx, userID, route.Secret)
	if err != nil || secret.Disabled {
		return deny(http.StatusForbidden, "secret_unavailable", "niwac: secret unavailable")
	}
	plaintext, err := s.cipher.Decrypt(secret.ValueEnc)
	if err != nil {
		return deny(http.StatusInternalServerError, "secret_decrypt_failed", "niwac: secret unavailable")
	}
	injected, err := route.Inject.Render(plaintext)
	if err != nil {
		// Never audit the rendered value or the template error detail: either
		// could contain request-specific data. The rejected request gets the
		// same generic response as a route denial.
		return deny(http.StatusForbidden, "inject_failed", "niwac: request denied")
	}
	return injected, true
}

// forwardInjectedTunnelRequest sends the tunneled request upstream with the
// injected header and streams the response back. It returns true when the
// connection must close afterwards.
func (s *Service) forwardInjectedTunnelRequest(ctx context.Context, w io.Writer, req *http.Request, userID, connectTarget, method, path string, route Route, injected string) bool {
	outReq := req.Clone(ctx)
	outReq.RequestURI = ""
	outReq.URL.Scheme = "https"
	outReq.URL.Host = connectTarget
	outReq.Header = req.Header.Clone()
	outReq.Header.Del("Proxy-Authorization")
	outReq.Header.Del("Proxy-Connection")
	for _, h := range []string{"Connection", "Keep-Alive", "Te", "Trailer", "Transfer-Encoding", "Upgrade"} {
		// Preserve Transfer-Encoding for the transport to re-encode body
		// framing; Go's Transport derives framing from ContentLength and Body.
		if h == "Transfer-Encoding" {
			continue
		}
		outReq.Header.Del(h)
	}
	outReq.Header.Set(route.Inject.Header, injected)
	closeConn := req.Close
	resp, err := s.transport.RoundTrip(outReq)
	if err != nil {
		status := http.StatusBadGateway
		s.audit(ctx, userID, "secret_request", connectTarget, connectTarget, tunnelAuditDetail(route, method, path, status, "upstream_error"))
		_ = writeSimple(w, status, "niwac: upstream request failed")
		return true
	}
	defer resp.Body.Close()
	s.audit(ctx, userID, "secret_request", connectTarget, connectTarget, tunnelAuditDetail(route, method, path, resp.StatusCode, ""))
	if resp.Close {
		closeConn = true
	}
	for _, h := range []string{"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Connection", "Te", "Trailer", "Transfer-Encoding", "Upgrade"} {
		if h == "Transfer-Encoding" {
			continue
		}
		resp.Header.Del(h)
	}
	resp.Request = nil
	if closeConn {
		resp.Close = true
		resp.Header.Set("Connection", "close")
	}
	if err := resp.Write(w); err != nil {
		return true
	}
	return closeConn
}

func (s *Service) handleTunnelRequest(ctx context.Context, w io.Writer, req *http.Request, userID, host, port, connectTarget string, routes []Route) bool {
	method := strings.ToUpper(req.Method)
	rawPath := req.URL.Path
	if rawPath == "" {
		rawPath = "/"
	}
	path := sanitizeDetail(rawPath)
	route, ok := s.resolveTunnelRoute(ctx, w, userID, connectTarget, method, rawPath, path, routes)
	if !ok {
		return true
	}
	injected, ok := s.injectTunnelSecret(ctx, w, userID, connectTarget, method, path, req.URL.Path, route)
	if !ok {
		return true
	}
	return s.forwardInjectedTunnelRequest(ctx, w, req, userID, connectTarget, method, path, route, injected)
}

type prefixConn struct {
	net.Conn
	prefix []byte
}

func (c *prefixConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

func writeSimple(w io.Writer, status int, message string) error {
	body := message + "\n"
	resp := &http.Response{
		StatusCode:    status,
		Status:        fmt.Sprintf("%d %s", status, http.StatusText(status)),
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{"Content-Type": {"text/plain; charset=utf-8"}, "Content-Length": {strconv.Itoa(len(body))}, "Connection": {"close"}},
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
		Close:         true,
	}
	return resp.Write(w)
}

// validRequestPath rejects dot segments, backslashes and control characters
// before route matching. Without this a path such as /v1/../other could match
// an allow-list prefix while an upstream server normalizes it outside it.
func validRequestPath(path string) bool {
	if !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "\\\x00\r\n") {
		return false
	}
	for _, segment := range strings.Split(path, "/") {
		if segment == "." || segment == ".." {
			return false
		}
	}
	return true
}

func sanitizeDetail(value string) string {
	value = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, value)
	if len(value) > 300 {
		value = value[:300]
	}
	return value
}
