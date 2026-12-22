package secretproxy

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/ids"
	"github.com/mijime-slops/niwari/internal/store"
)

// ControlHost is the reserved host name the niwac CLI uses through the proxy
// for status and environment queries. It is never forwarded upstream.
const ControlHost = "niwac.internal"

// Options configures the listener and state directory of a Service.
type Options struct {
	StateDir      string
	ListenAddr    string
	AdvertiseHost string
}

// PendingApproval is one request waiting for a human decision in the UI.
type PendingApproval struct {
	ID          string `json:"id"`
	UserID      string `json:"user_id"`
	Secret      string `json:"secret"`
	Host        string `json:"host"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	Kind        string `json:"kind"`
	RequestedAt int64  `json:"requested_at"`
	ExpiresAt   int64  `json:"expires_at"`
}

type pendingApproval struct {
	info     PendingApproval
	routeKey string
	deadline time.Time
	done     chan struct{}
	decided  bool
	approved bool
	waiters  int
}

// Service is the running niwac proxy: CA, per-host leaf certificates, route
// matching, approval queue and header injection. It never logs secret values
// or injected headers.
type Service struct {
	cfg    Config
	opts   Options
	store  *store.DB
	cipher *auth.Cipher
	log    *slog.Logger

	caPEM    []byte
	caCert   *x509.Certificate
	caKey    *ecdsa.PrivateKey
	tokenKey []byte

	mu         sync.Mutex
	listener   net.Listener
	httpServer *http.Server
	port       int
	tokens     map[string]string // userID -> proxy token
	tokenUsers map[string]string // proxy token -> userID
	certs      map[string]*tls.Certificate

	approvalTimeout time.Duration
	approvalWindow  time.Duration
	approvalMu      sync.Mutex
	pendingByID     map[string]*pendingApproval
	pendingByKey    map[string]*pendingApproval
	grants          map[string]time.Time
	now             func() time.Time

	transport       *http.Transport
	upstreamRootCAs *x509.CertPool
}

// NewService loads or creates the dedicated CA and prepares the proxy. Call
// Start before ClientURL is used by the manager.
func NewService(cfg Config, opts Options, db *store.DB, cipher *auth.Cipher, logger *slog.Logger) (*Service, error) {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if cfg.ApprovalTimeout <= 0 {
		cfg.ApprovalTimeout = DefaultApprovalTimeout
	}
	if cfg.ApprovalWindow <= 0 {
		cfg.ApprovalWindow = DefaultApprovalWindow
	}
	if cfg.PassthroughAudit == "" {
		cfg.PassthroughAudit = DefaultPassthroughAudit
	}
	if cfg.PassthroughAudit != PassthroughAuditHost && cfg.PassthroughAudit != PassthroughAuditNone {
		return nil, fmt.Errorf("invalid passthrough audit mode %q", cfg.PassthroughAudit)
	}
	if opts.StateDir == "" {
		return nil, fmt.Errorf("niwac state directory is required")
	}
	if opts.ListenAddr == "" {
		opts.ListenAddr = "127.0.0.1:0"
	}
	if opts.AdvertiseHost == "" {
		opts.AdvertiseHost = "host.containers.internal"
	}
	caPEM, caCert, caKey, err := loadOrCreateCA(opts.StateDir)
	if err != nil {
		return nil, err
	}
	tokenKey, err := loadOrCreateTokenKey(opts.StateDir)
	if err != nil {
		return nil, err
	}
	s := &Service{
		cfg: cfg, opts: opts, store: db, cipher: cipher, log: logger,
		caPEM: caPEM, caCert: caCert, caKey: caKey, tokenKey: tokenKey,
		tokens: make(map[string]string), tokenUsers: make(map[string]string), certs: make(map[string]*tls.Certificate),
		approvalTimeout: cfg.ApprovalTimeout, approvalWindow: cfg.ApprovalWindow,
		pendingByID: make(map[string]*pendingApproval), pendingByKey: make(map[string]*pendingApproval),
		grants: make(map[string]time.Time),
		now:    time.Now,
	}
	s.transport = &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          64,
		DisableCompression:    true,
		ForceAttemptHTTP2:     false,
		// An empty TLSNextProto map disables HTTP/2 to upstreams, keeping the
		// response shape suitable for the tunnel's HTTP/1.1 writer.
		TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{},
	}
	return s, nil
}

// SetUpstreamRootCAs replaces the root pool used to verify upstream TLS
// servers. Tests and private CAs use it; production keeps the system roots.
func (s *Service) SetUpstreamRootCAs(pool *x509.CertPool) {
	s.upstreamRootCAs = pool
	if pool == nil {
		s.transport.TLSClientConfig = nil
		return
	}
	s.transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
}

// Start binds the loopback listener and serves proxy requests.
func (s *Service) Start(ctx context.Context) error {
	s.mu.Lock()
	if s.listener != nil {
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()
	ln, err := net.Listen("tcp", s.opts.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen niwac proxy: %w", err)
	}
	port := 0
	if addr, ok := ln.Addr().(*net.TCPAddr); ok {
		port = addr.Port
	}
	srv := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	s.mu.Lock()
	s.listener = ln
	s.port = port
	s.httpServer = srv
	s.mu.Unlock()
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.log.Warn("niwac proxy listener stopped", "error", err)
		}
	}()
	return nil
}

// Close stops the listener and upstream idle connections.
func (s *Service) Close(ctx context.Context) error {
	s.mu.Lock()
	srv := s.httpServer
	ln := s.listener
	s.mu.Unlock()
	var err error
	if srv != nil {
		err = srv.Shutdown(ctx)
	}
	if ln != nil {
		_ = ln.Close()
	}
	s.transport.CloseIdleConnections()
	return err
}

// Addr returns the bound host:port, or an empty string before Start.
func (s *Service) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener == nil {
		return ""
	}
	return s.listener.Addr().String()
}

// CAPEM returns the dedicated CA certificate in PEM form.
func (s *Service) CAPEM() []byte {
	return append([]byte(nil), s.caPEM...)
}

// CAFingerprint returns the lowercase hex SHA-256 of the CA certificate DER.
func (s *Service) CAFingerprint() string {
	sum := sha256.Sum256(s.caCert.Raw)
	return hex.EncodeToString(sum[:])
}

// FingerprintPEM parses a single PEM certificate and returns the same
// fingerprint CAFingerprint reports. The CLI uses it to check the installed
// container CA against the proxy's current CA.
func FingerprintPEM(data []byte) (string, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", fmt.Errorf("no certificate PEM block")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:]), nil
}

// Token returns the stable per-user proxy token. It is derived from a random
// key persisted in the state directory, so restarted proxies keep existing
// containers authenticated while different users never share a token.
func (s *Service) Token(userID string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if token, ok := s.tokens[userID]; ok {
		return token
	}
	mac := hmac.New(sha256.New, s.tokenKey)
	mac.Write([]byte(userID))
	token := base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:24])
	s.tokens[userID] = token
	s.tokenUsers[token] = userID
	return token
}

func loadOrCreateTokenKey(stateDir string) ([]byte, error) {
	path := filepath.Join(stateDir, tokenKeyFileName)
	data, err := os.ReadFile(path)
	if err == nil && len(data) >= 32 {
		return data[:32], nil
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read niwac token key: %w", err)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate niwac token key: %w", err)
	}
	if err := writeFileAtomic(path, key, 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

// ClientURL is the proxy URL handed to a user's containers. It embeds the
// per-user proxy token; the URL is a credential for the proxy only, not a
// secret-store value.
func (s *Service) ClientURL(userID string) string {
	token := s.Token(userID)
	s.mu.Lock()
	port := s.port
	s.mu.Unlock()
	if port == 0 {
		return ""
	}
	u := &url.URL{
		Scheme: "http",
		User:   url.UserPassword("niwac", token),
		Host:   net.JoinHostPort(s.opts.AdvertiseHost, strconv.Itoa(port)),
	}
	return u.String()
}

func (s *Service) authenticate(r *http.Request) (string, bool) {
	header := strings.TrimSpace(r.Header.Get("Proxy-Authorization"))
	if header == "" {
		return "", false
	}
	scheme, rest, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return "", false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rest))
	if err != nil {
		return "", false
	}
	user, pass, ok := strings.Cut(string(raw), ":")
	if !ok {
		return "", false
	}
	candidates := make([]string, 0, 2)
	if strings.EqualFold(user, "niwac") {
		candidates = append(candidates, pass)
	} else {
		candidates = append(candidates, user)
		if pass != "" {
			candidates = append(candidates, pass)
		}
	}
	s.mu.Lock()
	tokenUsers := make(map[string]string, len(s.tokenUsers))
	for token, uid := range s.tokenUsers {
		tokenUsers[token] = uid
	}
	s.mu.Unlock()
	for token, uid := range tokenUsers {
		for _, candidate := range candidates {
			if candidate != "" && subtle.ConstantTimeCompare([]byte(token), []byte(candidate)) == 1 {
				return uid, true
			}
		}
	}
	return "", false
}

// ServeHTTP handles CONNECT tunnels, the reserved control API and denies
// everything else.
func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		s.handleConnect(w, r)
		return
	}
	if isControlRequest(r) {
		s.handleControl(w, r)
		return
	}
	http.Error(w, "niwac: only HTTPS CONNECT is allowed", http.StatusForbidden)
}

func isControlRequest(r *http.Request) bool {
	host := ""
	if r.URL != nil && r.URL.Host != "" {
		host = r.URL.Hostname()
	} else if r.Host != "" {
		host, _, _ = net.SplitHostPort(r.Host)
		if host == "" {
			host = r.Host
		}
	}
	return strings.EqualFold(host, ControlHost)
}

type controlRoute struct {
	Name     string   `json:"name"`
	Secret   string   `json:"secret"`
	Host     string   `json:"host"`
	Paths    []string `json:"paths"`
	Methods  []string `json:"methods"`
	Approval string   `json:"approval"`
}

type controlStatus struct {
	OK            bool           `json:"ok"`
	CAFingerprint string         `json:"ca_sha256"`
	Routes        []controlRoute `json:"routes"`
	EnvKeys       []string       `json:"env_keys"`
}

type controlEnvVar struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type controlEnv struct {
	Vars []controlEnvVar `json:"vars"`
}

func (s *Service) handleControl(w http.ResponseWriter, r *http.Request) {
	userID, ok := s.authenticate(r)
	if !ok {
		w.Header().Set("Proxy-Authenticate", `Basic realm="niwac"`)
		http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	switch r.URL.Path {
	case "/status":
		envKeys := []string{}
		if s.store != nil {
			if vars, err := s.store.ListUserEnvVars(r.Context(), userID); err == nil {
				for _, v := range vars {
					envKeys = append(envKeys, v.Key)
				}
			} else {
				s.log.Warn("niwac status env lookup failed", "user", userID, "error", err)
			}
		}
		sort.Strings(envKeys)
		routes := make([]controlRoute, 0, len(s.cfg.Routes))
		for _, route := range s.cfg.Routes {
			routes = append(routes, controlRoute{
				Name: route.Name, Secret: route.Secret, Host: route.Host,
				Paths: append([]string(nil), route.Paths...), Methods: append([]string(nil), route.Methods...),
				Approval: route.Approval,
			})
		}
		_ = json.NewEncoder(w).Encode(controlStatus{OK: true, CAFingerprint: s.CAFingerprint(), Routes: routes, EnvKeys: envKeys})
	case "/env":
		out := controlEnv{Vars: []controlEnvVar{}}
		if s.store != nil {
			vars, err := s.store.ListUserEnvVars(r.Context(), userID)
			if err != nil {
				http.Error(w, "environment lookup failed", http.StatusInternalServerError)
				return
			}
			for _, v := range vars {
				out.Vars = append(out.Vars, controlEnvVar{Key: v.Key, Value: v.Value})
			}
		}
		_ = json.NewEncoder(w).Encode(out)
	default:
		http.NotFound(w, r)
	}
}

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

func (s *Service) certForHost(host string) (*tls.Certificate, error) {
	s.mu.Lock()
	if cert, ok := s.certs[host]; ok {
		s.mu.Unlock()
		return cert, nil
	}
	s.mu.Unlock()
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: host},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(7 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, s.caCert, &key.PublicKey, s.caKey)
	if err != nil {
		return nil, err
	}
	cert := &tls.Certificate{Certificate: [][]byte{der, s.caCert.Raw}, PrivateKey: key}
	s.mu.Lock()
	if existing, ok := s.certs[host]; ok {
		s.mu.Unlock()
		return existing, nil
	}
	s.certs[host] = cert
	s.mu.Unlock()
	return cert, nil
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
	if _, err := rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if err := rw.Flush(); err != nil {
		return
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
	handshakeCtx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	err = tlsConn.HandshakeContext(handshakeCtx)
	cancel()
	if err != nil {
		return
	}
	defer func() { _ = tlsConn.Close() }()
	_ = tlsConn.SetDeadline(time.Time{})
	br := bufio.NewReader(tlsConn)
	connectTarget := net.JoinHostPort(host, port)
	for {
		_ = tlsConn.SetReadDeadline(time.Now().Add(5 * time.Minute))
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		req.URL.Scheme = "https"
		req.URL.Host = connectTarget
		if req.Host == "" {
			if port == "443" {
				req.Host = host
			} else {
				req.Host = connectTarget
			}
		}
		closeConn := s.handleTunnelRequest(r.Context(), tlsConn, req, userID, host, port, connectTarget, routes)
		_ = req.Body.Close()
		if closeConn || req.Close {
			return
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

func (s *Service) handleTunnelRequest(ctx context.Context, w io.Writer, req *http.Request, userID, host, port, connectTarget string, routes []Route) bool {
	method := strings.ToUpper(req.Method)
	rawPath := req.URL.Path
	if rawPath == "" {
		rawPath = "/"
	}
	path := sanitizeDetail(rawPath)
	if !validRequestPath(rawPath) {
		s.audit(ctx, userID, "secret_proxy_denied", connectTarget, connectTarget, fmt.Sprintf("method=%s; path=%s; status=403; reason=invalid_path", method, path))
		_ = writeSimple(w, http.StatusForbidden, "niwac: request denied")
		return true
	}
	var matched *Route
	for i := range routes {
		route := &routes[i]
		if route.MatchPath(rawPath) && route.MatchMethod(method) {
			matched = route
			break
		}
	}
	if matched == nil {
		s.audit(ctx, userID, "secret_proxy_denied", connectTarget, connectTarget, fmt.Sprintf("method=%s; path=%s; status=403; reason=no_route", method, path))
		_ = writeSimple(w, http.StatusForbidden, "niwac: request denied")
		return true
	}
	route := *matched
	auditDetail := func(status int, reason string) string {
		detail := fmt.Sprintf("secret=%s; method=%s; path=%s; status=%d", sanitizeDetail(route.Secret), method, path, status)
		if reason != "" {
			detail += "; reason=" + reason
		}
		return detail
	}
	if s.store == nil || s.cipher == nil {
		s.audit(ctx, userID, "secret_request", connectTarget, connectTarget, auditDetail(http.StatusForbidden, "secret_unavailable"))
		_ = writeSimple(w, http.StatusForbidden, "niwac: secret unavailable")
		return true
	}
	secret, err := s.store.GetUserSecretValue(ctx, userID, route.Secret)
	if err != nil || secret.Disabled {
		s.audit(ctx, userID, "secret_request", connectTarget, connectTarget, auditDetail(http.StatusForbidden, "secret_unavailable"))
		_ = writeSimple(w, http.StatusForbidden, "niwac: secret unavailable")
		return true
	}
	approved, reason := s.waitForApproval(ctx, userID, route, method, req.URL.Path)
	if !approved {
		switch reason {
		case "timeout":
			s.audit(ctx, userID, "secret_request", connectTarget, connectTarget, auditDetail(http.StatusGatewayTimeout, "approval_timeout"))
			_ = writeSimple(w, http.StatusGatewayTimeout, "niwac: approval timed out")
		case "canceled":
			s.audit(ctx, userID, "secret_request", connectTarget, connectTarget, auditDetail(499, "client_canceled"))
		default:
			s.audit(ctx, userID, "secret_request", connectTarget, connectTarget, auditDetail(http.StatusForbidden, "approval_denied"))
			_ = writeSimple(w, http.StatusForbidden, "niwac: approval denied")
		}
		return true
	}
	// Reload after the wait: the secret may have been overwritten, disabled
	// or deleted while the request was waiting for human approval.
	secret, err = s.store.GetUserSecretValue(ctx, userID, route.Secret)
	if err != nil || secret.Disabled {
		s.audit(ctx, userID, "secret_request", connectTarget, connectTarget, auditDetail(http.StatusForbidden, "secret_unavailable"))
		_ = writeSimple(w, http.StatusForbidden, "niwac: secret unavailable")
		return true
	}
	plaintext, err := s.cipher.Decrypt(secret.ValueEnc)
	if err != nil {
		s.audit(ctx, userID, "secret_request", connectTarget, connectTarget, auditDetail(http.StatusInternalServerError, "secret_decrypt_failed"))
		_ = writeSimple(w, http.StatusInternalServerError, "niwac: secret unavailable")
		return true
	}
	injected, err := route.Inject.Render(plaintext)
	if err != nil {
		// Never audit the rendered value or the template error detail: either
		// could contain request-specific data. The rejected request gets the
		// same generic response as a route denial.
		s.audit(ctx, userID, "secret_request", connectTarget, connectTarget, auditDetail(http.StatusForbidden, "inject_failed"))
		_ = writeSimple(w, http.StatusForbidden, "niwac: request denied")
		return true
	}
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
		s.audit(ctx, userID, "secret_request", connectTarget, connectTarget, auditDetail(status, "upstream_error"))
		_ = writeSimple(w, status, "niwac: upstream request failed")
		return true
	}
	defer resp.Body.Close()
	s.audit(ctx, userID, "secret_request", connectTarget, connectTarget, auditDetail(resp.StatusCode, ""))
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

// audit records secret-proxy request access in the access log. These rows
// describe requests that passed through or were denied; they never change
// state and therefore never belong in the audit log. Callers sanitize the
// detail so no secret value or injected header content is included.
func (s *Service) audit(ctx context.Context, userID, action, target, targetName, detail string) {
	if s.store == nil {
		return
	}
	id, err := ids.New("acc")
	if err != nil {
		return
	}
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := s.store.AddAccess(auditCtx, store.AccessLog{
		ID: id, UserID: userID, Action: action, Target: target, TargetName: targetName, Detail: detail,
	}); err != nil {
		s.log.Warn("niwac access log write failed", "action", action, "user", userID, "error", err)
	}
}

func approvalKey(userID string, route Route) string {
	return userID + "\x00" + route.RouteKey()
}

func (s *Service) waitForApproval(ctx context.Context, userID string, route Route, method, path string) (bool, string) {
	if route.Approval == "none" {
		return true, ""
	}
	key := approvalKey(userID, route)
	now := s.now()
	s.approvalMu.Lock()
	if route.Approval == "once" {
		if expiry, ok := s.grants[key]; ok {
			if now.Before(expiry) {
				s.approvalMu.Unlock()
				return true, ""
			}
			delete(s.grants, key)
		}
	}
	var pending *pendingApproval
	if route.Approval == "once" {
		if existing, ok := s.pendingByKey[key]; ok && !existing.decided {
			pending = existing
		}
	}
	if pending == nil {
		id, err := ids.New("apr")
		if err != nil {
			s.approvalMu.Unlock()
			return false, "denied"
		}
		deadline := now.Add(s.approvalTimeout)
		pending = &pendingApproval{
			info: PendingApproval{
				ID: id, UserID: userID, Secret: route.Secret, Host: route.Host,
				Method: method, Path: sanitizeDetail(path), Kind: route.Approval,
				RequestedAt: now.Unix(), ExpiresAt: deadline.Unix(),
			},
			routeKey: key,
			deadline: deadline,
			done:     make(chan struct{}),
		}
		s.pendingByID[id] = pending
		if route.Approval == "once" {
			s.pendingByKey[key] = pending
		}
	}
	pending.waiters++
	deadline := pending.deadline
	s.approvalMu.Unlock()

	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	select {
	case <-pending.done:
		s.approvalMu.Lock()
		approved := pending.approved
		s.approvalMu.Unlock()
		return approved, decisionReason(approved)
	case <-timer.C:
		s.cleanupWaiter(pending)
		return false, "timeout"
	case <-ctx.Done():
		s.cleanupWaiter(pending)
		return false, "canceled"
	}
}

func decisionReason(approved bool) string {
	if approved {
		return ""
	}
	return "denied"
}

func (s *Service) cleanupWaiter(p *pendingApproval) {
	s.approvalMu.Lock()
	defer s.approvalMu.Unlock()
	if p.decided {
		return
	}
	p.waiters--
	if p.waiters > 0 {
		return
	}
	p.decided = true
	p.approved = false
	close(p.done)
	delete(s.pendingByID, p.info.ID)
	for key, existing := range s.pendingByKey {
		if existing == p {
			delete(s.pendingByKey, key)
		}
	}
}

// ListPendingApprovals returns pending approval requests, optionally limited
// to one user. It never includes secret values.
func (s *Service) ListPendingApprovals(userID string) []PendingApproval {
	s.approvalMu.Lock()
	defer s.approvalMu.Unlock()
	out := make([]PendingApproval, 0)
	for _, p := range s.pendingByID {
		if userID != "" && p.info.UserID != userID {
			continue
		}
		out = append(out, p.info)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].RequestedAt != out[j].RequestedAt {
			return out[i].RequestedAt < out[j].RequestedAt
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// GetPendingApproval returns one pending approval's metadata.
func (s *Service) GetPendingApproval(id string) (PendingApproval, bool) {
	s.approvalMu.Lock()
	defer s.approvalMu.Unlock()
	p, ok := s.pendingByID[id]
	if !ok {
		return PendingApproval{}, false
	}
	return p.info, true
}

// DecideApproval approves or rejects one pending request. An approved "once"
// request starts the bounded approval window; "always" approvals are one-shot
// because every use creates a new pending entry.
func (s *Service) DecideApproval(id string, approve bool) (PendingApproval, bool) {
	s.approvalMu.Lock()
	defer s.approvalMu.Unlock()
	p, ok := s.pendingByID[id]
	if !ok || p.decided {
		return PendingApproval{}, false
	}
	p.decided = true
	p.approved = approve
	close(p.done)
	if approve && p.info.Kind == "once" {
		s.grants[p.routeKey] = s.now().Add(s.approvalWindow)
	}
	delete(s.pendingByID, id)
	for key, existing := range s.pendingByKey {
		if existing == p {
			delete(s.pendingByKey, key)
		}
	}
	return p.info, true
}

// Invalidate drops cached approval grants for a user's secret after it is
// overwritten, disabled or deleted, so the next request asks again.
func (s *Service) Invalidate(userID, secretName string) {
	if userID == "" || secretName == "" {
		return
	}
	prefix := userID + "\x00" + secretName + "\x00"
	s.approvalMu.Lock()
	defer s.approvalMu.Unlock()
	for key := range s.grants {
		if strings.HasPrefix(key, prefix) {
			delete(s.grants, key)
		}
	}
}

// loadOrCreateCA loads the persisted dedicated CA or generates a new one.
// The private key is stored 0600 beside the certificate in the state dir.
func loadOrCreateCA(stateDir string) ([]byte, *x509.Certificate, *ecdsa.PrivateKey, error) {
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, nil, nil, fmt.Errorf("create niwac state dir: %w", err)
	}
	_ = os.Chmod(stateDir, 0o700)
	certPath := filepath.Join(stateDir, CAFileName)
	keyPath := filepath.Join(stateDir, CAKeyFileName)
	certPEM, certErr := os.ReadFile(certPath)
	keyPEM, keyErr := os.ReadFile(keyPath)
	if certErr == nil && keyErr == nil {
		cert, key, err := parseCA(certPEM, keyPEM)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("load niwac CA: %w", err)
		}
		_ = os.Chmod(certPath, 0o644)
		_ = os.Chmod(keyPath, 0o600)
		return certPEM, cert, key, nil
	}
	if certErr != nil && !errors.Is(certErr, os.ErrNotExist) {
		return nil, nil, nil, fmt.Errorf("read niwac CA certificate: %w", certErr)
	}
	if keyErr != nil && !errors.Is(keyErr, os.ErrNotExist) {
		return nil, nil, nil, fmt.Errorf("read niwac CA key: %w", keyErr)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("generate niwac CA key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("generate niwac CA serial: %w", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Niwari niwac CA", Organization: []string{"Niwari"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("create niwac CA certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("marshal niwac CA key: %w", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := writeFileAtomic(keyPath, keyPEM, 0o600); err != nil {
		return nil, nil, nil, err
	}
	if err := writeFileAtomic(certPath, certPEM, 0o644); err != nil {
		return nil, nil, nil, err
	}
	return certPEM, cert, key, nil
}

func parseCA(certPEM, keyPEM []byte) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil || certBlock.Type != "CERTIFICATE" {
		return nil, nil, fmt.Errorf("CA certificate PEM missing")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, nil, err
	}
	if !cert.IsCA {
		return nil, nil, fmt.Errorf("persisted certificate is not a CA")
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, nil, fmt.Errorf("CA key PEM missing")
	}
	var key *ecdsa.PrivateKey
	switch keyBlock.Type {
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(keyBlock.Bytes)
	default:
		anyKey, parseErr := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
		if parseErr != nil {
			return nil, nil, fmt.Errorf("unsupported CA key type %q", keyBlock.Type)
		}
		var ok bool
		key, ok = anyKey.(*ecdsa.PrivateKey)
		if !ok {
			return nil, nil, fmt.Errorf("CA key is not ECDSA")
		}
	}
	if err != nil {
		return nil, nil, err
	}
	return cert, key, nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".niwac-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("publish %s: %w", filepath.Base(path), err)
	}
	return nil
}
