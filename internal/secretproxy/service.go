package secretproxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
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
