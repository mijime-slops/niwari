package server

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/config"
	"github.com/mijime-slops/niwari/internal/deploy"
	"github.com/mijime-slops/niwari/internal/manager"
	"github.com/mijime-slops/niwari/internal/secretproxy"
	"github.com/mijime-slops/niwari/internal/store"
	"github.com/mijime-slops/niwari/internal/telemetry"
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

	connectionsMu sync.Mutex
	connections   map[string]map[*connectionTracker]struct{}

	// dummyHash equalizes login timing for unknown usernames.
	dummyHash string

	// webauthn is nil unless NIWARI_WEBAUTHN_RPID enables passkeys. All
	// passkey routes are registered only when it is non-nil, so an unset
	// RP ID makes every passkey endpoint a plain 404.
	webauthn *webauthn.WebAuthn

	trustedProxies []netip.Prefix
	deployClient   *deploy.Client
	secretProxy    *secretproxy.Service
}

type rateEntry struct {
	Count int
	Reset time.Time
}

func New(cfg config.Config, db *store.DB, m *manager.Manager, logger *slog.Logger) (*Server, error) {
	templates, err := parseTemplates()
	if err != nil {
		return nil, err
	}
	static, err := fs.Sub(assets, "static")
	if err != nil {
		return nil, err
	}
	dummyHash, err := auth.HashPassword("niwari-dummy-password")
	if err != nil {
		return nil, fmt.Errorf("hash dummy password: %w", err)
	}
	if db != nil {
		db.SetRetention(cfg.AuditRetention, cfg.AccessRetention)
	}
	s := &Server{cfg: cfg, store: db, manager: m, log: logger, tmpl: templates, rate: make(map[string]*rateEntry), connections: make(map[string]map[*connectionTracker]struct{}), dummyHash: dummyHash}
	trustedProxies, err := parseTrustedProxies(cfg.TrustedProxies)
	if err != nil {
		return nil, err
	}
	s.trustedProxies = trustedProxies
	if err := s.configureDeploy(); err != nil {
		return nil, err
	}
	if err := s.configureWebAuthn(); err != nil {
		return nil, err
	}
	s.http = &http.Server{
		Addr: cfg.ListenAddr, Handler: securityHeaders(telemetry.HTTPHandler(s.routes(static), "niwari")),
		ReadHeaderTimeout: 15 * time.Second, IdleTimeout: 120 * time.Second,
	}
	return s, nil
}

func (s *Server) configureDeploy() error {
	if !s.cfg.DeployEnabled() {
		return nil
	}
	token, err := deploy.ReadTokenFile(s.cfg.DeployTokenFile)
	if err != nil {
		return fmt.Errorf("configure deploy client: %w", err)
	}
	s.deployClient = deploy.New(s.cfg.DeploySocket, s.cfg.DeployCaller, token, s.cfg.DeployTimeout)
	return nil
}

func (s *Server) configureWebAuthn() error {
	if !s.cfg.WebAuthnEnabled() {
		return nil
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPID:                  s.cfg.WebAuthnRPID,
		RPDisplayName:         "Niwari",
		RPOrigins:             s.cfg.WebAuthnOrigins,
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
			UserVerification: protocol.VerificationRequired,
		},
	})
	if err != nil {
		return fmt.Errorf("configure WebAuthn: %w", err)
	}
	s.webauthn = wa
	return nil
}
func (s *Server) ListenAndServe() error {
	s.log.Info("gateway listening", "address", s.cfg.ListenAddr, "base_url", s.cfg.BaseURL)
	err := s.http.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (s *Server) Shutdown(ctx context.Context) error {
	s.closeUserConnections("*")
	return s.http.Shutdown(ctx)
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
	return path == "/healthz" || path == "/niwari/healthz" || path == "/niwari/manifest.json" || path == "/niwari/lang" || path == "/niwari/login" || path == "/niwari/setup" || path == "/niwari/logout" || strings.HasPrefix(path, "/niwari/home") || strings.HasPrefix(path, "/niwari/env") || strings.HasPrefix(path, "/niwari/secrets") || strings.HasPrefix(path, "/niwari/files") || strings.HasPrefix(path, "/niwari/admin") || strings.HasPrefix(path, "/niwari/deploy") || strings.HasPrefix(path, "/niwari/passkey") || strings.HasPrefix(path, "/niwari/static/")
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}

// handleManifest serves the public PWA manifest. It stays outside the login
// gate so browsers can install the app and read it before authentication.
func (s *Server) handleManifest(w http.ResponseWriter, r *http.Request) {
	data, err := assets.ReadFile("static/manifest.json")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/manifest+json")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = w.Write(data)
}
