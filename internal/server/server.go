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
	"github.com/mijime-slops/niwari/internal/ids"
	"github.com/mijime-slops/niwari/internal/llmkey"
	"github.com/mijime-slops/niwari/internal/manager"
	"github.com/mijime-slops/niwari/internal/perms"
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

type serviceLink struct {
	Title     string
	Path      string // entry URL: alias for root services, mount for path services
	IsDefault bool
}

// formOption is one option of the shared select input atom.
type formOption struct {
	Value    string
	Label    string
	Selected bool
}

// budgetView is the per-user spend summary shown on the home page, fed by
// the user's own Otari key through the manager.
type budgetView struct {
	UsedUSD      float64
	LimitUSD     float64
	RemainingUSD float64
	ResetAt      string
}

type viewData struct {
	User            *store.User
	CSRF            template.HTML
	CSRFToken       string
	Flash           string
	Error           string
	Username        string
	Token           string
	Users           []store.User
	Instances       []store.InstanceView
	UserRows        []adminUserRow
	Audit           []auditEntry
	Access          []auditEntry
	SetupURL        string
	Services        []serviceLink
	Budget          *budgetView
	Passkeys        []store.WebAuthnCredential
	PasskeyEnabled  bool
	APITokens       []apiTokenRow
	NewToken        string
	NewTokenName    string
	ViewAs          *store.User
	ViewAsService   string
	Lang            string
	LangNext        string
	CurrentPath     string
	TransferMaxSize int64

	// Admin user detail page. AdminUser is the account the page is about;
	// UserInstances and UserAudit are its own rows.
	AdminUser     *store.User
	UserInstances []store.InstanceView
	UserAudit     []auditEntry

	// Deployment integration. DeployEnabled mirrors whether the deployer
	// client is configured; DeployJob is only set on the admin job page.
	DeployEnabled     bool
	DeployIsAdmin     bool
	DeployServices    []deploy.ServiceInfo
	DeployJobs        []deploy.Job
	DeployRequests    []store.DeployRequest
	DeployRequestJobs map[string]string
	DeployJob         *deploy.Job
	DeployLogs        string
	DeployError       string

	// Authorization. These mirror the session's resolved permission set so
	// templates only decide what to draw; every endpoint checks again.
	CanSecretRead     bool
	CanSecretUpdate   bool
	CanSecretDelete   bool
	CanSecretAdmin    bool
	NavSecrets        bool
	Secrets           []secretRow
	PendingApprovals  []approvalRow
	EnvVars           []store.UserEnvVar
	AdminSecrets      []secretRow
	AdminEnvVars      []store.UserEnvVar
	AdminTokens       []apiTokenRow
	AdminNewToken     string
	AdminNewTokenName string
	// Per-user LLM budget editor on the account detail page. Only shown to
	// user.manage actors when the Otari per-user backend is configured.
	AdminLLMBudgetEnabled      bool
	AdminLLMBudgetSet          bool
	AdminLLMBudgetUSD          float64
	AdminLLMBudgetDefaultUSD   float64
	AdminLLMBudgetEffectiveUSD float64
	AdminLLMBudgetResetLabel   string
	CanUserRead                bool
	CanUserManage              bool
	CanRoleManage              bool
	CanLogsView                bool
	CanTransfer                bool
	CanTransferUpload          bool
	CanTransferDownload        bool
	CanTransferDelete          bool
	CanDeployRequest           bool
	CanDeployApprove           bool
	CanDeployExecute           bool
	CanDeployRollback          bool
	CanInstanceStart           bool
	CanInstanceStop            bool
	CanInstanceDelete          bool
	CanInstanceAccess          bool
	NavAdmin                   bool
	NavDeploy                  bool

	// Role administration. Roles is the list page; Role and RoleEditor are
	// the create/edit form.
	Roles         []roleSummary
	Role          *store.Role
	RoleEditor    *permissionEditor
	RoleMembers   []string
	RoleDeletable bool

	// Per-user permission editor on the account detail page.
	UserDefaultRoles     []string
	UserRoleChoices      []store.Role
	UserRoleIDs          []string
	UserPermissionEditor *permissionEditor
	UserEffectiveCount   int
	RoleNew              bool
}

func New(cfg config.Config, db *store.DB, m *manager.Manager, logger *slog.Logger) (*Server, error) {
	funcs := template.FuncMap{
		"time": func(unix int64) string {
			if unix == 0 {
				return "—"
			}
			return time.Unix(unix, 0).Local().Format("2006-01-02 15:04")
		},
		"initial": func(value string) string {
			for _, r := range value {
				return strings.ToUpper(string(r))
			}
			return "?"
		},
		"countUsers": func(users []store.User, status string) int {
			count := 0
			for _, user := range users {
				if user.Status == status {
					count++
				}
			}
			return count
		},
		"countInstances": func(instances []store.InstanceView, state string) int {
			count := 0
			for _, instance := range instances {
				if instance.State == state {
					count++
				}
			}
			return count
		},
		"contains": func(list []string, value string) bool {
			for _, item := range list {
				if item == value {
					return true
				}
			}
			return false
		},
		"hasPrefix": strings.HasPrefix,
		"serviceOptions": func(services []deploy.ServiceInfo) []formOption {
			out := make([]formOption, len(services))
			for i, service := range services {
				out[i] = formOption{Value: service.Name, Label: service.Name + " (" + service.TargetBranch + ")"}
			}
			return out
		},
		"dict": func(values ...any) (map[string]any, error) {
			if len(values)%2 != 0 {
				return nil, errors.New("dict needs an even number of arguments")
			}
			out := make(map[string]any, len(values)/2)
			for i := 0; i < len(values); i += 2 {
				key, ok := values[i].(string)
				if !ok {
					return nil, fmt.Errorf("dict key %d is not a string", i/2)
				}
				out[key] = values[i+1]
			}
			return out, nil
		},
		"list": func(values ...any) []any { return values },
	}
	templates := make(map[string]*template.Template)
	for _, name := range []string{"login.html", "setup.html", "home.html", "settings.html", "admin.html", "admin_users.html", "admin_audit.html", "admin_access.html", "admin_user.html", "admin_roles.html", "admin_approvals.html", "error.html", "transfer.html", "deploy.html", "secrets.html", "env.html"} {
		tmpl, err := template.New("root").Funcs(funcs).ParseFS(assets, "templates/components.html", "templates/base.html", "templates/"+name)
		if err != nil {
			return nil, fmt.Errorf("parse template %s: %w", name, err)
		}
		templates[name] = tmpl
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
	if cfg.DeployEnabled() {
		token, err := deploy.ReadTokenFile(cfg.DeployTokenFile)
		if err != nil {
			return nil, fmt.Errorf("configure deploy client: %w", err)
		}
		s.deployClient = deploy.New(cfg.DeploySocket, cfg.DeployCaller, token, cfg.DeployTimeout)
	}
	if cfg.WebAuthnEnabled() {
		wa, err := webauthn.New(&webauthn.Config{
			RPID:                  cfg.WebAuthnRPID,
			RPDisplayName:         "Niwari",
			RPOrigins:             cfg.WebAuthnOrigins,
			AttestationPreference: protocol.PreferNoAttestation,
			AuthenticatorSelection: protocol.AuthenticatorSelection{
				ResidentKey:      protocol.ResidentKeyRequirementPreferred,
				UserVerification: protocol.VerificationRequired,
			},
		})
		if err != nil {
			return nil, fmt.Errorf("configure WebAuthn: %w", err)
		}
		s.webauthn = wa
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /niwari/healthz", s.handleHealth)
	mux.Handle("GET /niwari/static/", http.StripPrefix("/niwari/static/", http.FileServer(http.FS(static))))
	mux.HandleFunc("GET /niwari", s.requireUser(s.handleGatewayIndex))
	mux.HandleFunc("GET /niwari/{rest...}", s.requireUser(s.handleGatewayIndex))
	mux.HandleFunc("GET /niwari/manifest.json", s.handleManifest)
	mux.HandleFunc("GET /niwari/lang", s.handleLanguage)
	mux.HandleFunc("GET /niwari/login", s.handleLoginPage)
	mux.HandleFunc("POST /niwari/login", s.handleLogin)
	mux.HandleFunc("POST /niwari/logout", s.handleLogout)
	mux.HandleFunc("GET /niwari/home", s.requireUser(s.handleHome))
	mux.HandleFunc("GET /niwari/home/settings", s.requireUser(s.handleSettings))
	mux.HandleFunc("POST /niwari/home/tokens", s.requireUser(s.requireCSRF(s.handleTokenCreate)))
	mux.HandleFunc("POST /niwari/home/tokens/{id}/revoke", s.requireUser(s.requireCSRF(s.handleTokenRevoke)))
	mux.HandleFunc("POST /niwari/home/tokens/{id}/delete", s.requireUser(s.requireCSRF(s.handleTokenDelete)))
	mux.HandleFunc("GET /niwari/home/env", s.requireUser(s.handleEnvPage))
	mux.HandleFunc("POST /niwari/home/env", s.requireUser(s.requireCSRF(s.handleEnvSaveSelf)))
	mux.HandleFunc("POST /niwari/home/env/{key}/delete", s.requireUser(s.requireCSRF(s.handleEnvDeleteSelf)))
	mux.HandleFunc("GET "+transferPagePath, s.requirePagePermission(perms.TransferList, s.handleTransferPage))
	mux.HandleFunc("GET /niwari/home/secrets", s.requireAnyPagePermission([]string{perms.SecretRead, perms.SecretUpdate, perms.SecretDelete, perms.SecretAdmin}, s.handleSecretsPage))
	mux.HandleFunc("POST /niwari/home/secrets", s.requirePermissionCSRF(perms.SecretUpdate, s.handleSecretRegisterSelf))
	mux.HandleFunc("POST /niwari/home/secrets/{name}/disable", s.requirePermissionCSRF(perms.SecretUpdate, s.handleSecretDisableSelf))
	mux.HandleFunc("POST /niwari/home/secrets/{name}/enable", s.requirePermissionCSRF(perms.SecretUpdate, s.handleSecretEnableSelf))
	mux.HandleFunc("POST /niwari/home/secrets/{name}/delete", s.requirePermissionCSRF(perms.SecretDelete, s.handleSecretDeleteSelf))
	mux.HandleFunc("POST /niwari/home/secrets/approvals/{id}/approve", s.requireAnyPermissionCSRF([]string{perms.SecretUpdate, perms.SecretAdmin}, s.handleApprovalApprove))
	mux.HandleFunc("POST /niwari/home/secrets/approvals/{id}/reject", s.requireAnyPermissionCSRF([]string{perms.SecretUpdate, perms.SecretAdmin}, s.handleApprovalReject))
	mux.HandleFunc("GET /niwari/home/deploy", s.deployRoute(s.requireAnyPagePermission([]string{perms.DeployRequest, perms.DeployApprove, perms.DeployExecute, perms.DeployRollback, perms.LogsView}, s.handleHomeDeployPage)))
	mux.HandleFunc("POST /niwari/home/deploy/requests", s.deployRoute(s.requirePermissionCSRF(perms.DeployRequest, s.handleDeployRequestCreate)))
	mux.HandleFunc("GET /niwari/home/deploy/jobs/{id}", s.deployRoute(s.requireAnyPagePermission([]string{perms.DeployRequest, perms.LogsView, perms.DeployApprove, perms.DeployExecute, perms.DeployRollback}, s.handleHomeDeployJobPage)))
	// Old screen paths are not redirected: they are gone rather than kept as
	// compatibility aliases. The external APIs below keep their old paths.
	mux.HandleFunc("GET /niwari/env", http.NotFound)
	mux.HandleFunc("POST /niwari/env", http.NotFound)
	mux.HandleFunc("GET /niwari/env/{rest...}", http.NotFound)
	mux.HandleFunc("POST /niwari/env/{rest...}", http.NotFound)
	mux.HandleFunc("GET /niwari/files", http.NotFound)
	mux.HandleFunc("POST /niwari/files", http.NotFound)
	mux.HandleFunc("GET /niwari/files/{rest...}", http.NotFound)
	mux.HandleFunc("POST /niwari/files/{rest...}", http.NotFound)
	mux.HandleFunc("GET /niwari/secrets", http.NotFound)
	mux.HandleFunc("POST /niwari/secrets", http.NotFound)
	mux.HandleFunc("GET /niwari/secrets/{rest...}", http.NotFound)
	mux.HandleFunc("POST /niwari/secrets/{rest...}", http.NotFound)
	if s.webauthn != nil {
		mux.HandleFunc("POST /niwari/passkey/register/begin", s.requireUser(s.requireCSRF(s.handlePasskeyRegisterBegin)))
		mux.HandleFunc("POST /niwari/passkey/register/finish", s.requireUser(s.requireCSRF(s.handlePasskeyRegisterFinish)))
		mux.HandleFunc("POST /niwari/passkey/login/begin", s.handlePasskeyLoginBegin)
		mux.HandleFunc("POST /niwari/passkey/login/finish", s.handlePasskeyLoginFinish)
		mux.HandleFunc("POST /niwari/passkey/{id}/delete", s.requireUser(s.requireCSRF(s.handlePasskeyDelete)))
	} else {
		// Keep the disabled endpoints a plain 404 rather than falling through
		// to the root-service proxy (which would answer 401 for API clients).
		// The patterns stay method-specific so they do not conflict with the
		// gateway's own GET catch-all.
		mux.HandleFunc("POST /niwari/passkey/{rest...}", http.NotFound)
		mux.HandleFunc("GET /niwari/passkey/{rest...}", http.NotFound)
	}
	mux.HandleFunc("POST /niwari/shell/exec", s.requireUser(s.requireAPIPermission(perms.ShellExec, s.requireCSRF(s.handleShellExec))))
	// Transfer file API for the instance's /data/transfer directory: raw
	// binary in and out, session-authenticated like the shell API. The
	// state-changing verbs also require the session's CSRF token (the
	// X-CSRF-Token header); the GETs are safe and work with the cookie
	// alone, which keeps plain curl downloads simple.
	mux.HandleFunc("PUT /niwari/transfer/{name}", s.transferRoute(perms.TransferUpload, s.handleTransferUpload))
	mux.HandleFunc("DELETE /niwari/transfer/{name}", s.transferRoute(perms.TransferDelete, s.handleTransferDelete))
	mux.HandleFunc("GET /niwari/transfer/{name}", s.requireUser(s.requireAPIPermission(perms.TransferDownload, s.handleTransferDownload)))
	mux.HandleFunc("GET /niwari/transfer", s.requireUser(s.requireAPIPermission(perms.TransferList, s.handleTransferList)))
	// New token-friendly APIs. Token auth is accepted by currentSession;
	// these handlers always answer JSON errors and never redirect.
	mux.HandleFunc("GET /niwari/api/status", s.requireAPIUser(s.handleAPIStatus))
	mux.HandleFunc("GET /niwari/api/secrets", s.requireAPIUser(s.requireAnyAPIPermission([]string{perms.SecretRead}, s.handleAPISecretList)))
	mux.HandleFunc("PUT /niwari/api/secrets/{name}", s.requireAPIUser(s.requireAPIPermission(perms.SecretUpdate, s.requireAPICSRF(s.handleAPISecretSet))))
	mux.HandleFunc("DELETE /niwari/api/secrets/{name}", s.requireAPIUser(s.requireAPIPermission(perms.SecretDelete, s.requireAPICSRF(s.handleAPISecretDelete))))
	mux.HandleFunc("GET /niwari/api/env", s.requireAPIUser(s.handleAPIEnvList))
	mux.HandleFunc("PUT /niwari/api/env/{key}", s.requireAPIUser(s.requireAPICSRF(s.handleAPIEnvSet)))
	mux.HandleFunc("DELETE /niwari/api/env/{key}", s.requireAPIUser(s.requireAPICSRF(s.handleAPIEnvDelete)))
	mux.HandleFunc("GET /niwari/api/tokens", s.requireAPIUser(s.handleAPITokenList))
	mux.HandleFunc("POST /niwari/api/tokens", s.requireAPIUser(s.requireAPICSRF(s.handleAPITokenCreate)))
	mux.HandleFunc("POST /niwari/api/tokens/{id}/revoke", s.requireAPIUser(s.requireAPICSRF(s.handleAPITokenRevoke)))
	mux.HandleFunc("DELETE /niwari/api/tokens/{id}", s.requireAPIUser(s.requireAPICSRF(s.handleAPITokenDelete)))
	mux.HandleFunc("GET /niwari/api/approvals", s.requireAPIUser(s.handleAPIApprovals))
	mux.HandleFunc("POST /niwari/api/approvals/{id}/approve", s.requireAPIUser(s.requireAnyAPIPermission([]string{perms.SecretUpdate, perms.SecretAdmin}, s.requireAPICSRF(s.handleAPIApprovalApprove))))
	mux.HandleFunc("POST /niwari/api/approvals/{id}/reject", s.requireAPIUser(s.requireAnyAPIPermission([]string{perms.SecretUpdate, perms.SecretAdmin}, s.requireAPICSRF(s.handleAPIApprovalReject))))
	mux.HandleFunc("GET /niwari/setup", s.handleSetupPage)
	mux.HandleFunc("POST /niwari/setup", s.handleSetup)
	mux.HandleFunc("GET /niwari/admin", s.requireAnyPagePermission([]string{perms.UserRead, perms.UserManage, perms.RoleManage, perms.LogsView, perms.SecretAdmin, perms.DeployApprove, perms.DeployExecute, perms.DeployRollback}, s.handleAdmin))
	mux.HandleFunc("GET /niwari/admin/users", s.requireAnyPagePermission([]string{perms.UserRead, perms.UserManage, perms.RoleManage, perms.SecretAdmin}, s.handleAdminUsers))
	mux.HandleFunc("GET /niwari/admin/audit", s.requirePagePermission(perms.LogsView, s.handleAdminAudit))
	mux.HandleFunc("GET /niwari/admin/access", s.requirePagePermission(perms.LogsView, s.handleAdminAccess))
	mux.HandleFunc("GET /niwari/admin/approvals", s.requirePagePermission(perms.SecretAdmin, s.handleAdminApprovals))
	mux.HandleFunc("POST /niwari/admin/approvals/{id}/approve", s.requirePermissionCSRF(perms.SecretAdmin, s.handleAdminApprovalApprove))
	mux.HandleFunc("POST /niwari/admin/approvals/{id}/reject", s.requirePermissionCSRF(perms.SecretAdmin, s.handleAdminApprovalReject))
	mux.HandleFunc("GET /niwari/admin/roles", s.requirePagePermission(perms.RoleManage, s.handleRoles))
	mux.HandleFunc("GET /niwari/admin/roles/new", s.requirePagePermission(perms.RoleManage, s.handleRoleNew))
	mux.HandleFunc("POST /niwari/admin/roles", s.requirePermissionCSRF(perms.RoleManage, s.handleRoleCreate))
	mux.HandleFunc("GET /niwari/admin/roles/{id}", s.requirePagePermission(perms.RoleManage, s.handleRoleEdit))
	mux.HandleFunc("POST /niwari/admin/roles/{id}", s.requirePermissionCSRF(perms.RoleManage, s.handleRoleUpdate))
	mux.HandleFunc("POST /niwari/admin/roles/{id}/delete", s.requirePermissionCSRF(perms.RoleManage, s.handleRoleDelete))
	mux.HandleFunc("GET /niwari/admin/users/{id}", s.requireAnyPagePermission([]string{perms.UserRead, perms.UserManage, perms.RoleManage, perms.SecretAdmin}, s.handleAdminUser))
	mux.HandleFunc("POST /niwari/admin/users", s.requirePermissionCSRF(perms.UserManage, s.handleCreateUser))
	mux.HandleFunc("POST /niwari/admin/users/{id}/setup", s.requirePermissionCSRF(perms.UserManage, s.handleUserSetup))
	mux.HandleFunc("POST /niwari/admin/users/{id}/disable", s.requirePermissionCSRF(perms.UserManage, s.handleUserDisable))
	mux.HandleFunc("POST /niwari/admin/users/{id}/enable", s.requirePermissionCSRF(perms.UserManage, s.handleUserEnable))
	mux.HandleFunc("POST /niwari/admin/users/{id}/delete", s.requirePermissionCSRF(perms.UserManage, s.handleUserDelete))
	mux.HandleFunc("POST /niwari/admin/users/{id}/budget", s.requirePermissionCSRF(perms.UserManage, s.handleUserBudget))
	mux.HandleFunc("POST /niwari/admin/users/{id}/roles", s.requirePermissionCSRF(perms.RoleManage, s.handleUserPermissions))
	mux.HandleFunc("POST /niwari/admin/users/{id}/secrets", s.requirePermissionCSRF(perms.SecretAdmin, s.handleAdminSecretRegister))
	mux.HandleFunc("POST /niwari/admin/users/{id}/secrets/{name}/disable", s.requirePermissionCSRF(perms.SecretAdmin, s.handleAdminSecretDisable))
	mux.HandleFunc("POST /niwari/admin/users/{id}/secrets/{name}/enable", s.requirePermissionCSRF(perms.SecretAdmin, s.handleAdminSecretEnable))
	mux.HandleFunc("POST /niwari/admin/users/{id}/secrets/{name}/delete", s.requirePermissionCSRF(perms.SecretAdmin, s.handleAdminSecretDelete))
	mux.HandleFunc("POST /niwari/admin/users/{id}/env", http.NotFound)
	mux.HandleFunc("POST /niwari/admin/users/{id}/env/{key}/delete", s.requirePermissionCSRF(perms.UserManage, s.handleAdminEnvDelete))
	mux.HandleFunc("POST /niwari/admin/users/{id}/tokens", s.requirePermissionCSRF(perms.UserManage, s.handleAdminTokenCreate))
	mux.HandleFunc("POST /niwari/admin/users/{id}/tokens/{tokenID}/revoke", s.requirePermissionCSRF(perms.UserManage, s.handleAdminTokenRevoke))
	mux.HandleFunc("POST /niwari/admin/users/{id}/tokens/{tokenID}/delete", s.requirePermissionCSRF(perms.UserManage, s.handleAdminTokenDelete))
	mux.HandleFunc("POST /niwari/admin/instances/{id}/start", s.requirePermissionCSRF(perms.InstanceStart, s.handleInstanceStart))
	mux.HandleFunc("POST /niwari/admin/instances/{id}/stop", s.requirePermissionCSRF(perms.InstanceStop, s.handleInstanceStop))
	mux.HandleFunc("POST /niwari/admin/instances/{id}/delete", s.requirePermissionCSRF(perms.InstanceDelete, s.handleInstanceDelete))
	mux.HandleFunc("POST /niwari/admin/instances/{id}/access", s.requirePermissionCSRF(perms.InstanceAccess, s.handleInstanceAccess))
	// Leaving a view-as session only touches the actor's own session, so it
	// stays available even if instance.access was revoked while viewing.
	mux.HandleFunc("POST /niwari/admin/access/exit", s.requireUser(s.requireCSRF(s.handleInstanceAccessExit)))
	// Deploy integration routes are always registered so a disabled
	// integration answers 404 instead of falling through to a root proxy.
	mux.HandleFunc("GET /niwari/admin/deploy", s.deployRoute(s.requireAnyPagePermission([]string{perms.LogsView, perms.DeployApprove, perms.DeployExecute, perms.DeployRollback}, s.handleAdminDeployPage)))
	mux.HandleFunc("POST /niwari/admin/deploy", s.deployRoute(s.requirePermissionCSRF(perms.DeployExecute, s.handleDeployStart)))
	mux.HandleFunc("POST /niwari/admin/deploy/requests/{id}/approve", s.deployRoute(s.requirePermissionCSRF(perms.DeployApprove, s.handleDeployRequestApprove)))
	mux.HandleFunc("POST /niwari/admin/deploy/requests/{id}/reject", s.deployRoute(s.requirePermissionCSRF(perms.DeployApprove, s.handleDeployRequestReject)))
	mux.HandleFunc("POST /niwari/admin/deploy/rollback", s.deployRoute(s.requirePermissionCSRF(perms.DeployRollback, s.handleDeployRollback)))
	mux.HandleFunc("GET /niwari/admin/deploy/jobs/{id}", s.deployRoute(s.requireAnyPagePermission([]string{perms.LogsView, perms.DeployApprove, perms.DeployExecute, perms.DeployRollback}, s.handleDeployJobPage)))
	mux.HandleFunc("GET /niwari/deploy", http.NotFound)
	mux.HandleFunc("POST /niwari/deploy", http.NotFound)
	mux.HandleFunc("GET /niwari/deploy/{rest...}", http.NotFound)
	mux.HandleFunc("POST /niwari/deploy/{rest...}", http.NotFound)
	mux.HandleFunc("GET /niwari/deploy/api/requests", s.deployRoute(s.requireUser(s.requireAnyAPIPermission([]string{perms.DeployRequest, perms.DeployApprove, perms.DeployExecute, perms.DeployRollback, perms.LogsView}, s.handleDeployAPIRequests))))
	mux.HandleFunc("GET /niwari/deploy/api/requests/{id}", s.deployRoute(s.requireUser(s.requireAnyAPIPermission([]string{perms.DeployRequest, perms.DeployApprove, perms.DeployExecute, perms.DeployRollback, perms.LogsView}, s.handleDeployAPIRequest))))
	mux.HandleFunc("GET /niwari/deploy/api/jobs/{id}", s.deployRoute(s.requireUser(s.requireAnyAPIPermission([]string{perms.LogsView, perms.DeployApprove, perms.DeployExecute, perms.DeployRollback}, s.handleDeployAPIJob))))
	mux.HandleFunc("GET /niwari/deploy/api/jobs/{id}/logs", s.deployRoute(s.requireUser(s.requireAnyAPIPermission([]string{perms.LogsView, perms.DeployApprove, perms.DeployExecute, perms.DeployRollback}, s.handleDeployAPIJobLogs))))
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
				mux.HandleFunc("GET "+alias, s.requireProxyUser(s.handleRootSwitch(def)))
				mux.HandleFunc("GET "+alias+"/{rest...}", s.requireProxyUser(s.handleRootSwitch(def)))
			}
			continue
		}
		mux.HandleFunc("GET "+def.StripPrefix(), s.requireProxyUser(s.handleServiceEntry(def.Path)))
		mux.HandleFunc(def.Path, s.requireProxyUser(s.handleProxy))
		for _, alias := range def.Aliases {
			mux.HandleFunc("GET "+alias, s.requireProxyUser(s.handleServiceAlias(def.Path)))
			mux.HandleFunc("GET "+alias+"/{rest...}", s.requireProxyUser(s.handleServiceAlias(def.Path)))
		}
	}
	s.http = &http.Server{
		Addr: cfg.ListenAddr, Handler: securityHeaders(telemetry.HTTPHandler(mux, "niwari")),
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

func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, name string, data viewData) {
	data.Lang = languageFrom(r)
	data.LangNext = languageNextPath(r)
	data.CurrentPath = r.URL.Path
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Language", data.Lang)
	w.Header().Add("Vary", "Accept-Language")
	w.Header().Add("Vary", "Cookie")
	w.WriteHeader(status)
	if err := s.tmpl[name].ExecuteTemplate(w, "base", data); err != nil {
		s.log.Error("render template", "template", name, "error", err)
	}
}

func csrfField(token string) template.HTML {
	return template.HTML(`<input type="hidden" name="csrf" value="` + template.HTMLEscapeString(token) + `">`)
}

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
	nowTS := time.Now().Unix()
	if token.LastUsedAt == 0 || nowTS-token.LastUsedAt >= 60 {
		if err := s.store.TouchAPIToken(r.Context(), token.ID, nowTS); err != nil {
			s.log.Warn("touch api token failed", "token", token.ID, "error", err)
		}
	}
	session := &store.Session{
		ID: "api_" + token.ID, UserID: user.ID, User: user, AuthViaToken: true,
	}
	s.resolveAccess(r.Context(), session)
	return session, nil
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

// parseTrustedProxies parses the configured trusted-proxy list. An empty
// list trusts loopback only, which matches the standard deployment where
// a local TLS terminator (tailscale serve) is the only proxy in front.
func parseTrustedProxies(list []string) ([]netip.Prefix, error) {
	if len(list) == 0 {
		return []netip.Prefix{
			netip.MustParsePrefix("127.0.0.0/8"),
			netip.MustParsePrefix("::1/128"),
		}, nil
	}
	prefixes := make([]netip.Prefix, 0, len(list))
	for _, entry := range list {
		if prefix, err := netip.ParsePrefix(entry); err == nil {
			prefixes = append(prefixes, prefix.Masked())
			continue
		}
		addr, err := netip.ParseAddr(entry)
		if err != nil {
			return nil, fmt.Errorf("invalid trusted proxy %q: not a CIDR or IP address", entry)
		}
		prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return prefixes, nil
}

func (s *Server) trustedProxy(ip netip.Addr) bool {
	for _, prefix := range s.trustedProxies {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

// clientIP resolves the client address used for rate limiting and audit
// logs. X-Forwarded-For is honored only when the direct peer is a
// trusted proxy; the chain is then walked from the right, skipping
// trusted hops, so an entry a client injected at the front of the chain
// is never believed.
func (s *Server) clientIP(r *http.Request) string {
	peer, ok := remoteAddrIP(r.RemoteAddr)
	if !ok {
		return r.RemoteAddr
	}
	if !s.trustedProxy(peer) {
		return peer.String()
	}
	client := peer
	entries := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
	for i := len(entries) - 1; i >= 0; i-- {
		addr, err := netip.ParseAddr(strings.TrimSpace(entries[i]))
		if err != nil {
			break
		}
		client = addr.Unmap()
		if !s.trustedProxy(client) {
			break
		}
	}
	return client.String()
}

func remoteAddrIP(remoteAddr string) (netip.Addr, bool) {
	if addrPort, err := netip.ParseAddrPort(remoteAddr); err == nil {
		return addrPort.Addr().Unmap(), true
	}
	addr, err := netip.ParseAddr(remoteAddr)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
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

func (s *Server) handleHome(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	data := s.viewDataFor(r, session)
	data.Flash = r.URL.Query().Get("flash")
	user := effectiveUser(session)
	current := user.DefaultRoot
	if current == "" {
		if def, ok := s.cfg.DefaultRoot(); ok {
			current = def.Name
		}
	}
	for _, def := range s.cfg.Services {
		if !def.Enabled {
			continue
		}
		// Cards follow the actor's permissions and roles; a member never
		// sees services they cannot open (the admin's view-as target does
		// not change that).
		if !s.allowsService(session, def) {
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
		data.Services = append(data.Services, serviceLink{Title: def.Title, Path: entry, IsDefault: isDefault})
	}
	data.Budget = s.budgetViewFor(r.Context(), user.ID)
	s.render(w, r, http.StatusOK, "home.html", data)
}

// handleSettings renders the account settings page: environment variables,
// secrets shortcuts, API tokens, passkeys, language and logout.
func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusOK, "settings.html", s.settingsData(r))
}

// budgetViewFor reads the user's own spend ceiling and flattens the
// user-scope limit into display fields. A provider that cannot report
// budgets (shared mode) yields nil and the home page shows no card.
func (s *Server) budgetViewFor(ctx context.Context, userID string) *budgetView {
	budget, ok := s.manager.UserBudget(ctx, userID)
	if !ok {
		return nil
	}
	return budgetViewFrom(budget)
}

// budgetViewFrom flattens the user-scope limit into the fields the home page
// renders. A provider that does not enforce a per-user limit yields nil.
func budgetViewFrom(budget llmkey.KeyBudget) *budgetView {
	if !budget.Enforced || len(budget.Limits) == 0 {
		return nil
	}
	for _, limit := range budget.Limits {
		if limit.Scope != "user" {
			continue
		}
		view := &budgetView{
			UsedUSD:      limit.UsedUSD,
			LimitUSD:     limit.LimitUSD,
			RemainingUSD: limit.RemainingUSD,
		}
		if !limit.ResetsAt.IsZero() {
			view.ResetAt = limit.ResetsAt.Local().Format("2006-01-02 15:04")
		}
		return view
	}
	return nil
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
// entry points users click from the launcher. A stateless Basic-auth request
// routes straight to the aliased service with the alias prefix stripped and
// never changes the user's saved default.
func (s *Server) handleRootSwitch(def config.ServiceDef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session := sessionFrom(r)
		if session.AuthViaBasic {
			path := stripRootAlias(r.URL.Path, def.Aliases)
			req := r.Clone(context.WithValue(r.Context(), basicAliasServiceKey{}, def.Name))
			req.URL.Path = path
			req.URL.RawPath = ""
			s.handleProxy(w, req)
			return
		}
		// The permission and role gates run before the preference is
		// written so a member can never pin their root to a service they
		// may not open.
		if !s.allowsService(session, def) {
			data := s.viewDataFor(r, session)
			data.Error = s.tr(r, "error.service_forbidden", def.Title)
			s.render(w, r, http.StatusForbidden, "error.html", data)
			return
		}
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
			data := s.viewDataFor(r, session)
			data.Error = s.tr(r, "error.default_root")
			s.render(w, r, http.StatusInternalServerError, "error.html", data)
			return
		}
		_ = s.audit(r.Context(), session.UserID, "root_switch", def.Name, def.Name, "")
		http.Redirect(w, r, "/"+r.PathValue("rest"), http.StatusSeeOther)
	}
}

// resolveService maps a request to the service that should answer it.
// Path mounts always win. At the root, an explicit X-Niwari-Service header
// (API/automation) or the Basic-auth username service suffix wins over the
// session user's default root, which falls back to the global root_default
// service. matchedMount reports whether the service was reached through its
// own path mount (and therefore expects its prefix stripped before forwarding).
func (s *Server) resolveService(r *http.Request, session *store.Session) (config.ServiceDef, string, bool, string) {
	path := r.URL.Path
	if name := basicAliasServiceFrom(r); name != "" {
		// A Basic request through a root alias proxies straight to that
		// service; only the alias prefix was stripped from path.
		def, reason := s.explicitBasicService(name)
		return def, path, false, reason
	}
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
		// Proxy services have no per-instance credential to exchange, so
		// they accept header routing like basic container services; token
		// services still do not.
		if def.Kind != config.ServiceKindProxy && def.Auth != config.ServiceAuthBasic {
			return config.ServiceDef{}, "", false, "service " + name + " does not support header routing"
		}
		if !def.Enabled {
			return config.ServiceDef{}, "", false, "service " + name + " is disabled"
		}
		return def, path, false, ""
	}
	if name := basicServiceFrom(r); name != "" {
		def, reason := s.explicitBasicService(name)
		return def, path, false, reason
	}
	if session != nil && session.ViewAsUser != nil && session.ViewAsService != "" {
		// An admin opened a specific instance; keep routing the root to
		// that service while the view-as session is active.
		if def, ok := s.cfg.ServiceByName(session.ViewAsService); ok && def.RootCapable && def.Enabled && def.AllowsAnyRole(actorRoles(session)) {
			return def, path, false, ""
		}
	}
	if session != nil && effectiveUser(session).DefaultRoot != "" {
		if def, ok := s.cfg.ServiceByName(effectiveUser(session).DefaultRoot); ok && def.RootCapable && def.Enabled && def.AllowsAnyRole(actorRoles(session)) {
			return def, path, false, ""
		}
	}
	if def, ok := s.cfg.DefaultRoot(); ok && def.AllowsAnyRole(actorRoles(session)) {
		return def, path, false, ""
	}
	return config.ServiceDef{}, "", false, ""
}

// allowsService is the single service gate used by the launcher, aliases and
// the proxy: the actor needs service.open and one of their role names must be
// listed in the service definition (an empty list allows any signed-in user).
func (s *Server) allowsService(session *store.Session, def config.ServiceDef) bool {
	return sessionCan(session, perms.ServiceOpen) && def.AllowsAnyRole(actorRoles(session))
}

// actorRoles is the role set service access is decided on. It is always the
// signed-in user's own roles; the view-as target only changes whose containers
// are proxied, never what the actor may reach.
func actorRoles(session *store.Session) []string {
	if session == nil {
		return nil
	}
	return session.RoleNames
}

// stripRootAlias removes the longest matching root-service alias from path,
// mapping the bare alias to "/". It is used for stateless Basic-auth alias
// routing so the request keeps its original service prefix behavior.
func stripRootAlias(path string, aliases []string) string {
	best := ""
	for _, alias := range aliases {
		if path != alias && !strings.HasPrefix(path, alias+"/") {
			continue
		}
		if len(alias) > len(best) {
			best = alias
		}
	}
	if best == "" {
		return path
	}
	trimmed := strings.TrimPrefix(path, best)
	if trimmed == "" {
		return "/"
	}
	return trimmed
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
