package server

import (
	"io/fs"
	"net/http"

	"github.com/mijime-slops/niwari/internal/perms"
)

func (s *Server) routes(static fs.FS) *http.ServeMux {
	mux := http.NewServeMux()
	s.registerPublicRoutes(mux, static)
	s.registerHomeRoutes(mux)
	s.registerGoneRoutes(mux)
	s.registerAPIRoutes(mux)
	s.registerAdminRoutes(mux)
	s.registerDeployRoutes(mux)
	s.registerLegacyRedirectRoutes(mux)
	s.registerServiceRoutes(mux)
	return mux
}

func (s *Server) registerPublicRoutes(mux *http.ServeMux, static fs.FS) {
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
	mux.HandleFunc("GET /niwari/setup", s.handleSetupPage)
	mux.HandleFunc("POST /niwari/setup", s.handleSetup)
}

func (s *Server) registerHomeRoutes(mux *http.ServeMux) {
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
}

func (s *Server) registerGoneRoutes(mux *http.ServeMux) {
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
}

func (s *Server) registerAPIRoutes(mux *http.ServeMux) {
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
}

func (s *Server) registerAdminRoutes(mux *http.ServeMux) {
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
}

func (s *Server) registerDeployRoutes(mux *http.ServeMux) {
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
}

func (s *Server) registerLegacyRedirectRoutes(mux *http.ServeMux) {
	// Legacy gateway paths keep working through redirects so existing
	// bookmarks and already-handed-out setup links survive the move.
	legacy := http.HandlerFunc(redirectLegacy)
	mux.Handle("/login", legacy)
	mux.Handle("/home", legacy)
	mux.Handle("/setup", legacy)
	mux.Handle("/admin", legacy)
	mux.Handle("/admin/{rest...}", legacy)
	mux.Handle("/static/{rest...}", legacy)
}

func (s *Server) registerServiceRoutes(mux *http.ServeMux) {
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
}
