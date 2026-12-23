package server

import (
	"context"
	"io"
	"net/http"
	"strings"

	"github.com/mijime-slops/niwari/internal/config"
	"github.com/mijime-slops/niwari/internal/llmkey"
	"github.com/mijime-slops/niwari/internal/perms"
	"github.com/mijime-slops/niwari/internal/store"
)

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
	if def, trimmed, ok := s.matchPathMount(path); ok {
		return def, trimmed, true, ""
	}
	// Root fallback. The header selects any enabled basic-auth service and
	// forwards the request path unchanged.
	if def, present, reason := s.resolveHeaderService(r); present {
		if reason != "" {
			return config.ServiceDef{}, "", false, reason
		}
		return def, path, false, ""
	}
	if name := basicServiceFrom(r); name != "" {
		def, reason := s.explicitBasicService(name)
		return def, path, false, reason
	}
	if def, ok := s.resolveSessionRoot(session); ok {
		return def, path, false, ""
	}
	return config.ServiceDef{}, "", false, ""
}

func (s *Server) matchPathMount(path string) (config.ServiceDef, string, bool) {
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
	if bestLen < 0 {
		return config.ServiceDef{}, "", false
	}
	return best, trimmed, true
}

func (s *Server) resolveHeaderService(r *http.Request) (config.ServiceDef, bool, string) {
	name := strings.TrimSpace(r.Header.Get(serviceHeader))
	if name == "" {
		return config.ServiceDef{}, false, ""
	}
	def, ok := s.cfg.ServiceByName(name)
	if !ok {
		return config.ServiceDef{}, true, "unknown service " + name
	}
	// Proxy services have no per-instance credential to exchange, so
	// they accept header routing like basic container services; token
	// services still do not.
	if def.Kind != config.ServiceKindProxy && def.Auth != config.ServiceAuthBasic {
		return config.ServiceDef{}, true, "service " + name + " does not support header routing"
	}
	if !def.Enabled {
		return config.ServiceDef{}, true, "service " + name + " is disabled"
	}
	return def, true, ""
}

func (s *Server) sessionRootService(session *store.Session, name string) (config.ServiceDef, bool) {
	def, ok := s.cfg.ServiceByName(name)
	if !ok || !def.RootCapable || !def.Enabled || !def.AllowsAnyRole(actorRoles(session)) {
		return config.ServiceDef{}, false
	}
	return def, true
}

func (s *Server) resolveSessionRoot(session *store.Session) (config.ServiceDef, bool) {
	if session != nil && session.ViewAsUser != nil && session.ViewAsService != "" {
		// An admin opened a specific instance; keep routing the root to
		// that service while the view-as session is active.
		if def, ok := s.sessionRootService(session, session.ViewAsService); ok {
			return def, true
		}
	}
	if session != nil && effectiveUser(session).DefaultRoot != "" {
		if def, ok := s.sessionRootService(session, effectiveUser(session).DefaultRoot); ok {
			return def, true
		}
	}
	if def, ok := s.cfg.DefaultRoot(); ok && def.AllowsAnyRole(actorRoles(session)) {
		return def, true
	}
	return config.ServiceDef{}, false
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
