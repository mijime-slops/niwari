package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/config"
	"github.com/mijime-slops/niwari/internal/store"
)

// basicServiceKey carries the optional root service selected by a Basic-auth
// username suffix (user@service or user+service) from the proxy auth gate to
// service resolution. basicAliasServiceKey marks a root-alias Basic request:
// the alias's service wins even if the alias-stripped path resembles a mount.
type basicServiceKey struct{}

type basicAliasServiceKey struct{}

func basicServiceFrom(r *http.Request) string {
	value, _ := r.Context().Value(basicServiceKey{}).(string)
	return value
}

func basicAliasServiceFrom(r *http.Request) string {
	value, _ := r.Context().Value(basicAliasServiceKey{}).(string)
	return value
}

// explicitBasicService resolves an enabled root service named by a Basic-auth
// suffix or root alias.
func (s *Server) explicitBasicService(name string) (config.ServiceDef, string) {
	def, ok := s.cfg.ServiceByName(name)
	if !ok {
		return config.ServiceDef{}, "unknown service " + name
	}
	if !def.Enabled {
		return config.ServiceDef{}, "service " + name + " is disabled"
	}
	if !def.RootCapable {
		return config.ServiceDef{}, "service " + name + " is not a root service; use its path"
	}
	return def, ""
}

// isBasicAuthRequest reports whether the request carries an HTTP Basic
// Authorization header. A malformed Basic header is still treated as Basic so
// it fails closed instead of falling through to cookie authentication.
func isBasicAuthRequest(r *http.Request) bool {
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	scheme, _, _ := strings.Cut(header, " ")
	return strings.EqualFold(scheme, "Basic")
}

// parseBasicCredential decodes one Basic Authorization header. The username
// is a Niwari account plus an optional root service suffix ("user@service" or
// "user+service"); the password is an API token. Account passwords are
// rejected by lookup because only token hashes resolve.
func parseBasicCredential(header string) (username, service, password string, ok bool) {
	header = strings.TrimSpace(header)
	scheme, encoded, found := strings.Cut(header, " ")
	if !found || !strings.EqualFold(scheme, "Basic") {
		return "", "", "", false
	}
	encoded = strings.TrimSpace(encoded)
	if encoded == "" {
		return "", "", "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(encoded)
		if err != nil {
			return "", "", "", false
		}
	}
	rawUser, password, found := strings.Cut(string(decoded), ":")
	if !found || rawUser == "" || password == "" || len(password) > 4096 {
		return "", "", "", false
	}
	username = rawUser
	if idx := strings.IndexAny(rawUser, "@+"); idx >= 0 {
		if idx == 0 || idx == len(rawUser)-1 {
			return "", "", "", false
		}
		username = rawUser[:idx]
		service = strings.ToLower(rawUser[idx+1:])
		if strings.ContainsAny(service, "@+") {
			return "", "", "", false
		}
	}
	return username, service, password, username != ""
}

// sessionFromBasicAuth authenticates a Basic entry for the proxy routes. The
// username must name the active owner of the presented API token; account
// passwords and another user's token never authenticate. Permissions are
// resolved from the user's current roles on every request, like Bearer tokens.
func (s *Server) sessionFromBasicAuth(r *http.Request) (*store.Session, string, error) {
	username, service, password, ok := parseBasicCredential(r.Header.Get("Authorization"))
	if !ok {
		return nil, "", store.ErrInvalidToken
	}
	user, err := s.store.GetUserByUsername(r.Context(), username)
	if err != nil || user.Status != auth.StatusActive {
		return nil, "", store.ErrInvalidToken
	}
	token, err := s.store.GetAPITokenByTokenHash(r.Context(), auth.HashToken(password))
	if err != nil || token.UserID != user.ID {
		return nil, "", store.ErrInvalidToken
	}
	nowTS := time.Now().Unix()
	if token.LastUsedAt == 0 || nowTS-token.LastUsedAt >= 60 {
		if err := s.store.TouchAPIToken(r.Context(), token.ID, nowTS); err != nil {
			s.log.Warn("touch api token failed", "token", token.ID, "error", err)
		}
	}
	session := &store.Session{
		ID: "basic_" + token.ID, UserID: user.ID, User: user,
		AuthViaToken: true, AuthViaBasic: true, ExpiresAt: token.ExpiresAt,
	}
	s.resolveAccess(r.Context(), session)
	return session, service, nil
}

// auditBasicAccess records one proxied request authenticated with Basic. It
// never records the Authorization header or token value: only the method,
// path, remote address and resolution result are kept.
func (s *Server) auditBasicAccess(r *http.Request, session *store.Session, def config.ServiceDef, result string) {
	detail := fmt.Sprintf("method=%s; path=%s; remote=%s; result=%s", r.Method, r.URL.Path, s.clientIP(r), result)
	_ = s.access(r.Context(), session.UserID, "basic_auth_access", def.Name, def.Title, detail)
}

// auditBasicRejected records a Basic authentication attempt that did not
// resolve to an active API token. It deliberately omits the username,
// token and Authorization header.
func (s *Server) auditBasicRejected(r *http.Request) {
	detail := fmt.Sprintf("method=%s; path=%s; remote=%s; result=unauthenticated", r.Method, r.URL.Path, s.clientIP(r))
	_ = s.access(r.Context(), "", "basic_auth_rejected", "", "", detail)
}

type availableService struct {
	Name  string   `json:"name"`
	Title string   `json:"title,omitempty"`
	Path  string   `json:"path"`
	Root  bool     `json:"root,omitempty"`
	Alias []string `json:"aliases,omitempty"`
}

// availableServices lists the services the authenticated user may open, using
// the same filters as the home launcher. It backs the no-default response so
// an app can show or configure an explicit service without a browser session.
func (s *Server) availableServices(ctx context.Context, session *store.Session) []availableService {
	services := make([]availableService, 0)
	for _, def := range s.cfg.Services {
		if !def.Enabled || !s.allowsService(session, def) {
			continue
		}
		// A root service without an alias has no entry URL on the home
		// page, so it is not offered as a selectable service either.
		if def.RootCapable && len(def.Aliases) == 0 {
			continue
		}
		if def.Kind != config.ServiceKindProxy {
			service, err := s.store.GetServiceByName(ctx, def.Name)
			if err != nil || !service.Enabled {
				continue
			}
		}
		entry := def.Path
		if def.RootCapable {
			entry = def.Aliases[0]
		}
		services = append(services, availableService{
			Name: def.Name, Title: def.Title, Path: entry,
			Root: def.RootCapable, Alias: def.Aliases,
		})
	}
	return services
}

// writeNoDefaultService answers a successfully authenticated Basic request
// when neither the user nor the gateway has a usable default root service.
// Authentication succeeded, so this is 404 (not 401) with the accessible
// service list so the caller can pick an explicit service.
func (s *Server) writeNoDefaultService(w http.ResponseWriter, r *http.Request, session *store.Session) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNotFound)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error":    "no default service is configured",
		"services": s.availableServices(r.Context(), session),
	})
}
