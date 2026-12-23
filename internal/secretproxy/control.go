package secretproxy

import (
	"encoding/json"
	"net"
	"net/http"
	"sort"
	"strings"
)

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
