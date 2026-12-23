package server

import (
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/mijime-slops/niwari/internal/deploy"
	"github.com/mijime-slops/niwari/internal/store"
)

var templateNames = []string{
	"login.html", "setup.html", "home.html", "settings.html", "admin.html",
	"admin_users.html", "admin_audit.html", "admin_access.html", "admin_user.html",
	"admin_roles.html", "admin_approvals.html", "error.html", "transfer.html",
	"deploy.html", "secrets.html", "env.html",
}

func templateFuncs() template.FuncMap {
	return template.FuncMap{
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
}

func parseTemplates() (map[string]*template.Template, error) {
	funcs := templateFuncs()
	templates := make(map[string]*template.Template, len(templateNames))
	for _, name := range templateNames {
		tmpl, err := template.New("root").Funcs(funcs).ParseFS(assets, "templates/components.html", "templates/base.html", "templates/"+name)
		if err != nil {
			return nil, fmt.Errorf("parse template %s: %w", name, err)
		}
		templates[name] = tmpl
	}
	return templates, nil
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
