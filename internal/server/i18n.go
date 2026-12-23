package server

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// languageCookieName stores the language chosen from the UI. It is separate
// from the session so the login and setup pages can be localized too.
const languageCookieName = "niwari_lang"

const defaultLanguage = "ja"

// translate looks a key up in the requested language and falls back to the
// default (Japanese) catalog for unsupported languages. args are applied with
// fmt.Sprintf.
func translate(lang, key string, args ...any) string {
	entry, ok := translations[key]
	if !ok {
		return key
	}
	message := entry.ja
	if lang == "en" {
		message = entry.en
	}
	if len(args) == 0 {
		return message
	}
	return fmt.Sprintf(message, args...)
}

// normalizeLanguage maps an arbitrary language tag or cookie value to one of
// the supported language codes.
func normalizeLanguage(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return ""
	}
	if idx := strings.IndexAny(value, "-_"); idx >= 0 {
		value = value[:idx]
	}
	switch value {
	case "ja", "jp":
		return "ja"
	case "en":
		return "en"
	}
	return ""
}

// languageFrom picks the effective language for a request: an explicit
// choice in the cookie wins, then the browser's Accept-Language header, then
// Japanese.
func languageFrom(r *http.Request) string {
	if cookie, err := r.Cookie(languageCookieName); err == nil {
		if lang := normalizeLanguage(cookie.Value); lang != "" {
			return lang
		}
	}
	if lang := languageFromAcceptHeader(r.Header.Get("Accept-Language")); lang != "" {
		return lang
	}
	return defaultLanguage
}

// languageFromAcceptHeader parses enough of Accept-Language to support the
// two catalogs: it respects q-values and prefers the first tag on a tie.
func languageFromAcceptHeader(header string) string {
	best := ""
	bestQ := -1.0
	for _, part := range strings.Split(header, ",") {
		fields := strings.Split(strings.TrimSpace(part), ";")
		lang := normalizeLanguage(fields[0])
		if lang == "" {
			continue
		}
		q := 1.0
		for _, param := range fields[1:] {
			param = strings.TrimSpace(param)
			if !strings.HasPrefix(param, "q=") {
				continue
			}
			if parsed, err := strconv.ParseFloat(strings.TrimPrefix(param, "q="), 64); err == nil {
				q = parsed
			}
		}
		if q <= 0 {
			continue
		}
		if q > bestQ {
			best, bestQ = lang, q
		}
	}
	return best
}

// tr is the request-scoped translation helper for handlers.
func (s *Server) tr(r *http.Request, key string, args ...any) string {
	return translate(languageFrom(r), key, args...)
}

func (s *Server) setLanguageCookie(w http.ResponseWriter, lang string) {
	http.SetCookie(w, &http.Cookie{
		Name: languageCookieName, Value: lang, Path: "/", MaxAge: 365 * 24 * 60 * 60,
		HttpOnly: true, Secure: s.cfg.CookieSecure, SameSite: http.SameSiteLaxMode,
	})
}

// handleLanguage persists an explicit language choice and sends the browser
// back to the page it came from.
func (s *Server) handleLanguage(w http.ResponseWriter, r *http.Request) {
	lang := normalizeLanguage(r.URL.Query().Get("lang"))
	if lang == "" {
		lang = defaultLanguage
	}
	s.setLanguageCookie(w, lang)
	http.Redirect(w, r, languageReturnPath(r.URL.Query().Get("next")), http.StatusSeeOther)
}

// languageReturnPath only accepts gateway-local absolute paths, so the
// language switch cannot be used as an open redirect.
func languageReturnPath(next string) string {
	if next == "" {
		return "/niwari/home"
	}
	parsed, err := url.Parse(next)
	if err != nil || parsed.Scheme != "" || parsed.Host != "" || strings.ContainsAny(parsed.Path, "\\") {
		return "/niwari/home"
	}
	for _, segment := range strings.Split(parsed.Path, "/") {
		if segment == ".." || segment == "." {
			return "/niwari/home"
		}
	}
	if parsed.Path != "/niwari" && !strings.HasPrefix(parsed.Path, "/niwari/") {
		return "/niwari/home"
	}
	return parsed.RequestURI()
}

// languageNextPath is the page to return to after switching language. GET
// pages return to themselves; responses rendered for a POST fall back to the
// referring gateway page so the browser does not try to repeat the POST with
// GET.
func languageNextPath(r *http.Request) string {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		if isGatewayPage(r.URL.Path) {
			return r.URL.RequestURI()
		}
	}
	if referer, err := url.Parse(r.Referer()); err == nil && referer.Scheme == "" && referer.Host == "" && isGatewayPage(referer.Path) {
		return referer.RequestURI()
	}
	switch {
	case strings.HasPrefix(r.URL.Path, "/niwari/admin"):
		return "/niwari/admin"
	case r.URL.Path == "/niwari/login":
		return "/niwari/login"
	case r.URL.Path == "/niwari/setup":
		return "/niwari/setup"
	default:
		return "/niwari/home"
	}
}

// T translates a key in the page's language. Templates call it as
// {{.T "key"}}.
func (d viewData) T(key string) string {
	return translate(d.Lang, key)
}

// TF is T with fmt.Sprintf arguments: {{.TF "admin.users.count" (len .Users)}}.
func (d viewData) TF(key string, args ...any) string {
	return translate(d.Lang, key, args...)
}
