package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/store"
)

// The Otari dashboard is a SPA that builds every asset, API and navigation
// URL as an absolute path from the origin root (/assets, /api/v1,
// /organization/provider-keys). Mounting it under a sub-path would break all
// of them, so it gets a whole listener of its own: every path on this port is
// forwarded to the Otari origin unchanged, and only Niwari administrators
// reach it at all. Expose it with:
//
//	tailscale serve --bg --https=<port> 127.0.0.1:<OtariProxyAddr>
//
// The dashboard keeps its own operator sign-in behind the Niwari gate.

// requireOtariAdmin authenticates the Niwari session on the dashboard proxy
// listener. A browser without one is sent to the gateway's login page on the
// main port; a signed-in non-admin gets a bare refusal because the gateway
// chrome (templates, static files) is not served on this listener.
func (s *Server) requireOtariAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session, err := s.currentSession(r)
		if err != nil {
			http.Redirect(w, r, strings.TrimRight(s.cfg.BaseURL, "/")+"/niwari/login", http.StatusSeeOther)
			return
		}
		if session.User.Role != auth.RoleAdmin {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("Niwari administrator access is required.\n"))
			return
		}
		r = r.WithContext(contextWithSession(r, session))
		next(w, r)
	}
}

// contextWithSession carries the resolved session the way the main listener
// does, so handlers on the dashboard proxy listener can use sessionFrom.
func contextWithSession(r *http.Request, session *store.Session) context.Context {
	return context.WithValue(r.Context(), sessionKey{}, session)
}

// handleOtariProxy forwards one request to the Otari origin. The Niwari
// session cookie is stripped before forwarding (it is a gateway secret), and
// the Otari dashboard session cookie is left alone: it is the dashboard's own
// credential and what keeps the operator signed in.
func (s *Server) handleOtariProxy(w http.ResponseWriter, r *http.Request) {
	origin := s.otariOrigin
	if origin == nil {
		http.Error(w, "the Otari dashboard proxy is not configured", http.StatusBadGateway)
		return
	}
	s.ensureOtariSession(w, r)
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = origin.Scheme
			pr.Out.URL.Host = origin.Host
			// Otari's own routes answer every path; drop the
			// gateway-internal prefixes so the dashboard can use
			// them freely.
			if strings.HasPrefix(pr.Out.URL.Path, "/niwari/") {
				pr.Out.URL.Path = "/"
				pr.Out.URL.RawPath = ""
			}
			proxyCookies(pr.Out.Header)
			pr.Out.Header.Del("X-CSRF-Token")
			pr.SetXForwarded()
			// As in the service proxy: honor the scheme the TLS
			// terminator reports rather than the direct
			// connection's.
			pr.Out.Header.Set("X-Forwarded-Proto", forwardedProto(pr.In))
		},
		FlushInterval: -1,
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		s.log.Warn("otari dashboard proxy error", "path", r.URL.Path, "error", err)
		http.Error(w, "the Otari dashboard is unreachable", http.StatusBadGateway)
	}
	proxy.ServeHTTP(w, r)
}

// proxyCookies removes the gateway session cookies from a forwarded request;
// every other cookie (the Otari dashboard session above all) is passed
// through untouched.
func proxyCookies(header http.Header) {
	values := header.Values("Cookie")
	if len(values) == 0 {
		return
	}
	drop := map[string]bool{sessionCookieName: true}
	for _, name := range legacySessionCookieNames {
		drop[name] = true
	}
	kept := make([]string, 0, len(values))
	for _, value := range values {
		for _, part := range strings.Split(value, ";") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			name := strings.TrimSpace(strings.SplitN(part, "=", 2)[0])
			if !drop[name] {
				kept = append(kept, part)
			}
		}
	}
	header.Del("Cookie")
	if len(kept) > 0 {
		header.Set("Cookie", strings.Join(kept, "; "))
	}
}

// parseOtariOrigin validates and normalizes the dashboard upstream address.
func parseOtariOrigin(raw string) (*url.URL, error) {
	origin, err := url.Parse(raw)
	if err != nil || origin.Host == "" || (origin.Scheme != "http" && origin.Scheme != "https") {
		return nil, fmt.Errorf("Otari origin must be an absolute http or https URL")
	}
	return origin, nil
}

// ensureOtariSession keeps the admin's browser holding a working Otari
// dashboard session without a visible sign-in. On every page navigation it
// probes the session the browser presents (or the lack of one) with a cheap
// profile read; when that answers 401, Niwari signs in server-side with the
// configured operator credentials and hands the resulting session cookie to
// the browser on the same response. Without credentials — or when Otari
// refuses them — nothing is injected and the dashboard shows its own
// sign-in page, exactly as before.
func (s *Server) ensureOtariSession(w http.ResponseWriter, r *http.Request) {
	credential := s.otariCredential()
	if credential == nil || !isNavigation(r) {
		return
	}
	valid, err := s.otariSessionValid(r)
	if err != nil {
		s.log.Warn("otari session probe failed; forwarding without auto sign-in", "error", err)
		return
	}
	if valid {
		return
	}
	cookies, err := s.otariSignIn(r, credential)
	if err != nil {
		s.log.Warn("otari auto sign-in failed; the dashboard will show its own sign-in page", "error", err)
		return
	}
	for _, cookie := range cookies {
		w.Header().Add("Set-Cookie", cookie)
	}
	s.log.Info("signed the administrator into the Otari dashboard", "remote", s.clientIP(r))
}

// otariCredential picks the credential for the auto sign-in: the operator
// account when configured (a deployment claimed through the setup link only
// accepts it), else the master key (only before the deployment is claimed).
func (s *Server) otariCredential() map[string]any {
	if s.cfg.OtariSigninEmail != "" && s.cfg.OtariSigninPass != "" {
		return map[string]any{"email": s.cfg.OtariSigninEmail, "password": s.cfg.OtariSigninPass}
	}
	if s.cfg.OtariMasterKey != "" {
		return map[string]any{"master_key": s.cfg.OtariMasterKey}
	}
	return nil
}

// otariSessionValid reports whether the cookies the browser presented hold a
// working dashboard session. An unreachable Otari is an error; the caller
// then leaves the request alone rather than guessing.
func (s *Server) otariSessionValid(r *http.Request) (bool, error) {
	ctx, cancel := context.WithTimeout(r.Context(), otariSigninTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.otariOrigin.String()+"/api/v1/auth/profile", nil)
	if err != nil {
		return false, err
	}
	header := req.Header
	for _, value := range r.Header.Values("Cookie") {
		header.Add("Cookie", value)
	}
	proxyCookies(header)
	req.Header.Set("X-Forwarded-Proto", forwardedProto(r))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	switch {
	case resp.StatusCode == http.StatusOK:
		return true, nil
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return false, nil
	default:
		return false, fmt.Errorf("otari profile probe answered %s", resp.Status)
	}
}

// otariSignIn exchanges a credential for a dashboard session and returns the
// Set-Cookie headers Otari issued. The credential never reaches the browser.
func (s *Server) otariSignIn(r *http.Request, credential map[string]any) ([]string, error) {
	payload, err := json.Marshal(credential)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(r.Context(), otariSigninTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.otariOrigin.String()+"/api/v1/auth/session", bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	// Otari marks the session cookie Secure when it believes the browser is
	// on HTTPS; mirror what the administrator's connection actually used.
	req.Header.Set("X-Forwarded-Proto", forwardedProto(r))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("otari sign-in answered %s", resp.Status)
	}
	cookies := resp.Header.Values("Set-Cookie")
	if len(cookies) == 0 {
		return nil, fmt.Errorf("otari sign-in set no session cookie")
	}
	return cookies, nil
}

// otariSigninTimeout bounds the two control calls of the auto sign-in so a
// slow or stuck Otari cannot hang a page navigation behind it.
const otariSigninTimeout = 10 * time.Second
