package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// The Otari dashboard is a SPA that builds every asset, API and navigation
// URL as an absolute path from the origin root (/assets, /api/v1), so it can
// only ever be served at the root of an origin. It is therefore a root
// proxy service: administrators open /otari, which makes the dashboard
// their default root, and every root request is forwarded to the Otari
// origin unchanged. NIWARI_OTARI_SIGNIN_EMAIL/_PASSWORD keep the sign-in
// invisible: on every page navigation the gateway probes the session the
// browser presents and, when Otari answers 401, signs in server-side and
// hands the resulting session cookie back on the same response.

// ensureOtariSession keeps the admin's browser holding a working Otari
// dashboard session without a visible sign-in. On every page navigation it
// probes the session the browser presents (or the lack of one) with a
// cheap profile read; when that answers 401, Niwari signs in server-side
// with the configured operator credentials and hands the resulting session
// cookie to the browser on the same response. Without credentials — or when
// Otari refuses them — nothing is injected and the dashboard shows its own
// sign-in page, exactly as before.
func (s *Server) ensureOtariSession(w http.ResponseWriter, r *http.Request, origin *url.URL) {
	credential := s.manager.DashboardCredential()
	if credential == nil || !isNavigation(r) {
		return
	}
	valid, err := s.otariSessionValid(r, origin)
	if err != nil {
		s.log.Warn("otari session probe failed; forwarding without auto sign-in", "error", err)
		return
	}
	if valid {
		return
	}
	cookies, err := s.otariSignIn(r, origin, credential)
	if err != nil {
		s.log.Warn("otari auto sign-in failed; the dashboard will show its own sign-in page", "error", err)
		return
	}
	for _, cookie := range cookies {
		w.Header().Add("Set-Cookie", cookie)
	}
	s.log.Info("signed the administrator into the Otari dashboard", "remote", s.clientIP(r))
}

// otariSessionValid reports whether the cookies the browser presented hold
// a working dashboard session. An unreachable Otari is an error; the caller
// then leaves the request alone rather than guessing.
func (s *Server) otariSessionValid(r *http.Request, origin *url.URL) (bool, error) {
	ctx, cancel := context.WithTimeout(r.Context(), otariSigninTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin.String()+"/api/v1/auth/profile", nil)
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
func (s *Server) otariSignIn(r *http.Request, origin *url.URL, credential map[string]any) ([]string, error) {
	payload, err := json.Marshal(credential)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(r.Context(), otariSigninTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+"/api/v1/auth/session", bytes.NewReader(payload))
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
