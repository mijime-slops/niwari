package secretproxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/ids"
	"github.com/mijime-slops/niwari/internal/store"
)

type proxyFixture struct {
	t      *testing.T
	dir    string
	db     *store.DB
	cipher *auth.Cipher
	svc    *Service
	caPool *x509.CertPool
	users  map[string]string // username -> userID
}

func newFixture(t *testing.T, makeConfig func(host string) string) (*proxyFixture, *httptest.Server, *upstreamRecorder) {
	t.Helper()
	rec := &upstreamRecorder{}
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	t.Cleanup(upstream.Close)

	host := upstream.Listener.Addr().String()
	cfg, err := ParseConfig([]byte(makeConfig(host)))
	if err != nil {
		t.Fatalf("parse config: %v", err)
	}

	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "gateway.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	cipher, err := auth.LoadCipher(filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(cfg, Options{StateDir: filepath.Join(dir, "niwac"), ListenAddr: "127.0.0.1:0", AdvertiseHost: "127.0.0.1"}, db, cipher, nil)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(upstream.Certificate())
	svc.SetUpstreamRootCAs(roots)
	if err := svc.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = svc.Close(ctx)
	})

	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(svc.CAPEM()) {
		t.Fatal("failed to load proxy CA")
	}
	f := &proxyFixture{t: t, dir: dir, db: db, cipher: cipher, svc: svc, caPool: caPool, users: map[string]string{}}
	for _, name := range []string{"alice", "bob"} {
		f.addUser(name)
	}
	return f, upstream, rec
}

func (f *proxyFixture) addUser(name string) string {
	f.t.Helper()
	id, err := ids.New("usr")
	if err != nil {
		f.t.Fatal(err)
	}
	hash, err := auth.HashPassword("password-123")
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err := f.db.CreateUser(context.Background(), store.User{
		ID: id, Username: name, PasswordHash: hash, Role: auth.RoleMember, Status: auth.StatusActive,
	}); err != nil {
		f.t.Fatal(err)
	}
	if err := f.db.PutUserEnvVar(context.Background(), store.UserEnvVar{UserID: id, Key: "GIT_AUTHOR_NAME", Value: name + " " + name, UpdatedBy: id}); err != nil {
		f.t.Fatal(err)
	}
	f.users[name] = id
	return id
}

func (f *proxyFixture) putSecret(userID, name, value string) {
	f.t.Helper()
	f.putSecretDisabled(userID, name, value, false)
}

func (f *proxyFixture) putSecretDisabled(userID, name, value string, disabled bool) {
	f.t.Helper()
	enc, err := f.cipher.Encrypt(value)
	if err != nil {
		f.t.Fatal(err)
	}
	id, err := ids.New("sec")
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err := f.db.PutUserSecret(context.Background(), store.UserSecret{
		ID: id, UserID: userID, Name: name, Kind: DefaultSecretKind, ValueEnc: enc,
		RegisteredBy: userID, RegisteredByAdmin: false,
	}); err != nil {
		f.t.Fatal(err)
	}
	if disabled {
		if err := f.db.SetUserSecretDisabled(context.Background(), userID, name, true); err != nil {
			f.t.Fatal(err)
		}
	}
}

func (f *proxyFixture) client(userID string, timeout time.Duration) *http.Client {
	f.t.Helper()
	return f.clientWithRoots(userID, f.caPool, timeout)
}

func (f *proxyFixture) clientWithRoots(userID string, roots *x509.CertPool, timeout time.Duration) *http.Client {
	f.t.Helper()
	proxyURL, err := url.Parse(f.svc.ClientURL(userID))
	if err != nil {
		f.t.Fatal(err)
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(proxyURL),
			ForceAttemptHTTP2: false,
			TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		},
	}
}

type upstreamRecorder struct {
	mu      sync.Mutex
	calls   int
	headers []http.Header
	method  string
	path    string
}

func (u *upstreamRecorder) record(r *http.Request) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.calls++
	u.headers = append(u.headers, r.Header.Clone())
	u.method = r.Method
	u.path = r.URL.Path
}

func (u *upstreamRecorder) snapshot() (calls int, last http.Header, method, path string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.headers) > 0 {
		last = u.headers[len(u.headers)-1]
	}
	return u.calls, last, u.method, u.path
}

func (u *upstreamRecorder) count() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.calls
}

func routeConfig(host, extraRoute string) string {
	return fmt.Sprintf(`
approval_timeout = "3s"
approval_window = "10m"

[[secrets]]
name = "api_token"
kind = "bearer"

[[routes]]
name = "example-api"
secret = "api_token"
host = %q
paths = ["/v1/*"]
methods = ["GET", "POST"]
inject = { header = "Authorization", format = "Bearer {secret}" }
approval = "none"
audit = true
%s
`, host, extraRoute)
}

func getStatus(t *testing.T, client *http.Client, target string) (int, string) {
	t.Helper()
	resp, err := client.Get(target)
	if err != nil {
		t.Fatalf("GET %s: %v", target, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func TestProxyInjectsHeaderOnlyForMatchingRouteAndAuditsWithoutValue(t *testing.T) {
	const secretValue = "very-secret-value-xyz"
	var upstreamHost string
	f, _, rec := newFixture(t, func(host string) string {
		upstreamHost = host
		return routeConfig(host, "")
	})
	alice := f.users["alice"]
	f.putSecret(alice, "api_token", secretValue)

	client := f.client(alice, 5*time.Second)
	status, body := getStatus(t, client, "https://"+upstreamHost+"/v1/items?q=1")
	if status != http.StatusOK || body != "upstream-ok" {
		t.Fatalf("proxied response = %d %q", status, body)
	}
	calls, header, method, path := rec.snapshot()
	if calls != 1 || method != "GET" || path != "/v1/items" {
		t.Fatalf("upstream saw calls=%d method=%q path=%q", calls, method, path)
	}
	if got := header.Get("Authorization"); got != "Bearer "+secretValue {
		t.Fatalf("injected header = %q", got)
	}
	if header.Get("Proxy-Authorization") != "" {
		t.Fatal("proxy credentials leaked upstream")
	}

	// Unmatched path is denied by default and never reaches upstream.
	deniedStatus, deniedBody := getStatus(t, client, "https://"+upstreamHost+"/other")
	if deniedStatus != http.StatusForbidden || !strings.Contains(deniedBody, "denied") {
		t.Fatalf("unmatched path response = %d %q", deniedStatus, deniedBody)
	}
	if rec.count() != 1 {
		t.Fatalf("denied request reached upstream: calls=%d", rec.count())
	}

	// Unmatched method is denied too.
	req, _ := http.NewRequest(http.MethodDelete, "https://"+upstreamHost+"/v1/items", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unmatched method status = %d", resp.StatusCode)
	}
	if rec.count() != 1 {
		t.Fatal("method-denied request reached upstream")
	}

	logs, err := f.db.ListAccess(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	var requests, denied int
	for _, entry := range logs {
		for _, forbidden := range []string{secretValue, "Bearer " + secretValue, "Authorization"} {
			if strings.Contains(entry.Detail, forbidden) {
				t.Fatalf("audit detail leaked secret data: %q", entry.Detail)
			}
		}
		switch entry.Action {
		case "secret_request":
			requests++
			if entry.UserID != alice || entry.Target != upstreamHost || entry.TargetName != upstreamHost {
				t.Fatalf("secret_request audit identity = %+v", entry)
			}
			if !strings.Contains(entry.Detail, "secret=api_token") || !strings.Contains(entry.Detail, "method=GET") ||
				!strings.Contains(entry.Detail, "path=/v1/items") || !strings.Contains(entry.Detail, "status=200") {
				t.Fatalf("secret_request audit detail = %q", entry.Detail)
			}
		case "secret_proxy_denied":
			denied++
			if !strings.Contains(entry.Detail, "status=403") {
				t.Fatalf("denied audit detail = %q", entry.Detail)
			}
		}
	}
	if requests != 1 || denied != 2 {
		t.Fatalf("audit counts requests=%d denied=%d logs=%+v", requests, denied, logs)
	}
}

func TestProxyUsesEachUsersOwnSecretAndDeniesMissingOrDisabled(t *testing.T) {
	var upstreamHost string
	f, _, rec := newFixture(t, func(host string) string {
		upstreamHost = host
		return routeConfig(host, "")
	})
	alice, bob := f.users["alice"], f.users["bob"]
	f.putSecret(alice, "api_token", "alice-value")
	// Bob has the same secret name with a different value.
	f.putSecret(bob, "api_token", "bob-value")

	aliceClient := f.client(alice, 5*time.Second)
	bobClient := f.client(bob, 5*time.Second)
	if status, _ := getStatus(t, aliceClient, "https://"+upstreamHost+"/v1/x"); status != 200 {
		t.Fatalf("alice status = %d", status)
	}
	_, header, _, _ := rec.snapshot()
	if header.Get("Authorization") != "Bearer alice-value" {
		t.Fatalf("alice header = %q", header.Get("Authorization"))
	}
	if status, _ := getStatus(t, bobClient, "https://"+upstreamHost+"/v1/x"); status != 200 {
		t.Fatalf("bob status = %d", status)
	}
	_, header, _, _ = rec.snapshot()
	if header.Get("Authorization") != "Bearer bob-value" {
		t.Fatalf("bob header = %q", header.Get("Authorization"))
	}

	// A user without the secret cannot borrow another user's value.
	carol := f.addUser("carol")
	carolClient := f.client(carol, 5*time.Second)
	status, body := getStatus(t, carolClient, "https://"+upstreamHost+"/v1/x")
	if status != http.StatusForbidden || !strings.Contains(body, "unavailable") {
		t.Fatalf("carol response = %d %q", status, body)
	}
	if rec.count() != 2 {
		t.Fatalf("unauthenticated secret request reached upstream: calls=%d", rec.count())
	}

	// Disabling a secret stops injection immediately.
	if err := f.db.SetUserSecretDisabled(context.Background(), alice, "api_token", true); err != nil {
		t.Fatal(err)
	}
	status, body = getStatus(t, aliceClient, "https://"+upstreamHost+"/v1/x")
	if status != http.StatusForbidden || !strings.Contains(body, "unavailable") {
		t.Fatalf("disabled secret response = %d %q", status, body)
	}
	if rec.count() != 2 {
		t.Fatal("disabled secret was injected")
	}

	// Proxy tokens are per user and cannot be swapped.
	if f.svc.Token(alice) == f.svc.Token(bob) || f.svc.Token(alice) == "" {
		t.Fatal("proxy tokens are not unique per user")
	}
}

func TestProxyOverwriteTakesEffectAndCorruptCiphertextFailsClosed(t *testing.T) {
	const oldValue, newValue = "old-secret-value", "new-secret-value"
	var upstreamHost string
	f, _, rec := newFixture(t, func(host string) string {
		upstreamHost = host
		return routeConfig(host, "")
	})
	alice := f.users["alice"]
	f.putSecret(alice, "api_token", oldValue)
	client := f.client(alice, 5*time.Second)
	target := "https://" + upstreamHost + "/v1/overwrite"

	if status, body := getStatus(t, client, target); status != http.StatusOK || body != "upstream-ok" {
		t.Fatalf("old value request = %d %q", status, body)
	}
	f.putSecret(alice, "api_token", newValue)
	if status, body := getStatus(t, client, target); status != http.StatusOK || body != "upstream-ok" {
		t.Fatalf("overwritten value request = %d %q", status, body)
	}
	_, header, _, _ := rec.snapshot()
	if header.Get("Authorization") != "Bearer "+newValue {
		t.Fatalf("overwritten header = %q", header.Get("Authorization"))
	}

	// A ciphertext that cannot be decrypted must not reach upstream, and its
	// raw stored bytes must not leak into the audit trail.
	encID, err := ids.New("sec")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.PutUserSecret(context.Background(), store.UserSecret{
		ID: encID, UserID: alice, Name: "api_token", Kind: DefaultSecretKind,
		ValueEnc: "corrupt-ciphertext-material", RegisteredBy: alice,
	}); err != nil {
		t.Fatal(err)
	}
	status, body := getStatus(t, client, target)
	if status != http.StatusInternalServerError || !strings.Contains(body, "unavailable") {
		t.Fatalf("corrupt ciphertext response = %d %q", status, body)
	}
	if rec.count() != 2 {
		t.Fatalf("corrupt ciphertext reached upstream: calls=%d", rec.count())
	}

	// Plain HTTP requests are not tunneled: this is an HTTPS-only proxy.
	plainStatus, _ := getStatus(t, client, "http://"+upstreamHost+"/v1/plain")
	if plainStatus != http.StatusForbidden {
		t.Fatalf("plain HTTP request status = %d", plainStatus)
	}
	if rec.count() != 2 {
		t.Fatal("plain HTTP request reached upstream")
	}

	logs, err := f.db.ListAccess(context.Background(), 200)
	if err != nil {
		t.Fatal(err)
	}
	var decryptFailures int
	for _, entry := range logs {
		for _, secret := range []string{oldValue, newValue, "corrupt-ciphertext-material", "Authorization"} {
			if strings.Contains(entry.Detail, secret) {
				t.Fatalf("audit detail leaked %q: %q", secret, entry.Detail)
			}
		}
		if entry.Action == "secret_request" && strings.Contains(entry.Detail, "secret_decrypt_failed") {
			decryptFailures++
		}
	}
	if decryptFailures != 1 {
		t.Fatalf("decrypt failure audit entries = %d, logs=%+v", decryptFailures, logs)
	}
}

func TestProxyRequiresAuthForConnectAndPassthrough(t *testing.T) {
	f, _, _ := newFixture(t, func(host string) string {
		return routeConfig(host, "")
	})
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("unauthenticated request reached the passthrough upstream")
	}))
	t.Cleanup(upstream.Close)
	authority := upstream.Listener.Addr().String()
	addr := f.svc.Addr()
	alice := f.users["alice"]

	rawConnect := func(authHeader, authority string) string {
		t.Helper()
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		request := "CONNECT " + authority + " HTTP/1.1\r\nHost: " + authority + "\r\n"
		if authHeader != "" {
			request += "Proxy-Authorization: " + authHeader + "\r\n"
		}
		request += "\r\n"
		if _, err := io.WriteString(conn, request); err != nil {
			t.Fatal(err)
		}
		line, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(line)
	}

	if line := rawConnect("", authority); !strings.Contains(line, "407") {
		t.Fatalf("unauthenticated CONNECT status line = %q", line)
	}
	token := f.svc.Token(alice)
	authHeader := "Basic " + base64.StdEncoding.EncodeToString([]byte("niwac:"+token))
	if line := rawConnect("Basic "+base64.StdEncoding.EncodeToString([]byte("niwac:wrong")), "127.0.0.1:443"); !strings.Contains(line, "407") {
		t.Fatalf("wrong token CONNECT status line = %q", line)
	}
	if line := rawConnect("Basic "+base64.StdEncoding.EncodeToString([]byte("niwac:wrong")), authority); !strings.Contains(line, "407") {
		t.Fatalf("wrong token passthrough CONNECT status line = %q", line)
	}
	if line := rawConnect(authHeader, authority); !strings.Contains(line, "200") {
		t.Fatalf("authenticated passthrough CONNECT status line = %q", line)
	}

	// Control requests also require proxy authentication.
	addrURL, err := url.Parse("http://" + addr)
	if err != nil {
		t.Fatal(err)
	}
	unauthClient := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(addrURL)}}
	resp, err := unauthClient.Get("http://niwac.internal/status")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("control without auth = %d", resp.StatusCode)
	}
}

func TestProxyPassthroughForNonRouteHostPreservesUpstreamCertificateAndAuditsHostOnly(t *testing.T) {
	const secretValue = "route-secret-must-not-leak"
	f, _, routeRec := newFixture(t, func(host string) string {
		return routeConfig(host, "")
	})
	alice := f.users["alice"]
	f.putSecret(alice, "api_token", secretValue)

	passRec := &upstreamRecorder{}
	passthrough := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		passRec.record(r)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	t.Cleanup(passthrough.Close)
	host := passthrough.Listener.Addr().String()

	roots := x509.NewCertPool()
	roots.AddCert(passthrough.Certificate())
	client := f.clientWithRoots(alice, roots, 5*time.Second)
	target := "https://" + host + "/v1/models?token=query-secret"
	resp, err := client.Get(target)
	if err != nil {
		t.Fatalf("GET %s: %v", target, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "upstream-ok" {
		t.Fatalf("passthrough response = %d %q", resp.StatusCode, string(body))
	}
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		t.Fatal("passthrough response has no TLS peer certificate")
	}
	if !bytes.Equal(resp.TLS.PeerCertificates[0].Raw, passthrough.Certificate().Raw) {
		t.Fatal("passthrough upstream certificate was replaced by the proxy CA")
	}
	calls, header, _, path := passRec.snapshot()
	if calls != 1 || path != "/v1/models" {
		t.Fatalf("passthrough upstream saw calls=%d path=%q", calls, path)
	}
	if got := header.Get("Authorization"); got != "" {
		t.Fatalf("route secret leaked into passthrough Authorization: %q", got)
	}
	if header.Get("Proxy-Authorization") != "" {
		t.Fatal("proxy credentials leaked into passthrough upstream")
	}
	if routeRec.count() != 0 {
		t.Fatal("route upstream was reached by passthrough request")
	}
	client.CloseIdleConnections()

	logs, err := f.db.ListAccess(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	var passthroughAudits, denied int
	for _, entry := range logs {
		switch entry.Action {
		case "secret_proxy_passthrough":
			passthroughAudits++
			if entry.UserID != alice || entry.Target != host || entry.TargetName != host {
				t.Fatalf("passthrough audit identity = %+v", entry)
			}
			if entry.Detail != "" {
				t.Fatalf("passthrough audit detail should be empty (host-only), got %q", entry.Detail)
			}
		case "secret_proxy_denied":
			denied++
		}
		for _, leaked := range []string{secretValue, "/v1/models", "query-secret"} {
			if strings.Contains(entry.Detail, leaked) {
				t.Fatalf("passthrough audit leaked %q in %q", leaked, entry.Detail)
			}
		}
	}
	if passthroughAudits != 1 || denied != 0 {
		t.Fatalf("passthrough audit counts passthrough=%d denied=%d logs=%+v", passthroughAudits, denied, logs)
	}
}

func TestProxyPassthroughAllowlistRejectsUnlistedHost(t *testing.T) {
	f, _, _ := newFixture(t, func(host string) string {
		return fmt.Sprintf(`
passthrough = ["*.opencode.ai"]
approval_timeout = "3s"
approval_window = "10m"

[[secrets]]
name = "api_token"

[[routes]]
name = "example-api"
secret = "api_token"
host = %q
paths = ["/v1/*"]
methods = ["GET"]
`, host)
	})
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("disallowed passthrough request reached upstream")
	}))
	t.Cleanup(upstream.Close)
	authority := upstream.Listener.Addr().String()
	alice := f.users["alice"]
	token := f.svc.Token(alice)
	authHeader := "Basic " + base64.StdEncoding.EncodeToString([]byte("niwac:"+token))

	conn, err := net.DialTimeout("tcp", f.svc.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(conn, "CONNECT "+authority+" HTTP/1.1\r\nHost: "+authority+"\r\nProxy-Authorization: "+authHeader+"\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(line, "403") {
		t.Fatalf("disallowed passthrough CONNECT status line = %q", line)
	}

	logs, err := f.db.ListAccess(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	var denied int
	for _, entry := range logs {
		if entry.Action == "secret_proxy_passthrough" {
			t.Fatalf("disallowed host was audited as passthrough: %+v", entry)
		}
		if entry.Action == "secret_proxy_denied" {
			denied++
			if entry.UserID != alice || entry.Target != authority || !strings.Contains(entry.Detail, "status=403") ||
				!strings.Contains(entry.Detail, "reason=passthrough_denied") {
				t.Fatalf("passthrough denial audit = %+v", entry)
			}
		}
	}
	if denied != 1 {
		t.Fatalf("passthrough denial audit entries = %d, logs=%+v", denied, logs)
	}
}

func TestProxyPassthroughAllowlistAllowsMatchingHost(t *testing.T) {
	const hostPattern = "127.0.0.*"
	f, _, _ := newFixture(t, func(host string) string {
		return fmt.Sprintf(`
passthrough = [%q]

[[secrets]]
name = "api_token"

[[routes]]
name = "example-api"
secret = "api_token"
host = %q
paths = ["/v1/*"]
methods = ["GET"]
`, hostPattern, host)
	})
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	t.Cleanup(upstream.Close)
	roots := x509.NewCertPool()
	roots.AddCert(upstream.Certificate())
	client := f.clientWithRoots(f.users["alice"], roots, 5*time.Second)
	defer client.CloseIdleConnections()
	status, body := getStatus(t, client, "https://"+upstream.Listener.Addr().String()+"/anything")
	if status != http.StatusOK || body != "upstream-ok" {
		t.Fatalf("allowlisted passthrough response = %d %q", status, body)
	}
}

func TestProxyPassthroughAuditCanBeDisabled(t *testing.T) {
	f, upstream, rec := newFixture(t, func(string) string {
		return `passthrough_audit = "none"`
	})
	roots := x509.NewCertPool()
	roots.AddCert(upstream.Certificate())
	client := f.clientWithRoots(f.users["alice"], roots, 5*time.Second)
	defer client.CloseIdleConnections()
	status, body := getStatus(t, client, "https://"+upstream.Listener.Addr().String()+"/v1/models")
	if status != http.StatusOK || body != "upstream-ok" {
		t.Fatalf("passthrough response = %d %q", status, body)
	}
	if rec.count() != 1 {
		t.Fatalf("upstream calls = %d", rec.count())
	}
	logs, err := f.db.ListAccess(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 0 {
		t.Fatalf("passthrough_audit=none still wrote audit rows: %+v", logs)
	}
}

func TestProxyControlStatusAndEnvAreUserScopedAndExcludeSecretValues(t *testing.T) {
	const secretValue = "control-should-never-see-this"
	f, _, _ := newFixture(t, func(host string) string {
		return routeConfig(host, "")
	})
	alice, bob := f.users["alice"], f.users["bob"]
	f.putSecret(alice, "api_token", secretValue)
	if err := f.db.PutUserEnvVar(context.Background(), store.UserEnvVar{UserID: alice, Key: "ALICE_ONLY", Value: "alice-value", UpdatedBy: alice}); err != nil {
		t.Fatal(err)
	}
	if err := f.db.PutUserEnvVar(context.Background(), store.UserEnvVar{UserID: bob, Key: "BOB_ONLY", Value: "bob-value", UpdatedBy: bob}); err != nil {
		t.Fatal(err)
	}

	aliceClient := f.client(alice, 5*time.Second)
	status, body := getStatus(t, aliceClient, "http://niwac.internal/status")
	if status != http.StatusOK {
		t.Fatalf("status endpoint = %d %q", status, body)
	}
	if strings.Contains(body, secretValue) || strings.Contains(body, "alice-value") {
		t.Fatalf("status leaked a secret value: %s", body)
	}
	var decoded struct {
		OK     bool `json:"ok"`
		Routes []struct {
			Name string `json:"name"`
			Host string `json:"host"`
		} `json:"routes"`
		EnvKeys []string `json:"env_keys"`
	}
	if err := json.Unmarshal([]byte(body), &decoded); err != nil {
		t.Fatal(err)
	}
	if !decoded.OK || len(decoded.Routes) != 1 || decoded.Routes[0].Name != "example-api" {
		t.Fatalf("status payload = %+v", decoded)
	}
	if len(decoded.EnvKeys) != 2 || decoded.EnvKeys[0] != "ALICE_ONLY" || decoded.EnvKeys[1] != "GIT_AUTHOR_NAME" {
		t.Fatalf("alice env keys = %+v", decoded.EnvKeys)
	}

	status, body = getStatus(t, aliceClient, "http://niwac.internal/env")
	if status != http.StatusOK {
		t.Fatalf("env endpoint = %d %q", status, body)
	}
	if strings.Contains(body, "BOB_ONLY") || strings.Contains(body, secretValue) {
		t.Fatalf("env endpoint leaked another user's data or a secret: %s", body)
	}
	if !strings.Contains(body, "ALICE_ONLY") || !strings.Contains(body, "GIT_AUTHOR_NAME") || !strings.Contains(body, "alice alice") {
		t.Fatalf("env endpoint missing alice's variable: %s", body)
	}

	// Bob sees only his environment keys, not Alice's.
	bobClient := f.client(bob, 5*time.Second)
	_, body = getStatus(t, bobClient, "http://niwac.internal/status")
	if !strings.Contains(body, "BOB_ONLY") || strings.Contains(body, "ALICE_ONLY") {
		t.Fatalf("bob status env keys wrong: %s", body)
	}
}

func waitPending(t *testing.T, svc *Service, userID string) PendingApproval {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		pending := svc.ListPendingApprovals(userID)
		if len(pending) > 0 {
			return pending[0]
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("timed out waiting for pending approval")
	return PendingApproval{}
}

func asyncGet(client *http.Client, target string) <-chan struct {
	status int
	body   string
	err    error
} {
	out := make(chan struct {
		status int
		body   string
		err    error
	}, 1)
	go func() {
		resp, err := client.Get(target)
		if err != nil {
			out <- struct {
				status int
				body   string
				err    error
			}{err: err}
			return
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		out <- struct {
			status int
			body   string
			err    error
		}{status: resp.StatusCode, body: string(body)}
	}()
	return out
}

func TestApprovalOnceGrantsBoundedWindowAndCanBeRejected(t *testing.T) {
	var upstreamHost string
	f, _, rec := newFixture(t, func(host string) string {
		upstreamHost = host
		return `
approval_timeout = "3s"
approval_window = "150ms"
[[secrets]]
name = "api_token"
[[routes]]
secret = "api_token"
host = "` + host + `"
paths = ["/v1/*"]
methods = ["GET"]
approval = "once"
audit = true
`
	})
	alice := f.users["alice"]
	f.putSecret(alice, "api_token", "once-secret")
	client := f.client(alice, 5*time.Second)
	target := "https://" + upstreamHost + "/v1/once"

	result := asyncGet(client, target)
	pending := waitPending(t, f.svc, alice)
	if pending.Kind != "once" || pending.Secret != "api_token" || pending.UserID != alice {
		t.Fatalf("pending = %+v", pending)
	}
	if _, ok := f.svc.DecideApproval(pending.ID, true); !ok {
		t.Fatal("approve failed")
	}
	got := <-result
	if got.err != nil || got.status != http.StatusOK {
		t.Fatalf("approved request = %+v", got)
	}
	if rec.count() != 1 {
		t.Fatalf("upstream calls = %d", rec.count())
	}

	// While the grant window is open the next request is allowed silently.
	status, _ := getStatus(t, client, target)
	if status != http.StatusOK {
		t.Fatalf("request within grant window status = %d", status)
	}
	if rec.count() != 2 {
		t.Fatalf("upstream calls after window request = %d", rec.count())
	}
	if pending := f.svc.ListPendingApprovals(alice); len(pending) != 0 {
		t.Fatalf("request inside grant window created a pending approval: %+v", pending)
	}

	// After the window expires approval is needed again; rejecting denies it.
	time.Sleep(220 * time.Millisecond)
	result = asyncGet(client, target)
	pending = waitPending(t, f.svc, alice)
	if _, ok := f.svc.DecideApproval(pending.ID, false); !ok {
		t.Fatal("reject failed")
	}
	got = <-result
	if got.err != nil || got.status != http.StatusForbidden {
		t.Fatalf("rejected request = %+v", got)
	}
	if rec.count() != 2 {
		t.Fatalf("rejected request reached upstream: calls=%d", rec.count())
	}
}

func TestApprovalAlwaysRequiresDecisionEveryTime(t *testing.T) {
	var upstreamHost string
	f, _, rec := newFixture(t, func(host string) string {
		upstreamHost = host
		return `
approval_timeout = "3s"
[[secrets]]
name = "api_token"
[[routes]]
secret = "api_token"
host = "` + host + `"
paths = ["/v1/*"]
methods = ["GET"]
approval = "always"
`
	})
	alice := f.users["alice"]
	f.putSecret(alice, "api_token", "always-secret")
	client := f.client(alice, 5*time.Second)
	target := "https://" + upstreamHost + "/v1/always"

	for attempt := 1; attempt <= 2; attempt++ {
		result := asyncGet(client, target)
		pending := waitPending(t, f.svc, alice)
		if pending.Kind != "always" {
			t.Fatalf("attempt %d pending kind = %q", attempt, pending.Kind)
		}
		if _, ok := f.svc.DecideApproval(pending.ID, true); !ok {
			t.Fatal("approve failed")
		}
		got := <-result
		if got.err != nil || got.status != http.StatusOK {
			t.Fatalf("attempt %d response = %+v", attempt, got)
		}
	}
	if rec.count() != 2 {
		t.Fatalf("upstream calls = %d", rec.count())
	}
	// A third request must wait again rather than reuse an always grant.
	result := asyncGet(client, target)
	pending := waitPending(t, f.svc, alice)
	if _, ok := f.svc.DecideApproval(pending.ID, false); !ok {
		t.Fatal("reject failed")
	}
	got := <-result
	if got.err != nil || got.status != http.StatusForbidden {
		t.Fatalf("third attempt = %+v", got)
	}
	if rec.count() != 2 {
		t.Fatal("unapproved always request reached upstream")
	}
}

func TestApprovalReloadsSecretAfterDecision(t *testing.T) {
	var upstreamHost string
	f, _, rec := newFixture(t, func(host string) string {
		upstreamHost = host
		return `
approval_timeout = "3s"
[[secrets]]
name = "api_token"
[[routes]]
secret = "api_token"
host = "` + host + `"
paths = ["/v1/*"]
methods = ["GET"]
approval = "always"
`
	})
	alice := f.users["alice"]
	f.putSecret(alice, "api_token", "old-secret-value")
	client := f.client(alice, 5*time.Second)
	target := "https://" + upstreamHost + "/v1/reload"

	// Deleting while a request waits must prevent the stale value from being
	// injected once the waiter is approved.
	result := asyncGet(client, target)
	pending := waitPending(t, f.svc, alice)
	if err := f.db.DeleteUserSecret(context.Background(), alice, "api_token"); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.svc.DecideApproval(pending.ID, true); !ok {
		t.Fatal("approve failed")
	}
	got := <-result
	if got.err != nil || got.status != http.StatusForbidden || rec.count() != 0 {
		t.Fatalf("deleted-while-pending request = %+v calls=%d", got, rec.count())
	}

	// Disabling while waiting has the same effect.
	f.putSecret(alice, "api_token", "new-secret-value")
	result = asyncGet(client, target)
	pending = waitPending(t, f.svc, alice)
	if err := f.db.SetUserSecretDisabled(context.Background(), alice, "api_token", true); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.svc.DecideApproval(pending.ID, true); !ok {
		t.Fatal("approve failed")
	}
	got = <-result
	if got.err != nil || got.status != http.StatusForbidden || rec.count() != 0 {
		t.Fatalf("disabled-while-pending request = %+v calls=%d", got, rec.count())
	}

	// Overwriting while waiting injects the new value, never the old one.
	f.putSecret(alice, "api_token", "latest-secret-value")
	result = asyncGet(client, target)
	pending = waitPending(t, f.svc, alice)
	f.putSecret(alice, "api_token", "overwritten-secret-value")
	if _, ok := f.svc.DecideApproval(pending.ID, true); !ok {
		t.Fatal("approve failed")
	}
	got = <-result
	if got.err != nil || got.status != http.StatusOK {
		t.Fatalf("overwritten-while-pending request = %+v", got)
	}
	_, header, _, _ := rec.snapshot()
	if got := header.Get("Authorization"); got != "Bearer overwritten-secret-value" {
		t.Fatalf("overwritten header = %q", got)
	}
}

func TestApprovalTimeoutReturnsGatewayTimeoutAndCleansPending(t *testing.T) {
	var upstreamHost string
	f, _, rec := newFixture(t, func(host string) string {
		upstreamHost = host
		return `
approval_timeout = "80ms"
[[secrets]]
name = "api_token"
[[routes]]
secret = "api_token"
host = "` + host + `"
paths = ["/v1/*"]
methods = ["GET"]
approval = "once"
`
	})
	alice := f.users["alice"]
	f.putSecret(alice, "api_token", "timeout-secret")
	client := f.client(alice, 3*time.Second)
	start := time.Now()
	status, body := getStatus(t, client, "https://"+upstreamHost+"/v1/slow")
	if status != http.StatusGatewayTimeout || !strings.Contains(body, "timed out") {
		t.Fatalf("timeout response = %d %q", status, body)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("approval timeout took too long: %v", time.Since(start))
	}
	if rec.count() != 0 {
		t.Fatal("timed-out request reached upstream")
	}
	if pending := f.svc.ListPendingApprovals(alice); len(pending) != 0 {
		t.Fatalf("timed-out pending approval was not cleaned: %+v", pending)
	}
	// The timeout is audited with the status and reason.
	deadline := time.Now().Add(time.Second)
	for {
		logs, _ := f.db.ListAccess(context.Background(), 20)
		found := false
		for _, entry := range logs {
			if entry.Action == "secret_request" && strings.Contains(entry.Detail, "status=504") && strings.Contains(entry.Detail, "approval_timeout") {
				found = true
			}
		}
		if found {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timeout audit entry missing: %+v", logs)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestInvalidateDropsOnceGrant(t *testing.T) {
	var upstreamHost string
	f, _, rec := newFixture(t, func(host string) string {
		upstreamHost = host
		return `
approval_timeout = "3s"
approval_window = "10m"
[[secrets]]
name = "api_token"
[[routes]]
secret = "api_token"
host = "` + host + `"
paths = ["/v1/*"]
methods = ["GET"]
approval = "once"
`
	})
	alice := f.users["alice"]
	f.putSecret(alice, "api_token", "invalidate-secret")
	client := f.client(alice, 5*time.Second)
	target := "https://" + upstreamHost + "/v1/invalidate"

	result := asyncGet(client, target)
	pending := waitPending(t, f.svc, alice)
	if _, ok := f.svc.DecideApproval(pending.ID, true); !ok {
		t.Fatal("approve failed")
	}
	if got := <-result; got.err != nil || got.status != 200 {
		t.Fatalf("first request = %+v", got)
	}
	f.svc.Invalidate(alice, "api_token")

	result = asyncGet(client, target)
	pending = waitPending(t, f.svc, alice)
	if _, ok := f.svc.DecideApproval(pending.ID, false); !ok {
		t.Fatal("reject failed")
	}
	if got := <-result; got.err != nil || got.status != http.StatusForbidden {
		t.Fatalf("request after invalidate = %+v", got)
	}
	if rec.count() != 1 {
		t.Fatalf("upstream calls = %d", rec.count())
	}
}

func TestCAAndTokenPersistAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "gateway.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cipher, err := auth.LoadCipher(filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(dir, "niwac")
	cfg := DefaultConfig()
	first, err := NewService(cfg, Options{StateDir: stateDir, ListenAddr: "127.0.0.1:0"}, db, cipher, nil)
	if err != nil {
		t.Fatal(err)
	}
	firstToken := first.Token("usr_one")
	firstPEM := string(first.CAPEM())
	firstFingerprint := first.CAFingerprint()
	if _, err := FingerprintPEM([]byte(firstPEM)); err != nil {
		t.Fatalf("FingerprintPEM: %v", err)
	}
	info, err := os.Stat(filepath.Join(stateDir, CAKeyFileName))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("CA key mode = %o", info.Mode().Perm())
	}

	second, err := NewService(cfg, Options{StateDir: stateDir, ListenAddr: "127.0.0.1:0"}, db, cipher, nil)
	if err != nil {
		t.Fatal(err)
	}
	if string(second.CAPEM()) != firstPEM || second.CAFingerprint() != firstFingerprint {
		t.Fatal("CA changed across restart")
	}
	if second.Token("usr_one") != firstToken {
		t.Fatal("per-user token changed across restart")
	}
	if second.Token("usr_two") == firstToken {
		t.Fatal("different users share a token")
	}
	if len(firstFingerprint) != 64 || first.CAFingerprint() != second.CAFingerprint() {
		t.Fatalf("fingerprint = %q", firstFingerprint)
	}
}
