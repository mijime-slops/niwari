package secretproxy

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/store"
)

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
