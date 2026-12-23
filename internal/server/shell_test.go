package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/config"
	"github.com/mijime-slops/niwari/internal/ids"
	"github.com/mijime-slops/niwari/internal/runtime"
	"github.com/mijime-slops/niwari/internal/store"
)

const shellExecPath = "/niwari/shell/exec"

var metaCSRFPattern = regexp.MustCompile(`name="csrf-token" content="([^"]+)"`)

// shellTestUser creates an active member, signs them in and returns their
// client, CSRF token and user ID. The CSRF token comes from the meta tag the
// shared layout puts on every page.
func shellTestUser(t *testing.T, e *testEnv, username, password string) (*http.Client, string, string) {
	t.Helper()
	hash, _ := auth.HashPassword(password)
	userID, _ := ids.New("usr")
	if _, err := e.db.CreateUser(context.Background(), store.User{
		ID: userID, Username: username, PasswordHash: hash, Role: auth.RoleMember, Status: auth.StatusActive,
	}); err != nil {
		t.Fatal(err)
	}
	client := login(t, e, username, password)
	resp, body := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/home", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("home status = %d", resp.StatusCode)
	}
	match := metaCSRFPattern.FindStringSubmatch(body)
	if len(match) != 2 {
		t.Fatalf("CSRF meta tag not found in home page: %s", body)
	}
	return client, match[1], userID
}

func shellTestInstance(t *testing.T, e *testEnv, userID, serviceName, state string) store.Instance {
	t.Helper()
	ctx := context.Background()
	service, err := e.db.GetServiceByName(ctx, serviceName)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := e.cipher.Encrypt("container-password")
	if err != nil {
		t.Fatal(err)
	}
	instanceID, _ := ids.New("ins")
	instance, err := e.db.CreateInstance(ctx, store.Instance{
		ID: instanceID, UserID: userID, ServiceID: service.ID,
		ContainerName:      "niwari-" + serviceName + "-" + instanceID,
		VolumeName:         "niwari-" + serviceName + "-" + instanceID + "-data",
		NetworkName:        "niwari-" + serviceName + "-" + instanceID + "-net",
		BackendPasswordEnc: enc,
		State:              state,
	})
	if err != nil {
		t.Fatal(err)
	}
	return instance
}

// doShellExec posts a JSON command with the CSRF header and decodes the
// response when it is the structured command result. Error responses stay in
// raw form so tests can inspect the conventional {"error": ...} body.
func doShellExec(t *testing.T, client *http.Client, baseURL, csrf string, payload any) (*http.Response, shellExecResponse, string) {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, baseURL+shellExecPath, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", csrf)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var parsed shellExecResponse
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusGatewayTimeout {
		if err := json.Unmarshal(raw, &parsed); err != nil {
			t.Fatalf("decode response %s: %v", raw, err)
		}
	}
	return resp, parsed, string(raw)
}

func TestShellExecReturnsOutputAndWritesAudit(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	client, csrf, userID := shellTestUser(t, e, "example", "member password 123")
	instance := shellTestInstance(t, e, userID, "opencode", "running")

	const marker = "super-secret-output"
	e.runtime.mu.Lock()
	e.runtime.execFn = func(context.Context, string, string, int) (runtime.ExecResult, error) {
		return runtime.ExecResult{Stdout: []byte(marker + "\n"), Stderr: []byte("warning\n"), ExitCode: 7}, nil
	}
	e.runtime.mu.Unlock()

	resp, result, raw := doShellExec(t, client, e.server.URL, csrf, map[string]string{
		"command":     "cat /tmp/secret",
		"instance_id": instance.ID,
	})
	assertShellExecOutput(t, resp, result, raw, marker, instance)
	assertShellExecRuntimeCall(t, e, instance)
	assertShellExecAudit(t, e, userID, instance, marker)
}

func assertShellExecOutput(t *testing.T, resp *http.Response, result shellExecResponse, raw, marker string, instance store.Instance) {
	t.Helper()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d body = %s", resp.StatusCode, raw)
	}
	if result.Stdout != marker+"\n" || result.Stderr != "warning\n" || result.ExitCode != 7 {
		t.Fatalf("response = %+v", result)
	}
	if result.StdoutTruncated || result.StderrTruncated || result.TimedOut {
		t.Fatalf("unexpected flags: %+v", result)
	}
	if result.InstanceID != instance.ID {
		t.Fatalf("instance id = %q, want %q", result.InstanceID, instance.ID)
	}
}

func assertShellExecRuntimeCall(t *testing.T, e *testEnv, instance store.Instance) {
	t.Helper()
	e.runtime.mu.Lock()
	args, maxOutput := e.runtime.execArgs, e.runtime.execMax
	e.runtime.mu.Unlock()
	if len(args) != 2 || args[0] != instance.ContainerName || args[1] != "cat /tmp/secret" {
		t.Fatalf("runtime exec args = %v", args)
	}
	if maxOutput != shellMaxOutput {
		t.Fatalf("max output = %d, want %d", maxOutput, shellMaxOutput)
	}
}

func assertShellExecAudit(t *testing.T, e *testEnv, userID string, instance store.Instance, marker string) {
	t.Helper()
	var audit *store.AuditLog
	for _, entry := range testAuditRows(t, e) {
		if entry.Action == "shell_exec" {
			entry := entry
			audit = &entry
			break
		}
	}
	if audit == nil {
		t.Fatal("no shell_exec audit entry")
	}
	if audit.UserID != userID || audit.Target != instance.ID || audit.TargetName == "" {
		t.Fatalf("audit entry = %+v", audit)
	}
	for _, want := range []string{
		`command="cat /tmp/secret"`, "exit_code=7", "duration_ms=",
		fmt.Sprintf("stdout_bytes=%d", len(marker)+1), "stderr_bytes=8", "timed_out=false",
	} {
		if !strings.Contains(audit.Detail, want) {
			t.Errorf("audit detail %q is missing %q", audit.Detail, want)
		}
	}
	if strings.Contains(audit.Detail, marker) || strings.Contains(audit.Detail, "warning") {
		t.Fatalf("audit detail stored command output: %q", audit.Detail)
	}
}

func TestShellExecAnotherUsersInstanceIsNotFound(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	_, _, aliceID := shellTestUser(t, e, "alice", "alice password 123")
	aliceInstance := shellTestInstance(t, e, aliceID, "opencode", "running")
	bob, bobCSRF, _ := shellTestUser(t, e, "bob", "bob password 123")

	resp, _, raw := doShellExec(t, bob, e.server.URL, bobCSRF, map[string]string{
		"command":     "id",
		"instance_id": aliceInstance.ID,
	})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d body = %s", resp.StatusCode, raw)
	}
	if !strings.Contains(raw, `"error"`) {
		t.Fatalf("error response = %s", raw)
	}
	e.runtime.mu.Lock()
	calls := append([]string(nil), e.runtime.calls...)
	e.runtime.mu.Unlock()
	for _, call := range calls {
		if strings.HasPrefix(call, "exec:") {
			t.Fatalf("runtime executed for another user's instance: %v", calls)
		}
	}
	for _, entry := range testAuditRows(t, e) {
		if entry.Action == "shell_exec" {
			t.Fatalf("unexpected shell_exec audit entry: %+v", entry)
		}
	}
}

func TestShellExecEmptyCommandIsBadRequest(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	client, csrf, userID := shellTestUser(t, e, "example", "member password 123")
	shellTestInstance(t, e, userID, "opencode", "running")

	resp, _, raw := doShellExec(t, client, e.server.URL, csrf, map[string]string{"command": "   "})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d body = %s", resp.StatusCode, raw)
	}
	e.runtime.mu.Lock()
	calls := append([]string(nil), e.runtime.calls...)
	e.runtime.mu.Unlock()
	for _, call := range calls {
		if strings.HasPrefix(call, "exec:") {
			t.Fatalf("runtime executed an empty command: %v", calls)
		}
	}
}

func TestShellExecTimeoutReturnsGatewayTimeout(t *testing.T) {
	e := newTestEnvWith(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }, func(cfg *config.Config) {
		cfg.ShellTimeout = 30 * time.Millisecond
	})
	client, csrf, userID := shellTestUser(t, e, "example", "member password 123")
	instance := shellTestInstance(t, e, userID, "opencode", "running")

	e.runtime.mu.Lock()
	e.runtime.execFn = func(ctx context.Context, _ string, _ string, _ int) (runtime.ExecResult, error) {
		<-ctx.Done()
		return runtime.ExecResult{Stdout: []byte("partial"), ExitCode: -1}, ctx.Err()
	}
	e.runtime.mu.Unlock()

	resp, result, raw := doShellExec(t, client, e.server.URL, csrf, map[string]string{
		"command":     "sleep 60",
		"instance_id": instance.ID,
	})
	if resp.StatusCode != http.StatusGatewayTimeout {
		t.Fatalf("status = %d body = %s", resp.StatusCode, raw)
	}
	if !result.TimedOut || result.ExitCode != -1 || result.Stdout != "partial" || result.Error == "" {
		t.Fatalf("timeout response = %+v", result)
	}
	var audit *store.AuditLog
	for _, entry := range testAuditRows(t, e) {
		if entry.Action == "shell_exec" {
			entry := entry
			audit = &entry
			break
		}
	}
	if audit == nil || !strings.Contains(audit.Detail, "timed_out=true") {
		t.Fatalf("timeout audit entry = %+v", audit)
	}
}

func TestShellExecFlagsTruncatedOutput(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	client, csrf, userID := shellTestUser(t, e, "example", "member password 123")
	instance := shellTestInstance(t, e, userID, "opencode", "running")

	e.runtime.mu.Lock()
	e.runtime.execFn = func(context.Context, string, string, int) (runtime.ExecResult, error) {
		return runtime.ExecResult{
			Stdout: []byte("0123456789"), Stderr: []byte("err"),
			StdoutTruncated: true, StderrTruncated: true,
		}, nil
	}
	e.runtime.mu.Unlock()

	resp, result, raw := doShellExec(t, client, e.server.URL, csrf, map[string]string{
		"command":     "yes",
		"instance_id": instance.ID,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d body = %s", resp.StatusCode, raw)
	}
	if !result.StdoutTruncated || !result.StderrTruncated {
		t.Fatalf("truncation flags missing: %+v", result)
	}
}

func TestShellExecRuntimeFailureIsBadGateway(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	client, csrf, userID := shellTestUser(t, e, "example", "member password 123")
	instance := shellTestInstance(t, e, userID, "opencode", "running")

	e.runtime.mu.Lock()
	e.runtime.execFn = func(context.Context, string, string, int) (runtime.ExecResult, error) {
		return runtime.ExecResult{ExitCode: -1}, errors.New("podman exploded")
	}
	e.runtime.mu.Unlock()

	resp, _, raw := doShellExec(t, client, e.server.URL, csrf, map[string]string{
		"command":     "id",
		"instance_id": instance.ID,
	})
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d body = %s", resp.StatusCode, raw)
	}
	var audit *store.AuditLog
	for _, entry := range testAuditRows(t, e) {
		if entry.Action == "shell_exec" {
			entry := entry
			audit = &entry
			break
		}
	}
	if audit == nil {
		t.Fatal("failed execution attempt was not audited")
	}
}
