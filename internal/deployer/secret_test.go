package deployer

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSecretAccessControlAuditAndInjection(t *testing.T) {
	secretValue := "super-secret-value-XYZ-987654"
	h := newTestHarness(t, harnessOptions{
		build: []string{"/bin/sh", "-c", "echo literal-" + secretValue},
		manifestExtra: `[[secret]]
env = "API_KEY"
name = "svc/API_KEY"
[[secret]]
env = "STATIC_SECRET"
name = "svc/STATIC_SECRET"
`,
	})
	ctx := context.Background()
	assertGatewaySecretDenied(t, h, ctx, secretValue)
	setUpSecretFixtures(t, h, ctx, secretValue)
	assertAliceSecretAccess(t, h, ctx, secretValue)
	assertBobSecretAccess(t, h, ctx, secretValue)
	assertSecretStorageProtected(t, h, ctx, secretValue)
	jobID, done := deploySecretService(t, h, ctx)
	assertSecretInjection(t, h, secretValue)
	assertSecretRedaction(t, h, ctx, jobID, done, secretValue)
	assertSecretAudit(t, h, ctx)
}

func assertGatewaySecretDenied(t *testing.T, h *testHarness, ctx context.Context, secretValue string) {
	t.Helper()
	_, err := h.gateway.PutSecret(ctx, "svc/API_KEY", secretValue, nil)
	if err == nil {
		t.Fatal("gateway created a secret")
	}
	if apiErr, ok := asAPIError(err); !ok || apiErr.StatusCode != http.StatusForbidden {
		t.Fatalf("gateway put error = %#v", err)
	}
	_, err = h.gateway.GetSecret(ctx, "svc/API_KEY")
	if apiErr, ok := asAPIError(err); !ok || apiErr.StatusCode != http.StatusForbidden {
		t.Fatalf("gateway get error = %#v", err)
	}
	if _, err := h.gateway.ListSecrets(ctx); err == nil {
		t.Fatal("gateway listed secret metadata")
	}
}

func setUpSecretFixtures(t *testing.T, h *testHarness, ctx context.Context, secretValue string) {
	t.Helper()
	perms := map[string][]string{
		"operator": {PermRead, PermUpdate, PermDelete},
		"alice":    {PermRead},
		"bob":      {PermUpdate},
	}
	created, err := h.operator.PutSecret(ctx, "svc/API_KEY", secretValue, perms)
	if err != nil || !created {
		t.Fatalf("put secret created=%v err=%v", created, err)
	}
	if _, err := h.operator.PutSecret(ctx, "svc/STATIC_SECRET", "second-secret", perms); err != nil {
		t.Fatal(err)
	}
}

func assertAliceSecretAccess(t *testing.T, h *testHarness, ctx context.Context, secretValue string) {
	t.Helper()
	// alice can read but not update/delete.
	got, err := h.alice.GetSecret(ctx, "svc/API_KEY")
	if err != nil || got != secretValue {
		t.Fatalf("alice get = %q err=%v", got, err)
	}
	if _, err := h.alice.PutSecret(ctx, "svc/API_KEY", "other", nil); err == nil {
		t.Fatal("alice updated secret")
	} else if apiErr, ok := asAPIError(err); !ok || apiErr.StatusCode != http.StatusForbidden {
		t.Fatalf("alice update error = %#v", err)
	}
	if err := h.alice.DeleteSecret(ctx, "svc/API_KEY"); err == nil {
		t.Fatal("alice deleted secret")
	} else if apiErr, ok := asAPIError(err); !ok || apiErr.StatusCode != http.StatusForbidden {
		t.Fatalf("alice delete error = %#v", err)
	}
}

func assertBobSecretAccess(t *testing.T, h *testHarness, ctx context.Context, secretValue string) {
	t.Helper()
	// bob can update but not read/delete.
	if _, err := h.bob.GetSecret(ctx, "svc/API_KEY"); err == nil {
		t.Fatal("bob read secret")
	}
	if _, err := h.bob.PutSecret(ctx, "svc/API_KEY", secretValue, nil); err != nil {
		t.Fatalf("bob update failed: %v", err)
	}
	if err := h.bob.DeleteSecret(ctx, "svc/API_KEY"); err == nil {
		t.Fatal("bob deleted secret")
	}
}

func assertSecretStorageProtected(t *testing.T, h *testHarness, ctx context.Context, secretValue string) {
	t.Helper()
	// list metadata never contains the value.
	metas, err := h.operator.ListSecrets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	metaJSON, _ := json.Marshal(metas)
	if strings.Contains(string(metaJSON), secretValue) || len(metas) != 2 {
		t.Fatalf("metadata = %s", metaJSON)
	}
	// On disk: encrypted, no plaintext, 0600 permissions.
	rawStore, err := os.ReadFile(filepath.Join(h.stateDir, "secrets.dat"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawStore), secretValue) {
		t.Fatal("secret value stored in plaintext")
	}
	for _, path := range []string{filepath.Join(h.stateDir, "secrets.dat"), filepath.Join(h.stateDir, "master.key")} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %04o", path, info.Mode().Perm())
		}
	}
}

func deploySecretService(t *testing.T, h *testHarness, ctx context.Context) (string, Job) {
	t.Helper()
	// Deploy injects the secret into the env file only, and redacts logs.
	h.makeBranch("feature/secret", map[string]string{"s.txt": "s\n"}, "secret deploy")
	job, err := h.operator.Deploy(ctx, "svc", "feature/secret", "operator")
	if err != nil {
		t.Fatal(err)
	}
	done := h.waitJob(h.operator, job.ID)
	if done.Status != JobSucceeded {
		t.Fatalf("job = %+v", done)
	}
	return job.ID, done
}

func assertSecretInjection(t *testing.T, h *testHarness, secretValue string) {
	t.Helper()
	envRaw, err := os.ReadFile(h.envFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(envRaw), "API_KEY="+secretValue) {
		t.Fatalf("env file missing injected secret: %q", envRaw)
	}
	info, err := os.Stat(h.envFile)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("env file mode = %04o", info.Mode().Perm())
	}
}

func assertSecretRedaction(t *testing.T, h *testHarness, ctx context.Context, jobID string, done Job, secretValue string) {
	t.Helper()
	logs, err := h.operator.Logs(ctx, jobID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(logs, secretValue) {
		t.Fatalf("secret value leaked into logs:\n%s", logs)
	}
	if !strings.Contains(logs, "***") {
		t.Fatalf("expected redaction marker in logs:\n%s", logs)
	}
	statusJSON, _ := json.Marshal(done)
	if strings.Contains(string(statusJSON), secretValue) {
		t.Fatal("secret leaked into job status")
	}
	auditRaw, err := os.ReadFile(h.cfg.AuditPath())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(auditRaw), secretValue) {
		t.Fatal("secret leaked into audit log")
	}
}

func assertSecretAudit(t *testing.T, h *testHarness, ctx context.Context) {
	t.Helper()
	entries, err := h.operator.ListAudit(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range entries {
		seen[e.Action+":"+e.Result] = true
	}
	for _, want := range []string{"secret_create:ok", "secret_read:ok", "secret_update:ok", "secret_read:denied", "secret_delete:denied", "deploy:started", "deploy:succeeded"} {
		if !seen[want] {
			t.Errorf("audit missing %s; seen=%v", want, seen)
		}
	}
	if err := h.operator.DeleteSecret(ctx, "svc/STATIC_SECRET"); err != nil {
		t.Fatal(err)
	}
}

func TestAuthAndSocketPermissions(t *testing.T) {
	h := newTestHarness(t, harnessOptions{})
	ctx := context.Background()
	info, err := os.Stat(h.socket)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode = %04o", info.Mode().Perm())
	}
	bad := newTestClient(h.socket, "operator", "wrong-token-1234567890", time.Second)
	if _, err := bad.ListServices(ctx); err == nil {
		t.Fatal("bad token accepted")
	} else if apiErr, ok := asAPIError(err); !ok || apiErr.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad token error = %#v", err)
	}
	unknown := newTestClient(h.socket, "ghost", "whatever-token-123", time.Second)
	if _, err := unknown.ListServices(ctx); err == nil {
		t.Fatal("unknown caller accepted")
	}
	// The gateway caller can deploy/jobs but cannot read audit.
	if _, err := h.gateway.ListServices(ctx); err != nil {
		t.Fatalf("gateway services: %v", err)
	}
	if _, err := h.gateway.ListAudit(ctx, 10); err == nil {
		t.Fatal("gateway read audit")
	} else if apiErr, ok := asAPIError(err); !ok || apiErr.StatusCode != http.StatusForbidden {
		t.Fatalf("gateway audit error = %#v", err)
	}
}

func TestConcurrentDeployDifferentServicesAndRepoLock(t *testing.T) {
	// This test only checks that a second service sharing the same repo is
	// rejected by the repo lock; it reuses the harness with a slow build.
	build := []string{"/bin/sh", "-c", "sleep 0.4; echo ok"}
	h := newTestHarness(t, harnessOptions{build: build})
	manifestPath := filepath.Join(h.servicesDir, "svc2.toml")
	raw, err := os.ReadFile(filepath.Join(h.servicesDir, "svc.toml"))
	if err != nil {
		t.Fatal(err)
	}
	svc2 := strings.Replace(string(raw), `name = "svc"`, `name = "svc2"`, 1)
	svc2 = strings.Replace(svc2, `unit = "svc.service"`, `unit = "svc2.service"`, 1)
	writeFile(t, manifestPath, svc2, 0o600)
	manifests, err := LoadManifests(h.servicesDir)
	if err != nil {
		t.Fatal(err)
	}
	h.engine.manifests = manifests
	h.makeBranch("feature/same-repo", map[string]string{"same.txt": "x\n"}, "same repo")
	job, err := h.operator.Deploy(context.Background(), "svc", "feature/same-repo", "operator")
	if err != nil {
		t.Fatal(err)
	}
	_, err = h.operator.Deploy(context.Background(), "svc2", "feature/same-repo", "operator")
	if err == nil {
		t.Fatal("second service sharing repo accepted concurrently")
	}
	if apiErr, ok := asAPIError(err); !ok || apiErr.StatusCode != http.StatusConflict {
		t.Fatalf("error = %#v", err)
	}
	if done := h.waitJob(h.operator, job.ID); done.Status != JobSucceeded {
		t.Fatalf("job = %+v", done)
	}
}

func TestNoPlaintextSecretInJobFiles(t *testing.T) {
	secretValue := "another-secret-value-abcdef"
	h := newTestHarness(t, harnessOptions{
		build:         []string{"/bin/sh", "-c", "echo " + secretValue + " >&2"},
		manifestExtra: "[[secret]]\nenv = \"API_KEY\"\nname = \"svc/API_KEY\"\n",
	})
	ctx := context.Background()
	perms := map[string][]string{"operator": {PermRead, PermUpdate, PermDelete}}
	if _, err := h.operator.PutSecret(ctx, "svc/API_KEY", secretValue, perms); err != nil {
		t.Fatal(err)
	}
	h.makeBranch("feature/log-leak", map[string]string{"l.txt": "x\n"}, "leak test")
	job, err := h.operator.Deploy(ctx, "svc", "feature/log-leak", "operator")
	if err != nil {
		t.Fatal(err)
	}
	h.waitJob(h.operator, job.ID)
	entries, err := os.ReadDir(filepath.Join(h.stateDir, "jobs"))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(h.stateDir, "jobs", entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), secretValue) {
			t.Fatalf("%s contains secret value", entry.Name())
		}
	}
}

func TestJobContinuesAcrossHTTPServerRestart(t *testing.T) {
	build := []string{"/bin/sh", "-c", "sleep 0.4; echo survived-http-restart"}
	h := newTestHarness(t, harnessOptions{build: build})
	h.makeBranch("feature/restart-http", map[string]string{"r.txt": "x\n"}, "restart http")
	job, err := h.operator.Deploy(context.Background(), "svc", "feature/restart-http", "operator")
	if err != nil {
		t.Fatal(err)
	}
	h.restartServer()
	done := h.waitJob(h.operator, job.ID)
	if done.Status != JobSucceeded {
		t.Fatalf("job = %+v", done)
	}
	logs, err := h.operator.Logs(context.Background(), job.ID)
	if err != nil || !strings.Contains(logs, "survived-http-restart") {
		t.Fatalf("logs = %q err=%v", logs, err)
	}
}

func TestUnitOperationsFixedMenu(t *testing.T) {
	h := newTestHarness(t, harnessOptions{})
	ctx := context.Background()
	assertUnitStatusJob(t, h, ctx)
	assertUnitActionsAndWorker(t, h, ctx)
	assertUnitRejections(t, h, ctx)
	assertUnitPermissionsAndAllowList(t, h, ctx)
	assertUnitInactiveStatusAndAudit(t, h, ctx)
}

func assertUnitStatusJob(t *testing.T, h *testHarness, ctx context.Context) {
	t.Helper()
	// status is async job too and returns systemctl output in Output/logs.
	job, err := h.operator.UnitOp(ctx, "svc", "", "status", "alice")
	if err != nil {
		t.Fatal(err)
	}
	if job.Operation != OpUnit || job.Unit != "svc.service" || job.Action != UnitStatus || job.Actor != "alice" {
		t.Fatalf("job = %+v", job)
	}
	done := h.waitJob(h.operator, job.ID)
	if done.Status != JobSucceeded || !strings.Contains(done.Output, "active") {
		t.Fatalf("status job = %+v", done)
	}
	logs, err := h.operator.Logs(ctx, job.ID)
	if err != nil || !strings.Contains(logs, "systemctl --user status") {
		t.Fatalf("logs = %q err=%v", logs, err)
	}
}

func assertUnitActionsAndWorker(t *testing.T, h *testHarness, ctx context.Context) {
	t.Helper()
	// restart, start, stop and an allowed secondary unit.
	for _, action := range []string{UnitRestart, UnitStart, UnitStop} {
		job, err := h.operator.UnitOp(ctx, "svc", "", action, "operator")
		if err != nil {
			t.Fatalf("%s: %v", action, err)
		}
		if done := h.waitJob(h.operator, job.ID); done.Status != JobSucceeded {
			t.Fatalf("%s job = %+v", action, done)
		}
	}
	job, err := h.operator.UnitOp(ctx, "svc", "svc-worker.service", UnitRestart, "operator")
	if err != nil {
		t.Fatal(err)
	}
	if done := h.waitJob(h.operator, job.ID); done.Status != JobSucceeded {
		t.Fatalf("worker restart job = %+v", done)
	}
	log := h.restartLogContent()
	for _, want := range []string{
		"--user restart svc.service",
		"--user start svc.service",
		"--user stop svc.service",
		"--user restart svc-worker.service",
		"--user status --no-pager svc.service",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("systemctl log missing %q:\n%s", want, log)
		}
	}
}

func assertUnitRejections(t *testing.T, h *testHarness, ctx context.Context) {
	t.Helper()
	// Arbitrary actions and units are rejected.
	for _, tc := range []struct {
		unit, action string
	}{
		{"", "enable"},
		{"", "restart --now"},
		{"other.service", UnitRestart},
		{"svc.service;touch /tmp/x", UnitRestart},
	} {
		if _, err := h.operator.UnitOp(ctx, "svc", tc.unit, tc.action, "operator"); err == nil {
			t.Errorf("unit=%q action=%q accepted", tc.unit, tc.action)
		} else if apiErr, ok := asAPIError(err); !ok || apiErr.StatusCode != http.StatusBadRequest {
			t.Errorf("unit=%q action=%q error=%#v", tc.unit, tc.action, err)
		}
	}
	if _, err := h.operator.UnitOp(ctx, "missing", "", UnitStatus, "operator"); err == nil {
		t.Fatal("unknown service accepted")
	} else if apiErr, ok := asAPIError(err); !ok || apiErr.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown service error=%#v", err)
	}
}

func assertUnitPermissionsAndAllowList(t *testing.T, h *testHarness, ctx context.Context) {
	t.Helper()
	// A caller without unit.control is forbidden.
	if _, err := h.gateway.UnitOp(ctx, "svc", "", UnitRestart, "gateway"); err == nil {
		t.Fatal("caller without unit.control accepted unit op")
	} else if apiErr, ok := asAPIError(err); !ok || apiErr.StatusCode != http.StatusForbidden {
		t.Fatalf("gateway unit op error=%#v", err)
	}

	// Manifest operation allow-list is enforced.
	h.engine.manifests["svc"].Operations = []string{UnitStatus}
	if _, err := h.operator.UnitOp(ctx, "svc", "", UnitRestart, "operator"); err == nil {
		t.Fatal("operation outside manifest allow-list accepted")
	} else if apiErr, ok := asAPIError(err); !ok || apiErr.StatusCode != http.StatusBadRequest {
		t.Fatalf("disallowed operation error=%#v", err)
	}
	h.engine.manifests["svc"].Operations = []string{UnitRestart, UnitStart, UnitStop, UnitStatus}
}

func assertUnitInactiveStatusAndAudit(t *testing.T, h *testHarness, ctx context.Context) {
	t.Helper()
	// systemctl status exit code 3 (inactive/stopped) is a successful status query.
	writeFile(t, filepath.Join(h.root, "status-exit-3"), "1", 0o600)
	job, err := h.operator.UnitOp(ctx, "svc", "", UnitStatus, "operator")
	if err != nil {
		t.Fatal(err)
	}
	done := h.waitJob(h.operator, job.ID)
	if done.Status != JobSucceeded || !strings.Contains(done.Output, "inactive") {
		t.Fatalf("inactive status job = %+v", done)
	}

	entries, err := h.operator.ListAudit(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	foundStart, foundDone := false, false
	for _, entry := range entries {
		if entry.Action == OpUnit && entry.JobID == job.ID {
			if entry.Result == "started" {
				foundStart = true
			}
			if entry.Result == JobSucceeded {
				foundDone = true
			}
		}
	}
	if !foundStart || !foundDone {
		t.Fatalf("unit audit entries missing: %+v", entries)
	}
}
