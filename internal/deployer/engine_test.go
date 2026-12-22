package deployer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type testHarness struct {
	t           *testing.T
	root        string
	cfg         Config
	repo        string
	envFile     string
	stateDir    string
	servicesDir string
	socket      string
	restartLog  string
	failRestart string
	health      *httptest.Server
	healthFn    atomic.Value // func() int
	secrets     *SecretStore
	audit       *AuditLog
	engine      *Engine
	server      *Server
	operator    *testClient
	gateway     *testClient
	alice       *testClient
	bob         *testClient
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.invalid", "GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.invalid")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func runGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	git(t, dir, args...)
}

func writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

type harnessOptions struct {
	build         []string
	manifestExtra string
	restartFail   bool
}

func newTestHarness(t *testing.T, opt harnessOptions) *testHarness {
	t.Helper()
	root := t.TempDir()
	h := &testHarness{t: t, root: root, restartLog: filepath.Join(root, "systemctl.log"), failRestart: filepath.Join(root, "fail-restart")}
	h.stateDir = filepath.Join(root, "state")
	h.servicesDir = filepath.Join(root, "services")
	h.envFile = filepath.Join(root, "rendered", "svc.env")
	h.socket = filepath.Join(root, "run", "deployer.sock")
	h.repo = filepath.Join(root, "repo")
	if err := os.MkdirAll(h.repo, 0o700); err != nil {
		t.Fatal(err)
	}
	runGit(t, h.repo, "init", "-q", "-b", "main")
	runGit(t, h.repo, "config", "user.name", "test")
	runGit(t, h.repo, "config", "user.email", "test@example.invalid")
	writeFile(t, filepath.Join(h.repo, "README.md"), "initial\n", 0o600)
	runGit(t, h.repo, "add", ".")
	runGit(t, h.repo, "commit", "-q", "-m", "initial")

	v := 200
	h.healthFn.Store(func() int { return v })
	h.health = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fn := h.healthFn.Load().(func() int)
		w.WriteHeader(fn())
	}))
	t.Cleanup(h.health.Close)

	systemctl := filepath.Join(root, "bin", "systemctl")
	script := "#!/bin/sh\n" +
		"echo \"$@\" >> " + shellQuote(h.restartLog) + "\n" +
		"if [ \"$2\" = \"status\" ]; then\n" +
		"  if [ -f " + shellQuote(filepath.Join(root, "status-exit-3")) + " ]; then echo inactive; exit 3; fi\n" +
		"  echo active; exit 0\n" +
		"fi\n" +
		"if [ -f " + shellQuote(h.failRestart) + " ] && [ \"$(wc -l < " + shellQuote(h.restartLog) + ")\" -eq 1 ]; then echo 'fake restart failure' >&2; exit 1; fi\n" +
		"exit 0\n"
	writeFile(t, systemctl, script, 0o755)
	if opt.restartFail {
		writeFile(t, h.failRestart, "1", 0o600)
	}

	tokens := map[string]string{
		"operator": "operator-token-1234567890",
		"gateway":  "gateway-token-1234567890",
		"alice":    "alice-token-1234567890",
		"bob":      "bob-token-1234567890",
	}
	var cfg strings.Builder
	fmt.Fprintf(&cfg, "socket = %q\nstate_dir = %q\nservices_dir = %q\nsystemctl_bin = %q\n\n", h.socket, h.stateDir, h.servicesDir, systemctl)
	caps := map[string][]string{
		"operator": {CapDeploy, CapRollback, CapUnitControl, CapJobsRead, CapSecretsAdmin, CapSecretsUse, CapAuditRead},
		"gateway":  {CapDeploy, CapRollback, CapJobsRead},
		"alice":    {CapSecretsUse},
		"bob":      {CapSecretsUse, CapSecretsAdmin},
	}
	for _, name := range []string{"operator", "gateway", "alice", "bob"} {
		tokenPath := filepath.Join(root, name+".token")
		writeFile(t, tokenPath, tokens[name]+"\n", 0o600)
		fmt.Fprintf(&cfg, "[[caller]]\nname = %q\ntoken_file = %q\ncapabilities = [", name, tokenPath)
		for i, c := range caps[name] {
			if i > 0 {
				cfg.WriteString(", ")
			}
			fmt.Fprintf(&cfg, "%q", c)
		}
		cfg.WriteString("]\n\n")
	}
	configPath := filepath.Join(root, "unitgate.toml")
	writeFile(t, configPath, cfg.String(), 0o600)
	loaded, err := LoadConfig(configPath)
	if err != nil {
		t.Fatal(err)
	}
	h.cfg = loaded

	build := opt.build
	if len(build) == 0 {
		build = []string{"/bin/sh", "-c", "echo build-ok"}
	}
	var buildTOML strings.Builder
	buildTOML.WriteString("[")
	for i, arg := range build {
		if i > 0 {
			buildTOML.WriteString(", ")
		}
		fmt.Fprintf(&buildTOML, "%q", arg)
	}
	buildTOML.WriteString("]")
	manifest := fmt.Sprintf(`name = "svc"
description = "test service"
repo = %q
target_branch = "main"
build = %s
unit = "svc.service"
units = ["svc.service", "svc-worker.service"]
operations = ["restart", "start", "stop", "status"]
health_url = %q
health_timeout = "2s"
health_interval = "50ms"
build_timeout = "10s"
restart_timeout = "5s"
rollback = "git"
env_file = %q
%s
`, h.repo, buildTOML.String(), h.health.URL+"/healthz", h.envFile, opt.manifestExtra)
	writeFile(t, filepath.Join(h.servicesDir, "svc.toml"), manifest, 0o600)

	manifests, err := LoadManifests(h.servicesDir)
	if err != nil {
		t.Fatal(err)
	}
	h.secrets, err = OpenSecretStore(h.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	h.audit, err = OpenAuditLog(h.cfg.AuditPath(), func(s string) string { return Redact(s, h.secrets.AllValues()) })
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	h.engine, err = NewEngine(h.cfg, manifests, h.secrets, h.audit, logger)
	if err != nil {
		t.Fatal(err)
	}
	h.startServer()
	h.operator = newTestClient(h.socket, "operator", tokens["operator"], 5*time.Second)
	h.gateway = newTestClient(h.socket, "gateway", tokens["gateway"], 5*time.Second)
	h.alice = newTestClient(h.socket, "alice", tokens["alice"], 5*time.Second)
	h.bob = newTestClient(h.socket, "bob", tokens["bob"], 5*time.Second)
	return h
}

func (h *testHarness) startServer() {
	h.t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	manifests, err := LoadManifests(h.servicesDir)
	if err != nil {
		h.t.Fatal(err)
	}
	h.server = NewServer(h.cfg, manifests, h.secrets, h.audit, h.engine, logger)
	if err := h.server.Listen(); err != nil {
		h.t.Fatal(err)
	}
	go func() {
		_ = h.server.Serve()
	}()
	h.t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = h.server.Shutdown(ctx)
		h.engine.Wait()
	})
}

func (h *testHarness) restartServer() {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = h.server.Shutdown(ctx)
	h.startServer()
}

func (h *testHarness) makeBranch(name string, files map[string]string, msg string) string {
	h.t.Helper()
	runGit(h.t, h.repo, "checkout", "-q", "-b", name)
	for file, content := range files {
		writeFile(h.t, filepath.Join(h.repo, file), content, 0o600)
	}
	runGit(h.t, h.repo, "add", ".")
	runGit(h.t, h.repo, "commit", "-q", "-m", msg)
	commit := h.commitOf(name)
	runGit(h.t, h.repo, "checkout", "-q", "main")
	return commit
}

func (h *testHarness) commitOf(ref string) string {
	h.t.Helper()
	return git(h.t, h.repo, "rev-parse", ref)
}

func (h *testHarness) head() string {
	h.t.Helper()
	return git(h.t, h.repo, "rev-parse", "HEAD")
}

func (h *testHarness) waitJob(c *testClient, id string) Job {
	h.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		job, err := c.GetJob(context.Background(), id)
		if err != nil {
			h.t.Fatalf("GetJob: %v", err)
		}
		if job.Terminal() {
			return job
		}
		time.Sleep(20 * time.Millisecond)
	}
	h.t.Fatalf("job %s did not finish", id)
	return Job{}
}

func (h *testHarness) restartLogContent() string {
	raw, err := os.ReadFile(h.restartLog)
	if os.IsNotExist(err) {
		return ""
	}
	if err != nil {
		h.t.Fatal(err)
	}
	return string(raw)
}

func TestDeployFastForwardAndStatusLogs(t *testing.T) {
	h := newTestHarness(t, harnessOptions{})
	feature := h.makeBranch("feature/a", map[string]string{"a.txt": "a\n"}, "add a")
	job, err := h.operator.Deploy(context.Background(), "svc", "feature/a", "alice-admin")
	if err != nil {
		t.Fatal(err)
	}
	if job.Status != JobQueued || job.Operation != OpDeploy {
		t.Fatalf("unexpected created job: %+v", job)
	}
	done := h.waitJob(h.operator, job.ID)
	if done.Status != JobSucceeded {
		t.Fatalf("job = %+v", done)
	}
	if done.CommitAfter != feature || done.CommitBefore == feature {
		t.Fatalf("commits: %+v", done)
	}
	if done.Actor != "alice-admin" || done.Caller != "operator" {
		t.Fatalf("actor/caller = %q/%q", done.Actor, done.Caller)
	}
	if h.head() != feature {
		t.Fatalf("HEAD = %s, want %s", h.head(), feature)
	}
	if log := h.restartLogContent(); !strings.Contains(log, "--user restart svc.service") {
		t.Fatalf("systemctl log = %q", log)
	}
	logs, err := h.operator.Logs(context.Background(), job.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"build-ok", "build started", "health check passed", "deploy succeeded"} {
		if !strings.Contains(logs, want) {
			t.Errorf("logs missing %q:\n%s", want, logs)
		}
	}
	gen, err := h.engine.LoadGeneration("svc")
	if err != nil {
		t.Fatal(err)
	}
	if gen.Current != feature || gen.Previous == "" {
		t.Fatalf("generation = %+v", gen)
	}
	if !strings.Contains(h.restartLogContent(), "restart svc.service") {
		t.Fatal("restart not called")
	}
}

func TestDeployMergesNonFastForwardAndRollback(t *testing.T) {
	h := newTestHarness(t, harnessOptions{})
	runGit(t, h.repo, "checkout", "-q", "-b", "feature/diverge")
	writeFile(t, filepath.Join(h.repo, "feature.txt"), "feature\n", 0o600)
	runGit(t, h.repo, "add", ".")
	runGit(t, h.repo, "commit", "-q", "-m", "feature")
	feature := h.commitOf("feature/diverge")
	runGit(t, h.repo, "checkout", "-q", "main")
	writeFile(t, filepath.Join(h.repo, "main.txt"), "main\n", 0o600)
	runGit(t, h.repo, "add", ".")
	runGit(t, h.repo, "commit", "-q", "-m", "main moves")
	before := h.head()

	job, err := h.operator.Deploy(context.Background(), "svc", "feature/diverge", "operator")
	if err != nil {
		t.Fatal(err)
	}
	done := h.waitJob(h.operator, job.ID)
	if done.Status != JobSucceeded {
		t.Fatalf("status = %s, job = %+v", done.Status, done)
	}
	merged := h.head()
	if merged == before || merged == feature {
		t.Fatalf("expected merge commit, HEAD = %s (before=%s feature=%s)", merged, before, feature)
	}
	if done.CommitBefore != before || done.CommitAfter != merged {
		t.Fatalf("commits: %+v, want before=%s after=%s", done, before, merged)
	}
	parents := strings.Fields(git(t, h.repo, "rev-list", "--parents", "-n", "1", merged))
	if len(parents) != 3 {
		t.Fatalf("merge commit parents = %v, want merge commit", parents)
	}
	for _, file := range []string{"feature.txt", "main.txt"} {
		if _, err := os.Stat(filepath.Join(h.repo, file)); err != nil {
			t.Errorf("merged worktree missing %s: %v", file, err)
		}
	}
	logs, err := h.operator.Logs(context.Background(), job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs, "merge feature/diverge") || !strings.Contains(logs, "merge complete") {
		t.Fatalf("logs = %s", logs)
	}
	if log := h.restartLogContent(); !strings.Contains(log, "--user restart svc.service") {
		t.Fatalf("systemctl log = %q", log)
	}
	gen, err := h.engine.LoadGeneration("svc")
	if err != nil {
		t.Fatal(err)
	}
	if gen.Current != merged || gen.Previous != before {
		t.Fatalf("generation = %+v, want current=%s previous=%s", gen, merged, before)
	}

	rbJob, err := h.operator.Rollback(context.Background(), "svc", "operator")
	if err != nil {
		t.Fatal(err)
	}
	rbDone := h.waitJob(h.operator, rbJob.ID)
	if rbDone.Status != JobSucceeded {
		t.Fatalf("rollback = %+v", rbDone)
	}
	if rbDone.Status != JobSucceeded || rbDone.CommitBefore != merged || rbDone.CommitAfter != before || h.head() != before {
		t.Fatalf("rollback job=%+v HEAD=%s want=%s", rbDone, h.head(), before)
	}
	if info, err := os.Stat(filepath.Join(h.repo, "feature.txt")); err == nil && !info.IsDir() {
		t.Fatal("feature file remained after rollback of merge commit")
	}
	gen, err = h.engine.LoadGeneration("svc")
	if err != nil {
		t.Fatal(err)
	}
	if gen.Current != before {
		t.Fatalf("generation after rollback = %+v", gen)
	}
}

func TestDeployConflictRejectedAndLeavesMainIntact(t *testing.T) {
	h := newTestHarness(t, harnessOptions{})
	runGit(t, h.repo, "checkout", "-q", "-b", "feature/conflict")
	writeFile(t, filepath.Join(h.repo, "README.md"), "feature\n", 0o600)
	runGit(t, h.repo, "add", ".")
	runGit(t, h.repo, "commit", "-q", "-m", "feature edit")
	runGit(t, h.repo, "checkout", "-q", "main")
	writeFile(t, filepath.Join(h.repo, "README.md"), "main\n", 0o600)
	runGit(t, h.repo, "add", ".")
	runGit(t, h.repo, "commit", "-q", "-m", "main edit")
	before := h.head()

	job, err := h.operator.Deploy(context.Background(), "svc", "feature/conflict", "operator")
	if err != nil {
		t.Fatal(err)
	}
	done := h.waitJob(h.operator, job.ID)
	if done.Status != JobFailed {
		t.Fatalf("status = %s, job = %+v", done.Status, done)
	}
	if !strings.Contains(done.Error, "merge conflict") || !strings.Contains(done.Error, "README.md") {
		t.Fatalf("error = %q", done.Error)
	}
	if h.head() != before {
		t.Fatalf("HEAD changed to %s, want %s", h.head(), before)
	}
	if branch := git(t, h.repo, "symbolic-ref", "--short", "HEAD"); branch != "main" {
		t.Fatalf("branch = %q, want main", branch)
	}
	if status := git(t, h.repo, "status", "--porcelain"); status != "" {
		t.Fatalf("worktree not clean after conflict: %q", status)
	}
	if _, err := os.Stat(filepath.Join(h.repo, ".git", "MERGE_HEAD")); !os.IsNotExist(err) {
		t.Fatalf("merge state remains after conflict: %v", err)
	}
	content, err := os.ReadFile(filepath.Join(h.repo, "README.md"))
	if err != nil || string(content) != "main\n" {
		t.Fatalf("README.md = %q err=%v", content, err)
	}
	if log := h.restartLogContent(); log != "" {
		t.Fatalf("systemctl called on merge conflict: %q", log)
	}
	logs, err := h.operator.Logs(context.Background(), job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs, "merge conflict") || !strings.Contains(logs, "README.md") || !strings.Contains(logs, "merge --abort") {
		t.Fatalf("logs missing conflict details:\n%s", logs)
	}
	if strings.Contains(logs, "build started") || strings.Contains(logs, "test started") {
		t.Fatalf("post-merge steps ran despite conflict:\n%s", logs)
	}
}

func TestDeployTestGateRunsBeforeBuild(t *testing.T) {
	h := newTestHarness(t, harnessOptions{
		manifestExtra: `test = ["/bin/sh", "-c", "echo test-ok"]`,
	})
	h.makeBranch("feature/test-ok", map[string]string{"t.txt": "t\n"}, "test ok")
	job, err := h.operator.Deploy(context.Background(), "svc", "feature/test-ok", "operator")
	if err != nil {
		t.Fatal(err)
	}
	done := h.waitJob(h.operator, job.ID)
	if done.Status != JobSucceeded {
		t.Fatalf("job = %+v", done)
	}
	logs, err := h.operator.Logs(context.Background(), job.ID)
	if err != nil {
		t.Fatal(err)
	}
	testAt := strings.Index(logs, "test started")
	testOutAt := strings.Index(logs, "| test-ok")
	buildAt := strings.Index(logs, "build started")
	if testAt < 0 || testOutAt < 0 || buildAt < 0 {
		t.Fatalf("missing test/build log lines:\n%s", logs)
	}
	if testAt >= testOutAt || testOutAt >= buildAt {
		t.Fatalf("expected test before build:\n%s", logs)
	}
}

func TestDeployTestFailureRestoresRepo(t *testing.T) {
	h := newTestHarness(t, harnessOptions{
		manifestExtra: `test = ["/bin/sh", "-c", "echo test-broken >&2; exit 1"]`,
	})
	runGit(t, h.repo, "checkout", "-q", "-b", "feature/test-fail")
	writeFile(t, filepath.Join(h.repo, "feature.txt"), "feature\n", 0o600)
	runGit(t, h.repo, "add", ".")
	runGit(t, h.repo, "commit", "-q", "-m", "feature")
	runGit(t, h.repo, "checkout", "-q", "main")
	writeFile(t, filepath.Join(h.repo, "main.txt"), "main\n", 0o600)
	runGit(t, h.repo, "add", ".")
	runGit(t, h.repo, "commit", "-q", "-m", "main moves")
	before := h.head()

	job, err := h.operator.Deploy(context.Background(), "svc", "feature/test-fail", "operator")
	if err != nil {
		t.Fatal(err)
	}
	done := h.waitJob(h.operator, job.ID)
	if done.Status != JobFailed || !strings.Contains(done.Error, "test failed") {
		t.Fatalf("job = %+v", done)
	}
	if h.head() != before {
		t.Fatalf("HEAD = %s, want restored %s", h.head(), before)
	}
	if status := git(t, h.repo, "status", "--porcelain"); status != "" {
		t.Fatalf("worktree not clean after test failure: %q", status)
	}
	if log := h.restartLogContent(); log != "" {
		t.Fatalf("service restarted after test failure: %q", log)
	}
	logs, err := h.operator.Logs(context.Background(), job.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"test failed", "test-broken", "restoring repository"} {
		if !strings.Contains(logs, want) {
			t.Errorf("logs missing %q:\n%s", want, logs)
		}
	}
	if strings.Contains(logs, "build started") || strings.Contains(logs, "health check") {
		t.Fatalf("build/health ran after test failure:\n%s", logs)
	}
	gen, err := h.engine.LoadGeneration("svc")
	if err != nil {
		t.Fatal(err)
	}
	if gen.Current != "" {
		t.Fatalf("failed deploy changed generation: %+v", gen)
	}
}

func TestDeployHealthFailureAutoRollback(t *testing.T) {
	h := newTestHarness(t, harnessOptions{})
	initial := h.head()
	h.makeBranch("feature/broken", map[string]string{"broken.txt": "x\n"}, "broken")
	// Health accepts only the previous generation (initial commit).
	h.healthFn.Store(func() int {
		if h.head() == initial {
			return 200
		}
		return 503
	})
	job, err := h.operator.Deploy(context.Background(), "svc", "feature/broken", "operator")
	if err != nil {
		t.Fatal(err)
	}
	done := h.waitJob(h.operator, job.ID)
	if done.Status != JobRolledBack || !done.RolledBack {
		t.Fatalf("job = %+v", done)
	}
	if done.RollbackCommit != initial || h.head() != initial {
		t.Fatalf("rollback commit=%s head=%s want %s", done.RollbackCommit, h.head(), initial)
	}
	restarts := strings.Count(h.restartLogContent(), "restart svc.service")
	if restarts != 2 {
		t.Fatalf("restart count = %d, log=%q", restarts, h.restartLogContent())
	}
	logs, err := h.operator.Logs(context.Background(), job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs, "automatic rollback succeeded") || !strings.Contains(logs, "health check failed") {
		t.Fatalf("logs = %s", logs)
	}
	gen, err := h.engine.LoadGeneration("svc")
	if err != nil {
		t.Fatal(err)
	}
	if gen.Current != "" {
		t.Fatalf("failed deploy changed generation: %+v", gen)
	}
}

func TestDeployRestartFailureAutoRollback(t *testing.T) {
	h := newTestHarness(t, harnessOptions{})
	initial := h.head()
	h.makeBranch("feature/restart-fail", map[string]string{"x.txt": "x\n"}, "x")
	// Fail only the first restart, let the rollback restart succeed.
	writeFile(t, h.failRestart, "1", 0o600)
	job, err := h.operator.Deploy(context.Background(), "svc", "feature/restart-fail", "operator")
	if err != nil {
		t.Fatal(err)
	}
	done := h.waitJob(h.operator, job.ID)
	if done.Status != JobRolledBack || !done.RolledBack {
		t.Fatalf("job = %+v", done)
	}
	if h.head() != initial {
		t.Fatalf("HEAD = %s, want %s", h.head(), initial)
	}
}

func TestDeployBuildFailureRestoresRepo(t *testing.T) {
	failFile := filepath.Join(t.TempDir(), "fail-build")
	writeFile(t, failFile, "1", 0o600)
	build := []string{"/bin/sh", "-c", "if [ -f " + shellQuote(failFile) + " ]; then echo build-broken >&2; exit 1; fi; echo ok"}
	h := newTestHarness(t, harnessOptions{build: build})
	initial := h.head()
	h.makeBranch("feature/build-fail", map[string]string{"x.txt": "x\n"}, "x")
	job, err := h.operator.Deploy(context.Background(), "svc", "feature/build-fail", "operator")
	if err != nil {
		t.Fatal(err)
	}
	done := h.waitJob(h.operator, job.ID)
	if done.Status != JobFailed || !strings.Contains(done.Error, "build failed") {
		t.Fatalf("job = %+v", done)
	}
	if h.head() != initial {
		t.Fatalf("HEAD = %s, want restored %s", h.head(), initial)
	}
	if log := h.restartLogContent(); log != "" {
		t.Fatalf("service restarted after build failure: %q", log)
	}
}

func TestDeployLockRejectsConcurrent(t *testing.T) {
	build := []string{"/bin/sh", "-c", "sleep 0.6; echo slow-build-ok"}
	h := newTestHarness(t, harnessOptions{build: build})
	h.makeBranch("feature/slow", map[string]string{"slow.txt": "x\n"}, "slow")
	job, err := h.operator.Deploy(context.Background(), "svc", "feature/slow", "operator")
	if err != nil {
		t.Fatal(err)
	}
	_, err = h.operator.Deploy(context.Background(), "svc", "feature/slow", "operator")
	if err == nil {
		t.Fatal("concurrent deploy accepted")
	}
	var apiErr *testAPIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusConflict || apiErr.JobID != job.ID {
		t.Fatalf("error = %#v", err)
	}
	done := h.waitJob(h.operator, job.ID)
	if done.Status != JobSucceeded {
		t.Fatalf("first job = %+v", done)
	}
	// After completion the lock is released.
	if _, err := h.operator.Deploy(context.Background(), "svc", "feature/slow", "operator"); err != nil {
		t.Fatalf("lock not released: %v", err)
	}
}

func TestJobSurvivesServerRestart(t *testing.T) {
	h := newTestHarness(t, harnessOptions{})
	h.makeBranch("feature/persist", map[string]string{"p.txt": "x\n"}, "persist")
	job, err := h.operator.Deploy(context.Background(), "svc", "feature/persist", "operator")
	if err != nil {
		t.Fatal(err)
	}
	done := h.waitJob(h.operator, job.ID)
	if done.Status != JobSucceeded {
		t.Fatalf("job = %+v", done)
	}
	h.restartServer()
	again, err := h.operator.GetJob(context.Background(), job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if again.Status != JobSucceeded || again.CommitAfter != done.CommitAfter {
		t.Fatalf("job after restart = %+v", again)
	}
	logs, err := h.operator.Logs(context.Background(), job.ID)
	if err != nil || !strings.Contains(logs, "build-ok") {
		t.Fatalf("logs after restart = %q err=%v", logs, err)
	}
}

func TestManualRollback(t *testing.T) {
	h := newTestHarness(t, harnessOptions{})
	initial := h.head()
	b := h.makeBranch("feature/b", map[string]string{"b.txt": "b\n"}, "b")
	job, err := h.operator.Deploy(context.Background(), "svc", "feature/b", "operator")
	if err != nil {
		t.Fatal(err)
	}
	if done := h.waitJob(h.operator, job.ID); done.Status != JobSucceeded {
		t.Fatalf("deploy b = %+v", done)
	}
	// Create c on top of b (main is b now).
	runGit(t, h.repo, "checkout", "-q", "-b", "feature/c")
	writeFile(t, filepath.Join(h.repo, "c.txt"), "c\n", 0o600)
	runGit(t, h.repo, "add", ".")
	runGit(t, h.repo, "commit", "-q", "-m", "c")
	c := h.commitOf("feature/c")
	runGit(t, h.repo, "checkout", "-q", "main")
	job, err = h.operator.Deploy(context.Background(), "svc", "feature/c", "operator")
	if err != nil {
		t.Fatal(err)
	}
	if done := h.waitJob(h.operator, job.ID); done.Status != JobSucceeded {
		t.Fatalf("deploy c = %+v", done)
	}
	if h.head() != c {
		t.Fatalf("HEAD = %s, want %s", h.head(), c)
	}
	rbJob, err := h.operator.Rollback(context.Background(), "svc", "operator")
	if err != nil {
		t.Fatal(err)
	}
	if done := h.waitJob(h.operator, rbJob.ID); done.Status != JobSucceeded {
		t.Fatalf("rollback = %+v", done)
	}
	if h.head() != b {
		t.Fatalf("HEAD after rollback = %s, want %s", h.head(), b)
	}
	gen, err := h.engine.LoadGeneration("svc")
	if err != nil {
		t.Fatal(err)
	}
	if gen.Current != b || gen.Previous != initial {
		t.Fatalf("generation after rollback = %+v", gen)
	}
	// Second rollback goes to the initial commit.
	rbJob, err = h.operator.Rollback(context.Background(), "svc", "operator")
	if err != nil {
		t.Fatal(err)
	}
	if done := h.waitJob(h.operator, rbJob.ID); done.Status != JobSucceeded {
		t.Fatalf("second rollback = %+v", done)
	}
	if h.head() != initial {
		t.Fatalf("HEAD after second rollback = %s, want %s", h.head(), initial)
	}
}

func TestDeployInputValidation(t *testing.T) {
	h := newTestHarness(t, harnessOptions{})
	ctx := context.Background()
	for _, branch := range []string{"", "main", "../evil", "--upload-pack=x", "a..b", "a b"} {
		if _, err := h.operator.Deploy(ctx, "svc", branch, "operator"); err == nil {
			t.Errorf("branch %q accepted", branch)
		} else {
			var apiErr *testAPIError
			if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusBadRequest {
				t.Errorf("branch %q error = %#v", branch, err)
			}
		}
	}
	if _, err := h.operator.Deploy(ctx, "missing", "feature/x", "operator"); err == nil {
		t.Fatal("unknown service accepted")
	} else {
		var apiErr *testAPIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotFound {
			t.Fatalf("unknown service error = %#v", err)
		}
	}
	if _, err := h.operator.GetJob(ctx, "job_bad!"); err == nil {
		t.Fatal("invalid job id accepted")
	} else if apiErr, ok := asAPIError(err); !ok || apiErr.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid job id error = %#v", err)
	}
}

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
	// The gateway caller has no secret capabilities at all.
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
	logs, err := h.operator.Logs(ctx, job.ID)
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
	job, err = h.operator.UnitOp(ctx, "svc", "svc-worker.service", UnitRestart, "operator")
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

	// systemctl status exit code 3 (inactive/stopped) is a successful status query.
	writeFile(t, filepath.Join(h.root, "status-exit-3"), "1", 0o600)
	job, err = h.operator.UnitOp(ctx, "svc", "", UnitStatus, "operator")
	if err != nil {
		t.Fatal(err)
	}
	done = h.waitJob(h.operator, job.ID)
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
