package deployer

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type recordedExec struct {
	argv0 string
	argv  []string
	env   []string
}

func TestSelfUpdaterDetectsChangedExecutable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "niwamon")
	writeFile(t, path, "v1", 0o700)
	updater, err := NewSelfUpdater(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	var calls []recordedExec
	updater.exec = func(argv0 string, argv, env []string) error {
		calls = append(calls, recordedExec{
			argv0: argv0,
			argv:  append([]string(nil), argv...),
			env:   append([]string(nil), env...),
		})
		return nil
	}

	argv := []string{"niwamon", "serve", "--config", "test.toml"}
	env := []string{"NIWAMON_TEST=1"}
	changed, err := updater.Update(argv, env)
	if err != nil || changed || len(calls) != 0 {
		t.Fatalf("unchanged executable: changed=%v err=%v calls=%v", changed, err, calls)
	}

	writeFile(t, path, "v2", 0o700)
	changed, err = updater.Update(argv, env)
	if err != nil || !changed || len(calls) != 1 {
		t.Fatalf("changed executable: changed=%v err=%v calls=%v", changed, err, calls)
	}
	got := calls[0]
	if got.argv0 != path || !slices.Equal(got.argv, argv) || !slices.Equal(got.env, env) {
		t.Fatalf("exec call = %+v, want path=%s argv=%v env=%v", got, path, argv, env)
	}

	changed, err = updater.Update(argv, env)
	if err != nil || changed || len(calls) != 1 {
		t.Fatalf("after replacement: changed=%v err=%v calls=%v", changed, err, calls)
	}
}

func TestSelfUpdaterExecFailureKeepsBaseline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "niwamon")
	writeFile(t, path, "v1", 0o700)
	updater, err := NewSelfUpdater(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	var attempts int
	execErr := errors.New("exec denied")
	updater.exec = func(string, []string, []string) error {
		attempts++
		return execErr
	}
	writeFile(t, path, "v2", 0o700)

	for i := 0; i < 2; i++ {
		changed, err := updater.Update([]string{"niwamon", "serve"}, []string{"A=1"})
		if !changed || !errors.Is(err, execErr) {
			t.Fatalf("attempt %d: changed=%v err=%v", i, changed, err)
		}
	}
	if attempts != 2 {
		t.Fatalf("attempts = %d, want 2 (failed exec must keep the old baseline)", attempts)
	}
}

func TestSelfUpdaterReportsMissingExecutable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "niwamon")
	writeFile(t, path, "v1", 0o700)
	updater, err := NewSelfUpdater(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	execCalled := false
	updater.exec = func(string, []string, []string) error {
		execCalled = true
		return nil
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	changed, err := updater.Update([]string{"niwamon", "serve"}, nil)
	if err == nil || changed || execCalled {
		t.Fatalf("missing executable: changed=%v execCalled=%v err=%v", changed, execCalled, err)
	}
}

func TestSelfUpdaterRealExecReplacesProcess(t *testing.T) {
	if os.Getenv("NIWARI_SELFUPDATE_HELPER") == "1" {
		path := os.Getenv("NIWARI_SELFUPDATE_PATH")
		updater, err := NewSelfUpdater(path, nil)
		if err != nil {
			t.Fatal(err)
		}
		script := "#!/bin/sh\nprintf '%s|%s' \"$1\" \"$NIWARI_SELFUPDATE_ENV\" > \"$NIWARI_SELFUPDATE_MARKER\"\n"
		if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		env := append(os.Environ(), "NIWARI_SELFUPDATE_ENV=kept")
		changed, err := updater.Update([]string{"niwamon", "serve", "--config", "test.toml"}, env)
		t.Fatalf("real exec returned: changed=%v err=%v", changed, err)
		return
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "fake-niwamon")
	marker := filepath.Join(dir, "marker")
	writeFile(t, path, "#!/bin/sh\nexit 99\n", 0o700)
	cmd := exec.Command(os.Args[0], "-test.run=^TestSelfUpdaterRealExecReplacesProcess$", "-test.count=1")
	cmd.Env = append(os.Environ(),
		"NIWARI_SELFUPDATE_HELPER=1",
		"NIWARI_SELFUPDATE_PATH="+path,
		"NIWARI_SELFUPDATE_MARKER="+marker,
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("helper process failed: %v\n%s", err, out)
	}
	raw, err := os.ReadFile(marker)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(raw)); got != "serve|kept" {
		t.Fatalf("replaced process marker = %q, want %q", got, "serve|kept")
	}
}

func TestIdleSelfUpdateWaitsForJobThenExecs(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fake-niwamon")
	started := filepath.Join(dir, "build-started")
	writeFile(t, path, "v1", 0o700)
	build := []string{"/bin/sh", "-c",
		"printf v2 > " + shellQuote(path) + "; : > " + shellQuote(started) + "; sleep 0.6; echo build-ok",
	}
	h := newTestHarness(t, harnessOptions{build: build})
	updater, err := NewSelfUpdater(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	calls := make(chan recordedExec, 8)
	updater.exec = func(argv0 string, argv, env []string) error {
		calls <- recordedExec{
			argv0: argv0,
			argv:  append([]string(nil), argv...),
			env:   append([]string(nil), env...),
		}
		return nil
	}
	argv := []string{"niwamon", "serve", "--config", "test.toml"}
	env := []string{"NIWAMON_TEST=1"}
	startSelfUpdateLoop(t, h.engine, updater, argv, env)

	h.makeBranch("feature/self-update", map[string]string{"x.txt": "x\n"}, "self update")
	job, err := h.operator.Deploy(context.Background(), "svc", "feature/self-update", "operator")
	if err != nil {
		t.Fatal(err)
	}
	waitForPath(t, started, 2*time.Second)
	current, err := h.operator.GetJob(context.Background(), job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if current.Terminal() {
		t.Fatalf("job finished before slow build completed: %+v", current)
	}
	select {
	case call := <-calls:
		t.Fatalf("self-update ran while job was active: %+v", call)
	case <-time.After(150 * time.Millisecond):
	}

	done := h.waitJob(h.operator, job.ID)
	if done.Status != JobSucceeded {
		t.Fatalf("job = %+v", done)
	}
	select {
	case call := <-calls:
		if call.argv0 != path || !slices.Equal(call.argv, argv) || !slices.Equal(call.env, env) {
			t.Fatalf("exec call = %+v, want path=%s argv=%v env=%v", call, path, argv, env)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("self-update did not run after the job became idle")
	}
	select {
	case call := <-calls:
		t.Fatalf("self-update repeated after successful replacement: %+v", call)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestIdleSelfUpdateExecFailureKeepsProcessAndRetries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fake-niwamon")
	writeFile(t, path, "v1", 0o700)
	h := newTestHarness(t, harnessOptions{})
	updater, err := NewSelfUpdater(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	var attempts atomic.Int32
	calls := make(chan recordedExec, 8)
	updater.exec = func(argv0 string, argv, env []string) error {
		attempts.Add(1)
		calls <- recordedExec{argv0: argv0, argv: argv, env: env}
		return errors.New("exec denied")
	}
	startSelfUpdateLoop(t, h.engine, updater, []string{"niwamon", "serve"}, []string{"NIWAMON_TEST=1"})

	writeFile(t, path, "v2", 0o700)
	h.makeBranch("feature/first", map[string]string{"a.txt": "a\n"}, "first")
	job, err := h.operator.Deploy(context.Background(), "svc", "feature/first", "operator")
	if err != nil {
		t.Fatal(err)
	}
	if done := h.waitJob(h.operator, job.ID); done.Status != JobSucceeded {
		t.Fatalf("first job = %+v", done)
	}
	assertSelfUpdateCall(t, calls, "self-update was not attempted after the first job")

	// The old process and its listener must still be usable after exec fails.
	services, err := h.operator.ListServices(context.Background())
	if err != nil || len(services) != 1 {
		t.Fatalf("services after failed exec = %+v, err=%v", services, err)
	}
	if _, err := h.operator.GetJob(context.Background(), job.ID); err != nil {
		t.Fatalf("GetJob after failed exec: %v", err)
	}
	assertNoSelfUpdateCall(t, calls, 150*time.Millisecond, "failed exec retried without a new idle transition")

	// A later idle transition retries because the failed attempt kept the old hash.
	unitJob, err := h.operator.UnitOp(context.Background(), "svc", "svc.service", "status", "operator")
	if err != nil {
		t.Fatal(err)
	}
	if done := h.waitJob(h.operator, unitJob.ID); done.Status != JobSucceeded {
		t.Fatalf("unit job = %+v", done)
	}
	assertSelfUpdateCall(t, calls, "self-update was not retried after the next idle transition")
	if got := attempts.Load(); got != 2 {
		t.Fatalf("exec attempts = %d, want 2", got)
	}
}

func assertSelfUpdateCall(t *testing.T, calls <-chan recordedExec, msg string) {
	t.Helper()
	select {
	case <-calls:
	case <-time.After(2 * time.Second):
		t.Fatal(msg)
	}
}

func assertNoSelfUpdateCall(t *testing.T, calls <-chan recordedExec, wait time.Duration, msg string) {
	t.Helper()
	select {
	case call := <-calls:
		t.Fatalf("%s: %+v", msg, call)
	case <-time.After(wait):
	}
}

func TestIdleSelfUpdateRunsAfterFailedJob(t *testing.T) {
	failFile := filepath.Join(t.TempDir(), "fail-build")
	writeFile(t, failFile, "1", 0o600)
	build := []string{"/bin/sh", "-c", "if [ -f " + shellQuote(failFile) + " ]; then echo broken >&2; exit 1; fi; echo ok"}
	h := newTestHarness(t, harnessOptions{build: build})
	path := filepath.Join(t.TempDir(), "fake-niwamon")
	writeFile(t, path, "v1", 0o700)
	updater, err := NewSelfUpdater(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	calls := make(chan recordedExec, 4)
	updater.exec = func(argv0 string, argv, env []string) error {
		calls <- recordedExec{argv0: argv0, argv: argv, env: env}
		return nil
	}
	startSelfUpdateLoop(t, h.engine, updater, []string{"niwamon", "serve"}, []string{"NIWAMON_TEST=1"})

	writeFile(t, path, "v2", 0o700)
	h.makeBranch("feature/fail", map[string]string{"x.txt": "x\n"}, "fail")
	job, err := h.operator.Deploy(context.Background(), "svc", "feature/fail", "operator")
	if err != nil {
		t.Fatal(err)
	}
	if done := h.waitJob(h.operator, job.ID); done.Status != JobFailed {
		t.Fatalf("job = %+v", done)
	}
	select {
	case <-calls:
	case <-time.After(2 * time.Second):
		t.Fatal("self-update did not run after the failed job became idle")
	}
}

func TestWithIdleSkipsActiveJob(t *testing.T) {
	dir := t.TempDir()
	started := filepath.Join(dir, "build-started")
	h := newTestHarness(t, harnessOptions{
		build: []string{"/bin/sh", "-c", ": > " + shellQuote(started) + "; sleep 0.4; echo build-ok"},
	})
	h.makeBranch("feature/busy", map[string]string{"a.txt": "a\n"}, "busy")
	job, err := h.operator.Deploy(context.Background(), "svc", "feature/busy", "operator")
	if err != nil {
		t.Fatal(err)
	}
	waitForPath(t, started, 2*time.Second)
	called := false
	if h.engine.WithIdle(func() { called = true }) {
		t.Fatal("WithIdle ran while a job was active")
	}
	if called {
		t.Fatal("WithIdle callback ran while a job was active")
	}
	if done := h.waitJob(h.operator, job.ID); done.Status != JobSucceeded {
		t.Fatalf("job = %+v", done)
	}
	if !h.engine.WithIdle(func() { called = true }) || !called {
		t.Fatal("WithIdle did not run after the job finished")
	}
}

func startSelfUpdateLoop(t *testing.T, engine *Engine, updater *SelfUpdater, argv, env []string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		RunSelfUpdateLoop(ctx, engine, updater, argv, env, nil)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
}

func waitForPath(t *testing.T, path string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", path)
}
