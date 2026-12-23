package manager

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"pgregory.net/rapid"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/config"
	"github.com/mijime-slops/niwari/internal/ids"
	"github.com/mijime-slops/niwari/internal/runtime"
	"github.com/mijime-slops/niwari/internal/store"
)

type fakeRuntime struct {
	mu        sync.Mutex
	states    map[string]runtime.Status
	endpoints map[string]string
	ensureN   int
	stopN     int
	deleteN   int
	deleteFn  func(context.Context, runtime.Spec) error
	lastSpec  runtime.Spec
	execFn    func(context.Context, string, string, int) (runtime.ExecResult, error)
	execCalls []fakeExecCall
	// files fakes the transfer directory per container.
	files map[string]map[string][]byte
}

func newFakeRuntime() *fakeRuntime {
	return &fakeRuntime{states: make(map[string]runtime.Status), endpoints: make(map[string]string), files: make(map[string]map[string][]byte)}
}

func (f *fakeRuntime) Ensure(_ context.Context, spec runtime.Spec) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ensureN++
	f.lastSpec = spec
	f.states[spec.ContainerName] = runtime.StatusRunning
	f.endpoints[spec.ContainerName] = "127.0.0.1:4096"
	return "127.0.0.1:4096", nil
}

func (f *fakeRuntime) Start(_ context.Context, name string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.states[name] = runtime.StatusRunning
	return f.endpoints[name], nil
}

func (f *fakeRuntime) Stop(_ context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopN++
	f.states[name] = runtime.StatusStopped
	return nil
}

func (f *fakeRuntime) Inspect(_ context.Context, name string) (runtime.Status, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	status, ok := f.states[name]
	if !ok {
		return runtime.StatusMissing, "", nil
	}
	return status, f.endpoints[name], nil
}

func (f *fakeRuntime) Delete(ctx context.Context, spec runtime.Spec) error {
	f.mu.Lock()
	fn := f.deleteFn
	f.mu.Unlock()
	if fn != nil {
		if err := fn(ctx, spec); err != nil {
			return err
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deleteN++
	delete(f.states, spec.ContainerName)
	delete(f.endpoints, spec.ContainerName)
	return nil
}

func (f *fakeRuntime) LaunchToken(context.Context, runtime.Spec) (string, error) {
	return "test-launch-token", nil
}

func (f *fakeRuntime) Matches(context.Context, runtime.Spec) (bool, error) {
	return true, nil
}

type fakeExecCall struct {
	container string
	command   string
	maxOutput int
}

func (f *fakeRuntime) Exec(ctx context.Context, container, command string, maxOutput int) (runtime.ExecResult, error) {
	f.mu.Lock()
	f.execCalls = append(f.execCalls, fakeExecCall{container: container, command: command, maxOutput: maxOutput})
	fn := f.execFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, container, command, maxOutput)
	}
	return runtime.ExecResult{Stdout: []byte("ok\n")}, nil
}

func (f *fakeRuntime) WriteFile(_ context.Context, container, path string, r io.Reader) error {
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.files[container] == nil {
		f.files[container] = make(map[string][]byte)
	}
	f.files[container][path] = data
	return nil
}

func (f *fakeRuntime) ReadFile(_ context.Context, container, path string) (io.ReadCloser, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	data, ok := f.files[container][path]
	if !ok {
		return nil, runtime.ErrFileNotFound
	}
	return io.NopCloser(bytes.NewReader(data)), nil
}

func (f *fakeRuntime) FileSize(_ context.Context, container, path string) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	data, ok := f.files[container][path]
	if !ok {
		return 0, runtime.ErrFileNotFound
	}
	return int64(len(data)), nil
}

func (f *fakeRuntime) ListFiles(_ context.Context, container, dir string) ([]runtime.FileInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	prefix := dir + "/"
	files := make([]runtime.FileInfo, 0)
	for path, data := range f.files[container] {
		name := strings.TrimPrefix(path, prefix)
		if path == name || strings.Contains(name, "/") {
			continue
		}
		files = append(files, runtime.FileInfo{Name: name, Size: int64(len(data))})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
	return files, nil
}

func (f *fakeRuntime) RemoveFile(_ context.Context, container, path string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.files[container], path)
	return nil
}

type testCleanup interface {
	Fatalf(string, ...any)
	Cleanup(func())
}

func tempDir(t testCleanup) string {
	dir, err := os.MkdirTemp("", "niwari-manager-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func newTestManager(t testCleanup) (*Manager, *store.DB, *fakeRuntime, string) {
	db, err := store.Open(filepath.Join(tempDir(t), "gateway.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	cipher, err := auth.LoadCipher(filepath.Join(tempDir(t), "master.key"))
	if err != nil {
		t.Fatalf("LoadCipher: %v", err)
	}
	serviceID, _ := ids.New("svc")
	if err := db.SeedService(context.Background(), store.Service{ID: serviceID, Name: "opencode", Image: "example/image:1", Port: 4096, IdleTimeoutSecond: 60, Enabled: true}); err != nil {
		t.Fatalf("SeedService: %v", err)
	}
	rt := newFakeRuntime()
	cfg := config.Default()
	cfg.Memory = "1g"
	cfg.CPUs = "1"
	cfg.PIDs = 128
	// The built-in dsh default stays disabled without an LLM gateway; the
	// dsh tests below seed the DB service as enabled, so mirror that.
	for i := range cfg.Services {
		if cfg.Services[i].Name == "dsh" {
			cfg.Services[i].Enabled = true
		}
	}
	m := New(db, rt, cipher, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	return m, db, rt, serviceID
}

func createTestUser(t testCleanup, db *store.DB) string {
	id, _ := ids.New("usr")
	if _, err := db.CreateUser(context.Background(), store.User{ID: id, Username: "alice", Role: auth.RoleMember, Status: auth.StatusActive}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	return id
}

func TestAcquireCachesRunningEndpoint(t *testing.T) {
	m, db, rt, _ := newTestManager(t)
	userID := createTestUser(t, db)
	ctx := context.Background()
	first, err := m.Acquire(ctx, userID, "opencode", true)
	if err != nil {
		t.Fatal(err)
	}
	second, err := m.Acquire(ctx, userID, "opencode", true)
	if err != nil {
		t.Fatal(err)
	}
	first.Release()
	second.Release()
	rt.mu.Lock()
	ensureN := rt.ensureN
	rt.mu.Unlock()
	if ensureN != 1 {
		t.Fatalf("Ensure called %d times, want 1", ensureN)
	}
	instances, err := db.ListInstancesByUser(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	if len(instances) != 1 {
		t.Fatalf("instance count = %d, want 1", len(instances))
	}
}

func TestAcquireSeparateServiceInstances(t *testing.T) {
	m, db, rt, _ := newTestManager(t)
	userID := createTestUser(t, db)
	dshID, _ := ids.New("svc")
	if err := db.SeedService(context.Background(), store.Service{ID: dshID, Name: "dsh", Image: "example/dsh:1", Port: 3080, IdleTimeoutSecond: 60, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	opencode, err := m.Acquire(ctx, userID, "opencode", false)
	if err != nil {
		t.Fatal(err)
	}
	defer opencode.Release()
	dsh, err := m.Acquire(ctx, userID, "dsh", false)
	if err != nil {
		t.Fatal(err)
	}
	defer dsh.Release()
	if opencode.Instance.ID == dsh.Instance.ID || opencode.Instance.ContainerName == dsh.Instance.ContainerName || opencode.Instance.VolumeName == dsh.Instance.VolumeName {
		t.Fatalf("services shared an instance: opencode=%+v dsh=%+v", opencode.Instance, dsh.Instance)
	}
	token, err := dsh.EnsureToken(ctx)
	if err != nil || token != "test-launch-token" {
		t.Fatalf("dsh token = %q err=%v", token, err)
	}
	instances, err := db.ListInstancesByUser(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	if len(instances) != 2 {
		t.Fatalf("instance count = %d, want 2", len(instances))
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.ensureN != 2 {
		t.Fatalf("Ensure called %d times, want 2", rt.ensureN)
	}
}

func TestExecRunsCommandOnOwnedInstance(t *testing.T) {
	m, db, rt, _ := newTestManager(t)
	userID := createTestUser(t, db)
	ctx := context.Background()
	lease, err := m.Acquire(ctx, userID, "opencode", false)
	if err != nil {
		t.Fatal(err)
	}
	lease.Release()

	rt.mu.Lock()
	rt.execFn = func(context.Context, string, string, int) (runtime.ExecResult, error) {
		return runtime.ExecResult{Stdout: []byte("hello\n"), Stderr: []byte("warn\n"), ExitCode: 7}, nil
	}
	rt.mu.Unlock()

	outcome, err := m.Exec(ctx, ExecRequest{UserID: userID, InstanceID: lease.Instance.ID, Command: "echo hello", MaxOutput: 1234})
	if err != nil {
		t.Fatal(err)
	}
	if !outcome.Executed || outcome.TimedOut {
		t.Fatalf("executed = %v, timed out = %v", outcome.Executed, outcome.TimedOut)
	}
	if outcome.Instance.ID != lease.Instance.ID || outcome.Command != "echo hello" {
		t.Fatalf("outcome = %+v", outcome)
	}
	if string(outcome.Result.Stdout) != "hello\n" || string(outcome.Result.Stderr) != "warn\n" || outcome.Result.ExitCode != 7 {
		t.Fatalf("result = %+v", outcome.Result)
	}
	if outcome.Duration <= 0 {
		t.Fatalf("duration = %v, want a measured value", outcome.Duration)
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if len(rt.execCalls) != 1 {
		t.Fatalf("exec calls = %d, want 1", len(rt.execCalls))
	}
	call := rt.execCalls[0]
	if call.container != lease.Instance.ContainerName || call.command != "echo hello" || call.maxOutput != 1234 {
		t.Fatalf("exec call = %+v", call)
	}
}

func TestExecRejectsAnotherUsersInstance(t *testing.T) {
	m, db, rt, _ := newTestManager(t)
	alice := createTestUser(t, db)
	bobID, _ := ids.New("usr")
	if _, err := db.CreateUser(context.Background(), store.User{ID: bobID, Username: "bob", Role: auth.RoleMember, Status: auth.StatusActive}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	lease, err := m.Acquire(ctx, alice, "opencode", false)
	if err != nil {
		t.Fatal(err)
	}
	lease.Release()
	if _, err := m.Exec(ctx, ExecRequest{UserID: bobID, InstanceID: lease.Instance.ID, Command: "id"}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("exec as another user = %v, want not found", err)
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if len(rt.execCalls) != 0 {
		t.Fatalf("runtime was called for another user's instance")
	}
}

func TestExecTimesOut(t *testing.T) {
	m, db, rt, _ := newTestManager(t)
	userID := createTestUser(t, db)
	ctx := context.Background()
	lease, err := m.Acquire(ctx, userID, "opencode", false)
	if err != nil {
		t.Fatal(err)
	}
	lease.Release()

	rt.mu.Lock()
	rt.execFn = func(ctx context.Context, _ string, _ string, _ int) (runtime.ExecResult, error) {
		<-ctx.Done()
		return runtime.ExecResult{Stdout: []byte("partial"), ExitCode: -1}, ctx.Err()
	}
	rt.mu.Unlock()

	outcome, err := m.Exec(ctx, ExecRequest{UserID: userID, InstanceID: lease.Instance.ID, Command: "sleep 60", Timeout: 20 * time.Millisecond})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("exec error = %v, want deadline exceeded", err)
	}
	if !outcome.Executed || !outcome.TimedOut {
		t.Fatalf("executed = %v, timed out = %v", outcome.Executed, outcome.TimedOut)
	}
	if outcome.Result.ExitCode != -1 || string(outcome.Result.Stdout) != "partial" {
		t.Fatalf("result = %+v", outcome.Result)
	}
}

func TestExecRequiresSelectorForAmbiguousInstances(t *testing.T) {
	m, db, _, _ := newTestManager(t)
	userID := createTestUser(t, db)
	ctx := context.Background()
	enc, err := m.cipher.Encrypt("password")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"alpha", "beta"} {
		serviceID, _ := ids.New("svc")
		if err := db.SeedService(ctx, store.Service{ID: serviceID, Name: name, Image: "example/" + name + ":1", Port: 4096, IdleTimeoutSecond: 60, Enabled: true}); err != nil {
			t.Fatal(err)
		}
		instanceID, _ := ids.New("ins")
		if _, err := db.CreateInstance(ctx, store.Instance{
			ID: instanceID, UserID: userID, ServiceID: serviceID,
			ContainerName: "niwari-" + name, VolumeName: "niwari-" + name + "-data",
			NetworkName: "niwari-" + name + "-net", BackendPasswordEnc: enc, State: "running",
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.Exec(ctx, ExecRequest{UserID: userID, Command: "id"}); !errors.Is(err, ErrInstanceSelectorRequired) {
		t.Fatalf("exec without selector = %v, want selector required", err)
	}
}

func TestActiveConnectionBlocksStopAndDelete(t *testing.T) {
	m, db, _, _ := newTestManager(t)
	userID := createTestUser(t, db)
	ctx := context.Background()
	lease, err := m.Acquire(ctx, userID, "opencode", true)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	if err := m.Stop(ctx, lease.Instance.ID); err == nil {
		t.Fatal("Stop succeeded with an active connection")
	}
	if err := m.Delete(ctx, lease.Instance.ID); err == nil {
		t.Fatal("Delete succeeded with an active connection")
	}
	lease.Release()
	if err := m.Stop(ctx, lease.Instance.ID); err != nil {
		t.Fatalf("Stop after release: %v", err)
	}
	if err := m.Delete(ctx, lease.Instance.ID); err != nil {
		t.Fatalf("Delete after stop: %v", err)
	}
}

func TestForcedStopIgnoresActiveConnections(t *testing.T) {
	m, db, rt, _ := newTestManager(t)
	userID := createTestUser(t, db)
	ctx := context.Background()
	lease, err := m.Acquire(ctx, userID, "opencode", true)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	if err := m.StopForced(ctx, lease.Instance.ID); err != nil {
		t.Fatalf("StopForced: %v", err)
	}
	instance, err := db.GetInstance(ctx, lease.Instance.ID)
	if err != nil {
		t.Fatal(err)
	}
	if instance.State != string(runtime.StatusStopped) {
		t.Fatalf("state = %q, want stopped", instance.State)
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.states[lease.Instance.ContainerName] != runtime.StatusStopped {
		t.Fatal("runtime container was not stopped")
	}
}

func TestIdleReaperStopsOnlyIdleInstances(t *testing.T) {
	m, db, rt, _ := newTestManager(t)
	userID := createTestUser(t, db)
	ctx := context.Background()
	lease, err := m.Acquire(ctx, userID, "opencode", false)
	if err != nil {
		t.Fatal(err)
	}
	lease.Release()
	instanceID := lease.Instance.ID
	if err := db.TouchInstanceActivity(ctx, instanceID, time.Now().Add(-2*time.Minute).Unix()); err != nil {
		t.Fatal(err)
	}
	m.reapOnce(ctx)
	instance, err := db.GetInstance(ctx, instanceID)
	if err != nil {
		t.Fatal(err)
	}
	if instance.State != string(runtime.StatusStopped) {
		t.Fatalf("state = %q, want stopped", instance.State)
	}
	if instance.StoppedAt == 0 {
		t.Fatal("idle stop did not record StoppedAt")
	}
	rt.mu.Lock()
	stopN := rt.stopN
	rt.mu.Unlock()
	if stopN != 1 {
		t.Fatalf("Stop called %d times, want 1", stopN)
	}
}

func TestIdleReaperSkipsActiveInstance(t *testing.T) {
	m, db, rt, _ := newTestManager(t)
	userID := createTestUser(t, db)
	ctx := context.Background()
	lease, err := m.Acquire(ctx, userID, "opencode", true)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	if err := db.TouchInstanceActivity(ctx, lease.Instance.ID, time.Now().Add(-2*time.Minute).Unix()); err != nil {
		t.Fatal(err)
	}
	m.reapOnce(ctx)
	instance, err := db.GetInstance(ctx, lease.Instance.ID)
	if err != nil {
		t.Fatal(err)
	}
	if instance.State != string(runtime.StatusRunning) {
		t.Fatalf("state = %q, want running", instance.State)
	}
	rt.mu.Lock()
	stopN := rt.stopN
	rt.mu.Unlock()
	if stopN != 0 {
		t.Fatalf("Stop called %d times, want 0", stopN)
	}
}

func TestStoppedRetentionDeletesExpiredInstanceAndAudits(t *testing.T) {
	m, db, rt, _ := newTestManager(t)
	m.cfg.StoppedRetention = time.Millisecond
	userID := createTestUser(t, db)
	ctx := context.Background()
	lease, err := m.Acquire(ctx, userID, "opencode", false)
	if err != nil {
		t.Fatal(err)
	}
	instanceID := lease.Instance.ID
	lease.Release()
	if err := m.Stop(ctx, instanceID); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	stopped, err := db.GetInstance(ctx, instanceID)
	if err != nil {
		t.Fatal(err)
	}
	if stopped.StoppedAt == 0 {
		t.Fatal("StoppedAt was not recorded")
	}

	m.retentionOnce(ctx)

	if _, err := db.GetInstance(ctx, instanceID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("instance after retention = %v, want ErrNotFound", err)
	}
	rt.mu.Lock()
	deleteN := rt.deleteN
	rt.mu.Unlock()
	if deleteN != 1 {
		t.Fatalf("Delete called %d times, want 1", deleteN)
	}
	logs, err := db.ListAudit(ctx, 50)
	if err != nil {
		t.Fatal(err)
	}
	var entry *store.AuditLog
	for i := range logs {
		if logs[i].Action == "instance_retention_delete" {
			entry = &logs[i]
			break
		}
	}
	if entry == nil {
		t.Fatal("instance_retention_delete audit entry missing")
	}
	if entry.Target != instanceID || entry.TargetName != "alice / opencode" {
		t.Fatalf("audit target = %q %q", entry.Target, entry.TargetName)
	}
	for _, want := range []string{"reason=stopped_retention", "container=" + stopped.ContainerName, "volume=" + stopped.VolumeName, "retention=1ms"} {
		if !strings.Contains(entry.Detail, want) {
			t.Fatalf("audit detail %q missing %q", entry.Detail, want)
		}
	}
}

func TestStoppedRetentionKeepsRecentRunningAndActiveInstances(t *testing.T) {
	ctx := context.Background()
	t.Run("recently stopped", func(t *testing.T) { checkStoppedRetentionKeepsRecent(t, ctx) })
	t.Run("running", func(t *testing.T) { checkStoppedRetentionKeepsRunning(t, ctx) })
	t.Run("active connection", func(t *testing.T) { checkStoppedRetentionKeepsActive(t, ctx) })
	t.Run("disabled by zero", func(t *testing.T) { checkStoppedRetentionDisabled(t, ctx) })
}

func checkStoppedRetentionKeepsRecent(t *testing.T, ctx context.Context) {
	m, db, rt, _ := newTestManager(t)
	m.cfg.StoppedRetention = time.Hour
	userID := createTestUser(t, db)
	lease, err := m.Acquire(ctx, userID, "opencode", false)
	if err != nil {
		t.Fatal(err)
	}
	lease.Release()
	if err := m.Stop(ctx, lease.Instance.ID); err != nil {
		t.Fatal(err)
	}
	m.retentionOnce(ctx)
	if _, err := db.GetInstance(ctx, lease.Instance.ID); err != nil {
		t.Fatalf("recently stopped instance deleted: %v", err)
	}
	rt.mu.Lock()
	deleteN := rt.deleteN
	rt.mu.Unlock()
	if deleteN != 0 {
		t.Fatalf("Delete called %d times, want 0", deleteN)
	}
}

func checkStoppedRetentionKeepsRunning(t *testing.T, ctx context.Context) {
	m, db, rt, _ := newTestManager(t)
	m.cfg.StoppedRetention = time.Millisecond
	userID := createTestUser(t, db)
	lease, err := m.Acquire(ctx, userID, "opencode", false)
	if err != nil {
		t.Fatal(err)
	}
	lease.Release()
	m.retentionOnce(ctx)
	if _, err := db.GetInstance(ctx, lease.Instance.ID); err != nil {
		t.Fatalf("running instance deleted: %v", err)
	}
	rt.mu.Lock()
	deleteN := rt.deleteN
	rt.mu.Unlock()
	if deleteN != 0 {
		t.Fatalf("Delete called %d times, want 0", deleteN)
	}
}

func checkStoppedRetentionKeepsActive(t *testing.T, ctx context.Context) {
	m, db, rt, _ := newTestManager(t)
	m.cfg.StoppedRetention = time.Millisecond
	userID := createTestUser(t, db)
	lease, err := m.Acquire(ctx, userID, "opencode", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.StopForced(ctx, lease.Instance.ID); err != nil {
		t.Fatal(err)
	}
	m.retentionOnce(ctx)
	if _, err := db.GetInstance(ctx, lease.Instance.ID); err != nil {
		t.Fatalf("actively connected instance deleted: %v", err)
	}
	rt.mu.Lock()
	deleteN := rt.deleteN
	rt.mu.Unlock()
	if deleteN != 0 {
		t.Fatalf("Delete called %d times, want 0", deleteN)
	}
	lease.Release()
}

func checkStoppedRetentionDisabled(t *testing.T, ctx context.Context) {
	m, db, rt, _ := newTestManager(t)
	m.cfg.StoppedRetention = 0
	userID := createTestUser(t, db)
	lease, err := m.Acquire(ctx, userID, "opencode", false)
	if err != nil {
		t.Fatal(err)
	}
	lease.Release()
	if err := m.Stop(ctx, lease.Instance.ID); err != nil {
		t.Fatal(err)
	}
	m.retentionOnce(ctx)
	if _, err := db.GetInstance(ctx, lease.Instance.ID); err != nil {
		t.Fatalf("instance deleted with retention disabled: %v", err)
	}
	rt.mu.Lock()
	deleteN := rt.deleteN
	rt.mu.Unlock()
	if deleteN != 0 {
		t.Fatalf("Delete called %d times, want 0", deleteN)
	}
}

func TestStoppedRetentionRetriesAfterDeleteFailure(t *testing.T) {
	m, db, rt, _ := newTestManager(t)
	m.cfg.StoppedRetention = time.Millisecond
	userID := createTestUser(t, db)
	ctx := context.Background()
	lease, err := m.Acquire(ctx, userID, "opencode", false)
	if err != nil {
		t.Fatal(err)
	}
	instanceID := lease.Instance.ID
	lease.Release()
	if err := m.Stop(ctx, instanceID); err != nil {
		t.Fatal(err)
	}

	attempts := 0
	rt.deleteFn = func(context.Context, runtime.Spec) error {
		attempts++
		if attempts == 1 {
			return errors.New("runtime unavailable")
		}
		return nil
	}
	m.retentionOnce(ctx)
	if _, err := db.GetInstance(ctx, instanceID); err != nil {
		t.Fatalf("instance row removed despite failed delete: %v", err)
	}
	logs, err := db.ListAudit(ctx, 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, log := range logs {
		if log.Action == "instance_retention_delete" {
			t.Fatal("audit entry written despite failed delete")
		}
	}

	m.retentionOnce(ctx)
	if _, err := db.GetInstance(ctx, instanceID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("instance after retry = %v, want ErrNotFound", err)
	}
	if attempts != 2 {
		t.Fatalf("delete attempts = %d, want 2", attempts)
	}
}

func TestLifecycleProperty(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		runLifecycleProperty(t)
	})
}

func runLifecycleProperty(t *rapid.T) {
	m, db, _, _ := newTestManager(t)
	userID := createTestUser(t, db)
	ctx := context.Background()
	var leases []*Lease
	for i := 0; i < 20; i++ {
		runLifecycleStep(t, ctx, m, db, userID, &leases)
	}
	for _, lease := range leases {
		lease.Release()
	}
	checkLifecycleFinalState(t, ctx, db, userID, m)
}

func runLifecycleStep(t *rapid.T, ctx context.Context, m *Manager, db *store.DB, userID string, leases *[]*Lease) {
	switch rapid.IntRange(0, 3).Draw(t, "operation") {
	case 0:
		lease, err := m.Acquire(ctx, userID, "opencode", true)
		if err != nil {
			t.Fatal(err)
		}
		*leases = append(*leases, lease)
	case 1:
		if len(*leases) > 0 {
			(*leases)[0].Release()
			*leases = (*leases)[1:]
		}
	case 2:
		checkLeasedMutation(t, ctx, db, userID, *leases, "Stop", m.Stop)
	case 3:
		checkLeasedMutation(t, ctx, db, userID, *leases, "Delete", m.Delete)
	}
}

func checkLeasedMutation(t *rapid.T, ctx context.Context, db *store.DB, userID string, leases []*Lease, name string, mutate func(context.Context, string) error) {
	instances, _ := db.ListInstancesByUser(ctx, userID)
	if len(instances) == 0 {
		return
	}
	err := mutate(ctx, instances[0].ID)
	if len(leases) > 0 && err == nil {
		t.Fatalf("%s succeeded while leases were active", name)
	}
	if len(leases) == 0 && err != nil {
		t.Fatalf("%s failed without active leases: %v", name, err)
	}
}

func checkLifecycleFinalState(t *rapid.T, ctx context.Context, db *store.DB, userID string, m *Manager) {
	instances, err := db.ListInstancesByUser(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	if len(instances) > 1 {
		t.Fatalf("instance count = %d, want at most 1", len(instances))
	}
	m.activeMu.Lock()
	for id, count := range m.active {
		if count != 0 {
			t.Fatalf("instance %q still has %d active leases", id, count)
		}
	}
	m.activeMu.Unlock()
}

func TestInvalidateForcesRuntimeEnsure(t *testing.T) {
	m, db, rt, _ := newTestManager(t)
	userID := createTestUser(t, db)
	ctx := context.Background()
	lease, err := m.Acquire(ctx, userID, "opencode", false)
	if err != nil {
		t.Fatal(err)
	}
	lease.Release()
	m.Invalidate(lease.Instance.ID)
	lease, err = m.Acquire(ctx, userID, "opencode", false)
	if err != nil {
		t.Fatal(err)
	}
	lease.Release()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.ensureN != 2 {
		t.Fatalf("Ensure called %d times, want 2", rt.ensureN)
	}
}

func TestReconcileRebuildsEndpointCache(t *testing.T) {
	m, db, rt, _ := newTestManager(t)
	userID := createTestUser(t, db)
	ctx := context.Background()
	lease, err := m.Acquire(ctx, userID, "opencode", false)
	if err != nil {
		t.Fatal(err)
	}
	lease.Release()
	rt.mu.Lock()
	rt.states[lease.Instance.ContainerName] = runtime.StatusRunning
	rt.endpoints[lease.Instance.ContainerName] = "127.0.0.1:4096"
	rt.mu.Unlock()
	m.endpoints = make(map[string]string)
	if err := m.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if m.endpoints[lease.Instance.ID] != "127.0.0.1:4096" {
		t.Fatal("endpoint cache was not rebuilt")
	}
}

type fakeKeys struct {
	mu    sync.Mutex
	keys  map[string]string
	calls map[string]int
	err   error
}

func (f *fakeKeys) KeyForUser(_ context.Context, userID string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.calls == nil {
		f.calls = make(map[string]int)
	}
	f.calls[userID]++
	if f.err != nil {
		return "", f.err
	}
	return f.keys[userID], nil
}

func (f *fakeKeys) DisableUser(context.Context, string) error { return nil }
func (f *fakeKeys) EnableUser(context.Context, string) error  { return nil }
func (f *fakeKeys) DeleteUser(context.Context, string) error  { return nil }

func TestPerUserKeyIsInjectedIntoSpec(t *testing.T) {
	m, db, rt, _ := newTestManager(t)
	m.cfg.LLMBaseURL = "http://llm.test/api/v1"
	m.cfg.LLMNetwork = "niwari-llm"
	keys := &fakeKeys{keys: map[string]string{"first": "tk-first-user", "second": "tk-second-user"}}
	m.keys = keys
	first := createTestUser(t, db)
	second, _ := ids.New("usr")
	if _, err := db.CreateUser(context.Background(), store.User{ID: second, Username: "bob", Role: auth.RoleMember, Status: auth.StatusActive}); err != nil {
		t.Fatal(err)
	}
	keys.keys = map[string]string{first: "tk-first-user", second: "tk-second-user"}

	ctx := context.Background()
	lease, err := m.Acquire(ctx, first, "opencode", false)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	if lease.LLMAPIKey != "tk-first-user" {
		t.Fatalf("lease key = %q", lease.LLMAPIKey)
	}
	rt.mu.Lock()
	spec := rt.lastSpec
	rt.mu.Unlock()
	if spec.LLMAPIKey != "tk-first-user" {
		t.Fatalf("spec key = %q", spec.LLMAPIKey)
	}
	if spec.LLMNetwork != "niwari-llm" {
		t.Fatalf("spec LLM network = %q", spec.LLMNetwork)
	}
	if spec.Env["NIWARI_LLM_API_KEY"] != "tk-first-user" {
		t.Fatalf("env = %v", spec.Env)
	}

	other, err := m.Acquire(ctx, second, "opencode", false)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Release()
	rt.mu.Lock()
	spec = rt.lastSpec
	rt.mu.Unlock()
	if spec.LLMAPIKey != "tk-second-user" {
		t.Fatalf("second spec key = %q", spec.LLMAPIKey)
	}

	dshID, _ := ids.New("svc")
	if err := db.SeedService(ctx, store.Service{ID: dshID, Name: "dsh", Image: "example/dsh:1", Port: 3080, IdleTimeoutSecond: 60, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	dsh, err := m.Acquire(ctx, first, "dsh", false)
	if err != nil {
		t.Fatal(err)
	}
	defer dsh.Release()
	rt.mu.Lock()
	spec = rt.lastSpec
	rt.mu.Unlock()
	if spec.Env["NIWARI_LLM_API_KEY"] != "tk-first-user" {
		t.Fatalf("dsh env = %v", spec.Env)
	}
}

func TestPerUserKeyProvisioningFailureBlocksAcquire(t *testing.T) {
	m, db, _, _ := newTestManager(t)
	m.cfg.LLMBaseURL = "http://llm.test/api/v1"
	m.keys = &fakeKeys{err: context.DeadlineExceeded}
	userID := createTestUser(t, db)
	if _, err := m.Acquire(context.Background(), userID, "opencode", false); err == nil {
		t.Fatal("Acquire succeeded without a per-user key")
	}
}

func TestTouchUpdatesActivity(t *testing.T) {
	m, db, _, _ := newTestManager(t)
	userID := createTestUser(t, db)
	ctx := context.Background()
	lease, err := m.Acquire(ctx, userID, "opencode", false)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	// Wind the stored activity clock back and forget the throttle
	// timestamp Acquire recorded, so Touch has to write.
	old := time.Now().Add(-time.Hour).Unix()
	if err := db.TouchInstanceActivity(ctx, lease.Instance.ID, old); err != nil {
		t.Fatal(err)
	}
	m.touchMu.Lock()
	delete(m.lastTouch, lease.Instance.ID)
	m.touchMu.Unlock()
	m.Touch(ctx, lease.Instance.ID)
	instance, err := db.GetInstance(ctx, lease.Instance.ID)
	if err != nil {
		t.Fatal(err)
	}
	if instance.LastActivityAt <= old {
		t.Fatalf("LastActivityAt = %d, want it refreshed past %d", instance.LastActivityAt, old)
	}
}
