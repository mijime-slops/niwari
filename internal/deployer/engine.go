package deployer

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	jobIDPattern   = regexp.MustCompile(`^job_[a-z0-9_]{4,80}$`)
	commitPattern  = regexp.MustCompile(`^[0-9a-f]{40,64}$`)
	ErrJobNotFound = errors.New("job not found")
)

type Generation struct {
	Service   string   `json:"service"`
	Current   string   `json:"current"`
	Previous  string   `json:"previous,omitempty"`
	History   []string `json:"history,omitempty"`
	UpdatedAt int64    `json:"updated_at"`
}

// Engine executes deployments asynchronously. It owns the per-service and
// per-repository locks, persists jobs to disk, and keeps no dependency on the
// HTTP request that started a job.
type Engine struct {
	cfg       Config
	manifests map[string]*Manifest
	secrets   *SecretStore
	audit     *AuditLog
	logger    *slog.Logger

	mu          sync.Mutex
	active      map[string]string
	activeRepos map[string]string
	idleNotify  chan struct{}
	wg          sync.WaitGroup

	jobsDir string
	gensDir string
	logMu   sync.Mutex
}

func NewEngine(cfg Config, manifests map[string]*Manifest, secrets *SecretStore, audit *AuditLog, logger *slog.Logger) (*Engine, error) {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, err
	}
	e := &Engine{
		cfg:         cfg,
		manifests:   manifests,
		secrets:     secrets,
		audit:       audit,
		logger:      logger,
		active:      make(map[string]string),
		activeRepos: make(map[string]string),
		idleNotify:  make(chan struct{}, 1),
		jobsDir:     filepath.Join(cfg.StateDir, "jobs"),
		gensDir:     filepath.Join(cfg.StateDir, "generations"),
	}
	for _, dir := range []string{e.jobsDir, e.gensDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	if err := e.recoverJobs(); err != nil {
		return nil, err
	}
	return e, nil
}

// Wait blocks until all currently started jobs finish. Tests use it; the
// daemon relies on the persistent job files across restarts.
func (e *Engine) Wait() { e.wg.Wait() }

func (e *Engine) recoverJobs() error {
	entries, err := os.ReadDir(e.jobsDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		path := filepath.Join(e.jobsDir, entry.Name())
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var job Job
		if err := json.Unmarshal(raw, &job); err != nil {
			continue
		}
		if job.Terminal() {
			continue
		}
		job.Status = JobInterrupted
		job.Error = "agent restarted before the job finished"
		job.Step = "done"
		job.FinishedAt = nowUnix()
		if err := e.saveJob(&job); err != nil {
			return err
		}
		_ = e.audit.Append(AuditEntry{
			Caller: job.Caller, Actor: job.Actor, Action: job.Operation,
			Service: job.Service, Branch: job.Branch, JobID: job.ID,
			Result: JobInterrupted, Detail: job.Error,
		})
	}
	return nil
}

func (e *Engine) Services() []ServiceInfo { return ServiceInfos(e.manifests) }

func (e *Engine) manifest(name string) (*Manifest, error) {
	m, ok := e.manifests[name]
	if !ok {
		return nil, ErrNotFound
	}
	return m, nil
}

func randomSuffix() string {
	buf := make([]byte, 4)
	if _, err := rand.Read(buf); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	return hex.EncodeToString(buf)
}

func newJobID() string {
	return "job_" + strconv.FormatInt(time.Now().UnixNano(), 36) + "_" + randomSuffix()
}

func (e *Engine) acquireLock(service string, repo string) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if active := e.active[service]; active != "" {
		return "", &BusyError{Service: service, Active: active}
	}
	cleanRepo := filepath.Clean(repo)
	if active := e.activeRepos[cleanRepo]; active != "" {
		return "", &BusyError{Service: service, Active: active}
	}
	id := newJobID()
	e.active[service] = id
	e.activeRepos[cleanRepo] = id
	return id, nil
}

func (e *Engine) releaseLock(job Job) {
	m, ok := e.manifests[job.Service]
	e.mu.Lock()
	if e.active[job.Service] == job.ID {
		delete(e.active, job.Service)
	}
	if ok {
		cleanRepo := filepath.Clean(m.Repo)
		if e.activeRepos[cleanRepo] == job.ID {
			delete(e.activeRepos, cleanRepo)
		}
	}
	idle := len(e.active) == 0 && len(e.activeRepos) == 0
	e.mu.Unlock()
	if idle {
		select {
		case e.idleNotify <- struct{}{}:
		default:
		}
	}
}

// IdleNotify receives a coalesced signal whenever the last active job
// finishes and the engine becomes idle.
func (e *Engine) IdleNotify() <-chan struct{} {
	return e.idleNotify
}

// WithIdle runs fn while no jobs are active and prevents new jobs from
// starting until fn returns. It returns false without calling fn when a job is
// active. fn must not call back into Engine or invoke code that waits on an
// HTTP handler, because Engine locks block job starts while fn runs.
func (e *Engine) WithIdle(fn func()) bool {
	if fn == nil {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.active) != 0 || len(e.activeRepos) != 0 {
		return false
	}
	fn()
	return true
}

func (e *Engine) jobPath(id string) (string, error) {
	if !jobIDPattern.MatchString(id) {
		return "", fmt.Errorf("%w: invalid job id", ErrInvalid)
	}
	return filepath.Join(e.jobsDir, id+".json"), nil
}

func (e *Engine) logPath(id string) (string, error) {
	if !jobIDPattern.MatchString(id) {
		return "", fmt.Errorf("%w: invalid job id", ErrInvalid)
	}
	return filepath.Join(e.jobsDir, id+".log"), nil
}

func (e *Engine) saveJob(job *Job) error {
	path, err := e.jobPath(job.ID)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(job, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(path, append(data, '\n'), 0o600)
}

func (e *Engine) GetJob(id string) (Job, error) {
	path, err := e.jobPath(id)
	if err != nil {
		return Job{}, err
	}
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return Job{}, ErrNotFound
	}
	if err != nil {
		return Job{}, err
	}
	var job Job
	if err := json.Unmarshal(raw, &job); err != nil {
		return Job{}, fmt.Errorf("parse job %s: %w", id, err)
	}
	return job, nil
}

func (e *Engine) GetLogs(id string) (string, error) {
	if _, err := e.GetJob(id); err != nil {
		return "", err
	}
	path, err := e.logPath(id)
	if err != nil {
		return "", err
	}
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func (e *Engine) ListJobs(service string, limit int) ([]Job, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	entries, err := os.ReadDir(e.jobsDir)
	if err != nil {
		return nil, err
	}
	var jobs []Job
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(e.jobsDir, entry.Name()))
		if err != nil {
			continue
		}
		var job Job
		if err := json.Unmarshal(raw, &job); err != nil {
			continue
		}
		if service != "" && job.Service != service {
			continue
		}
		jobs = append(jobs, job)
	}
	sort.Slice(jobs, func(i, j int) bool {
		if jobs[i].CreatedAt != jobs[j].CreatedAt {
			return jobs[i].CreatedAt > jobs[j].CreatedAt
		}
		return jobs[i].ID > jobs[j].ID
	})
	if len(jobs) > limit {
		jobs = jobs[:limit]
	}
	return jobs, nil
}

func (e *Engine) redact(value string) string {
	if e.secrets == nil {
		return value
	}
	return Redact(value, e.secrets.AllValues())
}

func (e *Engine) logf(id, format string, args ...any) {
	line := fmt.Sprintf(format, args...)
	line = e.redact(line)
	path, err := e.logPath(id)
	if err != nil {
		return
	}
	e.logMu.Lock()
	defer e.logMu.Unlock()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	stamp := time.Now().Format(time.RFC3339)
	for _, part := range strings.Split(strings.TrimRight(line, "\n"), "\n") {
		_, _ = fmt.Fprintf(f, "[%s] %s\n", stamp, part)
	}
}

// jobLogWriter turns command stdout/stderr chunks into timestamped,
// redacted lines in the job log.
type jobLogWriter struct {
	engine *Engine
	jobID  string
	mu     sync.Mutex
	buf    bytes.Buffer
}

func (w *jobLogWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf.Write(p)
	for {
		line, err := w.buf.ReadString('\n')
		if err != nil {
			// ReadString may return a partial line with io.EOF; put it back.
			if len(line) > 0 {
				_, _ = w.buf.WriteString(line)
			}
			break
		}
		w.engine.logf(w.jobID, "  | %s", strings.TrimRight(line, "\r\n"))
	}
	return len(p), nil
}

func (w *jobLogWriter) Flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.buf.Len() > 0 {
		w.engine.logf(w.jobID, "  | %s", strings.TrimRight(w.buf.String(), "\r\n"))
		w.buf.Reset()
	}
}

func (e *Engine) StartDeploy(caller CallerConfig, actor, service, branch string) (Job, error) {
	m, err := e.manifest(service)
	if err != nil {
		return Job{}, err
	}
	if !ValidBranchSyntax(branch) {
		return Job{}, fmt.Errorf("%w: invalid branch name", ErrInvalid)
	}
	if branch == m.TargetBranch {
		return Job{}, fmt.Errorf("%w: branch must differ from target_branch %s", ErrInvalid, m.TargetBranch)
	}
	if err := e.secrets.CheckRefs(m.Secrets); err != nil {
		return Job{}, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if strings.TrimSpace(actor) == "" {
		actor = caller.Name
	}
	id, err := e.acquireLock(service, m.Repo)
	if err != nil {
		return Job{}, err
	}
	job := Job{
		ID:        id,
		Operation: OpDeploy,
		Service:   service,
		Branch:    branch,
		Actor:     actor,
		Caller:    caller.Name,
		Status:    JobQueued,
		CreatedAt: nowUnix(),
	}
	if err := e.saveJob(&job); err != nil {
		e.releaseLock(job)
		return Job{}, err
	}
	_ = e.audit.Append(AuditEntry{
		Caller: caller.Name, Actor: actor, Action: OpDeploy,
		Service: service, Branch: branch, JobID: id,
		Result: "started",
	})
	e.logf(id, "queued deploy service=%s branch=%s target=%s", service, branch, m.TargetBranch)
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		defer e.releaseLock(job)
		e.runDeploy(job, m)
	}()
	return job, nil
}

func (e *Engine) StartRollback(caller CallerConfig, actor, service string) (Job, error) {
	m, err := e.manifest(service)
	if err != nil {
		return Job{}, err
	}
	gen, err := e.loadGeneration(service)
	if err != nil {
		return Job{}, err
	}
	if gen.Previous == "" {
		return Job{}, fmt.Errorf("%w: service %s has no previous generation", ErrInvalid, service)
	}
	if err := e.secrets.CheckRefs(m.Secrets); err != nil {
		return Job{}, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if strings.TrimSpace(actor) == "" {
		actor = caller.Name
	}
	id, err := e.acquireLock(service, m.Repo)
	if err != nil {
		return Job{}, err
	}
	job := Job{
		ID:        id,
		Operation: OpRollback,
		Service:   service,
		Actor:     actor,
		Caller:    caller.Name,
		Status:    JobQueued,
		CreatedAt: nowUnix(),
	}
	if err := e.saveJob(&job); err != nil {
		e.releaseLock(job)
		return Job{}, err
	}
	_ = e.audit.Append(AuditEntry{
		Caller: caller.Name, Actor: actor, Action: OpRollback,
		Service: service, JobID: id, Result: "started", Detail: "target " + gen.Previous,
	})
	e.logf(id, "queued rollback service=%s target=%s", service, gen.Previous)
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		defer e.releaseLock(job)
		e.runRollback(job, m)
	}()
	return job, nil
}

// StartUnitOp starts one fixed systemd --user operation on a unit declared by
// the service manifest. Arbitrary systemctl arguments are never accepted.
func (e *Engine) StartUnitOp(caller CallerConfig, actor, service, unit, action string) (Job, error) {
	m, err := e.manifest(service)
	if err != nil {
		return Job{}, err
	}
	action = strings.ToLower(strings.TrimSpace(action))
	unit = strings.TrimSpace(unit)
	if !ValidUnitAction(action) || !m.AllowsOperation(action) {
		return Job{}, fmt.Errorf("%w: operation %q is not allowed for service %s", ErrInvalid, action, service)
	}
	if unit == "" {
		unit = m.Unit
	}
	if !m.AllowsUnit(unit) {
		return Job{}, fmt.Errorf("%w: unit %q is not allowed for service %s", ErrInvalid, unit, service)
	}
	if strings.TrimSpace(actor) == "" {
		actor = caller.Name
	}
	id, err := e.acquireLock(service, m.Repo)
	if err != nil {
		return Job{}, err
	}
	job := Job{
		ID:        id,
		Operation: OpUnit,
		Service:   service,
		Unit:      unit,
		Action:    action,
		Actor:     actor,
		Caller:    caller.Name,
		Status:    JobQueued,
		CreatedAt: nowUnix(),
	}
	if err := e.saveJob(&job); err != nil {
		e.releaseLock(job)
		return Job{}, err
	}
	_ = e.audit.Append(AuditEntry{
		Caller: caller.Name, Actor: actor, Action: OpUnit,
		Service: service, JobID: id, Result: "started", Detail: action + " " + unit,
	})
	e.logf(id, "queued unit action=%s unit=%s service=%s", action, unit, service)
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		defer e.releaseLock(job)
		e.runUnitOp(job, m)
	}()
	return job, nil
}

func (e *Engine) runUnitOp(job Job, m *Manifest) {
	job.Status = JobRunning
	job.StartedAt = nowUnix()
	job.Step = job.Action
	_ = e.saveJob(&job)
	e.logf(job.ID, "systemctl --user %s %s", job.Action, job.Unit)

	argv := []string{e.cfg.SystemctlBin, "--user", job.Action, job.Unit}
	if job.Action == UnitStatus {
		argv = []string{e.cfg.SystemctlBin, "--user", "status", "--no-pager", job.Unit}
	}
	out, err := e.runCommand(job.ID, m.Repo, e.systemctlEnv(), m.RestartTimeout, argv, "systemctl "+job.Action)
	if job.Action == UnitStatus {
		if err != nil && exitCodeOf(err) == 3 {
			// systemctl status exits 3 for a stopped/inactive unit. That is
			// still a successful status query, not a failed job.
			err = nil
		}
		if err == nil {
			job.Output = e.redact(out)
		}
	}
	if err != nil {
		e.logf(job.ID, "unit %s failed: %v", job.Action, err)
		e.finishJob(&job, JobFailed, fmt.Sprintf("unit %s failed: %v", job.Action, err))
		return
	}
	e.logf(job.ID, "unit %s succeeded", job.Action)
	e.finishJob(&job, JobSucceeded, "")
}

func exitCodeOf(err error) int {
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode()
	}
	return -1
}

func (e *Engine) finishJob(job *Job, status, errMsg string) {
	job.Status = status
	job.Step = "done"
	if errMsg != "" {
		job.Error = e.redact(errMsg)
	} else {
		job.Error = ""
	}
	job.FinishedAt = nowUnix()
	if err := e.saveJob(job); err != nil {
		e.logger.Error("save job failed", "job", job.ID, "error", err)
	}
	detail := job.Error
	if job.Operation == OpUnit {
		detail = job.Action + " " + job.Unit
		if job.Error != "" {
			detail += ": " + job.Error
		}
	} else if detail == "" && job.RolledBack {
		detail = "rolled back to " + job.RollbackCommit
	}
	_ = e.audit.Append(AuditEntry{
		Caller: job.Caller, Actor: job.Actor, Action: job.Operation,
		Service: job.Service, Branch: job.Branch, JobID: job.ID,
		Result: status, Detail: detail,
	})
}

func (e *Engine) runDeploy(job Job, m *Manifest) {
	job.Status = JobRunning
	job.StartedAt = nowUnix()
	job.Step = "validate"
	_ = e.saveJob(&job)
	e.logf(job.ID, "deploy %s: validating repository and branch", m.Name)

	prev, merged, err := e.prepareDeploy(&job, m)
	if err != nil {
		e.logf(job.ID, "validation/merge failed: %v", err)
		job.CommitAfter = e.gitHead(m.Repo)
		e.finishJob(&job, JobFailed, err.Error())
		return
	}
	job.CommitBefore = prev
	job.CommitAfter = merged
	e.logf(job.ID, "merge complete: %s -> %s", shortCommit(prev), shortCommit(merged))

	job.Step = "test"
	_ = e.saveJob(&job)
	if len(m.Test) > 0 {
		e.logf(job.ID, "test started")
	}
	if err := e.test(&job, m); err != nil {
		e.logf(job.ID, "test failed: %v", err)
		restoreErr := e.restoreRepo(&job, m, prev)
		cause := fmt.Sprintf("test failed: %v", err)
		if restoreErr != nil {
			cause += fmt.Sprintf("; repository restore failed: %v", restoreErr)
		}
		job.CommitAfter = e.gitHead(m.Repo)
		e.finishJob(&job, JobFailed, cause)
		return
	}

	job.Step = "build"
	_ = e.saveJob(&job)
	e.logf(job.ID, "build started")
	if err := e.build(&job, m); err != nil {
		e.logf(job.ID, "build failed: %v", err)
		restoreErr := e.restoreRepo(&job, m, prev)
		cause := fmt.Sprintf("build failed: %v", err)
		if restoreErr != nil {
			cause += fmt.Sprintf("; repository restore failed: %v", restoreErr)
		}
		job.CommitAfter = e.gitHead(m.Repo)
		e.finishJob(&job, JobFailed, cause)
		return
	}

	job.Step = "inject"
	_ = e.saveJob(&job)
	if err := e.injectEnv(m, job.ID); err != nil {
		e.logf(job.ID, "secret injection failed: %v", err)
		restoreErr := e.restoreRepo(&job, m, prev)
		cause := fmt.Sprintf("secret injection failed: %v", err)
		if restoreErr != nil {
			cause += fmt.Sprintf("; repository restore failed: %v", restoreErr)
		}
		job.CommitAfter = e.gitHead(m.Repo)
		e.finishJob(&job, JobFailed, cause)
		return
	}

	job.Step = "restart"
	_ = e.saveJob(&job)
	if err := e.restart(&job, m); err != nil {
		e.logf(job.ID, "restart failed: %v", err)
		e.autoRollback(&job, m, prev, fmt.Sprintf("restart failed: %v", err))
		return
	}

	job.Step = "health"
	_ = e.saveJob(&job)
	if err := e.healthCheck(job.ID, m); err != nil {
		e.logf(job.ID, "health check failed: %v", err)
		e.autoRollback(&job, m, prev, fmt.Sprintf("health check failed: %v", err))
		return
	}

	head := e.gitHead(m.Repo)
	job.CommitAfter = head
	if err := e.recordGenerationSuccess(m.Name, prev, head); err != nil {
		e.logf(job.ID, "record generation failed: %v", err)
		e.finishJob(&job, JobFailed, "record generation failed: "+err.Error())
		return
	}
	e.logf(job.ID, "deploy succeeded at %s", shortCommit(head))
	e.finishJob(&job, JobSucceeded, "")
}

func (e *Engine) autoRollback(job *Job, m *Manifest, prev, cause string) {
	job.Step = "rollback"
	job.RollbackCommit = prev
	_ = e.saveJob(job)
	e.logf(job.ID, "automatic rollback to %s", shortCommit(prev))
	if err := e.performGitReset(job.ID, m.Repo, prev); err != nil {
		job.CommitAfter = e.gitHead(m.Repo)
		e.finishJob(job, JobFailed, fmt.Sprintf("%s; automatic rollback failed: %v", cause, err))
		return
	}
	if err := e.build(job, m); err != nil {
		job.CommitAfter = e.gitHead(m.Repo)
		e.finishJob(job, JobFailed, fmt.Sprintf("%s; automatic rollback build failed: %v", cause, err))
		return
	}
	if err := e.injectEnv(m, job.ID); err != nil {
		job.CommitAfter = e.gitHead(m.Repo)
		e.finishJob(job, JobFailed, fmt.Sprintf("%s; automatic rollback injection failed: %v", cause, err))
		return
	}
	if err := e.restart(job, m); err != nil {
		job.CommitAfter = e.gitHead(m.Repo)
		e.finishJob(job, JobFailed, fmt.Sprintf("%s; automatic rollback restart failed: %v", cause, err))
		return
	}
	if err := e.healthCheck(job.ID, m); err != nil {
		job.CommitAfter = e.gitHead(m.Repo)
		e.finishJob(job, JobFailed, fmt.Sprintf("%s; automatic rollback health check failed: %v", cause, err))
		return
	}
	job.CommitAfter = e.gitHead(m.Repo)
	job.RolledBack = true
	e.logf(job.ID, "automatic rollback succeeded at %s", shortCommit(job.CommitAfter))
	e.finishJob(job, JobRolledBack, cause)
}

func (e *Engine) runRollback(job Job, m *Manifest) {
	job.Status = JobRunning
	job.StartedAt = nowUnix()
	job.Step = "validate"
	_ = e.saveJob(&job)
	e.logf(job.ID, "rollback %s: validating repository", m.Name)

	gen, err := e.loadGeneration(m.Name)
	if err != nil {
		e.finishJob(&job, JobFailed, "load generation: "+err.Error())
		return
	}
	if gen.Current == "" || gen.Previous == "" {
		e.finishJob(&job, JobFailed, "no previous generation to roll back to")
		return
	}
	original, target := gen.Current, gen.Previous
	head := e.gitHead(m.Repo)
	job.CommitBefore = head
	if head == "" {
		e.finishJob(&job, JobFailed, "cannot read current repository commit")
		return
	}
	if err := e.checkRepoCleanOnBranch(m); err != nil {
		e.finishJob(&job, JobFailed, err.Error())
		return
	}
	_ = e.saveJob(&job)

	rollback := func(commit string) error {
		if err := e.performGitReset(job.ID, m.Repo, commit); err != nil {
			return err
		}
		if err := e.build(&job, m); err != nil {
			return err
		}
		if err := e.injectEnv(m, job.ID); err != nil {
			return err
		}
		if err := e.restart(&job, m); err != nil {
			return err
		}
		return e.healthCheck(job.ID, m)
	}

	job.Step = "rollback"
	_ = e.saveJob(&job)
	if err := rollback(target); err != nil {
		e.logf(job.ID, "rollback to %s failed: %v", shortCommit(target), err)
		e.logf(job.ID, "restoring original generation %s", shortCommit(original))
		if restoreErr := rollback(original); restoreErr != nil {
			job.CommitAfter = e.gitHead(m.Repo)
			e.finishJob(&job, JobFailed, fmt.Sprintf("rollback failed: %v; restore failed: %v", err, restoreErr))
			return
		}
		job.CommitAfter = e.gitHead(m.Repo)
		e.finishJob(&job, JobFailed, fmt.Sprintf("rollback failed: %v; restored %s", err, shortCommit(original)))
		return
	}
	if err := e.recordGenerationRollback(m.Name, target); err != nil {
		job.CommitAfter = e.gitHead(m.Repo)
		e.finishJob(&job, JobFailed, "record generation failed: "+err.Error())
		return
	}
	job.CommitAfter = e.gitHead(m.Repo)
	e.logf(job.ID, "rollback succeeded at %s", shortCommit(job.CommitAfter))
	e.finishJob(&job, JobSucceeded, "")
}

func (e *Engine) buildEnv() []string {
	// Build steps get a curated environment, never deployer tokens or secret
	// values. Toolchain variables are passed through so mise/Go builds work.
	exact := map[string]bool{
		"PATH": true, "HOME": true, "USER": true, "LOGNAME": true,
		"TMPDIR": true, "LANG": true, "LC_ALL": true, "LC_CTYPE": true,
		"SHELL": true, "CGO_ENABLED": true, "GOTOOLCHAIN": true,
		"GOCACHE": true, "GOMODCACHE": true, "GOPATH": true,
	}
	prefixes := []string{"GO", "MISE_", "NODE_", "NPM_", "PNPM", "RUST", "CARGO_", "XDG_"}
	var env []string
	for _, kv := range os.Environ() {
		key, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		keep := exact[key]
		if !keep {
			for _, prefix := range prefixes {
				if strings.HasPrefix(key, prefix) {
					keep = true
					break
				}
			}
		}
		if keep {
			env = append(env, kv)
		}
	}
	env = append(env, "GIT_TERMINAL_PROMPT=0")
	return env
}

func (e *Engine) gitEnv() []string {
	env := e.buildEnv()
	env = append(env, "LC_ALL=C")
	return env
}

func (e *Engine) systemctlEnv() []string {
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
		"USER=" + os.Getenv("USER"),
		"XDG_RUNTIME_DIR=" + defaultRuntimeDir(),
	}
	if dbus := os.Getenv("DBUS_SESSION_BUS_ADDRESS"); dbus != "" {
		env = append(env, "DBUS_SESSION_BUS_ADDRESS="+dbus)
	} else {
		env = append(env, fmt.Sprintf("DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/%d/bus", os.Getuid()))
	}
	return env
}

func (e *Engine) runCommand(jobID, dir string, env []string, timeout time.Duration, argv []string, label string) (string, error) {
	if len(argv) == 0 {
		return "", fmt.Errorf("%s: empty command", label)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	e.logf(jobID, "+ %s", strings.Join(argv, " "))
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir = dir
	cmd.Env = env
	var buf bytes.Buffer
	writer := &jobLogWriter{engine: e, jobID: jobID}
	cmd.Stdout = io.MultiWriter(&buf, writer)
	cmd.Stderr = io.MultiWriter(&buf, writer)
	err := cmd.Run()
	writer.Flush()
	if ctx.Err() == context.DeadlineExceeded {
		return strings.TrimSpace(buf.String()), fmt.Errorf("%s: timed out after %s", label, timeout)
	}
	if err != nil {
		out := strings.TrimSpace(buf.String())
		if len(out) > 600 {
			out = out[len(out)-600:]
		}
		out = e.redact(out)
		if out != "" {
			return out, fmt.Errorf("%s: %w: %s", label, err, out)
		}
		return out, fmt.Errorf("%s: %w", label, err)
	}
	return strings.TrimSpace(buf.String()), nil
}

func (e *Engine) gitCapture(dir string, timeout time.Duration, args ...string) (string, int, error) {
	if len(args) == 0 {
		return "", -1, fmt.Errorf("empty git args")
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	full := append([]string{"-C", dir}, args...)
	cmd := exec.CommandContext(ctx, "git", full...)
	cmd.Env = e.gitEnv()
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	out := strings.TrimSpace(buf.String())
	if err == nil {
		return out, 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return out, exitErr.ExitCode(), err
	}
	if ctx.Err() == context.DeadlineExceeded {
		return out, -1, fmt.Errorf("git timed out after %s", timeout)
	}
	return out, -1, err
}

func (e *Engine) gitHead(repo string) string {
	out, code, err := e.gitCapture(repo, 10*time.Second, "rev-parse", "HEAD")
	if err != nil || code != 0 {
		return ""
	}
	return out
}

func (e *Engine) prepareDeploy(job *Job, m *Manifest) (string, string, error) {
	info, err := os.Stat(m.Repo)
	if err != nil || !info.IsDir() {
		return "", "", fmt.Errorf("repository %s is not accessible", m.Repo)
	}
	out, code, err := e.gitCapture(m.Repo, 10*time.Second, "rev-parse", "--is-inside-work-tree")
	if err != nil || code != 0 || out != "true" {
		return "", "", fmt.Errorf("repository %s is not a git work tree", m.Repo)
	}
	prev := e.gitHead(m.Repo)
	if !commitPattern.MatchString(prev) {
		return "", "", fmt.Errorf("cannot resolve current HEAD commit")
	}
	if err := e.checkRepoCleanOnBranch(m); err != nil {
		return "", "", err
	}
	if _, code, err := e.gitCapture(m.Repo, 10*time.Second, "check-ref-format", "--branch", job.Branch); err != nil || code != 0 {
		return "", "", fmt.Errorf("branch name %q is not accepted by git", job.Branch)
	}
	source, code, err := e.gitCapture(m.Repo, 10*time.Second, "rev-parse", "--verify", "--quiet", "refs/heads/"+job.Branch+"^{commit}")
	if err != nil || code != 0 || !commitPattern.MatchString(source) {
		return "", "", fmt.Errorf("branch %q does not exist", job.Branch)
	}
	_, code, err = e.gitCapture(m.Repo, 30*time.Second, "merge-base", "--is-ancestor", prev, source)
	if code != 0 && code != 1 {
		return "", "", fmt.Errorf("cannot check merge ancestry: %w", err)
	}
	fastForward := code == 0
	timeout := 60 * time.Second
	if fastForward {
		e.logf(job.ID, "fast-forward merge %s (%s) into %s", job.Branch, shortCommit(source), m.TargetBranch)
		if _, err := e.runCommand(job.ID, m.Repo, e.gitEnv(), timeout, []string{"git", "merge", "--ff-only", "--no-edit", source}, "git merge"); err != nil {
			if e.mergeInProgress(m.Repo) {
				_, _ = e.runCommand(job.ID, m.Repo, e.gitEnv(), timeout, []string{"git", "merge", "--abort"}, "git merge --abort")
			}
			if head := e.gitHead(m.Repo); head != prev && commitPattern.MatchString(prev) {
				_ = e.performGitReset(job.ID, m.Repo, prev)
			}
			return "", "", err
		}
		head := e.gitHead(m.Repo)
		if head != source {
			return "", "", fmt.Errorf("merge produced unexpected commit %s (wanted %s)", shortCommit(head), shortCommit(source))
		}
		return prev, head, nil
	}

	e.logf(job.ID, "merge %s (%s) into %s", job.Branch, shortCommit(source), m.TargetBranch)
	if _, err := e.runCommand(job.ID, m.Repo, e.gitEnv(), timeout, []string{"git", "merge", "--no-edit", source}, "git merge"); err != nil {
		return "", "", e.handleMergeFailure(job, m.Repo, prev, err)
	}
	head := e.gitHead(m.Repo)
	if head == prev {
		return "", "", fmt.Errorf("branch %q does not advance %s", job.Branch, m.TargetBranch)
	}
	return prev, head, nil
}

func (e *Engine) handleMergeFailure(job *Job, repo, prev string, mergeErr error) error {
	conflicted := e.conflictedFiles(repo)
	var abortErr error
	if e.mergeInProgress(repo) {
		e.logf(job.ID, "aborting failed merge")
		if _, abortErr = e.runCommand(job.ID, repo, e.gitEnv(), 60*time.Second, []string{"git", "merge", "--abort"}, "git merge --abort"); abortErr != nil {
			e.logf(job.ID, "git merge --abort failed: %v", abortErr)
		}
	}
	if head := e.gitHead(repo); head != prev && commitPattern.MatchString(prev) {
		if resetErr := e.performGitReset(job.ID, repo, prev); resetErr != nil {
			e.logf(job.ID, "repository restore after failed merge failed: %v", resetErr)
			if abortErr == nil {
				abortErr = resetErr
			}
		}
	}
	if e.mergeInProgress(repo) && commitPattern.MatchString(prev) {
		if resetErr := e.performGitReset(job.ID, repo, prev); resetErr != nil {
			e.logf(job.ID, "repository restore after failed merge failed: %v", resetErr)
			if abortErr == nil {
				abortErr = resetErr
			}
		}
	}
	if len(conflicted) > 0 {
		names := strings.Join(conflicted, ", ")
		e.logf(job.ID, "merge conflict in %s", names)
		if abortErr != nil {
			return fmt.Errorf("merge conflict in %s; abort failed: %w", names, abortErr)
		}
		return fmt.Errorf("merge conflict in %s; merge aborted", names)
	}
	if abortErr != nil {
		return fmt.Errorf("git merge failed: %w; abort failed: %w", mergeErr, abortErr)
	}
	return mergeErr
}

func (e *Engine) conflictedFiles(repo string) []string {
	out, code, err := e.gitCapture(repo, 10*time.Second, "diff", "--name-only", "--diff-filter=U")
	if err != nil || code != 0 {
		return nil
	}
	var files []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			files = append(files, line)
		}
	}
	return files
}

func (e *Engine) mergeInProgress(repo string) bool {
	_, code, err := e.gitCapture(repo, 10*time.Second, "rev-parse", "--quiet", "--verify", "MERGE_HEAD")
	return err == nil && code == 0
}

func (e *Engine) checkRepoCleanOnBranch(m *Manifest) error {
	out, code, err := e.gitCapture(m.Repo, 10*time.Second, "symbolic-ref", "--short", "HEAD")
	if err != nil || code != 0 {
		return fmt.Errorf("repository is not on a branch")
	}
	if out != m.TargetBranch {
		return fmt.Errorf("repository is on branch %q, expected target_branch %q", out, m.TargetBranch)
	}
	status, code, err := e.gitCapture(m.Repo, 30*time.Second, "status", "--porcelain", "--untracked-files=normal")
	if err != nil || code != 0 {
		return fmt.Errorf("cannot read repository status: %w", err)
	}
	if status != "" {
		return fmt.Errorf("repository working tree is not clean")
	}
	return nil
}

func (e *Engine) test(job *Job, m *Manifest) error {
	if len(m.Test) == 0 {
		return nil
	}
	_, err := e.runCommand(job.ID, m.Repo, e.buildEnv(), m.BuildTimeout, m.Test, "test")
	return err
}

func (e *Engine) build(job *Job, m *Manifest) error {
	env := e.buildEnv()
	_, err := e.runCommand(job.ID, m.Repo, env, m.BuildTimeout, m.Build, "build")
	return err
}

func (e *Engine) injectEnv(m *Manifest, jobID string) error {
	if m.EnvFile == "" {
		return nil
	}
	values, err := e.secrets.ValuesForInjection(m.Secrets)
	if err != nil {
		return err
	}
	content, err := RenderEnv(m, values)
	if err != nil {
		return err
	}
	if err := WriteFileAtomic(m.EnvFile, []byte(content), 0o600); err != nil {
		return fmt.Errorf("write env file: %w", err)
	}
	e.logf(jobID, "rendered env file %s (%d variables)", m.EnvFile, len(m.Env)+len(m.Secrets))
	return nil
}

func (e *Engine) restart(job *Job, m *Manifest) error {
	if m.DaemonReload {
		if _, err := e.runCommand(job.ID, m.Repo, e.systemctlEnv(), m.RestartTimeout, []string{e.cfg.SystemctlBin, "--user", "daemon-reload"}, "systemctl daemon-reload"); err != nil {
			return err
		}
	}
	_, err := e.runCommand(job.ID, m.Repo, e.systemctlEnv(), m.RestartTimeout, []string{e.cfg.SystemctlBin, "--user", "restart", m.Unit}, "systemctl restart")
	return err
}

func (e *Engine) healthCheck(jobID string, m *Manifest) error {
	e.logf(jobID, "health check %s %s (timeout %s)", m.HealthMethod, m.HealthURL, m.HealthTimeout)
	deadline := time.Now().Add(m.HealthTimeout)
	var lastErr error
	client := &http.Client{Timeout: 5 * time.Second}
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		attemptTimeout := remaining
		if attemptTimeout > 5*time.Second {
			attemptTimeout = 5 * time.Second
		}
		ctx, cancel := context.WithTimeout(context.Background(), attemptTimeout)
		req, err := http.NewRequestWithContext(ctx, m.HealthMethod, m.HealthURL, nil)
		if err != nil {
			cancel()
			return err
		}
		resp, err := client.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			cancel()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				e.logf(jobID, "health check passed (status %d)", resp.StatusCode)
				return nil
			}
			lastErr = fmt.Errorf("status %d", resp.StatusCode)
		} else {
			cancel()
			lastErr = err
		}
		sleep := m.HealthInterval
		if left := time.Until(deadline); left < sleep {
			sleep = left
		}
		if sleep <= 0 {
			break
		}
		time.Sleep(sleep)
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("timed out")
	}
	return fmt.Errorf("health check did not pass: %w", lastErr)
}

func (e *Engine) performGitReset(jobID, repo, commit string) error {
	if !commitPattern.MatchString(commit) {
		return fmt.Errorf("invalid commit %q", commit)
	}
	e.logf(jobID, "git reset --hard %s", shortCommit(commit))
	_, err := e.runCommand(jobID, repo, e.gitEnv(), 30*time.Second, []string{"git", "reset", "--hard", commit}, "git reset")
	return err
}

func (e *Engine) restoreRepo(job *Job, m *Manifest, prev string) error {
	if e.gitHead(m.Repo) == prev {
		return nil
	}
	e.logf(job.ID, "restoring repository to %s", shortCommit(prev))
	return e.performGitReset(job.ID, m.Repo, prev)
}

func shortCommit(commit string) string {
	if len(commit) > 12 {
		return commit[:12]
	}
	return commit
}

func (e *Engine) genPath(service string) (string, error) {
	if !serviceNamePattern.MatchString(service) {
		return "", fmt.Errorf("invalid service name %q", service)
	}
	return filepath.Join(e.gensDir, service+".json"), nil
}

func (e *Engine) loadGeneration(service string) (Generation, error) {
	path, err := e.genPath(service)
	if err != nil {
		return Generation{}, err
	}
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return Generation{Service: service}, nil
	}
	if err != nil {
		return Generation{}, err
	}
	var gen Generation
	if err := json.Unmarshal(raw, &gen); err != nil {
		return Generation{}, err
	}
	return gen, nil
}

func (e *Engine) saveGeneration(gen Generation) error {
	path, err := e.genPath(gen.Service)
	if err != nil {
		return err
	}
	gen.UpdatedAt = nowUnix()
	data, err := json.MarshalIndent(gen, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(path, append(data, '\n'), 0o600)
}

func (e *Engine) recordGenerationSuccess(service, previous, commit string) error {
	if !commitPattern.MatchString(commit) {
		return fmt.Errorf("invalid commit")
	}
	gen, err := e.loadGeneration(service)
	if err != nil {
		return err
	}
	gen.Service = service
	if gen.Current == "" && previous != "" && previous != commit {
		gen.History = []string{previous}
	} else if gen.Current != "" && gen.Current != commit {
		history := []string{gen.Current}
		for _, existing := range gen.History {
			if existing == commit || existing == gen.Current {
				continue
			}
			history = append(history, existing)
		}
		if len(history) > 10 {
			history = history[:10]
		}
		gen.History = history
	}
	gen.Current = commit
	if len(gen.History) > 0 {
		gen.Previous = gen.History[0]
	} else {
		gen.Previous = ""
	}
	return e.saveGeneration(gen)
}

func (e *Engine) recordGenerationRollback(service, target string) error {
	gen, err := e.loadGeneration(service)
	if err != nil {
		return err
	}
	if target == "" {
		return fmt.Errorf("invalid rollback target")
	}
	var history []string
	for _, existing := range gen.History {
		if existing == target {
			continue
		}
		history = append(history, existing)
	}
	gen.Service = service
	gen.Current = target
	gen.History = history
	if len(history) > 0 {
		gen.Previous = history[0]
	} else {
		gen.Previous = ""
	}
	return e.saveGeneration(gen)
}

// LoadGeneration exposes a service's persisted generation state (used by
// tests and operators; not part of the socket API).
func (e *Engine) LoadGeneration(service string) (Generation, error) {
	return e.loadGeneration(service)
}
