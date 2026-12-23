package deployer

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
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
