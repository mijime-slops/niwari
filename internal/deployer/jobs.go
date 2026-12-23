package deployer

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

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

func (e *Engine) failRepoStep(job *Job, m *Manifest, prev, step string, err error) {
	e.logf(job.ID, "%s failed: %v", step, err)
	restoreErr := e.restoreRepo(job, m, prev)
	cause := fmt.Sprintf("%s failed: %v", step, err)
	if restoreErr != nil {
		cause += fmt.Sprintf("; repository restore failed: %v", restoreErr)
	}
	job.CommitAfter = e.gitHead(m.Repo)
	e.finishJob(job, JobFailed, cause)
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
		e.failRepoStep(&job, m, prev, "test", err)
		return
	}

	job.Step = "build"
	_ = e.saveJob(&job)
	e.logf(job.ID, "build started")
	if err := e.build(&job, m); err != nil {
		e.failRepoStep(&job, m, prev, "build", err)
		return
	}

	job.Step = "inject"
	_ = e.saveJob(&job)
	if err := e.injectEnv(m, job.ID); err != nil {
		e.failRepoStep(&job, m, prev, "secret injection", err)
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
