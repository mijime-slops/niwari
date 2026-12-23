package deployer

import (
	"fmt"
	"os"
	"strings"
	"time"
)

func (e *Engine) prepareDeploy(job *Job, m *Manifest) (string, string, error) {
	prev, err := e.validateDeployRepository(m)
	if err != nil {
		return "", "", err
	}
	source, fastForward, err := e.resolveDeployBranch(job, m, prev)
	if err != nil {
		return "", "", err
	}
	timeout := 60 * time.Second
	if fastForward {
		return e.deployFastForward(job, m, prev, source, timeout)
	}
	return e.deployMerge(job, m, prev, source, timeout)
}

func (e *Engine) validateDeployRepository(m *Manifest) (string, error) {
	info, err := os.Stat(m.Repo)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("repository %s is not accessible", m.Repo)
	}
	out, code, err := e.gitCapture(m.Repo, 10*time.Second, "rev-parse", "--is-inside-work-tree")
	if err != nil || code != 0 || out != "true" {
		return "", fmt.Errorf("repository %s is not a git work tree", m.Repo)
	}
	prev := e.gitHead(m.Repo)
	if !commitPattern.MatchString(prev) {
		return "", fmt.Errorf("cannot resolve current HEAD commit")
	}
	if err := e.checkRepoCleanOnBranch(m); err != nil {
		return "", err
	}
	return prev, nil
}

func (e *Engine) resolveDeployBranch(job *Job, m *Manifest, prev string) (string, bool, error) {
	if _, code, err := e.gitCapture(m.Repo, 10*time.Second, "check-ref-format", "--branch", job.Branch); err != nil || code != 0 {
		return "", false, fmt.Errorf("branch name %q is not accepted by git", job.Branch)
	}
	source, code, err := e.gitCapture(m.Repo, 10*time.Second, "rev-parse", "--verify", "--quiet", "refs/heads/"+job.Branch+"^{commit}")
	if err != nil || code != 0 || !commitPattern.MatchString(source) {
		return "", false, fmt.Errorf("branch %q does not exist", job.Branch)
	}
	_, code, err = e.gitCapture(m.Repo, 30*time.Second, "merge-base", "--is-ancestor", prev, source)
	if code != 0 && code != 1 {
		return "", false, fmt.Errorf("cannot check merge ancestry: %w", err)
	}
	return source, code == 0, nil
}

func (e *Engine) deployFastForward(job *Job, m *Manifest, prev, source string, timeout time.Duration) (string, string, error) {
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

func (e *Engine) deployMerge(job *Job, m *Manifest, prev, source string, timeout time.Duration) (string, string, error) {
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
