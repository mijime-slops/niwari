package deployer

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"time"
)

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
