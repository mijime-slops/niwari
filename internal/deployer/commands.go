package deployer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"
)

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
