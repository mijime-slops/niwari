package imageupdate

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type app struct {
	opts   Options
	client *http.Client
}

func newApp(opts Options) *app {
	var transport http.RoundTripper
	if opts.HTTPTransport != nil {
		transport = opts.HTTPTransport
	} else {
		if base, ok := http.DefaultTransport.(*http.Transport); ok {
			clone := base.Clone()
			clone.Proxy = nil
			transport = clone
		} else {
			transport = &http.Transport{Proxy: nil}
		}
	}
	return &app{
		opts:   opts,
		client: &http.Client{Transport: transport},
	}
}

func timeoutSeconds(timeout time.Duration) int {
	return int(timeout / time.Second)
}

func (a *app) runCmd(args []string, timeout time.Duration, check bool) (CommandResult, error) {
	if len(args) == 0 {
		return CommandResult{}, errors.New("empty command")
	}
	res, err := a.opts.Executor.Run(Command{Name: args[0], Args: args[1:], Timeout: timeout})
	if err != nil {
		if isNotExist(err) {
			return res, newUpdateError("command not found: " + args[0])
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return res, newUpdateError(fmt.Sprintf("command timed out after %ds: %s",
				timeoutSeconds(timeout), strings.Join(args, " ")))
		}
		return res, err
	}
	if check && res.ExitCode != 0 {
		detail := lastRunes(preferredDetail(res), 1200)
		message := fmt.Sprintf("command failed (%d): %s", res.ExitCode, strings.Join(args, " "))
		if detail != "" {
			message += ": " + detail
		}
		return res, newUpdateError(message)
	}
	return res, nil
}

func preferredDetail(res CommandResult) string {
	detail := res.Stderr
	if detail == "" {
		detail = res.Stdout
	}
	return strings.TrimSpace(detail)
}

func combinedDetail(res CommandResult) string {
	return strings.TrimSpace(res.Stderr + res.Stdout)
}

func (a *app) podman(cfg *config, args []string, timeout time.Duration, check bool) (CommandResult, error) {
	full := append([]string{cfg.podman()}, args...)
	return a.runCmd(full, timeout, check)
}

func shellQuote(value string) string {
	if value == "" {
		return "''"
	}
	safe := true
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			strings.ContainsRune("_@%+=:,./-", r) {
			continue
		}
		safe = false
		break
	}
	if safe {
		return value
	}
	return "'" + strings.ReplaceAll(value, "'", `'"'"'`) + "'"
}

func quoteArgs(args []string) string {
	quoted := make([]string, len(args))
	for i, arg := range args {
		quoted[i] = shellQuote(arg)
	}
	return strings.Join(quoted, " ")
}

func (a *app) runBuild(run *runner, cfg *config, service string, args []string) error {
	run.info("building candidate: "+quoteArgs(args), service)
	buildLog := filepath.Join(run.stateDir, "build-"+service+".log")
	if run.dryRun {
		return nil
	}
	run.ensureDir()
	fh, err := os.OpenFile(buildLog, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o666)
	if err != nil {
		return err
	}
	timeout, err := cfg.buildTimeout()
	if err != nil {
		_ = fh.Close()
		return err
	}
	if len(args) == 0 {
		_ = fh.Close()
		return errors.New("empty command")
	}
	res, runErr := a.opts.Executor.Run(Command{
		Name:    args[0],
		Args:    args[1:],
		Timeout: time.Duration(timeout) * time.Second,
		Stdout:  fh,
		Stderr:  fh,
	})
	closeErr := fh.Close()
	if runErr != nil {
		if isNotExist(runErr) {
			return newUpdateError("command not found: " + args[0])
		}
		if errors.Is(runErr, context.DeadlineExceeded) {
			return newUpdateError(fmt.Sprintf("build timed out after %ds (see %s)", timeout, buildLog))
		}
		return runErr
	}
	if closeErr != nil {
		return closeErr
	}
	if err := os.Chmod(buildLog, 0o600); err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return a.readBuildResult(run, buildLog, res.ExitCode)
	}
	return nil
}

func lastLinesPreserve(path string, n int) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var lines []string
	for len(data) > 0 {
		idx := bytes.IndexByte(data, '\n')
		if idx < 0 {
			lines = append(lines, string(data))
			break
		}
		lines = append(lines, string(data[:idx+1]))
		data = data[idx+1:]
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

func (a *app) readBuildResult(run *runner, buildLog string, exitCode int) error {
	tail := strings.TrimSpace(lastLinesPreserve(buildLog, 30))
	detail := lastRunes(tail, 2000)
	message := fmt.Sprintf("build failed (exit %d, log: %s)", exitCode, buildLog)
	if detail != "" {
		message += ": " + detail
	}
	return newUpdateError(message)
}

func (a *app) pullImage(run *runner, cfg *config, ref string) error {
	run.info("pulling "+ref, "")
	timeout, err := cfg.pullTimeout()
	if err != nil {
		return err
	}
	_, err = a.podman(cfg, []string{"pull", ref}, time.Duration(timeout)*time.Second, true)
	return err
}

func normalizeImageID(value string) string {
	return strings.TrimPrefix(strings.TrimSpace(value), "sha256:")
}

func (a *app) getImageID(cfg *config, ref string, missingOK bool) (string, error) {
	res, err := a.podman(cfg, []string{"image", "inspect", "--format", "{{.Id}}", ref}, 60*time.Second, false)
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		if missingOK {
			return "", nil
		}
		detail := preferredDetail(res)
		return "", newUpdateError(fmt.Sprintf("image %s is not available: %s", ref, detail))
	}
	value := strings.TrimSpace(res.Stdout)
	if value == "" {
		return "", nil
	}
	return normalizeImageID(value), nil
}

func (a *app) tagImage(cfg *config, source, target string) error {
	_, err := a.podman(cfg, []string{"tag", source, target}, 60*time.Second, true)
	return err
}

func (a *app) removeTag(cfg *config, ref string) (bool, error) {
	res, err := a.podman(cfg, []string{"rmi", ref}, 60*time.Second, false)
	if err != nil {
		return false, err
	}
	return res.ExitCode == 0, nil
}

func (a *app) doRequest(method, endpoint string, headers map[string]string, auth *[2]string, body []byte, timeout time.Duration) (*http.Response, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		cancel()
		return nil, err
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	if auth != nil {
		req.SetBasicAuth(auth[0], auth[1])
	}
	resp, err := a.client.Do(req)
	if err != nil {
		cancel()
		return nil, err
	}
	// Tie the request context lifetime to the response body; callers close
	// the body, which releases the context via the wrapped closer below.
	resp.Body = &cancelOnClose{ReadCloser: resp.Body, cancel: cancel}
	return resp, nil
}

type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (c *cancelOnClose) Close() error {
	err := c.ReadCloser.Close()
	c.cancel()
	return err
}

func describeRequestError(err error) string {
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		return urlErr.Err.Error()
	}
	return err.Error()
}

func (a *app) httpOK(endpoint, method string, auth *[2]string, timeout time.Duration) bool {
	resp, err := a.doRequest(method, endpoint, nil, auth, nil, timeout)
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 300
}

func (a *app) waitHTTP(endpoint string, timeout time.Duration, method string, auth *[2]string) error {
	deadline := time.Now().Add(timeout)
	var last string
	for {
		resp, err := a.doRequest(method, endpoint, nil, auth, nil, 5*time.Second)
		if err != nil {
			last = describeRequestError(err)
		} else {
			status := resp.StatusCode
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
			_ = resp.Body.Close()
			if status >= 200 && status < 300 {
				return nil
			}
			last = fmt.Sprintf("HTTP %d", status)
		}
		if !time.Now().Before(deadline) {
			return newUpdateError(fmt.Sprintf("health check timed out for %s: %s", endpoint, last))
		}
		time.Sleep(time.Second)
	}
}

func freePort() (int, error) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer func() { _ = listener.Close() }()
	addr, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		return 0, errors.New("unexpected listener address")
	}
	return addr.Port, nil
}

func randomHex(bytesCount int) (string, error) {
	buf := make([]byte, bytesCount)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func randomTokenURLSafe(bytesCount int) (string, error) {
	buf := make([]byte, bytesCount)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func (a *app) containerLogs(cfg *config, name string) string {
	res, err := a.podman(cfg, []string{"logs", "--tail", "80", name}, 30*time.Second, false)
	if err != nil || res.ExitCode != 0 {
		return ""
	}
	return strings.TrimSpace(res.Stdout + res.Stderr)
}

func (a *app) cleanupTempContainer(cfg *config, name, volume string) {
	_, _ = a.podman(cfg, []string{"rm", "-f", name}, 60*time.Second, false)
	if volume != "" {
		_, _ = a.podman(cfg, []string{"volume", "rm", "-f", volume}, 60*time.Second, false)
	}
}

func (a *app) preflightFailure(run *runner, cfg *config, service, image, name string, err error) error {
	if !isUpdateError(err) {
		return err
	}
	logs := a.containerLogs(cfg, name)
	if logs != "" {
		run.warn("preflight container logs:\n"+lastRunes(logs, 3000), service)
	}
	return newUpdateError(fmt.Sprintf("preflight failed for %s: %s", image, err.Error()))
}

func (a *app) preflightOtari(run *runner, cfg *config, image string) error {
	random, err := randomHex(16)
	if err != nil {
		return err
	}
	name := "niwari-image-update-otari-" + random[:8]
	volume := name + "-data"
	port, err := freePort()
	if err != nil {
		return err
	}
	defer a.cleanupTempContainer(cfg, name, volume)

	err = func() error {
		_, err := a.podman(cfg, []string{
			"run", "-d",
			"--name", name,
			"--publish", fmt.Sprintf("127.0.0.1:%d:8000", port),
			"--volume", volume + ":/data",
			image,
		}, 120*time.Second, true)
		return err
	}()
	if err != nil {
		return a.preflightFailure(run, cfg, "otari", image, name, err)
	}
	healthTimeout, err := cfg.healthTimeout()
	if err != nil {
		return err
	}
	if err := a.waitHTTP(fmt.Sprintf("http://127.0.0.1:%d/api/v1/health", port),
		time.Duration(healthTimeout)*time.Second, http.MethodGet, nil); err != nil {
		return a.preflightFailure(run, cfg, "otari", image, name, err)
	}
	if !a.httpOK(fmt.Sprintf("http://127.0.0.1:%d/", port), http.MethodGet, nil, 3*time.Second) {
		err := newUpdateError("preflight Otari dashboard root did not return 2xx")
		return a.preflightFailure(run, cfg, "otari", image, name, err)
	}
	return nil
}

func (a *app) preflightOpenCode(run *runner, cfg *config, image string) error {
	random, err := randomHex(16)
	if err != nil {
		return err
	}
	name := "niwari-image-update-opencode-" + random[:8]
	volume := name + "-data"
	port, err := freePort()
	if err != nil {
		return err
	}
	password, err := randomTokenURLSafe(24)
	if err != nil {
		return err
	}
	defer a.cleanupTempContainer(cfg, name, volume)

	err = func() error {
		_, err := a.podman(cfg, []string{
			"run", "-d",
			"--name", name,
			"--publish", fmt.Sprintf("127.0.0.1:%d:4096", port),
			"--volume", volume + ":/data:U",
			"--user", "1000:1000",
			"--read-only",
			"--tmpfs", "/tmp:rw,exec,nosuid,size=1g",
			"--cap-drop", "ALL",
			"--security-opt", "no-new-privileges",
			"--env", "HOME=/data",
			"--env", "XDG_CONFIG_HOME=/data/.config",
			"--env", "XDG_DATA_HOME=/data/.local/share",
			"--env", "XDG_STATE_HOME=/data/.local/state",
			"--env", "XDG_CACHE_HOME=/data/.cache",
			"--env", "OPENCODE_PASSWORD=" + password,
			image,
			"serve",
			"--hostname", "0.0.0.0",
			"--port", "4096",
		}, 120*time.Second, true)
		return err
	}()
	if err != nil {
		return a.preflightFailure(run, cfg, "opencode", image, name, err)
	}
	healthTimeout, err := cfg.healthTimeout()
	if err != nil {
		return err
	}
	timeout := healthTimeout
	if timeout < 90 {
		timeout = 90
	}
	auth := [2]string{"opencode", password}
	if err := a.waitHTTP(fmt.Sprintf("http://127.0.0.1:%d/api/info", port),
		time.Duration(timeout)*time.Second, http.MethodGet, &auth); err != nil {
		return a.preflightFailure(run, cfg, "opencode", image, name, err)
	}
	return nil
}

func (a *app) preflightDsh(run *runner, cfg *config, image string) error {
	random, err := randomHex(16)
	if err != nil {
		return err
	}
	name := "niwari-image-update-dsh-" + random[:8]
	volume := name + "-data"
	port, err := freePort()
	if err != nil {
		return err
	}
	tmpdir, err := os.MkdirTemp("", "niwari-dsh-preflight-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmpdir) }()
	defer a.cleanupTempContainer(cfg, name, volume)

	patchPath := filepath.Join(tmpdir, "dsh-provider.patch.yml")
	if err := os.WriteFile(patchPath, []byte(dshPreflightPatch), 0o600); err != nil {
		return a.preflightFailure(run, cfg, "dsh", image, name, err)
	}
	if err := os.Chmod(patchPath, 0o600); err != nil {
		return a.preflightFailure(run, cfg, "dsh", image, name, err)
	}
	_, err = a.podman(cfg, []string{
		"run", "-d",
		"--name", name,
		"--publish", fmt.Sprintf("127.0.0.1:%d:3080", port),
		"--volume", volume + ":/data:U",
		"--volume", patchPath + ":/config/dsh-provider.patch.yml:ro",
		"--user", "1000:1000",
		"--userns=keep-id",
		"--read-only",
		"--tmpfs", "/tmp:rw,noexec,nosuid,size=1g",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--env", "HOME=/data",
		"--env", "XDG_CONFIG_HOME=/data/.config",
		"--env", "XDG_DATA_HOME=/data/.local/share",
		"--env", "XDG_STATE_HOME=/data/.local/state",
		"--env", "XDG_CACHE_HOME=/data/.cache",
		"--env", "DSH_HOME=/data",
		"--env", "TMPDIR=/data/tmp",
		"--env", "NIWARI_LLM_API_KEY=preflight-placeholder",
		"--env", "NIWARI_PORT=3080",
		"--env", fmt.Sprintf("NIWARI_PUBLIC_URL=http://127.0.0.1:%d/dsh/", port),
		"--env", fmt.Sprintf("NIWARI_TRUSTED_HOST=127.0.0.1:%d", port),
		image,
		"/bin/sh", "-c", dshLaunch,
	}, 120*time.Second, true)
	if err != nil {
		return a.preflightFailure(run, cfg, "dsh", image, name, err)
	}
	healthTimeout, err := cfg.healthTimeout()
	if err != nil {
		return err
	}
	timeout := healthTimeout
	if timeout < 90 {
		timeout = 90
	}
	if err := a.waitHTTP(fmt.Sprintf("http://127.0.0.1:%d/manifest.webmanifest", port),
		time.Duration(timeout)*time.Second, http.MethodHead, nil); err != nil {
		return a.preflightFailure(run, cfg, "dsh", image, name, err)
	}
	logs := a.containerLogs(cfg, name)
	if !strings.Contains(logs, "dsh web:") {
		err := newUpdateError("dsh startup token line (dsh web:) was not printed")
		return a.preflightFailure(run, cfg, "dsh", image, name, err)
	}
	return nil
}

func hasEnvKey(env []string, key string) bool {
	prefix := key + "="
	for _, entry := range env {
		if strings.HasPrefix(entry, prefix) {
			return true
		}
	}
	return false
}

func (a *app) restartUnit(run *runner, cfg *config, unit string) error {
	env := os.Environ()
	if !hasEnvKey(env, "DBUS_SESSION_BUS_ADDRESS") {
		env = append(env, fmt.Sprintf("DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/%d/bus", a.opts.UID()))
	}
	res, err := a.opts.Executor.Run(Command{
		Name:    cfg.systemctl(),
		Args:    []string{"--user", "restart", unit},
		Env:     env,
		Timeout: 120 * time.Second,
	})
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return newUpdateError(fmt.Sprintf("systemctl --user restart %s: command timed out after 120 seconds", unit))
		}
		return newUpdateError(fmt.Sprintf("systemctl --user restart %s: %v", unit, err))
	}
	if res.ExitCode != 0 {
		return newUpdateError(fmt.Sprintf("systemctl --user restart %s failed: %s", unit, preferredDetail(res)))
	}
	run.info("restarted "+unit, "")
	return nil
}

func lastRunes(s string, n int) string {
	runes := []rune(s)
	if len(runes) <= n {
		return s
	}
	return string(runes[len(runes)-n:])
}
