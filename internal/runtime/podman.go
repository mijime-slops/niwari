package runtime

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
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

const runtimeSpecVersion = "3"

// NiwacBinContainerPath is where an optional host niwac CLI is mounted.
const NiwacBinContainerPath = "/usr/local/bin/niwac"

// filePartPrefix marks the in-flight temp files of WriteFile. tee writes
// the stream to <dir>/.niwari-part-<rand> and mv renames it over the
// target only after a complete write, so an aborted or oversized upload
// never leaves a truncated file behind (and never destroys the previous
// content of an existing one). The dot prefix keeps the parts invisible to
// ListFiles' shell glob as well.
const filePartPrefix = ".niwari-part-"

// listFilesMaxOutput caps a directory listing, keeping a transfer
// directory stuffed with files from buffering without bound. Passing the
// cap is an error rather than silently truncated data.
const listFilesMaxOutput = 1 << 20

var dshStartupURLPattern = regexp.MustCompile(`(?m)^dsh web: https?://\S+\?token=([A-Za-z0-9_-]+)\r?$`)

type Podman struct {
	binary string
	socket string

	pullMu    sync.Mutex
	pullState map[string]bool
}

func NewPodman(binary, socket string) *Podman {
	return &Podman{binary: binary, socket: socket, pullState: make(map[string]bool)}
}

func (p *Podman) Ensure(ctx context.Context, spec Spec) (string, error) {
	if err := ValidateSpec(spec); err != nil {
		return "", err
	}
	status, _, err := p.Inspect(ctx, spec.ContainerName)
	if err != nil {
		return "", err
	}
	if status != StatusMissing {
		currentHash, hashErr := p.containerSpecHash(ctx, spec.ContainerName)
		if hashErr != nil {
			return "", hashErr
		}
		if currentHash != specHash(spec) {
			if _, err := p.run(ctx, time.Minute, "rm", "--force", spec.ContainerName); err != nil {
				return "", fmt.Errorf("recreate outdated container: %w", err)
			}
			status = StatusMissing
		} else if status != StatusRunning {
			// A stable tag (for example localhost/opencode-dev:local) can be
			// re-pointed by the image updater while a container is stopped.
			// Recreate only stopped containers so the next cold start picks
			// up the new image; running instances keep their old image and
			// active sessions stay intact.
			outdated, outdatedErr := p.stoppedContainerOutdatedImage(ctx, spec)
			if outdatedErr != nil {
				return "", outdatedErr
			}
			if outdated {
				if _, err := p.run(ctx, time.Minute, "rm", "--force", spec.ContainerName); err != nil {
					return "", fmt.Errorf("recreate outdated container: %w", err)
				}
				status = StatusMissing
			}
		}
	}
	if status != StatusMissing {
		if status == StatusRunning {
			return p.waitReady(ctx, spec)
		}
		if _, err := p.Start(ctx, spec.ContainerName); err != nil {
			return "", err
		}
		return p.waitReady(ctx, spec)
	}

	p.pullMu.Lock()
	ready := p.pullState[spec.Image]
	p.pullMu.Unlock()
	if !ready {
		if _, err := p.run(ctx, 30*time.Second, "image", "exists", spec.Image); err != nil {
			if _, pullErr := p.run(ctx, 5*time.Minute, "pull", spec.Image); pullErr != nil {
				return "", fmt.Errorf("pull image: %w", pullErr)
			}
		}
		p.pullMu.Lock()
		p.pullState[spec.Image] = true
		p.pullMu.Unlock()
	}

	if err := p.ensureVolume(ctx, spec); err != nil {
		return "", err
	}
	if err := p.ensureNetwork(ctx, spec); err != nil {
		return "", err
	}

	envFile, err := os.CreateTemp("", "niwari-env-*")
	if err != nil {
		return "", fmt.Errorf("create environment file: %w", err)
	}
	envPath := envFile.Name()
	defer os.Remove(envPath)
	envData, err := buildEnvData(spec)
	if err != nil {
		return "", err
	}
	if _, err := envFile.WriteString(envData); err != nil {
		envFile.Close()
		return "", fmt.Errorf("write environment file: %w", err)
	}
	if err := envFile.Close(); err != nil {
		return "", fmt.Errorf("close environment file: %w", err)
	}

	workdir := spec.Workdir
	if workdir == "" {
		workdir = "/data/workspace"
	}
	args, err := createArgs(spec, workdir, envPath)
	if err != nil {
		return "", err
	}
	if _, err := p.run(ctx, 2*time.Minute, args...); err != nil {
		return "", fmt.Errorf("create container: %w", err)
	}
	return p.waitReady(ctx, spec)
}

// createArgs builds the podman run argv for a new container. It is split out
// from Ensure so the sandbox flags can be tested without podman.
func createArgs(spec Spec, workdir, envPath string) ([]string, error) {
	args := []string{
		"run", "-d",
		"--name", spec.ContainerName,
		"--label", "io.niwari.instance=" + spec.InstanceID,
		"--label", "io.niwari.user=" + spec.UserID,
		"--label", "io.niwari.service=" + spec.ServiceID,
		"--label", "io.niwari.spec=" + specHash(spec),
		"--network", spec.NetworkName,
		"--publish", "127.0.0.1::" + strconv.Itoa(spec.Port),
		"--volume", spec.VolumeName + ":/data:U",
		"--workdir", workdir,
		"--env-file", envPath,
		"--user", "1000:1000",
		"--memory", spec.Memory,
		"--cpus", spec.CPUs,
		"--pids-limit", strconv.Itoa(spec.PIDs),
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--read-only",
		"--tmpfs", tmpfsOptions(spec),
	}
	if spec.LLMNetwork != "" && spec.LLMNetwork != spec.NetworkName {
		args = append(args, "--network", spec.LLMNetwork)
	}
	if spec.SharedDir != "" {
		args = append(args, "--volume", spec.SharedDir+":/mnt/shared:ro")
	}
	if spec.NiwacBin != "" {
		args = append(args, "--volume", spec.NiwacBin+":"+NiwacBinContainerPath+":ro")
	}
	for _, mount := range spec.Mounts {
		args = append(args, "--volume", mount.Host+":"+mount.Target)
	}
	for i, file := range spec.ConfigFiles {
		hostPath := filepath.Join(spec.ConfigDir, fmt.Sprintf("config-%d", i))
		if err := os.MkdirAll(spec.ConfigDir, 0o700); err != nil {
			return nil, fmt.Errorf("create config directory: %w", err)
		}
		mode := os.FileMode(file.Mode)
		if file.Mode == 0 {
			mode = 0o600
		}
		if err := os.WriteFile(hostPath, []byte(file.Content), mode); err != nil {
			return nil, fmt.Errorf("write config file: %w", err)
		}
		if err := os.Chmod(hostPath, mode); err != nil {
			return nil, fmt.Errorf("set config file mode: %w", err)
		}
		args = append(args, "--volume", hostPath+":"+file.Target+":ro")
	}
	if spec.Auth() == ServiceAuthToken || spec.SharedDir != "" || len(spec.Mounts) > 0 {
		args = append(args, "--userns=keep-id")
	}
	command := spec.Command
	if len(command) == 0 {
		command = []string{"serve", "--hostname", "0.0.0.0", "--port", strconv.Itoa(spec.Port)}
	}
	args = append(args, spec.Image)
	args = append(args, command...)
	return args, nil
}

// tmpfsOptions returns the /tmp mount flags. noexec is the default because a
// writable executable path inside the container is a useful landing spot for
// dropped payloads; services that compile and run test binaries (the
// self-hosted development IDE) opt into exec via tmp_exec.
func tmpfsOptions(spec Spec) string {
	if spec.TmpExec {
		return "/tmp:rw,exec,nosuid,size=1g"
	}
	return "/tmp:rw,noexec,nosuid,size=1g"
}

func (p *Podman) Start(ctx context.Context, name string) (string, error) {
	if _, err := p.run(ctx, time.Minute, "start", name); err != nil {
		return "", fmt.Errorf("start container: %w", err)
	}
	status, endpoint, err := p.Inspect(ctx, name)
	if err != nil {
		return "", err
	}
	if status != StatusRunning || endpoint == "" {
		return "", fmt.Errorf("container did not reach running state")
	}
	return endpoint, nil
}

func (p *Podman) Stop(ctx context.Context, name string) error {
	status, _, err := p.Inspect(ctx, name)
	if err != nil {
		return err
	}
	if status == StatusMissing {
		return nil
	}
	if status != StatusRunning {
		return nil
	}
	if _, err := p.run(ctx, 90*time.Second, "stop", "--time", "30", name); err != nil {
		return fmt.Errorf("stop container: %w", err)
	}
	return nil
}

func (p *Podman) Inspect(ctx context.Context, name string) (Status, string, error) {
	if _, err := p.run(ctx, 30*time.Second, "container", "exists", name); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
			return StatusMissing, "", nil
		}
		return StatusFailed, "", fmt.Errorf("check container existence: %w", err)
	}
	out, err := p.run(ctx, 30*time.Second, "inspect", "--format", "{{json .}}", name)
	if err != nil {
		return StatusFailed, "", fmt.Errorf("inspect container: %w", err)
	}
	var inspect containerInspect
	if err := json.Unmarshal(out, &inspect); err != nil {
		return StatusFailed, "", fmt.Errorf("decode inspect: %w", err)
	}
	status := NormalizeStatus(inspect.State.Status)
	if status != StatusRunning {
		return status, "", nil
	}
	for _, bindings := range inspect.NetworkSettings.Ports {
		for _, binding := range bindings {
			if binding.HostPort != "" {
				return status, net.JoinHostPort(binding.HostIP, binding.HostPort), nil
			}
		}
	}
	return StatusFailed, "", fmt.Errorf("running container has no loopback port binding")
}

func (p *Podman) Delete(ctx context.Context, spec Spec) error {
	if err := ValidateDeleteSpec(spec); err != nil {
		return err
	}
	_ = p.Stop(ctx, spec.ContainerName)
	if err := p.removeIgnoringMissing(ctx, "container", "rm", "--force", spec.ContainerName); err != nil {
		return err
	}
	if err := p.removeIgnoringMissing(ctx, "network", "network", "rm", "--force", spec.NetworkName); err != nil {
		return err
	}
	if err := p.removeIgnoringMissing(ctx, "volume", "volume", "rm", "--force", spec.VolumeName); err != nil {
		return err
	}
	if spec.Auth() == ServiceAuthToken && spec.ConfigDir != "" {
		if err := os.RemoveAll(spec.ConfigDir); err != nil {
			return fmt.Errorf("remove dsh config directory: %w", err)
		}
	}
	return nil
}

// removeIgnoringMissing runs a podman delete command and treats exit code 125
// (nothing to remove) as success, matching Podman's idempotent cleanup tools.
func (p *Podman) removeIgnoringMissing(ctx context.Context, resource string, args ...string) error {
	if _, err := p.run(ctx, time.Minute, args...); err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 125 {
			return fmt.Errorf("remove %s: %w", resource, err)
		}
	}
	return nil
}

func (p *Podman) ensureVolume(ctx context.Context, spec Spec) error {
	if _, err := p.run(ctx, 30*time.Second, "volume", "exists", spec.VolumeName); err == nil {
		return nil
	}
	if _, err := p.run(ctx, time.Minute, "volume", "create", "--label", "io.niwari.instance="+spec.InstanceID, spec.VolumeName); err != nil {
		return fmt.Errorf("create volume: %w", err)
	}
	return nil
}

func (p *Podman) ensureNetwork(ctx context.Context, spec Spec) error {
	if _, err := p.run(ctx, 30*time.Second, "network", "exists", spec.NetworkName); err == nil {
		return nil
	}
	if _, err := p.run(ctx, time.Minute, "network", "create", "--driver", "bridge", "--label", "io.niwari.instance="+spec.InstanceID, spec.NetworkName); err != nil {
		return fmt.Errorf("create network: %w", err)
	}
	return nil
}

func (p *Podman) waitReady(ctx context.Context, spec Spec) (string, error) {
	deadline := time.NewTimer(90 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var lastErr error
	for {
		status, endpoint, err := p.Inspect(ctx, spec.ContainerName)
		if err == nil && status == StatusRunning && endpoint != "" {
			lastErr = CheckHealth(ctx, spec, endpoint)
			if lastErr == nil {
				return endpoint, nil
			}
		} else if err != nil {
			lastErr = err
		} else if status == StatusStopped || status == StatusFailed {
			details, detailErr := p.run(ctx, 30*time.Second, "inspect", "--format", "exit={{.State.ExitCode}} oom={{.State.OOMKilled}} error={{.State.Error}}", spec.ContainerName)
			if detailErr != nil {
				lastErr = detailErr
			} else {
				lastErr = fmt.Errorf("container state is %s: %s", status, strings.TrimSpace(string(details)))
			}
			return "", lastErr
		} else {
			lastErr = fmt.Errorf("container state is %s", status)
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-deadline.C:
			return "", fmt.Errorf("container did not become ready: %w", lastErr)
		case <-ticker.C:
		}
	}
}

func buildEnvData(spec Spec) (string, error) {
	lines := []string{
		"HOME=/data",
		"XDG_CONFIG_HOME=/data/.config",
		"XDG_DATA_HOME=/data/.local/share",
		"XDG_STATE_HOME=/data/.local/state",
		"XDG_CACHE_HOME=/data/.cache",
	}
	if spec.Auth() == ServiceAuthToken {
		publicURL, err := url.Parse(spec.BaseURL)
		if err != nil || publicURL.Host == "" {
			return "", fmt.Errorf("invalid base URL for token-auth service")
		}
		servicePath := spec.ServicePath
		if servicePath == "" {
			servicePath = "/dsh/"
		}
		keys := make([]string, 0, len(spec.Env))
		for key := range spec.Env {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			lines = append(lines, key+"="+spec.Env[key])
		}
		lines = append(lines,
			"NIWARI_PORT="+strconv.Itoa(spec.Port),
			"NIWARI_PUBLIC_URL="+strings.TrimRight(spec.BaseURL, "/")+servicePath,
			"NIWARI_TRUSTED_HOST="+publicURL.Host,
		)
		return strings.Join(lines, "\n") + "\n", nil
	}
	lines = append(lines, "OPENCODE_PASSWORD="+spec.BackendPassword)
	if spec.LLMBaseURL != "" || spec.OpenCodeWorktreeDir != "" || spec.OpenCodeDisableTerminal {
		config := map[string]any{"$schema": "https://opencode.ai/config.json"}
		if spec.LLMBaseURL != "" {
			models := spec.LLMModels
			if len(models) == 0 {
				models = []string{spec.LLMModel}
			}
			modelConfig := make(map[string]any, len(models))
			for _, model := range models {
				modelConfig[model] = map[string]any{"name": model}
			}
			providerName := spec.LLMProviderName
			if providerName == "" {
				providerName = "LLM"
			}
			config["model"] = "openai/" + spec.LLMModel
			config["providers"] = map[string]any{
				"openai": map[string]any{
					"name": providerName,
					"settings": map[string]any{
						"baseURL": strings.TrimRight(spec.LLMBaseURL, "/"),
						"apiKey":  "{env:NIWARI_LLM_API_KEY}",
					},
					"models": modelConfig,
				},
			}
		}
		if spec.OpenCodeWorktreeDir != "" {
			config["worktree"] = map[string]any{"directory": spec.OpenCodeWorktreeDir}
		}
		if spec.OpenCodeDisableTerminal {
			// OpenCode 2.4.2 normalises the deprecated permission map to the
			// V2 permissions ruleset (permission.bash=deny becomes a shell
			// deny), so write both spellings for images from either config
			// generation. This removes the agent's shell tool; OpenCode's
			// HTTP shell and PTY routes have no config switch and stay up.
			config["permission"] = map[string]any{"bash": "deny"}
			config["permissions"] = []map[string]any{
				{"action": "shell", "resource": "*", "effect": "deny"},
			}
		}
		inlineConfig, err := json.Marshal(config)
		if err != nil {
			return "", fmt.Errorf("encode OpenCode LLM config: %w", err)
		}
		lines = append(lines, "OPENCODE_CONFIG_CONTENT="+string(inlineConfig))
		if spec.LLMBaseURL != "" {
			lines = append(lines, "NIWARI_LLM_API_KEY="+spec.LLMAPIKey)
		}
	}
	// Extra environment (proxy settings, initial user variables, per-user
	// credentials) applies to basic-auth services too. Sorted for a stable
	// env file.
	if len(spec.Env) > 0 {
		keys := make([]string, 0, len(spec.Env))
		for key := range spec.Env {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			lines = append(lines, key+"="+spec.Env[key])
		}
	}
	return strings.Join(lines, "\n") + "\n", nil
}

func CheckHealth(ctx context.Context, spec Spec, endpoint string) error {
	method := strings.ToUpper(strings.TrimSpace(spec.HealthMethod))
	path := spec.HealthPath
	if method == "" {
		method = http.MethodGet
	}
	if path == "" {
		path = "/api/info"
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://"+endpoint+path, nil)
	if err != nil {
		return err
	}
	if spec.HealthAuth && spec.Auth() == ServiceAuthBasic {
		req.SetBasicAuth(spec.ServiceName, spec.BackendPassword)
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	resp, err := (&http.Client{Timeout: 5 * time.Second, Transport: transport}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("health check returned %s", resp.Status)
	}
	return nil
}

func specHash(spec Spec) string {
	data, _ := json.Marshal(struct {
		Version string `json:"version"`
		Spec    Spec   `json:"spec"`
	}{Version: runtimeSpecVersion, Spec: spec})
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (p *Podman) containerSpecHash(ctx context.Context, name string) (string, error) {
	out, err := p.run(ctx, 30*time.Second, "inspect", "--format", `{{index .Config.Labels "io.niwari.spec"}}`, name)
	if err != nil {
		return "", fmt.Errorf("inspect container spec: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

// stoppedContainerOutdatedImage reports whether spec.Image now resolves to a
// different image than the one the existing container was created from. It
// only returns true for containers in a safe non-running state: paused or
// restarting containers are still live sessions and must not be removed.
func (p *Podman) stoppedContainerOutdatedImage(ctx context.Context, spec Spec) (bool, error) {
	stateOut, err := p.run(ctx, 30*time.Second, "inspect", "--format", "{{.State.Status}}", spec.ContainerName)
	if err != nil {
		return false, fmt.Errorf("inspect container state: %w", err)
	}
	switch strings.TrimSpace(string(stateOut)) {
	case "exited", "created", "configured", "stopped":
	default:
		return false, nil
	}
	containerOut, err := p.run(ctx, 30*time.Second, "inspect", "--format", "{{.Image}}", spec.ContainerName)
	if err != nil {
		return false, fmt.Errorf("inspect container image: %w", err)
	}
	imageOut, err := p.run(ctx, 30*time.Second, "image", "inspect", "--format", "{{.Id}}", spec.Image)
	if err != nil {
		return false, fmt.Errorf("inspect image %s: %w", spec.Image, err)
	}
	return normalizeImageID(string(containerOut)) != normalizeImageID(string(imageOut)), nil
}

func normalizeImageID(id string) string {
	return strings.TrimPrefix(strings.TrimSpace(id), "sha256:")
}

func (p *Podman) Matches(ctx context.Context, spec Spec) (bool, error) {
	if err := ValidateSpec(spec); err != nil {
		return false, err
	}
	status, _, err := p.Inspect(ctx, spec.ContainerName)
	if err != nil {
		return false, err
	}
	if status == StatusMissing {
		return false, nil
	}
	currentHash, err := p.containerSpecHash(ctx, spec.ContainerName)
	if err != nil {
		return false, err
	}
	return currentHash == specHash(spec), nil
}

func (p *Podman) LaunchToken(ctx context.Context, spec Spec) (string, error) {
	pattern := dshStartupURLPattern
	if spec.TokenPattern != "" {
		compiled, err := regexp.Compile(spec.TokenPattern)
		if err != nil {
			return "", fmt.Errorf("token pattern: %w", err)
		}
		pattern = compiled
	}
	deadline := time.NewTimer(20 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	var lastErr error
	for {
		out, err := p.run(ctx, 30*time.Second, "logs", "--tail", "500", spec.ContainerName)
		if err != nil {
			lastErr = err
		} else if matches := pattern.FindAllSubmatch(out, -1); len(matches) > 0 {
			last := matches[len(matches)-1]
			if len(last) >= 2 && len(last[1]) > 0 {
				return string(last[1]), nil
			}
			lastErr = fmt.Errorf("token pattern matched but captured no token")
		} else {
			lastErr = fmt.Errorf("launch token not printed yet")
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-deadline.C:
			return "", fmt.Errorf("read launch token: %w", lastErr)
		case <-ticker.C:
		}
	}
}

// Exec runs command as `sh -c <command>` inside an existing container. Unlike
// run, a non-zero command exit status is not an error: it is reported through
// ExecResult.ExitCode so callers can return the command's own result. Only a
// failure to launch the podman binary, or cancellation of ctx, is an error.
func (p *Podman) Exec(ctx context.Context, containerName, command string, maxOutput int) (ExecResult, error) {
	if strings.TrimSpace(command) == "" {
		return ExecResult{ExitCode: -1}, fmt.Errorf("command is empty")
	}
	cmd := exec.CommandContext(ctx, p.binary, "exec", containerName, "sh", "-c", command)
	if p.socket != "" {
		cmd.Env = append(os.Environ(), "CONTAINER_HOST="+p.socket)
	}
	stdout := newLimitedBuffer(maxOutput)
	stderr := newLimitedBuffer(maxOutput)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	result := ExecResult{
		Stdout:          stdout.Bytes(),
		Stderr:          stderr.Bytes(),
		StdoutTruncated: stdout.Truncated(),
		StderrTruncated: stderr.Truncated(),
	}
	if err == nil {
		return result, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		result.ExitCode = exitErr.ExitCode()
		// A deadline or cancellation kills podman, so report the context
		// error instead of presenting the signal as a command exit status.
		if ctxErr := ctx.Err(); ctxErr != nil {
			return result, ctxErr
		}
		return result, nil
	}
	result.ExitCode = -1
	return result, err
}

// WriteFile streams r into path inside the container. The bytes go to a
// sibling temp file first and are renamed over the target only after the
// stream completes, so a failed upload (client disconnect, size cap) keeps
// the previous file intact. Paths travel as literal argv to tee/mv, so no
// quoting or shell interpretation is involved.
func (p *Podman) WriteFile(ctx context.Context, containerName, path string, r io.Reader) error {
	dir := filepath.Dir(path)
	if _, err := p.run(ctx, 30*time.Second, "exec", containerName, "mkdir", "-p", dir); err != nil {
		return fmt.Errorf("create parent directory: %w", err)
	}
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		return fmt.Errorf("generate temp suffix: %w", err)
	}
	part := filepath.Join(dir, filePartPrefix+hex.EncodeToString(suffix))
	cmd := exec.CommandContext(ctx, p.binary, "exec", "-i", containerName, "tee", part)
	if p.socket != "" {
		cmd.Env = append(os.Environ(), "CONTAINER_HOST="+p.socket)
	}
	// tee also echoes to stdout; leaving cmd.Stdout nil sends it to
	// /dev/null instead of stalling the pipe.
	stderr := newLimitedBuffer(4096)
	cmd.Stderr = stderr
	cmd.Stdin = r
	if err := cmd.Run(); err != nil {
		_, _ = p.run(ctx, 30*time.Second, "exec", containerName, "rm", "-f", part)
		return fmt.Errorf("write file: %w: %s", err, strings.TrimSpace(string(stderr.Bytes())))
	}
	if _, err := p.run(ctx, 30*time.Second, "exec", containerName, "mv", part, path); err != nil {
		_, _ = p.run(ctx, 30*time.Second, "exec", containerName, "rm", "-f", part)
		return fmt.Errorf("publish file: %w", err)
	}
	return nil
}

// ReadFile streams the contents of path out of the container through a
// `podman exec cat` pipe. Close on the returned reader reaps the process
// and reports its failure.
func (p *Podman) ReadFile(ctx context.Context, containerName, path string) (io.ReadCloser, error) {
	cmd := exec.CommandContext(ctx, p.binary, "exec", containerName, "cat", path)
	if p.socket != "" {
		cmd.Env = append(os.Environ(), "CONTAINER_HOST="+p.socket)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr := newLimitedBuffer(4096)
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("read file: %w", err)
	}
	return &containerPipe{cmd: cmd, stdout: stdout, stderr: stderr}, nil
}

// containerPipe adapts a `podman exec cat` process into an io.ReadCloser.
// Close closes the read end and then waits for the process, surfacing the
// command's own failure (for example a file that vanished mid-stream).
type containerPipe struct {
	cmd    *exec.Cmd
	stdout io.ReadCloser
	stderr *limitedBuffer
}

func (p *containerPipe) Read(b []byte) (int, error) { return p.stdout.Read(b) }

func (p *containerPipe) Close() error {
	err := p.stdout.Close()
	if waitErr := p.cmd.Wait(); err == nil && waitErr != nil {
		err = fmt.Errorf("read file: %w: %s", waitErr, strings.TrimSpace(string(p.stderr.Bytes())))
	}
	return err
}

// FileSize reports the byte size of a regular file. The existence probe
// and the size read run in one shell invocation; the path reaches the
// shell as a literal argument ($1), never as interpolated text. A failed
// probe is reported as ErrFileNotFound rather than a runtime failure: the
// transfer directory belongs to the instance's own user, so an existing
// but unreadable file is not a case the gateway needs to distinguish.
func (p *Podman) FileSize(ctx context.Context, containerName, path string) (int64, error) {
	out, err := p.run(ctx, 30*time.Second, "exec", containerName, "sh", "-c", `[ -f "$1" ] && wc -c < "$1"`, "sh", path)
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
			return 0, ErrFileNotFound
		}
		return 0, fmt.Errorf("stat file: %w", err)
	}
	size, convErr := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	if convErr != nil {
		return 0, fmt.Errorf("stat file: unexpected wc output %q", strings.TrimSpace(string(out)))
	}
	return size, nil
}

// ListFiles lists the regular files directly inside dir with their sizes
// and modification times. stat -c is the one spelling both coreutils and
// busybox support, with tab-separated fields so names containing spaces
// parse safely. Entries whose names the API could never accept (control
// characters, separators) are skipped instead of surfaced broken. The
// shell glob `*` never matches dot-prefixed names, which keeps WriteFile's
// in-flight parts out of the listing.
func (p *Podman) ListFiles(ctx context.Context, containerName, dir string) ([]FileInfo, error) {
	// The format string contains real tab characters, not \t escapes, so
	// it does not depend on any stat implementation interpreting escapes.
	script := "cd \"$1\" 2>/dev/null || exit 0\n" +
		"for f in *; do\n" +
		"  [ -f \"$f\" ] || continue\n" +
		"  LC_ALL=C stat -c '%s\t%Y\t%n' \"$f\" 2>/dev/null || continue\n" +
		"done\n"
	out, truncated, err := p.runCapped(ctx, 30*time.Second, listFilesMaxOutput, "exec", containerName, "sh", "-c", script, "sh", dir)
	if err != nil {
		return nil, fmt.Errorf("list files: %w", err)
	}
	if truncated {
		return nil, fmt.Errorf("list files: output exceeded %d bytes", listFilesMaxOutput)
	}
	var files []FileInfo
	for _, line := range strings.Split(string(out), "\n") {
		if line == "" {
			continue
		}
		fields := strings.SplitN(line, "\t", 3)
		if len(fields) != 3 {
			continue
		}
		size, sizeErr := strconv.ParseInt(fields[0], 10, 64)
		modTime, modErr := strconv.ParseInt(fields[1], 10, 64)
		if sizeErr != nil || modErr != nil {
			continue
		}
		name := fields[2]
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "\t\n\r/") {
			continue
		}
		files = append(files, FileInfo{Name: name, Size: size, ModTime: modTime})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
	return files, nil
}

// RemoveFile deletes path inside the container. A missing file is not an
// error (rm -f semantics); callers that care gate the call on FileSize.
func (p *Podman) RemoveFile(ctx context.Context, containerName, path string) error {
	if _, err := p.run(ctx, 30*time.Second, "exec", containerName, "rm", "-f", "--", path); err != nil {
		return fmt.Errorf("remove file: %w", err)
	}
	return nil
}

// runCapped is run with a stdout cap; exceeding the cap is reported so a
// chatty command cannot be mistaken for complete output.
func (p *Podman) runCapped(ctx context.Context, timeout time.Duration, maxOutput int, args ...string) ([]byte, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, p.binary, args...)
	if p.socket != "" {
		cmd.Env = append(os.Environ(), "CONTAINER_HOST="+p.socket)
	}
	stdout := newLimitedBuffer(maxOutput)
	stderr := newLimitedBuffer(4096)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	if err != nil {
		message := strings.TrimSpace(string(stderr.Bytes()))
		if message != "" {
			err = fmt.Errorf("%w: %s", err, message)
		}
		return nil, false, err
	}
	return stdout.Bytes(), stdout.Truncated(), nil
}

// limitedBuffer keeps the first limit bytes written to it and silently
// discards the rest while still reporting a full write. That keeps a chatty
// command from blocking on a full pipe or exhausting gateway memory.
type limitedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func newLimitedBuffer(limit int) *limitedBuffer {
	return &limitedBuffer{limit: limit}
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	written := len(p)
	if b.limit <= 0 {
		return b.buf.Write(p)
	}
	remaining := b.limit - b.buf.Len()
	if remaining <= 0 {
		if len(p) > 0 {
			b.truncated = true
		}
		return written, nil
	}
	if len(p) > remaining {
		b.truncated = true
		p = p[:remaining]
	}
	if _, err := b.buf.Write(p); err != nil {
		return 0, err
	}
	return written, nil
}

func (b *limitedBuffer) Bytes() []byte   { return b.buf.Bytes() }
func (b *limitedBuffer) Truncated() bool { return b.truncated }

func (p *Podman) run(ctx context.Context, timeout time.Duration, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, p.binary, args...)
	if p.socket != "" {
		cmd.Env = append(os.Environ(), "CONTAINER_HOST="+p.socket)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		message := strings.TrimSpace(stderr.String())
		if message != "" {
			err = fmt.Errorf("%w: %s", err, message)
		}
		return nil, err
	}
	return stdout.Bytes(), nil
}

type containerInspect struct {
	State struct {
		Status string `json:"Status"`
	} `json:"State"`
	NetworkSettings struct {
		Ports map[string][]struct {
			HostIP   string `json:"HostIp"`
			HostPort string `json:"HostPort"`
		} `json:"Ports"`
	} `json:"NetworkSettings"`
}
