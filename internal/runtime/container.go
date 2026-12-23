package runtime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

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
func buildEnvData(spec Spec) (string, error) {
	if spec.Auth() == ServiceAuthToken {
		return tokenEnvData(spec)
	}
	lines := baseEnvLines()
	lines = append(lines, "OPENCODE_PASSWORD="+spec.BackendPassword)
	if spec.LLMBaseURL != "" || spec.OpenCodeWorktreeDir != "" || spec.OpenCodeDisableTerminal {
		inlineConfig, err := encodeOpenCodeConfig(spec)
		if err != nil {
			return "", err
		}
		lines = append(lines, "OPENCODE_CONFIG_CONTENT="+inlineConfig)
		if spec.LLMBaseURL != "" {
			lines = append(lines, "NIWARI_LLM_API_KEY="+spec.LLMAPIKey)
		}
	}
	// Extra environment (proxy settings, initial user variables, per-user
	// credentials) applies to basic-auth services too. Sorted for a stable
	// env file.
	lines = append(lines, envLines(spec.Env)...)
	return strings.Join(lines, "\n") + "\n", nil
}

func baseEnvLines() []string {
	return []string{
		"HOME=/data",
		"XDG_CONFIG_HOME=/data/.config",
		"XDG_DATA_HOME=/data/.local/share",
		"XDG_STATE_HOME=/data/.local/state",
		"XDG_CACHE_HOME=/data/.cache",
	}
}

func envLines(env map[string]string) []string {
	if len(env) == 0 {
		return nil
	}
	keys := make([]string, 0, len(env))
	for key := range env {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	lines := make([]string, 0, len(keys))
	for _, key := range keys {
		lines = append(lines, key+"="+env[key])
	}
	return lines
}

func tokenEnvData(spec Spec) (string, error) {
	publicURL, err := url.Parse(spec.BaseURL)
	if err != nil || publicURL.Host == "" {
		return "", fmt.Errorf("invalid base URL for token-auth service")
	}
	servicePath := spec.ServicePath
	if servicePath == "" {
		servicePath = "/dsh/"
	}
	lines := baseEnvLines()
	lines = append(lines, envLines(spec.Env)...)
	lines = append(lines,
		"NIWARI_PORT="+strconv.Itoa(spec.Port),
		"NIWARI_PUBLIC_URL="+strings.TrimRight(spec.BaseURL, "/")+servicePath,
		"NIWARI_TRUSTED_HOST="+publicURL.Host,
	)
	return strings.Join(lines, "\n") + "\n", nil
}

func encodeOpenCodeConfig(spec Spec) (string, error) {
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
	return string(inlineConfig), nil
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
