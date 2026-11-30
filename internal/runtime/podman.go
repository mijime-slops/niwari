package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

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

	args := []string{
		"run", "-d",
		"--name", spec.ContainerName,
		"--label", "io.niwari.instance=" + spec.InstanceID,
		"--label", "io.niwari.user=" + spec.UserID,
		"--label", "io.niwari.service=" + spec.ServiceID,
		"--network", spec.NetworkName,
		"--publish", "127.0.0.1::" + strconv.Itoa(spec.Port),
		"--volume", spec.VolumeName + ":/data:U",
		"--workdir", "/data/workspace",
		"--env-file", envPath,
		"--user", "1000:1000",
		"--memory", spec.Memory,
		"--cpus", spec.CPUs,
		"--pids-limit", strconv.Itoa(spec.PIDs),
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--read-only",
		"--tmpfs", "/tmp:rw,noexec,nosuid,size=1g",
		spec.Image,
		"serve", "--hostname", "0.0.0.0", "--port", strconv.Itoa(spec.Port),
	}
	if _, err := p.run(ctx, 2*time.Minute, args...); err != nil {
		return "", fmt.Errorf("create container: %w", err)
	}
	return p.waitReady(ctx, spec)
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
	if err := ValidateSpec(spec); err != nil {
		return err
	}
	_ = p.Stop(ctx, spec.ContainerName)
	if _, err := p.run(ctx, time.Minute, "rm", "--force", spec.ContainerName); err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 125 {
			return fmt.Errorf("remove container: %w", err)
		}
	}
	if _, err := p.run(ctx, time.Minute, "network", "rm", "--force", spec.NetworkName); err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 125 {
			return fmt.Errorf("remove network: %w", err)
		}
	}
	if _, err := p.run(ctx, time.Minute, "volume", "rm", "--force", spec.VolumeName); err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 125 {
			return fmt.Errorf("remove volume: %w", err)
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
			url := "http://" + endpoint + "/api/info"
			req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
			if reqErr == nil {
				req.SetBasicAuth("opencode", spec.BackendPassword)
				transport := http.DefaultTransport.(*http.Transport).Clone()
				transport.Proxy = nil
				client := &http.Client{Timeout: 3 * time.Second, Transport: transport}
				resp, doErr := client.Do(req)
				if doErr == nil {
					resp.Body.Close()
					if resp.StatusCode >= 200 && resp.StatusCode < 300 {
						return endpoint, nil
					}
					lastErr = fmt.Errorf("health check returned %s", resp.Status)
				} else {
					lastErr = doErr
				}
			} else {
				lastErr = reqErr
			}
		} else if err != nil {
			lastErr = err
		} else {
			lastErr = fmt.Errorf("container state is %s", status)
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-deadline.C:
			return "", fmt.Errorf("container did not become ready: %v", lastErr)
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
		"OPENCODE_PASSWORD=" + spec.BackendPassword,
	}
	if spec.LLMBaseURL != "" {
		inlineConfig, err := json.Marshal(map[string]any{
			"$schema": "https://opencode.ai/config.json",
			"model":   "openai/" + spec.LLMModel,
			"providers": map[string]any{
				"openai": map[string]any{
					"name": "Otari",
					"settings": map[string]any{
						"baseURL": strings.TrimRight(spec.LLMBaseURL, "/"),
						"apiKey":  "{env:OTARI_API_KEY}",
					},
					"models": map[string]any{
						spec.LLMModel: map[string]any{"name": spec.LLMModel},
					},
				},
			},
		})
		if err != nil {
			return "", fmt.Errorf("encode OpenCode LLM config: %w", err)
		}
		lines = append(lines, "OPENCODE_CONFIG_CONTENT="+string(inlineConfig), "OTARI_API_KEY="+spec.LLMAPIKey)
	}
	return strings.Join(lines, "\n") + "\n", nil
}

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
