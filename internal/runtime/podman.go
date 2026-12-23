package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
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
		status, err = p.reconcileContainer(ctx, spec, status)
		if err != nil {
			return "", err
		}
	}
	if status != StatusMissing {
		return p.startExisting(ctx, spec, status)
	}

	if err := p.ensureImage(ctx, spec.Image); err != nil {
		return "", err
	}
	if err := p.ensureVolume(ctx, spec); err != nil {
		return "", err
	}
	if err := p.ensureNetwork(ctx, spec); err != nil {
		return "", err
	}

	envPath, err := writeEnvFile(spec)
	if err != nil {
		return "", err
	}
	defer os.Remove(envPath)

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

func (p *Podman) reconcileContainer(ctx context.Context, spec Spec, status Status) (Status, error) {
	currentHash, err := p.containerSpecHash(ctx, spec.ContainerName)
	if err != nil {
		return "", err
	}
	if currentHash != specHash(spec) {
		if _, err := p.run(ctx, time.Minute, "rm", "--force", spec.ContainerName); err != nil {
			return "", fmt.Errorf("recreate outdated container: %w", err)
		}
		return StatusMissing, nil
	}
	if status == StatusRunning {
		return status, nil
	}
	// A stable tag (for example localhost/opencode-dev:local) can be
	// re-pointed by the image updater while a container is stopped.
	// Recreate only stopped containers so the next cold start picks
	// up the new image; running instances keep their old image and
	// active sessions stay intact.
	outdated, err := p.stoppedContainerOutdatedImage(ctx, spec)
	if err != nil {
		return "", err
	}
	if outdated {
		if _, err := p.run(ctx, time.Minute, "rm", "--force", spec.ContainerName); err != nil {
			return "", fmt.Errorf("recreate outdated container: %w", err)
		}
		return StatusMissing, nil
	}
	return status, nil
}

func (p *Podman) startExisting(ctx context.Context, spec Spec, status Status) (string, error) {
	if status == StatusRunning {
		return p.waitReady(ctx, spec)
	}
	if _, err := p.Start(ctx, spec.ContainerName); err != nil {
		return "", err
	}
	return p.waitReady(ctx, spec)
}

func (p *Podman) ensureImage(ctx context.Context, image string) error {
	p.pullMu.Lock()
	ready := p.pullState[image]
	p.pullMu.Unlock()
	if ready {
		return nil
	}
	if _, err := p.run(ctx, 30*time.Second, "image", "exists", image); err != nil {
		if _, pullErr := p.run(ctx, 5*time.Minute, "pull", image); pullErr != nil {
			return fmt.Errorf("pull image: %w", pullErr)
		}
	}
	p.pullMu.Lock()
	p.pullState[image] = true
	p.pullMu.Unlock()
	return nil
}

func writeEnvFile(spec Spec) (string, error) {
	envFile, err := os.CreateTemp("", "niwari-env-*")
	if err != nil {
		return "", fmt.Errorf("create environment file: %w", err)
	}
	envPath := envFile.Name()
	cleanup := func() {
		_ = envFile.Close()
		_ = os.Remove(envPath)
	}
	envData, err := buildEnvData(spec)
	if err != nil {
		cleanup()
		return "", err
	}
	if _, err := envFile.WriteString(envData); err != nil {
		cleanup()
		return "", fmt.Errorf("write environment file: %w", err)
	}
	if err := envFile.Close(); err != nil {
		_ = os.Remove(envPath)
		return "", fmt.Errorf("close environment file: %w", err)
	}
	return envPath, nil
}

// createArgs builds the podman run argv for a new container. It is split out
// from Ensure so the sandbox flags can be tested without podman.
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
