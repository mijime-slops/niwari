package runtime

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// ErrFileNotFound reports a path inside a container that is missing or not
// a regular file. The runtime returns it for ordinary misses (an exit-1
// existence probe) so callers can answer 404 without guessing whether the
// runtime itself is broken.
var ErrFileNotFound = errors.New("file not found")

type Status string

const (
	StatusRunning Status = "running"
	StatusStopped Status = "stopped"
	StatusMissing Status = "missing"
	StatusFailed  Status = "failed"
)

var (
	serviceNamePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	networkNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
)

type ConfigFile struct {
	Target  string // absolute path inside the container
	Content string // rendered file body
	Mode    uint32 `json:",omitempty"` // host file mode; 0 means 0600
}

type Spec struct {
	InstanceID      string
	UserID          string
	ServiceID       string
	ServiceName     string
	ContainerName   string
	VolumeName      string
	NetworkName     string
	Image           string
	Port            int
	BackendPassword string
	ServicePath     string // mount path of the service ("/" or "/prefix/")
	ServiceAuth     string // "basic" or "token"
	HealthMethod    string
	HealthPath      string
	HealthAuth      bool
	TokenPattern    string            // log pattern for the launch token (token services)
	Command         []string          // container argv; empty = serve --hostname 0.0.0.0 --port N
	Env             map[string]string // extra environment for the container
	Workdir         string            // container working directory
	// TmpExec mounts /tmp without noexec. Build and test toolchains write
	// executables to the temp directory, which the default noexec mount
	// blocks. Opt in only for services that run untrusted-in-container
	// builds (the self-hosted development IDE), not for regular services.
	TmpExec         bool
	ConfigFiles     []ConfigFile // rendered files mounted read-only
	Mounts          []Mount      // writable host bind mounts
	LLMBaseURL      string
	LLMAPIKey       string
	LLMModel        string
	LLMModels       []string
	LLMProviderName string
	// LLMNetwork is an existing shared Podman network attached alongside
	// NetworkName so the container can resolve the LLM gateway by name.
	LLMNetwork string `json:"LLMNetwork,omitempty"`
	// OpenCodeWorktreeDir sets the config's worktree.directory: the parent
	// directory for worktree sessions, an absolute path or one relative to
	// the project's primary checkout. Empty leaves OpenCode's default.
	OpenCodeWorktreeDir string
	// OpenCodeDisableTerminal denies OpenCode's agent shell tool. omitempty
	// keeps the spec hash (and therefore existing containers) unchanged when
	// the opt-in setting is off.
	OpenCodeDisableTerminal bool `json:"OpenCodeDisableTerminal,omitempty"`
	// NiwacBin is the optional host path of the niwac CLI bind-mounted at
	// NiwacBinContainerPath. Empty leaves containers untouched and keeps
	// existing spec hashes stable.
	NiwacBin  string `json:"NiwacBin,omitempty"`
	BaseURL   string
	ConfigDir string
	SharedDir string
	Memory    string
	CPUs      string
	PIDs      int
}

// Auth kinds mirroring the config layer.
const (
	ServiceAuthBasic = "basic"
	ServiceAuthToken = "token"
)

// Mount is a writable host directory bind-mounted into the container. With
// the keep-id user namespace the host user's own files stay owned by that
// user, so edits made inside the service land as regular user files on the
// host — a git working tree can be shared this way.
type Mount struct {
	Host   string `json:"host"`
	Target string `json:"target"`
}

// Auth returns the effective auth kind of the service (default: basic).
func (s Spec) Auth() string {
	if s.ServiceAuth == ServiceAuthToken {
		return ServiceAuthToken
	}
	return ServiceAuthBasic
}

// ExecResult is the outcome of a non-interactive command run inside a
// container. Stdout and Stderr are capped independently; the Truncated flags
// report when the runtime dropped bytes beyond the caller's limit. ExitCode is
// the command's exit status, or -1 when it was killed (for example by the
// request deadline).
type ExecResult struct {
	Stdout          []byte
	Stderr          []byte
	ExitCode        int
	StdoutTruncated bool
	StderrTruncated bool
}

// FileInfo describes one regular file in a container directory.
type FileInfo struct {
	Name    string // base name within the listed directory
	Size    int64  // bytes
	ModTime int64  // unix seconds
}

// Runtime returns a loopback host:port endpoint for a running container.
// Rootless Podman publishes only to 127.0.0.1 so the gateway can reach it.
type Runtime interface {
	Ensure(context.Context, Spec) (string, error)
	Start(context.Context, string) (string, error)
	Stop(context.Context, string) error
	Inspect(context.Context, string) (Status, string, error)
	Delete(context.Context, Spec) error
	LaunchToken(context.Context, Spec) (string, error)
	Matches(context.Context, Spec) (bool, error)
	// Exec runs command as `sh -c <command>` inside an existing container,
	// capturing stdout and stderr separately. Each stream is capped at
	// maxOutput bytes (<= 0 means no cap).
	Exec(ctx context.Context, containerName, command string, maxOutput int) (ExecResult, error)
	// WriteFile streams r into path inside the container, creating the
	// parent directory when missing. Implementations must not leave a
	// truncated target behind when r fails partway (write to a sibling
	// temp file and rename over the target once the stream completes).
	WriteFile(ctx context.Context, containerName, path string, r io.Reader) error
	// ReadFile streams the contents of path out of the container; the
	// caller closes the returned reader.
	ReadFile(ctx context.Context, containerName, path string) (io.ReadCloser, error)
	// FileSize reports the byte size of a regular file at path. A missing
	// path yields ErrFileNotFound, not a generic failure.
	FileSize(ctx context.Context, containerName, path string) (int64, error)
	// ListFiles lists the regular files directly inside dir, sorted by
	// name. Dot-prefixed entries may be skipped.
	ListFiles(ctx context.Context, containerName, dir string) ([]FileInfo, error)
	// RemoveFile deletes path inside the container. A missing file is not
	// an error; callers that care gate the call on FileSize.
	RemoveFile(ctx context.Context, containerName, path string) error
}

func NormalizeStatus(status string) Status {
	switch status {
	case "running":
		return StatusRunning
	case "exited", "created", "configured", "paused", "restarting", "removing":
		return StatusStopped
	case "":
		return StatusMissing
	default:
		return StatusFailed
	}
}

func ValidateDeleteSpec(spec Spec) error {
	if spec.InstanceID == "" || spec.UserID == "" || spec.ServiceID == "" || spec.ServiceName == "" {
		return fmt.Errorf("instance, user and service IDs and name are required")
	}
	if spec.ContainerName == "" || spec.VolumeName == "" || spec.NetworkName == "" {
		return fmt.Errorf("container, volume and network names are required")
	}
	if !serviceNamePattern.MatchString(spec.ServiceName) {
		return fmt.Errorf("invalid service name %q", spec.ServiceName)
	}
	return nil
}

func ValidateSpec(spec Spec) error {
	if err := ValidateDeleteSpec(spec); err != nil {
		return err
	}
	if err := validateSpecCore(spec); err != nil {
		return err
	}
	if err := validateSpecCommandAndEnv(spec); err != nil {
		return err
	}
	if err := validateSpecFilesAndToken(spec); err != nil {
		return err
	}
	if err := validateSpecMounts(spec); err != nil {
		return err
	}
	if spec.LLMBaseURL != "" && (spec.LLMAPIKey == "" || spec.LLMModel == "") {
		return fmt.Errorf("LLM API key and model are required when LLM base URL is set")
	}
	return nil
}

func validateSpecCore(spec Spec) error {
	if spec.Image == "" || spec.Port <= 0 || spec.Port > 65535 {
		return fmt.Errorf("invalid image or port")
	}
	if spec.LLMNetwork != "" && !networkNamePattern.MatchString(spec.LLMNetwork) {
		return fmt.Errorf("LLM network name must match %s", networkNamePattern.String())
	}
	if spec.BackendPassword == "" {
		return fmt.Errorf("backend password is required")
	}
	if spec.ServiceAuth != "" && spec.ServiceAuth != "basic" && spec.ServiceAuth != "token" {
		return fmt.Errorf("unsupported auth %q", spec.ServiceAuth)
	}
	if spec.HealthPath != "" && !strings.HasPrefix(spec.HealthPath, "/") {
		return fmt.Errorf("health path must start with \"/\"")
	}
	if spec.TokenPattern != "" {
		if _, err := regexp.Compile(spec.TokenPattern); err != nil {
			return fmt.Errorf("token pattern: %w", err)
		}
	}
	return nil
}

func validateSpecCommandAndEnv(spec Spec) error {
	for _, arg := range spec.Command {
		if strings.TrimSpace(arg) == "" {
			return fmt.Errorf("command must not contain empty arguments")
		}
	}
	for key, value := range spec.Env {
		if strings.ContainsAny(key, "= \r\n") || strings.ContainsAny(value, "\r\n") {
			return fmt.Errorf("env %q is not a valid environment entry", key)
		}
	}
	if spec.Workdir != "" && !strings.HasPrefix(spec.Workdir, "/") {
		return fmt.Errorf("workdir must be an absolute container path")
	}
	if spec.NiwacBin != "" {
		if !strings.HasPrefix(spec.NiwacBin, "/") || strings.ContainsAny(spec.NiwacBin, "\r\n:") {
			return fmt.Errorf("niwac binary path must be an absolute host path")
		}
	}
	return nil
}

func validateSpecFilesAndToken(spec Spec) error {
	for i, file := range spec.ConfigFiles {
		if !strings.HasPrefix(file.Target, "/") || strings.TrimSpace(file.Content) == "" {
			return fmt.Errorf("config file #%d needs an absolute target and rendered content", i+1)
		}
	}
	// Token-auth services use the launch flow, which needs somewhere to
	// write rendered config files and the public URL handed to the service.
	if spec.Auth() == ServiceAuthToken && (spec.ConfigDir == "" || spec.BaseURL == "") {
		return fmt.Errorf("token-auth service %q requires config directory and base URL", spec.ServiceName)
	}
	if spec.SharedDir != "" && !strings.HasPrefix(spec.SharedDir, "/") {
		return fmt.Errorf("shared directory must be an absolute path")
	}
	return nil
}

func validateSpecMounts(spec Spec) error {
	seenTargets := make(map[string]bool, len(spec.Mounts))
	for i, mount := range spec.Mounts {
		if !strings.HasPrefix(mount.Host, "/") || !strings.HasPrefix(mount.Target, "/") {
			return fmt.Errorf("mount #%d host and target must be absolute paths", i+1)
		}
		if mount.Target == "/data" || mount.Target == "/mnt/shared" {
			return fmt.Errorf("mount #%d target %s is reserved", i+1, mount.Target)
		}
		if seenTargets[mount.Target] {
			return fmt.Errorf("mount #%d target %s is declared twice", i+1, mount.Target)
		}
		seenTargets[mount.Target] = true
	}
	return nil
}
