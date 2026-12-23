package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pgregory.net/rapid"
)

func TestPodmanExecCapturesStreamsAndExitCode(t *testing.T) {
	p := newFakePodman(t)
	result, err := p.Exec(context.Background(), "container", "echo", 0)
	if err != nil {
		t.Fatal(err)
	}
	if string(result.Stdout) != "hello\n" || result.Stderr != nil || result.ExitCode != 0 {
		t.Fatalf("echo result = %+v", result)
	}

	result, err = p.Exec(context.Background(), "container", "fail", 0)
	if err != nil {
		t.Fatalf("non-zero exit returned an error: %v", err)
	}
	if string(result.Stdout) != "out" || string(result.Stderr) != "err" || result.ExitCode != 3 {
		t.Fatalf("fail result = %+v", result)
	}
}

func TestPodmanExecCapsOutput(t *testing.T) {
	p := newFakePodman(t)
	result, err := p.Exec(context.Background(), "container", "big", 17)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Stdout) != 17 || !result.StdoutTruncated || result.StderrTruncated {
		t.Fatalf("capped result = %+v (stdout len %d)", result, len(result.Stdout))
	}
	if string(result.Stdout) != "01234567890123456" {
		t.Fatalf("stdout = %q", result.Stdout)
	}
}

func TestPodmanExecHonorsContextDeadline(t *testing.T) {
	p := newFakePodman(t)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	result, err := p.Exec(ctx, "container", "sleeper", 0)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("exec error = %v, want deadline exceeded", err)
	}
	if result.ExitCode != -1 {
		t.Fatalf("exit code = %d, want -1", result.ExitCode)
	}
}

func TestPodmanExecRejectsEmptyCommand(t *testing.T) {
	p := newFakePodman(t)
	if _, err := p.Exec(context.Background(), "container", "   ", 0); err == nil {
		t.Fatal("empty command accepted")
	}
}

// newFakePodman builds a Podman instance whose binary is a shell script that
// mimics `podman exec`: it validates the argv shape and then runs one of the
// canned commands used by the tests above.
func newFakePodman(t *testing.T) *Podman {
	t.Helper()
	script := filepath.Join(t.TempDir(), "podman")
	content := `#!/bin/sh
if [ "$1" != "exec" ] || [ "$2" != "container" ] || [ "$3" != "sh" ] || [ "$4" != "-c" ]; then
  echo "unexpected args: $*" >&2
  exit 99
fi
case "$5" in
  echo) printf 'hello\n'; exit 0 ;;
  fail) printf 'out'; printf 'err' >&2; exit 3 ;;
  big) i=0; while [ "$i" -lt 100 ]; do printf '0123456789'; i=$((i+1)); done ;;
  sleeper) exec sleep 5 ;;
  *) printf 'unknown: %s\n' "$5" >&2; exit 98 ;;
esac
`
	if err := os.WriteFile(script, []byte(content), 0o700); err != nil {
		t.Fatal(err)
	}
	return NewPodman(script, "")
}

func TestNormalizeStatus(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		status := rapid.SampledFrom([]string{"running", "exited", "created", "configured", "paused", "restarting", "removing", "", "unknown"}).Draw(t, "status")
		normalized := NormalizeStatus(status)
		switch status {
		case "running":
			if normalized != StatusRunning {
				t.Fatalf("NormalizeStatus(%q) = %q", status, normalized)
			}
		case "exited", "created", "configured", "paused", "restarting", "removing":
			if normalized != StatusStopped {
				t.Fatalf("NormalizeStatus(%q) = %q", status, normalized)
			}
		case "":
			if normalized != StatusMissing {
				t.Fatalf("NormalizeStatus(%q) = %q", status, normalized)
			}
		default:
			if normalized != StatusFailed {
				t.Fatalf("NormalizeStatus(%q) = %q", status, normalized)
			}
		}
	})
}

func TestStoppedContainerOutdatedImage(t *testing.T) {
	script := filepath.Join(t.TempDir(), "podman")
	content := `#!/bin/sh
if [ "$1" = "inspect" ] && [ "$2" = "--format" ]; then
  case "$3" in
    "{{.State.Status}}") printf '%s\n' "$FAKE_STATE" ;;
    "{{.Image}}") printf '%s\n' "$FAKE_CONTAINER_IMAGE" ;;
    *) echo "unexpected format: $3" >&2; exit 99 ;;
  esac
  exit 0
fi
if [ "$1" = "image" ] && [ "$2" = "inspect" ]; then
  printf '%s\n' "$FAKE_IMAGE_ID"
  exit 0
fi
echo "unexpected args: $*" >&2
exit 99
`
	if err := os.WriteFile(script, []byte(content), 0o700); err != nil {
		t.Fatal(err)
	}
	p := NewPodman(script, "")
	spec := Spec{ContainerName: "niwari-opencode-test", Image: "localhost/opencode-dev:local"}

	cases := []struct {
		name           string
		state          string
		containerImage string
		imageID        string
		want           bool
	}{
		{"exited same image", "exited", "sha256:aaaa", "aaaa", false},
		{"exited different image", "exited", "sha256:aaaa", "bbbb", true},
		{"created different image", "created", "aaaa", "sha256:bbbb", true},
		{"paused live session", "paused", "aaaa", "bbbb", false},
		{"restarting live session", "restarting", "aaaa", "bbbb", false},
		{"running handled elsewhere", "running", "aaaa", "bbbb", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("FAKE_STATE", tc.state)
			t.Setenv("FAKE_CONTAINER_IMAGE", tc.containerImage)
			t.Setenv("FAKE_IMAGE_ID", tc.imageID)
			got, err := p.stoppedContainerOutdatedImage(context.Background(), spec)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("outdated = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCreateArgsTmpExec(t *testing.T) {
	spec := Spec{
		InstanceID: "ins_test", UserID: "usr_test", ServiceID: "svc_test", ServiceName: "ide",
		ContainerName: "niwari-ide-test", VolumeName: "niwari-ide-test-data", NetworkName: "niwari-ide-test-net",
		Image: "localhost/opencode-dev:local", Port: 4096, Memory: "1g", CPUs: "1", PIDs: 128,
	}
	flagValue := func(args []string, flag string) string {
		for i := 0; i+1 < len(args); i++ {
			if args[i] == flag {
				return args[i+1]
			}
		}
		return ""
	}

	args, err := createArgs(spec, "/data/workspace", "/tmp/env")
	if err != nil {
		t.Fatal(err)
	}
	if got := flagValue(args, "--tmpfs"); got != "/tmp:rw,noexec,nosuid,size=1g" {
		t.Fatalf("default tmpfs = %q", got)
	}
	defaultHash := specHash(spec)

	spec.TmpExec = true
	args, err = createArgs(spec, "/data/workspace", "/tmp/env")
	if err != nil {
		t.Fatal(err)
	}
	if got := flagValue(args, "--tmpfs"); got != "/tmp:rw,exec,nosuid,size=1g" {
		t.Fatalf("tmp_exec tmpfs = %q", got)
	}
	// The container label carries this hash; it must change so an existing
	// noexec container is recreated when tmp_exec is turned on.
	if specHash(spec) == defaultHash {
		t.Fatal("spec hash does not account for tmp_exec")
	}
}

func TestCreateArgsAddsLLMNetwork(t *testing.T) {
	spec := Spec{
		InstanceID: "ins_test", UserID: "usr_test", ServiceID: "svc_test", ServiceName: "ide",
		ContainerName: "niwari-ide-test", VolumeName: "niwari-ide-test-data", NetworkName: "niwari-ide-test-net",
		Image: "localhost/opencode-dev:local", Port: 4096, Memory: "1g", CPUs: "1", PIDs: 128,
	}
	flagValues := func(args []string, flag string) []string {
		var values []string
		for i := 0; i+1 < len(args); i++ {
			if args[i] == flag {
				values = append(values, args[i+1])
			}
		}
		return values
	}

	baseHash := specHash(spec)
	args, err := createArgs(spec, "/data/workspace", "/tmp/env")
	if err != nil {
		t.Fatal(err)
	}
	if got := flagValues(args, "--network"); len(got) != 1 || got[0] != "niwari-ide-test-net" {
		t.Fatalf("networks without LLM network = %v", got)
	}

	spec.LLMNetwork = "niwari-llm"
	args, err = createArgs(spec, "/data/workspace", "/tmp/env")
	if err != nil {
		t.Fatal(err)
	}
	if got := flagValues(args, "--network"); len(got) != 2 || got[0] != "niwari-ide-test-net" || got[1] != "niwari-llm" {
		t.Fatalf("networks with LLM network = %v", got)
	}
	// The label carries this hash; changing the attached network must
	// recreate an existing container.
	if specHash(spec) == baseHash {
		t.Fatal("spec hash does not account for LLMNetwork")
	}
}

func TestBuildEnvDataIncludesLLMConfig(t *testing.T) {
	spec := Spec{
		BackendPassword: "backend-secret",
		LLMBaseURL:      "http://203.0.113.10:8000/api/v1/",
		LLMAPIKey:       "tk-test",
		LLMModel:        "longcat-2.5",
		LLMProviderName: "OpenCode Go",
	}
	data, err := buildEnvData(spec)
	if err != nil {
		t.Fatal(err)
	}
	values := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSpace(data), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("invalid env line %q", line)
		}
		values[key] = value
	}
	if values["OPENCODE_PASSWORD"] != spec.BackendPassword || values["NIWARI_LLM_API_KEY"] != spec.LLMAPIKey {
		t.Fatal("expected credentials were not included")
	}
	var cfg struct {
		Model     string `json:"model"`
		Providers map[string]struct {
			Name     string `json:"name"`
			Settings struct {
				BaseURL string `json:"baseURL"`
				APIKey  string `json:"apiKey"`
			} `json:"settings"`
			Models map[string]any `json:"models"`
		} `json:"providers"`
	}
	if err := json.Unmarshal([]byte(values["OPENCODE_CONFIG_CONTENT"]), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Model != "openai/longcat-2.5" {
		t.Fatalf("model = %q", cfg.Model)
	}
	provider := cfg.Providers["openai"]
	if provider.Settings.BaseURL != "http://203.0.113.10:8000/api/v1" || provider.Settings.APIKey != "{env:NIWARI_LLM_API_KEY}" {
		t.Fatalf("provider = %+v", provider)
	}
	if provider.Name != "OpenCode Go" {
		t.Fatalf("provider name = %q", provider.Name)
	}
	if _, ok := provider.Models["longcat-2.5"]; !ok {
		t.Fatal("configured model missing")
	}
}

func TestBuildEnvDataWorktreeDir(t *testing.T) {
	// An explicit worktree directory rides along in the generated config.
	spec := Spec{
		ServiceName: "opencode", BackendPassword: "pw", Port: 4096,
		ServiceAuth: ServiceAuthBasic,
		LLMBaseURL:  "http://203.0.113.10:8000/api/v1", LLMAPIKey: "tk-test", LLMModel: "longcat-2.5",
		OpenCodeWorktreeDir: "/data/worktrees",
	}
	data, err := buildEnvData(spec)
	if err != nil {
		t.Fatal(err)
	}
	values := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSpace(data), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("invalid env line %q", line)
		}
		values[key] = value
	}
	var cfg struct {
		Worktree struct {
			Directory string `json:"directory"`
		} `json:"worktree"`
	}
	if err := json.Unmarshal([]byte(values["OPENCODE_CONFIG_CONTENT"]), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Worktree.Directory != "/data/worktrees" {
		t.Fatalf("worktree.directory = %q", cfg.Worktree.Directory)
	}

	// Without an LLM gateway the config is still generated for the worktree
	// setting alone, but no API key is handed out.
	spec.LLMBaseURL = ""
	spec.LLMAPIKey = ""
	data, err = buildEnvData(spec)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(data, "OPENCODE_CONFIG_CONTENT=") {
		t.Fatal("worktree-only config was not generated")
	}
	if strings.Contains(data, "NIWARI_LLM_API_KEY=") {
		t.Fatal("worktree-only config handed out an API key")
	}

	// Nothing configured: no config content at all.
	spec.OpenCodeWorktreeDir = ""
	data, err = buildEnvData(spec)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(data, "OPENCODE_CONFIG_CONTENT=") {
		t.Fatal("empty configuration still generated a config")
	}
}

func parseEnvData(t *testing.T, data string) map[string]string {
	t.Helper()
	values := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSpace(data), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("invalid env line %q", line)
		}
		values[key] = value
	}
	return values
}

type disableTerminalConfig struct {
	Model     string                     `json:"model"`
	Providers map[string]json.RawMessage `json:"providers"`
	Worktree  struct {
		Directory string `json:"directory"`
	} `json:"worktree"`
	Permission struct {
		Bash string `json:"bash"`
	} `json:"permission"`
	Permissions []struct {
		Action   string `json:"action"`
		Resource string `json:"resource"`
		Effect   string `json:"effect"`
	} `json:"permissions"`
}

func TestBuildEnvDataDisableTerminal(t *testing.T) {
	spec := Spec{
		ServiceName: "opencode", BackendPassword: "pw", Port: 4096,
		ServiceAuth:             ServiceAuthBasic,
		LLMBaseURL:              "http://203.0.113.10:8000/api/v1",
		LLMAPIKey:               "tk-test",
		LLMModel:                "longcat-2.5",
		LLMProviderName:         "LLM",
		OpenCodeWorktreeDir:     "/data/worktrees",
		OpenCodeDisableTerminal: true,
	}
	verifyDisableTerminalConfig(t, spec)

	// The disable flag alone must emit config content, and must not hand out
	// an API key when no LLM gateway is configured.
	spec.LLMBaseURL = ""
	spec.LLMAPIKey = ""
	spec.OpenCodeWorktreeDir = ""
	verifyDisableTerminalOnly(t, spec)

	// Flag off with nothing else configured stays exactly as before: no
	// OPENCODE_CONFIG_CONTENT at all.
	spec.OpenCodeDisableTerminal = false
	verifyDisableTerminalOff(t, spec)
}

func verifyDisableTerminalConfig(t *testing.T, spec Spec) {
	t.Helper()
	data, err := buildEnvData(spec)
	if err != nil {
		t.Fatal(err)
	}
	values := parseEnvData(t, data)
	var cfg disableTerminalConfig
	if err := json.Unmarshal([]byte(values["OPENCODE_CONFIG_CONTENT"]), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Permission.Bash != "deny" {
		t.Fatalf("permission.bash = %q", cfg.Permission.Bash)
	}
	if len(cfg.Permissions) != 1 {
		t.Fatalf("permissions = %+v", cfg.Permissions)
	}
	if rule := cfg.Permissions[0]; rule.Action != "shell" || rule.Resource != "*" || rule.Effect != "deny" {
		t.Fatalf("permissions rule = %+v", rule)
	}
	// Existing LLM and worktree settings must still be rendered alongside it.
	if cfg.Model != "openai/longcat-2.5" || cfg.Worktree.Directory != "/data/worktrees" {
		t.Fatalf("existing config lost: %+v", cfg)
	}
	if _, ok := cfg.Providers["openai"]; !ok {
		t.Fatal("existing provider config lost")
	}
	if values["NIWARI_LLM_API_KEY"] != "tk-test" {
		t.Fatal("existing LLM API key lost")
	}
}

func verifyDisableTerminalOnly(t *testing.T, spec Spec) {
	t.Helper()
	data, err := buildEnvData(spec)
	if err != nil {
		t.Fatal(err)
	}
	values := parseEnvData(t, data)
	if _, ok := values["OPENCODE_CONFIG_CONTENT"]; !ok {
		t.Fatal("disable-only config was not generated")
	}
	if _, ok := values["NIWARI_LLM_API_KEY"]; ok {
		t.Fatal("disable-only config handed out an API key")
	}
}

func verifyDisableTerminalOff(t *testing.T, spec Spec) {
	t.Helper()
	data, err := buildEnvData(spec)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(data, "OPENCODE_CONFIG_CONTENT=") {
		t.Fatal("disabled setting still generated a config")
	}
}

func TestSpecHashIncludesDisableTerminal(t *testing.T) {
	spec := Spec{
		InstanceID: "ins_test", UserID: "usr_test", ServiceID: "svc_test", ServiceName: "opencode",
		ContainerName: "niwari-opencode-test", VolumeName: "niwari-opencode-test-data", NetworkName: "niwari-opencode-test-net",
		Image: "example/image:1", Port: 4096, BackendPassword: "secret",
	}
	off := specHash(spec)
	spec.OpenCodeDisableTerminal = true
	if specHash(spec) == off {
		t.Fatal("spec hash does not account for the terminal disable setting")
	}
	// Off is omitted from the hashed JSON so deployments that leave the
	// opt-in off keep their existing container hashes.
	data, err := json.Marshal(Spec{InstanceID: "ins_test"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "OpenCodeDisableTerminal") {
		t.Fatalf("zero value is not omitted from the spec hash: %s", data)
	}
}

func TestBuildEnvDataForDSH(t *testing.T) {
	spec := Spec{
		ServiceName: "dsh", BackendPassword: "unused", Port: 3080,
		ServicePath: "/dsh/", ServiceAuth: ServiceAuthToken,
		BaseURL: "https://gateway.test:8443", LLMBaseURL: "http://203.0.113.10:8000/api/v1",
		LLMAPIKey: "tk-test", LLMModel: "deepseek-v4.1-flash",
		Env: map[string]string{"DSH_HOME": "/data", "TMPDIR": "/data/tmp", "NIWARI_LLM_API_KEY": "tk-test"},
	}
	data, err := buildEnvData(spec)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"DSH_HOME=/data", "TMPDIR=/data/tmp", "NIWARI_LLM_API_KEY=tk-test", "NIWARI_PORT=3080",
		"NIWARI_PUBLIC_URL=https://gateway.test:8443/dsh/", "NIWARI_TRUSTED_HOST=gateway.test:8443",
	} {
		if !strings.Contains(data, want) {
			t.Fatalf("env missing %q: %s", want, data)
		}
	}
	if strings.Contains(data, "OPENCODE_PASSWORD") {
		t.Fatal("dsh received OpenCode credentials")
	}
	// A custom mount path flows into the public URL handed to the service.
	spec.ServicePath = "/harness/"
	data, err = buildEnvData(spec)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(data, "NIWARI_PUBLIC_URL=https://gateway.test:8443/harness/") {
		t.Fatalf("custom mount path missing: %s", data)
	}
}

func TestDSHStartupURLPattern(t *testing.T) {
	logs := "noise token=unrelated\n" +
		"dsh web: https://gateway.test/dsh/?token=first_token\n" +
		"dsh web: http://gateway.test/dsh/?token=second_token\n" +
		"dsh web: https://gateway.test/dsh/?other=value\n"
	matches := dshStartupURLPattern.FindAllSubmatch([]byte(logs), -1)
	if len(matches) != 2 || string(matches[1][1]) != "second_token" {
		t.Fatalf("matches = %v", matches)
	}
}

func TestValidateSpec(t *testing.T) {
	valid := Spec{
		InstanceID: "ins_1", UserID: "usr_1", ServiceID: "svc_1", ServiceName: "opencode",
		ContainerName: "container", VolumeName: "volume", NetworkName: "network",
		Image: "example/image:1", Port: 4096, BackendPassword: "secret",
	}
	if err := ValidateSpec(valid); err != nil {
		t.Fatalf("valid spec: %v", err)
	}
	validMounts := valid
	validMounts.Mounts = []Mount{{Host: "/home/user/src/niwari", Target: "/data/workspace/niwari"}}
	if err := ValidateSpec(validMounts); err != nil {
		t.Fatalf("valid mount spec: %v", err)
	}
	for name, mounts := range map[string][]Mount{
		"relative host":   {{Host: "src/niwari", Target: "/x"}},
		"relative target": {{Host: "/src", Target: "workspace/x"}},
		"volume target":   {{Host: "/src", Target: "/data"}},
		"shared target":   {{Host: "/src", Target: "/mnt/shared"}},
		"duplicate": {
			{Host: "/src", Target: "/x"},
			{Host: "/src", Target: "/x"},
		},
	} {
		spec := valid
		spec.Mounts = mounts
		if err := ValidateSpec(spec); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	rapid.Check(t, func(t *rapid.T) {
		spec := invalidSpecForCase(valid, rapid.IntRange(0, 9).Draw(t, "invalid field"))
		if err := ValidateSpec(spec); err == nil {
			t.Fatalf("invalid spec accepted: %+v", spec)
		}
	})
}

func invalidSpecForCase(valid Spec, choice int) Spec {
	spec := valid
	switch choice {
	case 0:
		spec.InstanceID = ""
	case 1:
		spec.UserID = ""
	case 2:
		spec.ServiceID = ""
	case 3:
		spec.ContainerName = ""
	case 4:
		spec.VolumeName = ""
	case 5:
		spec.NetworkName = ""
	case 6:
		spec.BackendPassword = ""
	case 7:
		spec.ServiceName = ""
	case 8:
		spec.ServiceName = "Bad Name!"
	case 9:
		spec.ServiceAuth = "token"
	}
	return spec
}
