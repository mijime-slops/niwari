package runtime

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func flagValues(args []string, flag string) []string {
	var values []string
	for i := 0; i+1 < len(args); i++ {
		if args[i] == flag {
			values = append(values, args[i+1])
		}
	}
	return values
}

func TestCreateArgsMountsNiwacAndWritesConfigFileModes(t *testing.T) {
	configDir := t.TempDir()
	spec := Spec{
		InstanceID: "ins_test", UserID: "usr_test", ServiceID: "svc_test", ServiceName: "opencode",
		ContainerName: "niwari-opencode-test", VolumeName: "niwari-opencode-test-data", NetworkName: "niwari-opencode-test-net",
		Image: "localhost/opencode:1", Port: 4096, Memory: "1g", CPUs: "1", PIDs: 128,
		ConfigDir: configDir,
		NiwacBin:  "/opt/niwari/bin/niwac",
		ConfigFiles: []ConfigFile{
			{Target: "/etc/niwac-ca.pem", Content: "CA-PEM", Mode: 0o644},
			{Target: "/config/secret.yml", Content: "secret: true"},
		},
	}
	args, err := createArgs(spec, "/data/workspace", filepath.Join(t.TempDir(), "env"))
	if err != nil {
		t.Fatal(err)
	}
	volumes := flagValues(args, "--volume")
	wantMount := "/opt/niwari/bin/niwac:" + NiwacBinContainerPath + ":ro"
	if !containsString(volumes, wantMount) {
		t.Fatalf("niwac mount missing from %v", volumes)
	}

	caHost := filepath.Join(configDir, "config-0")
	if !containsString(volumes, caHost+":/etc/niwac-ca.pem:ro") {
		t.Fatalf("CA file mount missing from %v", volumes)
	}
	caInfo, err := os.Stat(caHost)
	if err != nil {
		t.Fatal(err)
	}
	if caInfo.Mode().Perm() != 0o644 {
		t.Fatalf("CA config file mode = %#o, want 0644", caInfo.Mode().Perm())
	}
	if data, err := os.ReadFile(caHost); err != nil || string(data) != "CA-PEM" {
		t.Fatalf("CA config file = %q, %v", data, err)
	}

	secretHost := filepath.Join(configDir, "config-1")
	secretInfo, err := os.Stat(secretHost)
	if err != nil {
		t.Fatal(err)
	}
	if secretInfo.Mode().Perm() != 0o600 {
		t.Fatalf("default config file mode = %#o, want 0600", secretInfo.Mode().Perm())
	}
	if !containsString(volumes, secretHost+":/config/secret.yml:ro") {
		t.Fatalf("second config file mount missing from %v", volumes)
	}

	// Existing files must be tightened to the requested mode rather than
	// keeping a wider mode left behind by an earlier write.
	if err := os.Chmod(caHost, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := createArgs(spec, "/data/workspace", filepath.Join(t.TempDir(), "env")); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(caHost); err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("rewritten CA config mode = %v, %v", info.Mode().Perm(), err)
	}
}

func TestSpecHashIncludesNiwacBinAndOmitsWhenUnset(t *testing.T) {
	spec := Spec{
		InstanceID: "ins_test", UserID: "usr_test", ServiceID: "svc_test", ServiceName: "opencode",
		ContainerName: "niwari-opencode-test", VolumeName: "niwari-opencode-test-data", NetworkName: "niwari-opencode-test-net",
		Image: "example/image:1", Port: 4096, BackendPassword: "secret",
	}
	without := specHash(spec)
	spec.NiwacBin = "/opt/niwari/bin/niwac"
	if specHash(spec) == without {
		t.Fatal("spec hash does not account for the niwac binary mount")
	}
	// Nil/empty keeps existing container hashes unchanged.
	var zero Spec
	withJSON, err := json.Marshal(zero)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(withJSON), "NiwacBin") {
		t.Fatalf("unset NiwacBin was not omitted: %s", withJSON)
	}
}

func TestBuildEnvDataIncludesExtraEnvForBasicAuth(t *testing.T) {
	spec := Spec{
		BackendPassword: "backend-secret",
		Env: map[string]string{
			"GIT_AUTHOR_NAME": "Alice Example",
			"https_proxy":     "http://niwac:token@host.containers.internal:38127",
			"GIT_SSL_CAINFO":  "/etc/niwac-ca.pem",
			"NO_PROXY":        "localhost,127.0.0.1,::1",
		},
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
		if _, exists := values[key]; exists {
			t.Fatalf("duplicate env key %q", key)
		}
		values[key] = value
	}
	for key, want := range spec.Env {
		if values[key] != want {
			t.Fatalf("%s = %q, want %q", key, values[key], want)
		}
	}
	if values["OPENCODE_PASSWORD"] != "backend-secret" {
		t.Fatal("backend password missing")
	}
}

func TestValidateSpecRejectsUnsafeNiwacBin(t *testing.T) {
	base := Spec{
		InstanceID: "ins_test", UserID: "usr_test", ServiceID: "svc_test", ServiceName: "opencode",
		ContainerName: "niwari-opencode-test", VolumeName: "niwari-opencode-test-data", NetworkName: "niwari-opencode-test-net",
		Image: "localhost/opencode:1", Port: 4096, BackendPassword: "pw",
	}
	if err := ValidateSpec(base); err != nil {
		t.Fatalf("valid base spec rejected: %v", err)
	}
	for _, bad := range []string{"relative/niwac", "/opt/niwac:ro", "/opt/ni\nwac"} {
		spec := base
		spec.NiwacBin = bad
		if err := ValidateSpec(spec); err == nil {
			t.Errorf("ValidateSpec accepted NiwacBin %q", bad)
		}
	}
}

func TestCreateArgsKeepsProxySetupWithSharedLLMNetwork(t *testing.T) {
	configDir := t.TempDir()
	spec := Spec{
		InstanceID: "ins_test", UserID: "usr_test", ServiceID: "svc_test", ServiceName: "opencode",
		ContainerName: "niwari-opencode-test", VolumeName: "niwari-opencode-test-data", NetworkName: "niwari-opencode-test-net",
		LLMNetwork: "niwari-llm", Image: "localhost/opencode:1", Port: 4096, Memory: "1g", CPUs: "1", PIDs: 128,
		BackendPassword: "pw", ConfigDir: configDir, NiwacBin: "/opt/niwari/bin/niwac",
		ConfigFiles: []ConfigFile{{Target: "/etc/niwac-ca.pem", Content: "CA-PEM", Mode: 0o644}},
		Env: map[string]string{
			"https_proxy":    "http://niwac:token@host.containers.internal:38127",
			"GIT_SSL_CAINFO": "/etc/niwac-ca.pem",
		},
	}
	args, err := createArgs(spec, "/data/workspace", filepath.Join(t.TempDir(), "env"))
	if err != nil {
		t.Fatal(err)
	}
	// The per-instance bridge stays first so Podman's host gateway for
	// host.containers.internal is unchanged; the shared LLM network is extra.
	networks := flagValues(args, "--network")
	if len(networks) != 2 || networks[0] != spec.NetworkName || networks[1] != "niwari-llm" {
		t.Fatalf("networks = %v", networks)
	}
	volumes := flagValues(args, "--volume")
	if !containsString(volumes, "/opt/niwari/bin/niwac:"+NiwacBinContainerPath+":ro") {
		t.Fatalf("niwac mount missing from %v", volumes)
	}
	if !containsString(volumes, filepath.Join(configDir, "config-0")+":/etc/niwac-ca.pem:ro") {
		t.Fatalf("CA mount missing from %v", volumes)
	}
	envData, err := buildEnvData(spec)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"https_proxy=http://niwac:token@host.containers.internal:38127",
		"GIT_SSL_CAINFO=/etc/niwac-ca.pem",
	} {
		if !strings.Contains(envData, want) {
			t.Fatalf("env file missing %q:\n%s", want, envData)
		}
	}
}

func containsString(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}
