package runtime

import (
	"encoding/json"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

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

func TestBuildEnvDataIncludesLLMConfig(t *testing.T) {
	spec := Spec{
		BackendPassword: "backend-secret",
		LLMBaseURL:      "http://100.64.0.1:8000/api/v1/",
		LLMAPIKey:       "tk-test",
		LLMModel:        "longcat-2.5",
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
	if values["OPENCODE_PASSWORD"] != spec.BackendPassword || values["OTARI_API_KEY"] != spec.LLMAPIKey {
		t.Fatal("expected credentials were not included")
	}
	var cfg struct {
		Model     string `json:"model"`
		Providers map[string]struct {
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
	if provider.Settings.BaseURL != "http://100.64.0.1:8000/api/v1" || provider.Settings.APIKey != "{env:OTARI_API_KEY}" {
		t.Fatalf("provider = %+v", provider)
	}
	if _, ok := provider.Models["longcat-2.5"]; !ok {
		t.Fatal("configured model missing")
	}
}

func TestValidateSpec(t *testing.T) {
	valid := Spec{
		InstanceID: "ins_1", UserID: "usr_1", ServiceID: "svc_1",
		ContainerName: "container", VolumeName: "volume", NetworkName: "network",
		Image: "example/image:1", Port: 4096, BackendPassword: "secret",
	}
	if err := ValidateSpec(valid); err != nil {
		t.Fatalf("valid spec: %v", err)
	}
	rapid.Check(t, func(t *rapid.T) {
		spec := valid
		switch rapid.IntRange(0, 6).Draw(t, "invalid field") {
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
		}
		if err := ValidateSpec(spec); err == nil {
			t.Fatalf("invalid spec accepted: %+v", spec)
		}
	})
}
