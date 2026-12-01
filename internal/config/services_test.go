package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestDefaultServices(t *testing.T) {
	cfg := Default()
	defs := cfg.Services
	if len(defs) != 2 {
		t.Fatalf("services = %d", len(defs))
	}
	opencode, ok := cfg.ServiceByName("opencode")
	if !ok {
		t.Fatal("opencode missing from defaults")
	}
	if opencode.Path != "/" || opencode.Auth != ServiceAuthBasic {
		t.Fatalf("opencode = %+v", opencode)
	}
	if len(opencode.Aliases) != 1 || opencode.Aliases[0] != "/opencode" {
		t.Fatalf("opencode aliases = %v", opencode.Aliases)
	}
	if opencode.HealthPath != "/api/info" || !opencode.HealthAuth {
		t.Fatalf("opencode health = %+v", opencode.HealthPath)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default services invalid: %v", err)
	}
}

func TestDefaultDSHEnabledRequiresLLM(t *testing.T) {
	t.Setenv("NIWARI_LLM_BASE_URL", "")
	t.Setenv("NIWARI_DSH_IMAGE", "")
	cfg := Default()
	dsh, _ := cfg.ServiceByName("dsh")
	if dsh.Enabled {
		t.Fatal("dsh enabled without LLM gateway")
	}
	t.Setenv("NIWARI_LLM_BASE_URL", "http://127.0.0.1:8000/api/v1")
	t.Setenv("NIWARI_LLM_API_KEY", "tk-test")
	t.Setenv("NIWARI_DSH_IMAGE", "localhost/dsh-web:local")
	cfg = Default()
	dsh, ok := cfg.ServiceByName("dsh")
	if !ok || !dsh.Enabled || dsh.Auth != ServiceAuthToken {
		t.Fatalf("dsh = %+v ok=%v", dsh, ok)
	}
}

func TestParseServices(t *testing.T) {
	data := []byte(`
[[service]]
name = "opencode"
image = "ghcr.io/anomalyco/opencode:2.4.2"
port = 4096
path = "/"
root_default = true
aliases = ["/opencode", "/ide"]
tmp_exec = true
health = { method = "GET", path = "/api/info", auth = true }

[[service]]
name = "dsh"
image = "localhost/dsh-web:local"
port = 3080
path = "/dsh/"
auth = "token"
idle_timeout = "15m"
description = "harness"
token_pattern = 'startup token=([A-Za-z0-9_-]+)'
auth_cookie_prefix = "dsh-auth-"
workdir = "/data"
command = ["/bin/sh", "-c", "exec dsh --port $NIWARI_PORT"]
env = { DSH_HOME = "/data", TMPDIR = "/data/tmp" }
health = { method = "HEAD", path = "/manifest.webmanifest" }

[[service.config_file]]
target = "/config/provider.patch.yml"
content = "providers: {{ .LLMBaseURL }} {{ range .LLMModels }}{{ . }}{{ end }}"
`)
	defs, err := ParseServices(data, 30*time.Minute, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(defs) != 2 {
		t.Fatalf("defs = %d", len(defs))
	}
	oc := defs[0]
	if oc.Name != "opencode" || oc.Path != "/" || oc.Auth != ServiceAuthBasic {
		t.Fatalf("opencode = %+v", oc)
	}
	if !oc.Enabled {
		t.Fatal("enabled must default to true")
	}
	if !oc.RootCapable || !oc.RootDefault {
		t.Fatalf("root flags = %+v", oc)
	}
	if oc.IdleTimeout != 30*time.Minute {
		t.Fatalf("idle = %v", oc.IdleTimeout)
	}
	if len(oc.Aliases) != 2 || oc.Aliases[1] != "/ide" {
		t.Fatalf("aliases = %v", oc.Aliases)
	}
	if oc.HealthMethod != "GET" || oc.HealthPath != "/api/info" || !oc.HealthAuth {
		t.Fatalf("health = %+v", oc)
	}
	if !oc.TmpExec {
		t.Fatal("tmp_exec must be honored")
	}
	dsh := defs[1]
	if dsh.TmpExec {
		t.Fatal("tmp_exec must default to false")
	}
	if dsh.Auth != ServiceAuthToken || dsh.IdleTimeout != 15*time.Minute {
		t.Fatalf("dsh = %+v", dsh)
	}
	if dsh.HealthMethod != "HEAD" || dsh.HealthPath != "/manifest.webmanifest" || dsh.HealthAuth {
		t.Fatalf("token health = %+v", dsh.HealthPath)
	}
	if dsh.Title != "dsh" || dsh.Description != "harness" {
		t.Fatalf("title/description = %q/%q", dsh.Title, dsh.Description)
	}
	if dsh.TokenPattern != `startup token=([A-Za-z0-9_-]+)` {
		t.Fatalf("token pattern = %q", dsh.TokenPattern)
	}
	if dsh.AuthCookiePrefix() != "dsh-auth-" {
		t.Fatalf("cookie prefix = %q", dsh.AuthCookiePrefix())
	}
	if dsh.Workdir != "/data" || len(dsh.Command) != 3 || dsh.Command[0] != "/bin/sh" {
		t.Fatalf("recipe = %+v", dsh.Command)
	}
	if dsh.Env["DSH_HOME"] != "/data" || dsh.Env["TMPDIR"] != "/data/tmp" {
		t.Fatalf("env = %v", dsh.Env)
	}
	if len(dsh.ConfigFiles) != 1 || dsh.ConfigFiles[0].Target != "/config/provider.patch.yml" {
		t.Fatalf("config files = %+v", dsh.ConfigFiles)
	}
	rendered, err := dsh.ConfigFiles[0].Render(ConfigFileData{
		LLMBaseURL: "http://otari:8000/api/v1",
		LLMModels:  []string{"m1", "m2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rendered != "providers: http://otari:8000/api/v1 m1m2" {
		t.Fatalf("rendered = %q", rendered)
	}
	cfg := Default()
	cfg.Services = defs
	if err := cfg.Validate(); err != nil {
		t.Fatalf("parsed services invalid: %v", err)
	}
}

func TestParseServicesTemplateFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "patch.tmpl"), []byte("hello {{ .InstanceID }}"), 0o600); err != nil {
		t.Fatal(err)
	}
	data := []byte(`
[[service]]
name = "svc"
image = "x:1"
port = 5000
path = "/svc/"
auth = "token"
health = { method = "GET", path = "/healthz" }

[[service.config_file]]
target = "/etc/svc/patch"
template = "patch.tmpl"
`)
	defs, err := ParseServices(data, time.Minute, dir)
	if err != nil {
		t.Fatal(err)
	}
	rendered, err := defs[0].ConfigFiles[0].Render(ConfigFileData{InstanceID: "ins_1"})
	if err != nil {
		t.Fatal(err)
	}
	if rendered != "hello ins_1" {
		t.Fatalf("rendered = %q", rendered)
	}
	// A missing template file is a load-time error.
	data = bytes.ReplaceAll(data, []byte(`template = "patch.tmpl"`), []byte(`template = "absent.tmpl"`))
	if _, err := ParseServices(data, time.Minute, dir); err == nil {
		t.Fatal("missing template file accepted")
	}
}

func TestDefaultDSHRecipeReproducesPatch(t *testing.T) {
	t.Setenv("NIWARI_LLM_BASE_URL", "http://127.0.0.1:8000/api/v1")
	t.Setenv("NIWARI_LLM_API_KEY", "tk-test")
	t.Setenv("NIWARI_DSH_IMAGE", "localhost/dsh-web:local")
	cfg := Default()
	dsh, ok := cfg.ServiceByName("dsh")
	if !ok || !dsh.Enabled {
		t.Fatalf("dsh = %+v ok=%v", dsh, ok)
	}
	if dsh.Command[0] != "/bin/sh" || !strings.Contains(dsh.Command[2], "exec dsh --profile web") {
		t.Fatalf("command = %v", dsh.Command)
	}
	if dsh.Env["NIWARI_LLM_API_KEY"] != "tk-test" {
		t.Fatalf("env = %v", dsh.Env)
	}
	rendered, err := dsh.ConfigFiles[0].Render(ConfigFileData{
		InstanceID:      "ins_test",
		LLMBaseURL:      "http://gateway.test/api/v1",
		LLMModel:        "deepseek-v4.1-flash",
		LLMModels:       []string{"deepseek-v4.1-flash", "glm-5.3-flash", "glm-5.3"},
		LLMProviderName: "Otari",
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rendered, "tk-test") || !strings.Contains(rendered, "apiKeyEnv") {
		t.Fatal("provider config leaked a credential or lacked apiKeyEnv")
	}
	var patch []struct {
		ID     string         `json:"id"`
		Config map[string]any `json:"config"`
	}
	if err := json.Unmarshal([]byte(rendered), &patch); err != nil {
		t.Fatalf("patch is not valid YAML-compatible JSON: %v", err)
	}
	if len(patch) != 3 || patch[0].ID != "llm-pi-ai" || patch[1].ID != "agent-default-model" {
		t.Fatalf("unexpected patch: %+v", patch)
	}
	if !strings.Contains(rendered, "ses_niwari_ins_test") {
		t.Fatal("instance-scoped header missing")
	}
	if !strings.Contains(rendered, `"displayName": "Niwari / Otari"`) {
		t.Fatalf("provider display name missing: %s", rendered)
	}
	// The default token pattern extracts the token from dsh's startup line
	// as capture group 1.
	line := []byte("dsh web: https://gateway.test/dsh/?token=second_token\r\n")
	matches := regexp.MustCompile(dsh.TokenPattern).FindAllSubmatch(line, -1)
	if len(matches) != 1 || string(matches[0][1]) != "second_token" {
		t.Fatalf("default token pattern did not capture the token: %v", matches)
	}
}

func TestValidateServicesErrors(t *testing.T) {
	base := func() Config {
		cfg := Default()
		cfg.Services = DefaultServices(cfg)
		return cfg
	}
	invalid := map[string]func(*Config){
		"no root service": func(c *Config) { c.Services[0].Path = "/oc/" },
		"duplicate name": func(c *Config) {
			c.Services = append(c.Services, ServiceDef{Name: "opencode", Image: "x:1", Port: 1, Path: "/dup/", Auth: ServiceAuthBasic, IdleTimeout: time.Minute, Enabled: true})
		},
		"reserved path":        func(c *Config) { c.Services[1].Path = "/admin/" },
		"reserved alias":       func(c *Config) { c.Services[1].Aliases = []string{"/login"} },
		"alias is mount entry": func(c *Config) { c.Services[1].Aliases = []string{"/dsh"} },
		"alias collision":      func(c *Config) { c.Services[1].Aliases = []string{"/opencode"} },
		"overlapping paths": func(c *Config) {
			c.Services = append(c.Services, ServiceDef{Name: "sub", Image: "x:1", Port: 1, Path: "/dsh/sub/", Auth: ServiceAuthBasic, IdleTimeout: time.Minute, Enabled: true})
		},
		"short idle": func(c *Config) { c.Services[1].IdleTimeout = 30 * time.Second },
		"two roots": func(c *Config) {
			c.Services = append(c.Services, ServiceDef{Name: "root2", Image: "x:1", Port: 1, Path: "/", Auth: ServiceAuthBasic, IdleTimeout: time.Minute, Enabled: true})
		},
	}
	for name, mutate := range invalid {
		cfg := base()
		mutate(&cfg)
		if err := cfg.Validate(); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

func TestLoadServicesFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "services.toml")
	data := []byte(`
[[service]]
name = "opencode"
image = "ghcr.io/anomalyco/opencode:2.4.2"
port = 4096
path = "/"
root_default = true
aliases = ["/opencode"]

[[service]]
name = "dsh"
image = "localhost/dsh-web:local"
port = 3080
path = "/dsh/"
auth = "token"
health = { method = "HEAD", path = "/manifest.webmanifest" }
`)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NIWARI_SERVICES_FILE", path)
	cfg := Default()
	defaults := cfg.Services
	if err := LoadServices(&cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Services) != 2 || cfg.Services[0].Aliases[0] != "/opencode" {
		t.Fatalf("services = %+v", cfg.Services)
	}
	if &cfg.Services[0] == &defaults[0] {
		t.Fatal("services were not replaced by the file contents")
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("file services invalid: %v", err)
	}
}

func TestLoadServicesMissingFileKeepsDefaults(t *testing.T) {
	t.Setenv("NIWARI_SERVICES_FILE", filepath.Join(t.TempDir(), "absent.toml"))
	cfg := Default()
	before := len(cfg.Services)
	if err := LoadServices(&cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Services) != before {
		t.Fatalf("defaults replaced: %d", len(cfg.Services))
	}
}

func TestDeployedExampleIsValid(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "deploy", "services.example.toml"))
	if err != nil {
		t.Fatal(err)
	}
	defs, err := ParseServices(data, 30*time.Minute, "")
	if err != nil {
		t.Fatalf("example file does not parse: %v", err)
	}
	if len(defs) < 2 {
		t.Fatalf("example services = %d", len(defs))
	}
	cfg := Default()
	cfg.Services = defs
	if err := cfg.Validate(); err != nil {
		t.Fatalf("example file does not validate: %v", err)
	}
	if _, ok := cfg.ServiceByName("opencode"); !ok {
		t.Fatal("example is missing opencode")
	}
}

func TestParseServicesRejectsInvalid(t *testing.T) {
	bad := map[string]string{
		"bad name":       "name = \"Bad Name!\"\nimage = \"x:1\"\nport = 1\npath = \"/\"\n",
		"missing path":   "name = \"svc\"\nimage = \"x:1\"\nport = 1\n",
		"bad path":       "name = \"svc\"\nimage = \"x:1\"\nport = 1\npath = \"dsh\"\n",
		"bad auth":       "name = \"svc\"\nimage = \"x:1\"\nport = 1\npath = \"/a/\"\nauth = \"oauth\"\n",
		"missing image":  "name = \"svc\"\nport = 1\npath = \"/a/\"\n",
		"bad port":       "name = \"svc\"\nimage = \"x:1\"\nport = 99999\npath = \"/a/\"\n",
		"bad idle":       "name = \"svc\"\nimage = \"x:1\"\nport = 1\npath = \"/a/\"\nidle_timeout = \"soon\"\n",
		"bad health":     "name = \"svc\"\nimage = \"x:1\"\nport = 1\npath = \"/a/\"\nhealth = { method = \"DELETE\", path = \"/x\" }\n",
		"health no path": "name = \"svc\"\nimage = \"x:1\"\nport = 1\npath = \"/a/\"\nhealth = { method = \"GET\" }\n",
		"broken toml":    "[[service\nname = ",
	}
	for name, doc := range bad {
		if _, err := ParseServices([]byte("[[service]]\n"+doc), time.Minute, ""); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

func TestServiceMounts(t *testing.T) {
	host := t.TempDir()
	doc := []byte(fmt.Sprintf(`
[[service]]
name = "opencode"
image = "example/opencode:1"
port = 4096
path = "/"
aliases = ["/opencode"]
root_default = true
health = { method = "GET", path = "/api/info", auth = true }

[[service.mount]]
host = %q
target = "/data/workspace/niwari"

[[service]]
name = "dsh"
image = "example/dsh:1"
port = 3080
path = "/dsh/"
auth = "token"
token_pattern = '^dsh web: https?://\S+\?token=([A-Za-z0-9_-]+)\r?$'
health = { method = "HEAD", path = "/manifest.webmanifest" }
`, host))
	defs, err := ParseServices(doc, time.Minute, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(defs[0].Mounts) != 1 || defs[0].Mounts[0].Host != host || defs[0].Mounts[0].Target != "/data/workspace/niwari" {
		t.Fatalf("mounts = %+v", defs[0].Mounts)
	}

	bad := map[string]struct {
		doc  string
		want string
	}{
		"missing host":  {"target = \"/x\"\n", "needs host and target"},
		"relative host": {fmt.Sprintf("host = %q\ntarget = \"/x\"\n", filepath.Base(host)), "absolute paths"},
		"relative target": {
			fmt.Sprintf("host = %q\ntarget = \"workspace/x\"\n", host), "absolute paths",
		},
		"volume target": {
			fmt.Sprintf("host = %q\ntarget = \"/data\"\n", host), "reserved",
		},
		"shared target": {
			fmt.Sprintf("host = %q\ntarget = \"/mnt/shared\"\n", host), "reserved",
		},
		"missing host dir": {
			"host = \"/nonexistent-78219abc\"\ntarget = \"/x\"\n", "not an existing directory",
		},
		"duplicate target": {
			fmt.Sprintf("host = %q\ntarget = \"/x\"\n\n[[service.mount]]\nhost = %q\ntarget = \"/x\"\n", host, host), "declared twice",
		},
	}
	for name, tc := range bad {
		full := "name = \"svc\"\nimage = \"x:1\"\nport = 1\npath = \"/a/\"\n[[service.mount]]\n" + tc.doc
		_, err := ParseServices([]byte("[[service]]\n"+full), time.Minute, "")
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: err=%v want~%q", name, err, tc.want)
		}
	}
}
