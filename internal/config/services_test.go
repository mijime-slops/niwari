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

	"github.com/mijime-slops/niwari/internal/auth"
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

func TestParseHermesService(t *testing.T) {
	data := []byte(`
[[service]]
name         = "hermes"
image        = "localhost/hermes-agent:local"
port         = 9120
path         = "/"
aliases      = ["/hermes"]
auth         = "basic"
health       = { method = "GET", path = "/api/health", auth = true }
tmp_exec     = true

[[service.config_file]]
target = "/config/hermes-seed.yaml"
content = '''
{{- if .LLMBaseURL }}
model:
  default: "{{ .LLMModel }}"
  provider: custom
  base_url: "{{ .LLMBaseURL }}"
  api_key: ${NIWARI_LLM_API_KEY}
  context_length: 200000
  extra_headers:
    x-opencode-session: "ses_niwari_{{ .InstanceID }}"
{{- end }}
'''
`)
	defs, err := ParseServices(data, 30*time.Minute, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(defs) != 1 {
		t.Fatalf("defs = %d", len(defs))
	}
	hermes := defs[0]
	assertHermesServiceDefinition(t, hermes)
	assertHermesRenderedConfig(t, hermes)
}

func assertHermesServiceDefinition(t *testing.T, hermes ServiceDef) {
	t.Helper()
	if hermes.Name != "hermes" || hermes.Path != "/" || hermes.Auth != ServiceAuthBasic {
		t.Fatalf("hermes = %+v", hermes)
	}
	if !hermes.RootCapable || hermes.RootDefault {
		t.Fatalf("root flags = %+v", hermes)
	}
	if len(hermes.Aliases) != 1 || hermes.Aliases[0] != "/hermes" {
		t.Fatalf("aliases = %v", hermes.Aliases)
	}
	if !hermes.TmpExec {
		t.Fatal("tmp_exec must be honored")
	}
	if len(hermes.ConfigFiles) != 1 {
		t.Fatalf("config files = %d", len(hermes.ConfigFiles))
	}
}

func assertHermesRenderedConfig(t *testing.T, hermes ServiceDef) {
	t.Helper()
	rendered, err := hermes.ConfigFiles[0].Render(ConfigFileData{
		LLMBaseURL: "http://127.0.0.1:8080/api/v1",
		LLMModel:   "deepseek-v4.1-flash",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`default: "deepseek-v4.1-flash"`,
		`base_url: "http://127.0.0.1:8080/api/v1"`,
		"api_key: ${NIWARI_LLM_API_KEY}",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("rendered config missing %q:\n%s", want, rendered)
		}
	}
	empty, err := hermes.ConfigFiles[0].Render(ConfigFileData{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(empty) != "" {
		t.Fatalf("empty LLM config must render blank, got %q", empty)
	}
}

func TestExampleServicesFileLoads(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "deploy", "services.example.toml"))
	if err != nil {
		t.Fatal(err)
	}
	defs, err := ParseServices(data, 30*time.Minute, "")
	if err != nil {
		t.Fatalf("deploy/services.example.toml does not parse: %v", err)
	}
	found := false
	for _, def := range defs {
		if def.Name == "hermes" {
			found = true
			if def.Path != "/" || def.Auth != ServiceAuthBasic || len(def.ConfigFiles) != 1 {
				t.Fatalf("hermes example = %+v", def)
			}
		}
	}
	if !found {
		t.Fatal("hermes example is missing")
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
	assertOpenCodeService(t, oc)
	assertOpenCodeHealthAndExec(t, oc)
	dsh := defs[1]
	assertDSHBasics(t, dsh)
	assertDSHConfig(t, dsh)
	assertDSHConfigFileAndValidation(t, dsh, defs)
}

func assertOpenCodeService(t *testing.T, oc ServiceDef) {
	t.Helper()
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
}

func assertOpenCodeHealthAndExec(t *testing.T, oc ServiceDef) {
	t.Helper()
	if oc.HealthMethod != "GET" || oc.HealthPath != "/api/info" || !oc.HealthAuth {
		t.Fatalf("health = %+v", oc)
	}
	if !oc.TmpExec {
		t.Fatal("tmp_exec must be honored")
	}
}

func assertDSHBasics(t *testing.T, dsh ServiceDef) {
	t.Helper()
	if dsh.TmpExec {
		t.Fatal("tmp_exec must default to false")
	}
	if dsh.Auth != ServiceAuthToken || dsh.IdleTimeout != 15*time.Minute {
		t.Fatalf("dsh = %+v", dsh)
	}
	if dsh.HealthMethod != "HEAD" || dsh.HealthPath != "/manifest.webmanifest" || dsh.HealthAuth {
		t.Fatalf("token health = %+v", dsh.HealthPath)
	}
}

func assertDSHConfig(t *testing.T, dsh ServiceDef) {
	t.Helper()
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
}

func assertDSHConfigFileAndValidation(t *testing.T, dsh ServiceDef, defs []ServiceDef) {
	t.Helper()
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
	dsh := enabledDefaultDSH(t, Default())
	assertDefaultDSHRecipe(t, dsh)
	rendered := renderDefaultDSHPatch(t, dsh)
	assertDefaultDSHPatch(t, dsh, rendered)
}

func enabledDefaultDSH(t *testing.T, cfg Config) ServiceDef {
	t.Helper()
	dsh, ok := cfg.ServiceByName("dsh")
	if !ok || !dsh.Enabled {
		t.Fatalf("dsh = %+v ok=%v", dsh, ok)
	}
	return dsh
}

func assertDefaultDSHRecipe(t *testing.T, dsh ServiceDef) {
	t.Helper()
	if dsh.Command[0] != "/bin/sh" || !strings.Contains(dsh.Command[2], "exec dsh --profile web") {
		t.Fatalf("command = %v", dsh.Command)
	}
	if dsh.Env["NIWARI_LLM_API_KEY"] != "tk-test" {
		t.Fatalf("env = %v", dsh.Env)
	}
}

func renderDefaultDSHPatch(t *testing.T, dsh ServiceDef) string {
	t.Helper()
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
	return rendered
}

func assertDefaultDSHPatch(t *testing.T, dsh ServiceDef, rendered string) {
	t.Helper()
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

func TestParseProxyService(t *testing.T) {
	const password = "shared-hermes-password"
	t.Setenv("NIWARI_HERMES_PASSWORD", password)
	data := []byte(`
[[service]]
name     = "hermes-shared"
title    = "共有Hermes"
kind     = "proxy"
upstream = "http://203.0.113.10:9120"
path     = "/"
aliases  = ["/hermes-shared"]
roles    = ["Member", "admin"]

[[service]]
name     = "tool"
kind     = "proxy"
upstream = "http://127.0.0.1:8000/base"
path     = "/tool/"
auth     = "basic"
username = "tooluser"
password_env = "NIWARI_HERMES_PASSWORD"
roles    = ["admin"]
enabled  = false
`)
	defs, err := ParseServices(data, 30*time.Minute, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(defs) != 2 {
		t.Fatalf("defs = %d", len(defs))
	}
	shared := defs[0]
	assertSharedProxyDefinition(t, shared)
	assertSharedProxyAccess(t, shared)

	tool := defs[1]
	assertToolProxy(t, tool, password)
	assertProxySharedCredentialAndUpstream(t, shared, tool)
	assertProxyServicesValidate(t, defs)
}

func assertSharedProxyDefinition(t *testing.T, shared ServiceDef) {
	t.Helper()
	if shared.Kind != ServiceKindProxy || shared.Path != "/" || !shared.RootCapable || shared.RootDefault {
		t.Fatalf("shared = %+v", shared)
	}
	if shared.Upstream == nil || shared.Upstream.String() != "http://203.0.113.10:9120" {
		t.Fatalf("upstream = %+v", shared.Upstream)
	}
	if shared.Auth != "" || shared.Image != "" || shared.Port != 0 {
		t.Fatalf("container fields leaked in: %+v", shared)
	}
}

func assertSharedProxyAccess(t *testing.T, shared ServiceDef) {
	t.Helper()
	// Roles are normalized to lower case; the empty list means everyone.
	if len(shared.Roles) != 2 || shared.Roles[0] != auth.RoleMember || shared.Roles[1] != auth.RoleAdmin {
		t.Fatalf("roles = %v", shared.Roles)
	}
	if !shared.AllowsRole(auth.RoleMember) || !shared.AllowsRole(auth.RoleAdmin) {
		t.Fatal("shared hermes must allow both roles")
	}
	if shared.OtariDashboard {
		t.Fatal("user-defined service must not run the otari sign-in")
	}
}

func assertToolProxy(t *testing.T, tool ServiceDef, password string) {
	t.Helper()
	if tool.Enabled {
		t.Fatal("enabled must be honored")
	}
	if !tool.AllowsRole(auth.RoleAdmin) || tool.AllowsRole(auth.RoleMember) {
		t.Fatalf("tool roles = %v", tool.Roles)
	}
	user, pass, ok := tool.BasicCredential()
	if !ok || user != "tooluser" || pass != password {
		t.Fatalf("basic credential = %q/%q ok=%v", user, pass, ok)
	}
}

func assertProxySharedCredentialAndUpstream(t *testing.T, shared, tool ServiceDef) {
	t.Helper()
	if _, _, ok := shared.BasicCredential(); ok {
		t.Fatal("credential-less proxy reports a credential")
	}
	// A base path on the upstream is preserved for the forwarder to join.
	if tool.Upstream.Path != "/base" {
		t.Fatalf("upstream base path = %q", tool.Upstream.Path)
	}
}

func assertProxyServicesValidate(t *testing.T, defs []ServiceDef) {
	t.Helper()
	cfg := Default()
	cfg.Services = append(DefaultServices(cfg), defs...)
	if err := cfg.Validate(); err != nil {
		t.Fatalf("proxy services invalid: %v", err)
	}
}

func TestParseProxyServiceRejects(t *testing.T) {
	bad := map[string]struct {
		doc  string
		want string
	}{
		"missing upstream":   {"kind = \"proxy\"\npath = \"/a/\"", "must be an absolute http or https URL"},
		"relative upstream":  {"kind = \"proxy\"\npath = \"/a/\"\nupstream = \"otari:8000\"", "must be an absolute http or https URL"},
		"query in upstream":  {"kind = \"proxy\"\npath = \"/a/\"\nupstream = \"http://h:1/?x=1\"", "query or fragment"},
		"image set":          {"kind = \"proxy\"\npath = \"/a/\"\nupstream = \"http://h:1\"\nimage = \"x:1\"", "must not set image"},
		"port set":           {"kind = \"proxy\"\npath = \"/a/\"\nupstream = \"http://h:1\"\nport = 5000", "must not set port"},
		"command set":        {"kind = \"proxy\"\npath = \"/a/\"\nupstream = \"http://h:1\"\ncommand = [\"x\"]", "must not set command"},
		"env set":            {"kind = \"proxy\"\npath = \"/a/\"\nupstream = \"http://h:1\"\nenv = { A = \"b\" }", "must not set env"},
		"mount set":          {"kind = \"proxy\"\npath = \"/a/\"\nupstream = \"http://h:1\"\n[[service.mount]]\nhost = \"/tmp\"\ntarget = \"/x\"", "must not set mount"},
		"health set":         {"kind = \"proxy\"\npath = \"/a/\"\nupstream = \"http://h:1\"\nhealth = { method = \"GET\", path = \"/x\" }", "must not set health"},
		"idle set":           {"kind = \"proxy\"\npath = \"/a/\"\nupstream = \"http://h:1\"\nidle_timeout = \"2h\"", "must not set idle_timeout"},
		"token auth":         {"kind = \"proxy\"\npath = \"/a/\"\nupstream = \"http://h:1\"\nauth = \"token\"", "must use auth"},
		"root_default":       {"kind = \"proxy\"\npath = \"/\"\nupstream = \"http://h:1\"\naliases = [\"/p\"]\nroot_default = true", "cannot set root_default"},
		"basic without env":  {"kind = \"proxy\"\npath = \"/a/\"\nupstream = \"http://h:1\"\nauth = \"basic\"", "requires password_env"},
		"env not set in os":  {"kind = \"proxy\"\npath = \"/a/\"\nupstream = \"http://h:1\"\nauth = \"basic\"\npassword_env = \"NIWARI_MISSING_PW\"", "is not set in the gateway environment"},
		"password_env alone": {"kind = \"proxy\"\npath = \"/a/\"\nupstream = \"http://h:1\"\npassword_env = \"X\"", "password_env requires"},
		"username alone":     {"kind = \"proxy\"\npath = \"/a/\"\nupstream = \"http://h:1\"\nusername = \"u\"", "username requires"},
		"bad role":           {"kind = \"proxy\"\npath = \"/a/\"\nupstream = \"http://h:1\"\nroles = [\"owner\"]", "must be"},
		"bad kind":           {"kind = \"sidecar\"\npath = \"/a/\"\nupstream = \"http://h:1\"", "kind must be"},
	}
	for name, tc := range bad {
		_, err := ParseServices([]byte("[[service]]\nname = \"svc\"\n"+tc.doc), time.Minute, "")
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: err=%v want~%q", name, err, tc.want)
		}
	}
}

func TestAppendBuiltinServices(t *testing.T) {
	assertBuiltinSkippedForSharedBackend(t)
	assertBuiltinOtariServiceAppended(t)
	assertBuiltinOtariUsesAdminURL(t)
	assertBuiltinOtariRespectsUserDefinition(t)
}

func builtinSharedConfig() *Config {
	cfg := Default()
	cfg.LLMBackend = "shared"
	return &cfg
}

func builtinOtariConfig() *Config {
	cfg := builtinSharedConfig()
	cfg.LLMBackend = "otari"
	cfg.LLMKeyMode = "per-user"
	cfg.LLMBaseURL = "http://127.0.0.1:8000/api/v1"
	cfg.OtariMasterKey = "mk-test"
	return cfg
}

func assertBuiltinSkippedForSharedBackend(t *testing.T) {
	t.Helper()
	// A non-otari backend gets nothing.
	cfg := builtinSharedConfig()
	if err := AppendBuiltinServices(cfg); err != nil {
		t.Fatal(err)
	}
	if _, ok := cfg.ServiceByName("otari"); ok {
		t.Fatal("shared backend gained an otari service")
	}
}

func assertBuiltinOtariServiceAppended(t *testing.T) {
	t.Helper()
	// The otari backend gains the admin-only dashboard service.
	cfg := builtinOtariConfig()
	if err := AppendBuiltinServices(cfg); err != nil {
		t.Fatal(err)
	}
	def, ok := cfg.ServiceByName("otari")
	if !ok {
		t.Fatal("built-in otari service missing")
	}
	assertBuiltinOtariDefinition(t, def)
	if err := cfg.Validate(); err != nil {
		t.Fatalf("appended services invalid: %v", err)
	}
}

func assertBuiltinOtariDefinition(t *testing.T, def ServiceDef) {
	t.Helper()
	if def.Kind != ServiceKindProxy || !def.OtariDashboard || def.Path != "/" || len(def.Aliases) != 1 || def.Aliases[0] != "/otari" {
		t.Fatalf("otari def = %+v", def)
	}
	if !def.AllowsRole(auth.RoleAdmin) || def.AllowsRole(auth.RoleMember) {
		t.Fatalf("otari roles = %v", def.Roles)
	}
	if def.Upstream == nil || def.Upstream.String() != "http://127.0.0.1:8000" {
		t.Fatalf("otari upstream = %+v", def.Upstream)
	}
	if def.RootDefault {
		t.Fatal("the built-in otari service must not be root_default")
	}
}

func assertBuiltinOtariUsesAdminURL(t *testing.T) {
	t.Helper()
	// An OtariAdminURL pointing at loopback keeps containers on the shared
	// address while the dashboard proxy goes direct.
	cfg := builtinOtariConfig()
	cfg.OtariAdminURL = "http://127.0.0.1:8000/api/v1"
	if err := AppendBuiltinServices(cfg); err != nil {
		t.Fatal(err)
	}
	def, _ := cfg.ServiceByName("otari")
	if def.Upstream.String() != "http://127.0.0.1:8000" {
		t.Fatalf("admin URL upstream = %q", def.Upstream)
	}
}

func assertBuiltinOtariRespectsUserDefinition(t *testing.T) {
	t.Helper()
	// A user-defined otari service suppresses the built-in one.
	cfg := builtinOtariConfig()
	cfg.Services = append(cfg.Services, ServiceDef{Name: "otari", Kind: ServiceKindProxy, Path: "/", Aliases: []string{"/otari"}, Enabled: true, RootCapable: true})
	if err := AppendBuiltinServices(cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Services) != 3 {
		t.Fatalf("built-in appended over a user definition: %+v", cfg.Services)
	}
	if cfg.Services[2].OtariDashboard {
		t.Fatal("the user definition was replaced by the built-in one")
	}
}

func TestLoadServicesAppendsBuiltinOtari(t *testing.T) {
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
`)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NIWARI_SERVICES_FILE", path)
	t.Setenv("NIWARI_LLM_BACKEND", "otari")
	t.Setenv("NIWARI_LLM_BASE_URL", "http://127.0.0.1:8000/api/v1")
	t.Setenv("NIWARI_OTARI_MASTER_KEY", "mk-test")
	cfg := Default()
	if err := LoadServices(&cfg); err != nil {
		t.Fatal(err)
	}
	if _, ok := cfg.ServiceByName("otari"); !ok {
		t.Fatalf("file load dropped the built-in otari service: %+v", cfg.Services)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("services invalid: %v", err)
	}
}
