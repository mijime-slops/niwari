package secretproxy

import (
	"strings"
	"testing"
	"time"
)

func TestParseConfigRoutesAndDefaults(t *testing.T) {
	checkExplicitRouteConfig(t)
	checkDefaultRouteConfig(t)
}

func checkExplicitRouteConfig(t *testing.T) {
	t.Helper()
	raw := `
approval_timeout = "2s"
approval_window = "5m"

[[secrets]]
name = "git_token"
kind = "bearer"

[[routes]]
name = "git-api"
secret = "git_token"
host = "api.example.test"
paths = ["/v1/*", "/health"]
methods = ["get", "POST"]
inject = { header = "Authorization", format = "Bearer {secret}" }
approval = "once"
audit = true
`
	cfg, err := ParseConfig([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ApprovalTimeout != 2*time.Second || cfg.ApprovalWindow != 5*time.Minute {
		t.Fatalf("timeouts = %v / %v", cfg.ApprovalTimeout, cfg.ApprovalWindow)
	}
	if len(cfg.Secrets) != 1 || cfg.Secrets[0] != (SecretDef{Name: "git_token", Kind: "bearer"}) {
		t.Fatalf("secrets = %+v", cfg.Secrets)
	}
	if len(cfg.Routes) != 1 {
		t.Fatalf("routes = %+v", cfg.Routes)
	}
	route := cfg.Routes[0]
	checkExplicitRouteFields(t, route)
	checkRouteMatching(t, route)
}

func checkExplicitRouteFields(t *testing.T, route Route) {
	t.Helper()
	if route.Name != "git-api" || route.Secret != "git_token" || route.Host != "api.example.test" {
		t.Fatalf("route = %+v", route)
	}
	if route.Approval != "once" || !route.Audit || route.Inject.Header != "Authorization" || route.Inject.Format != "Bearer {secret}" {
		t.Fatalf("route options = %+v", route)
	}
}

func checkRouteMatching(t *testing.T, route Route) {
	t.Helper()
	if !route.MatchPath("/v1/repos") || !route.MatchPath("/health") || route.MatchPath("/other") {
		t.Fatalf("path matching is wrong")
	}
	if !route.MatchPath("/v1/") {
		t.Fatal("star should match the empty suffix")
	}
	if !route.MatchMethod("GET") || !route.MatchMethod("post") || route.MatchMethod("DELETE") {
		t.Fatal("method matching is wrong")
	}
	if !route.MatchHost("api.example.test", "443") || !route.MatchHost("API.EXAMPLE.TEST", "8443") {
		t.Fatal("host matching without a port should ignore case and port")
	}
	if route.MatchHost("other.example.test", "443") {
		t.Fatal("host mismatch accepted")
	}
}

func checkDefaultRouteConfig(t *testing.T) {
	t.Helper()
	// Defaults apply when inject/approval/audit/kind are omitted.
	def, err := ParseConfig([]byte(`
[[secrets]]
name = "tok"
[[routes]]
secret = "tok"
host = "api.example.test"
paths = ["*"]
methods = ["GET"]
`))
	if err != nil {
		t.Fatal(err)
	}
	if def.ApprovalTimeout != DefaultApprovalTimeout || def.ApprovalWindow != DefaultApprovalWindow {
		t.Fatalf("default timeouts = %v / %v", def.ApprovalTimeout, def.ApprovalWindow)
	}
	if def.Secrets[0].Kind != DefaultSecretKind {
		t.Fatalf("default kind = %q", def.Secrets[0].Kind)
	}
	r := def.Routes[0]
	if r.Approval != "none" || !r.Audit || r.Inject.Header != DefaultInjectHeader || r.Inject.Format != DefaultInjectFormat {
		t.Fatalf("default route = %+v", r)
	}
	if !r.MatchPath("/anything/at/all") {
		t.Fatal(`"*" should match every path`)
	}
	if r.Name != "tok@api.example.test" {
		t.Fatalf("generated route name = %q", r.Name)
	}
}

func TestParseConfigPassthroughSettings(t *testing.T) {
	checkPassthroughPatternsConfig(t)
	checkPassthroughDefaultBehavior(t)
}

func checkPassthroughPatternsConfig(t *testing.T) {
	t.Helper()
	cfg, err := ParseConfig([]byte(`
passthrough = ["*.OpenCode.ai", "api.example.test", "[2001:db8::1]"]
passthrough_audit = "none"
`))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.PassthroughConfigured || cfg.PassthroughAudit != PassthroughAuditNone {
		t.Fatalf("passthrough config = configured:%v audit:%q", cfg.PassthroughConfigured, cfg.PassthroughAudit)
	}
	wantPatterns := []string{"*.opencode.ai", "api.example.test", "2001:db8::1"}
	if len(cfg.Passthrough) != len(wantPatterns) {
		t.Fatalf("passthrough patterns = %v", cfg.Passthrough)
	}
	for i, want := range wantPatterns {
		if cfg.Passthrough[i] != want {
			t.Fatalf("passthrough pattern %d = %q, want %q", i, cfg.Passthrough[i], want)
		}
	}
	for _, allowed := range []string{"models.opencode.ai", "a.b.opencode.ai", "API.EXAMPLE.TEST", "2001:db8::1", "[2001:db8::1]"} {
		if !cfg.AllowsPassthrough(allowed) {
			t.Errorf("AllowsPassthrough(%q) = false", allowed)
		}
	}
	for _, denied := range []string{"opencode.ai", "evilopencode.ai", "models.opencode.ai.evil.test", "other.example.test", "2001:db8::2"} {
		if cfg.AllowsPassthrough(denied) {
			t.Errorf("AllowsPassthrough(%q) = true", denied)
		}
	}
}

func checkPassthroughDefaultBehavior(t *testing.T) {
	t.Helper()
	// Omitted passthrough means allow all hosts; explicitly empty means deny
	// all non-route hosts. Passthrough auditing defaults to host-only.
	def := DefaultConfig()
	if def.PassthroughConfigured || def.PassthroughAudit != PassthroughAuditHost || !def.AllowsPassthrough("anything.example.test") {
		t.Fatalf("default passthrough = %+v", def)
	}
	empty, err := ParseConfig([]byte("passthrough = []\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !empty.PassthroughConfigured || empty.AllowsPassthrough("anything.example.test") || empty.PassthroughAudit != PassthroughAuditHost {
		t.Fatalf("empty passthrough = %+v", empty)
	}
	wild, err := ParseConfig([]byte("passthrough = [\"*\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !wild.AllowsPassthrough("any.example.test") || !wild.AllowsPassthrough("127.0.0.1") {
		t.Fatal(`"*" should allow every host`)
	}
}

func TestParseConfigExplicitHostPort(t *testing.T) {
	cfg, err := ParseConfig([]byte(`
[[secrets]]
name = "tok"
[[routes]]
secret = "tok"
host = "127.0.0.1:8443"
paths = ["/ok"]
methods = ["GET"]
`))
	if err != nil {
		t.Fatal(err)
	}
	r := cfg.Routes[0]
	if !r.MatchHost("127.0.0.1", "8443") {
		t.Fatal("explicit port did not match")
	}
	if r.MatchHost("127.0.0.1", "443") {
		t.Fatal("wrong port matched explicit-port route")
	}
}

func TestParseConfigIPv6Host(t *testing.T) {
	cfg, err := ParseConfig([]byte(`
[[secrets]]
name = "tok"
[[routes]]
secret = "tok"
host = "[2001:db8::1]:8443"
paths = ["/ok"]
methods = ["GET"]
`))
	if err != nil {
		t.Fatal(err)
	}
	r := cfg.Routes[0]
	if !r.MatchHost("2001:db8::1", "8443") || r.MatchHost("2001:db8::1", "443") {
		t.Fatal("bracketed IPv6 host with explicit port did not match exactly")
	}
}

func TestParseConfigNormalizesPathsWithoutLeadingSlash(t *testing.T) {
	cfg, err := ParseConfig([]byte(`
[[secrets]]
name = "tok"
[[routes]]
secret = "tok"
host = "api.example.test"
paths = ["ok", "v1/*"]
methods = ["GET"]
`))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Routes[0].Paths; got[0] != "/ok" || got[1] != "/v1/*" {
		t.Fatalf("normalized paths = %v", got)
	}
	if !cfg.Routes[0].MatchPath("/ok") || !cfg.Routes[0].MatchPath("/v1/items") || cfg.Routes[0].MatchPath("/other") {
		t.Fatal("normalized path matching is wrong")
	}
}

func TestParseConfigRejectsInvalidInput(t *testing.T) {
	base := `
[[secrets]]
name = "tok"
[[routes]]
secret = "tok"
host = "api.example.test"
paths = ["/ok"]
methods = ["GET"]
`
	cases := map[string]string{
		"unknown secret":    strings.Replace(base, `secret = "tok"`, `secret = "missing"`, 1),
		"no paths":          strings.Replace(base, `paths = ["/ok"]`, `paths = []`, 1),
		"empty path":        strings.Replace(base, `paths = ["/ok"]`, `paths = [""]`, 1),
		"no methods":        strings.Replace(base, `methods = ["GET"]`, `methods = []`, 1),
		"bad method":        strings.Replace(base, `methods = ["GET"]`, `methods = ["G3T"]`, 1),
		"bad approval":      base + "approval = \"sometimes\"\n",
		"bad format":        base + "inject = { format = \"Bearer token\" }\n",
		"bad header":        base + "inject = { header = \"Bad Header\" }\n",
		"bad host":          strings.Replace(base, `host = "api.example.test"`, `host = "https://api.example.test/x"`, 1),
		"bad port":          strings.Replace(base, `host = "api.example.test"`, `host = "api.example.test:99999"`, 1),
		"bare ipv6":         strings.Replace(base, `host = "api.example.test"`, `host = "2001:db8::1"`, 1),
		"dup secret":        "[[secrets]]\nname = \"tok\"\n[[secrets]]\nname = \"tok\"\n",
		"bad kind":          "[[secrets]]\nname = \"tok\"\nkind = \"other\"\n",
		"bad name":          "[[secrets]]\nname = \"bad name\"\n",
		"bad timeout":       "approval_timeout = \"forever\"\n",
		"negative time":     "approval_window = \"-1s\"\n",
		"multiline fmt":     base + "inject = { format = \"Bearer {secret}\\nX\" }\n",
		"toml syntax":       "[[secrets]\nname = \"tok\"\n",
		"unknown top field": "bogus = 1\n" + base,
		"unknown route key": base + "bogus = 1\n",
		"audit disabled":    base + "audit = false\n",
		"bad pass scheme":   "passthrough = [\"https://example.test\"]\n",
		"bad pass port":     "passthrough = [\"example.test:443\"]\n",
		"bad pass path":     "passthrough = [\"example.test/x\"]\n",
		"bad pass empty":    "passthrough = [\"\"]\n",
		"bad pass audit":    "passthrough_audit = \"full\"\n",
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseConfig([]byte(raw)); err == nil {
				t.Fatalf("ParseConfig accepted invalid input:\n%s", raw)
			}
		})
	}
}

func TestValidRequestPathRejectsTraversal(t *testing.T) {
	for _, ok := range []string{"/", "/v1/items", "/v1/file.json", "/v1//double", "/v1/trail/"} {
		if !validRequestPath(ok) {
			t.Errorf("validRequestPath(%q) = false", ok)
		}
	}
	for _, bad := range []string{"", "v1/items", "/v1/../target", "/v1/./items", "/v1\\..\\target", "/v1/\x00"} {
		if validRequestPath(bad) {
			t.Errorf("validRequestPath(%q) = true", bad)
		}
	}
}

func TestLoadConfigDefaultsOnMissingFile(t *testing.T) {
	cfg, err := LoadConfig(t.TempDir() + "/missing.toml")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Routes) != 0 || cfg.ApprovalTimeout != DefaultApprovalTimeout {
		t.Fatalf("missing config should have no routes and allow passthrough: %+v", cfg)
	}
	empty, err := LoadConfig("")
	if err != nil || len(empty.Routes) != 0 {
		t.Fatalf("empty path = %+v, %v", empty, err)
	}
}

func TestUserEnvValidation(t *testing.T) {
	for _, key := range []string{"GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL", "_PRIVATE", "A1_b2", "FOO"} {
		if err := ValidateUserEnvKey(key); err != nil {
			t.Errorf("ValidateUserEnvKey(%q) = %v", key, err)
		}
	}
	for _, key := range []string{"", "1FOO", "A-B", "A B", "A=B", "日本語", "https_proxy", "HTTPS_PROXY", "GIT_SSL_CAINFO", "NIWAC_CA_FILE", "OPENCODE_PASSWORD", "HOME", "PATH", "XDG_CONFIG_HOME", "NIWARI_LLM_API_KEY"} {
		if err := ValidateUserEnvKey(key); err == nil {
			t.Errorf("ValidateUserEnvKey(%q) should fail", key)
		}
	}
	if err := ValidateUserEnvValue("Alice Example <alice@example.test>"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateUserEnvValue(""); err != nil {
		t.Fatal("empty value should be allowed")
	}
	if err := ValidateUserEnvValue("line1\nline2"); err == nil {
		t.Fatal("newline should be rejected")
	}
	if err := ValidateUserEnvValue(strings.Repeat("x", 4097)); err == nil {
		t.Fatal("oversized value should be rejected")
	}
	if err := ValidateUserEnvKey("A" + strings.Repeat("B", 127)); err != nil {
		t.Fatal("max-length key should be accepted")
	}
	if err := ValidateUserEnvKey("A" + strings.Repeat("B", 128)); err == nil {
		t.Fatal("oversized key should be rejected")
	}
}

func TestSecretValidation(t *testing.T) {
	for _, name := range []string{"tok", "my-token_1", "A.b"} {
		if !ValidSecretName(name) {
			t.Errorf("ValidSecretName(%q) = false", name)
		}
	}
	for _, name := range []string{"", ".dot", "-dash", "bad name", "x/y", strings.Repeat("a", 65)} {
		if ValidSecretName(name) {
			t.Errorf("ValidSecretName(%q) = true", name)
		}
	}
	if err := ValidateSecretValue("s3cr3t"); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"", "a\nb", strings.Repeat("a", 16385)} {
		if err := ValidateSecretValue(value); err == nil {
			t.Errorf("ValidateSecretValue(%q...) should fail", value[:min(len(value), 8)])
		}
	}
}
