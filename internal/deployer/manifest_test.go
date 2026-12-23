package deployer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestManifestValidation(t *testing.T) {
	valid := func() rawManifest {
		return rawManifest{
			Name: "app", Repo: "/home/user/src/app", TargetBranch: "main",
			Build: []string{"go", "build", "./..."}, Unit: "app.service",
			Units: []string{"app-worker.service"}, Operations: []string{"restart", "start", "stop", "status"},
			HealthURL: "http://127.0.0.1:8080/healthz", Rollback: "git",
			EnvFile: "/home/user/.local/share/niwamon/rendered/app.env",
			Secrets: []SecretRef{{Env: "APP_API_KEY", Name: "app/API_KEY"}},
		}
	}
	if _, err := valid().toManifest(); err != nil {
		t.Fatalf("valid manifest rejected: %v", err)
	}
	cases := []struct {
		name   string
		mutate func(*rawManifest)
	}{
		{"bad name", func(m *rawManifest) { m.Name = "Bad Name" }},
		{"relative repo", func(m *rawManifest) { m.Repo = "repo" }},
		{"bad target branch", func(m *rawManifest) { m.TargetBranch = "bad..branch" }},
		{"empty build", func(m *rawManifest) { m.Build = nil }},
		{"empty test arg", func(m *rawManifest) { m.Test = []string{""} }},
		{"test arg with nul", func(m *rawManifest) { m.Test = []string{"go\x00test"} }},
		{"bad unit", func(m *rawManifest) { m.Unit = "app" }},
		{"bad extra unit", func(m *rawManifest) { m.Units = []string{"bad unit"} }},
		{"bad operation", func(m *rawManifest) { m.Operations = []string{"enable"} }},
		{"shell operation", func(m *rawManifest) { m.Operations = []string{"restart --now"} }},
		{"bad health url", func(m *rawManifest) { m.HealthURL = "ftp://example.com/health" }},
		{"health credentials", func(m *rawManifest) { m.HealthURL = "http://user:pass@example.com/health" }},
		{"bad rollback", func(m *rawManifest) { m.Rollback = "guess" }},
		{"secret without env_file", func(m *rawManifest) { m.EnvFile = "" }},
		{"bad secret env", func(m *rawManifest) { m.Secrets = []SecretRef{{Env: "1BAD", Name: "x"}} }},
		{"bad secret name", func(m *rawManifest) { m.Secrets = []SecretRef{{Env: "GOOD", Name: "bad name"}} }},
		{"static newline", func(m *rawManifest) { m.Env = map[string]string{"X": "a\nb"} }},
		{"duplicate env", func(m *rawManifest) { m.Env = map[string]string{"APP_API_KEY": "x"} }},
		{"bad duration", func(m *rawManifest) { m.HealthTimeout = "soon" }},
		{"negative interval", func(m *rawManifest) { m.HealthInterval = "-1s" }},
		{"interval over timeout", func(m *rawManifest) { m.HealthTimeout = "1s"; m.HealthInterval = "2s" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := valid()
			tc.mutate(&m)
			if _, err := m.toManifest(); err == nil {
				t.Fatalf("invalid manifest accepted")
			}
		})
	}
}

func TestBranchSyntax(t *testing.T) {
	good := []string{"main", "feature/deploy-1", "release_1.2", "fix.a"}
	for _, branch := range good {
		if !ValidBranchSyntax(branch) {
			t.Errorf("ValidBranchSyntax(%q) = false", branch)
		}
	}
	bad := []string{"", "-c", "--upload-pack=x", "../main", "a..b", "a b", "a~1", "a@{1}", "a//b", "a/", "a.lock", "a\\b", "main;rm -rf /"}
	for _, branch := range bad {
		if ValidBranchSyntax(branch) {
			t.Errorf("ValidBranchSyntax(%q) = true", branch)
		}
	}
}

func TestLoadManifestFileRequiresMatchingName(t *testing.T) {
	dir := t.TempDir()
	content := `name = "app"
repo = "/tmp/repo"
target_branch = "main"
build = ["true"]
unit = "app.service"
health_url = "http://127.0.0.1:8080/healthz"
rollback = "git"
`
	path := filepath.Join(dir, "wrong.toml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadManifestFile(path); err == nil {
		t.Fatal("mismatched manifest filename accepted")
	}
	goodPath := filepath.Join(dir, "app.toml")
	if err := os.WriteFile(goodPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadManifestFile(goodPath); err != nil {
		t.Fatalf("valid manifest file rejected: %v", err)
	}
}

func TestEnvFileParsingAndRendering(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.env")
	secret := assertEnvFileParsing(t, path)
	assertEnvFileRendering(t, dir, secret)
}

func assertEnvFileParsing(t *testing.T, path string) string {
	t.Helper()
	content := "# comment\nA=one\nSERVICE_URL=\"http://example.test:8080\"\nexport QUOTED='two words'\nEMPTY=\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	entries, err := ParseEnvFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"A": "one", "SERVICE_URL": "http://example.test:8080", "QUOTED": "two words", "EMPTY": ""}
	if len(entries) != len(want) {
		t.Fatalf("entries = %v", entries)
	}
	for _, entry := range entries {
		if want[entry.Key] != entry.Value {
			t.Errorf("%s = %q, want %q", entry.Key, entry.Value, want[entry.Key])
		}
	}
	secret := "very-secret-value-123"
	if err := os.WriteFile(path, []byte("KEY="+secret+"\nBAD line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseEnvFile(path); err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("parse error = %v", err)
	}
	return secret
}

func assertEnvFileRendering(t *testing.T, dir, secret string) {
	t.Helper()
	m := &Manifest{
		Env:     map[string]string{"STATIC": "hello world"},
		Secrets: []SecretRef{{Env: "API_KEY", Name: "svc/API_KEY"}},
	}
	rendered, err := RenderEnv(m, map[string]string{"API_KEY": secret})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rendered, "API_KEY="+secret) || !strings.Contains(rendered, `STATIC="hello world"`) {
		t.Fatalf("rendered env = %q", rendered)
	}
	if _, err := RenderEnv(m, map[string]string{"API_KEY": "bad\nvalue"}); err == nil {
		t.Fatal("multiline secret accepted")
	}
	out := filepath.Join(dir, "rendered.env")
	if err := WriteFileAtomic(out, []byte(rendered), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %04o", info.Mode().Perm())
	}
}

func TestWriteFileAtomicParentPermissions(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "nested", "rendered.env")
	if err := WriteFileAtomic(out, []byte("A=b\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Dir(out))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("parent mode = %04o", info.Mode().Perm())
	}
}

func TestDurationDefaults(t *testing.T) {
	m, err := (&rawManifest{
		Name: "svc", Repo: "/tmp/repo", TargetBranch: "main", Build: []string{"true"},
		Unit: "svc.service", HealthURL: "http://127.0.0.1:1/healthz", Rollback: "git",
	}).toManifest()
	if err != nil {
		t.Fatal(err)
	}
	if m.HealthTimeout != 30*time.Second || m.HealthInterval != 500*time.Millisecond || m.BuildTimeout != 10*time.Minute || m.RestartTimeout != 60*time.Second {
		t.Fatalf("unexpected defaults: %+v", m)
	}
}

func TestManifestAllowedUnitsAndOperations(t *testing.T) {
	m, err := (&rawManifest{
		Name: "app", Repo: "/tmp/app", TargetBranch: "main", Build: []string{"true"},
		Unit: "app.service", Units: []string{"app-worker.service", "app.service"},
		Operations: []string{"restart", "status", "restart"},
		HealthURL:  "http://127.0.0.1:8080/healthz", Rollback: "git",
	}).toManifest()
	if err != nil {
		t.Fatal(err)
	}
	units := m.AllowedUnits()
	if len(units) != 2 || units[0] != "app.service" || units[1] != "app-worker.service" {
		t.Fatalf("units = %v", units)
	}
	if !m.AllowsUnit("app.service") || !m.AllowsUnit("app-worker.service") || m.AllowsUnit("other.service") {
		t.Fatal("unit allow-list mismatch")
	}
	if !m.AllowsOperation("restart") || !m.AllowsOperation("status") || m.AllowsOperation("stop") {
		t.Fatal("operation allow-list mismatch")
	}
	infos := ServiceInfos(map[string]*Manifest{"app": m})
	if len(infos) != 1 || len(infos[0].Units) != 2 || len(infos[0].Operations) != 2 {
		t.Fatalf("service info = %+v", infos)
	}
}
