package modelsync

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type commandCall struct {
	name string
	args []string
	env  []string
}

func envGetter(values map[string]string) func(string) string {
	return func(name string) string { return values[name] }
}

func writeEnvFile(t *testing.T, dir, content string) string {
	t.Helper()
	path := filepath.Join(dir, "gateway.env")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

type modelSyncPatch struct {
	path string
	body map[string]any
}

func TestSyncEnablesDisablesRewritesAndRestarts(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	envPath := writeEnvFile(t, dir, strings.Join([]string{
		"# gateway settings",
		"NIWARI_LLM_BASE_URL=http://from-file.invalid",
		"NIWARI_OTARI_MASTER_KEY=file-key",
		"NIWARI_LLM_MODELS=existing,contributor-old,extra",
		"NIWARI_LLM_MODEL=existing",
		"NIWARI_MODEL_SYNC_EXCLUDE=contributor-blocked",
	}, "\n")+"\n")
	if err := os.Chmod(envPath, 0o640); err != nil {
		t.Fatal(err)
	}

	server, patches := newModelSyncTestServer(t)
	defer server.Close()

	var calls []commandCall
	var stdout, stderr strings.Builder
	code := Run([]string{"--env-file", envPath}, Options{
		Stdout: &stdout,
		Stderr: &stderr,
		Getenv: envGetter(map[string]string{
			"NIWARI_OTARI_ADMIN_URL":    server.URL,
			"NIWARI_OTARI_MASTER_KEY":   "secret-key",
			"NIWARI_LLM_MODELS":         "existing,contributor-old,extra",
			"NIWARI_LLM_MODEL":          "existing",
			"NIWARI_MODEL_SYNC_EXCLUDE": "contributor-blocked",
		}),
		UserHomeDir: func() (string, error) { return dir, nil },
		RunCommand: func(name string, args []string, env []string) (CommandResult, error) {
			calls = append(calls, commandCall{name: name, args: args, env: env})
			return CommandResult{}, nil
		},
	})
	if code != 0 {
		t.Fatalf("exit code = %d, stderr = %s, stdout = %s", code, stderr.String(), stdout.String())
	}

	assertModelSyncPatches(t, *patches)
	assertModelSyncEnvFile(t, envPath)
	assertModelSyncRestart(t, calls)
	assertModelSyncOutput(t, stdout.String(), stderr.String())
}

func newModelSyncTestServer(t *testing.T) (*httptest.Server, *[]modelSyncPatch) {
	t.Helper()
	var patches []modelSyncPatch
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret-key" {
			t.Errorf("unexpected auth header %q", r.Header.Get("Authorization"))
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/hosted-providers/OpenCode Go/models":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []any{
					map[string]any{"id": "m1", "model": "contributor-alpha", "enabled": false},
					map[string]any{"id": "m2", "model": "contributor-beta-free", "enabled": false, "input_price_per_million": nil},
					map[string]any{"id": "m3", "model": "contributor-existing-price", "enabled": false, "input_price_per_million": 0.5, "output_price_per_million": 1.5},
					map[string]any{"id": "m4", "model": "contributor-enable-on", "enabled": true},
					map[string]any{"id": "m5", "model": "contributor-blocked", "enabled": true},
					map[string]any{"id": "m6", "model": "non-managed", "enabled": false},
				},
			})
		case r.Method == http.MethodPatch:
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode patch body: %v", err)
			}
			patches = append(patches, modelSyncPatch{path: r.URL.Path, body: body})
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		default:
			http.NotFound(w, r)
		}
	}))
	return server, &patches
}

func assertModelSyncPatches(t *testing.T, patches []modelSyncPatch) {
	t.Helper()
	assertModelSyncPatchPaths(t, patches)
	assertModelSyncPatchBodies(t, patches)
}

func assertModelSyncPatchPaths(t *testing.T, patches []modelSyncPatch) {
	t.Helper()
	if len(patches) != 4 {
		t.Fatalf("got %d PATCH requests, want 4: %#v", len(patches), patches)
	}
	wantPaths := []string{
		"/hosted-providers/OpenCode Go/models/m1",
		"/hosted-providers/OpenCode Go/models/m2",
		"/hosted-providers/OpenCode Go/models/m3",
		"/hosted-providers/OpenCode Go/models/m5",
	}
	for i, want := range wantPaths {
		if patches[i].path != want {
			t.Errorf("patch[%d] path = %q, want %q", i, patches[i].path, want)
		}
	}
}

func assertModelSyncPatchBodies(t *testing.T, patches []modelSyncPatch) {
	t.Helper()
	if patches[0].body["enabled"] != true || patches[0].body["input_price_per_million"] != 0.10 || patches[0].body["output_price_per_million"] != 0.20 {
		t.Errorf("alpha body = %#v", patches[0].body)
	}
	if patches[1].body["enabled"] != true || patches[1].body["input_price_per_million"] != 0.0 || patches[1].body["output_price_per_million"] != 0.0 {
		t.Errorf("free body = %#v", patches[1].body)
	}
	if patches[2].body["enabled"] != true || len(patches[2].body) != 1 {
		t.Errorf("existing price body = %#v (prices must not be sent)", patches[2].body)
	}
	if patches[3].body["enabled"] != false || len(patches[3].body) != 1 {
		t.Errorf("disable body = %#v", patches[3].body)
	}
}

func assertModelSyncEnvFile(t *testing.T, envPath string) {
	t.Helper()
	data, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	wantModels := "NIWARI_LLM_MODELS=existing,extra,contributor-alpha,contributor-beta-free,contributor-enable-on,contributor-existing-price\n"
	if !strings.Contains(string(data), wantModels) {
		t.Errorf("env file missing rewritten models line:\n%s", data)
	}
	if !strings.Contains(string(data), "# gateway settings\n") || !strings.Contains(string(data), "NIWARI_LLM_MODEL=existing\n") {
		t.Errorf("unrelated env lines were not preserved:\n%s", data)
	}
	info, err := os.Stat(envPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Errorf("mode = %o, want 640", info.Mode().Perm())
	}
}

func assertModelSyncRestart(t *testing.T, calls []commandCall) {
	t.Helper()
	if len(calls) != 1 {
		t.Fatalf("got %d commands, want 1: %#v", len(calls), calls)
	}
	if calls[0].name != "systemctl" || strings.Join(calls[0].args, " ") != "--user restart niwari.service" {
		t.Errorf("restart command = %#v", calls[0])
	}
	foundDBus := false
	for _, entry := range calls[0].env {
		if strings.HasPrefix(entry, "DBUS_SESSION_BUS_ADDRESS=") {
			foundDBus = true
			if !strings.Contains(entry, "unix:path=/run/user/") {
				t.Errorf("unexpected DBUS env: %q", entry)
			}
		}
	}
	if !foundDBus {
		t.Errorf("DBUS_SESSION_BUS_ADDRESS was not set in restart env")
	}
}

func assertModelSyncOutput(t *testing.T, stdout, stderr string) {
	t.Helper()
	for _, want := range []string{
		"model sync: enable contributor-alpha on OpenCode Go (price $0.10/$0.20)\n",
		"model sync: enable contributor-beta-free on OpenCode Go (price $0.00/$0.00)\n",
		"model sync: enable contributor-existing-price on OpenCode Go\n",
		"model sync: disable contributor-blocked on OpenCode Go\n",
		"model sync: NIWARI_LLM_MODELS -> existing,extra,contributor-alpha,contributor-beta-free,contributor-enable-on,contributor-existing-price\n",
		"model sync: restarted niwari.service\n",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout missing %q:\n%s", want, stdout)
		}
	}
	if stderr != "" {
		t.Errorf("unexpected stderr: %s", stderr)
	}
}

func TestNoChangesWritesNothingAndSkipsRestart(t *testing.T) {
	dir := t.TempDir()
	envPath := writeEnvFile(t, dir, strings.Join([]string{
		"NIWARI_LLM_MODELS=base,contributor-alpha",
	}, "\n")+"\n")
	before, _ := os.ReadFile(envPath)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("unexpected %s request", r.Method)
		}
		_, _ = w.Write([]byte(`{"data":[{"id":"1","model":"contributor-alpha","enabled":true}]}`))
	}))
	defer server.Close()

	var stdout, stderr strings.Builder
	restarts := 0
	code := Run([]string{"--env-file", envPath}, Options{
		Stdout:      &stdout,
		Stderr:      &stderr,
		Getenv:      envGetter(map[string]string{"NIWARI_OTARI_ADMIN_URL": server.URL, "NIWARI_OTARI_MASTER_KEY": "k"}),
		UserHomeDir: func() (string, error) { return dir, nil },
		RunCommand: func(name string, args []string, env []string) (CommandResult, error) {
			restarts++
			return CommandResult{}, nil
		},
	})
	if code != 0 {
		t.Fatalf("code = %d, stderr = %s", code, stderr.String())
	}
	if restarts != 0 {
		t.Errorf("restart called %d times", restarts)
	}
	after, _ := os.ReadFile(envPath)
	if string(before) != string(after) {
		t.Errorf("env file changed on no-op:\nbefore=%q\nafter=%q", before, after)
	}
	if !strings.Contains(stdout.String(), "model sync: no changes (managed: contributor-alpha, excluded: none)\n") {
		t.Errorf("stdout = %s", stdout.String())
	}
}

func TestDryRunAndRefusal(t *testing.T) {
	dir := t.TempDir()
	envPath := writeEnvFile(t, dir, "NIWARI_LLM_MODELS=old\n")
	before, _ := os.ReadFile(envPath)
	patches := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			patches++
			return
		}
		_, _ = w.Write([]byte(`{"data":[{"id":"1","model":"contributor-alpha","enabled":false},{"id":"2","model":"contributor-off","enabled":true}]}`))
	}))
	defer server.Close()

	var stdout, stderr strings.Builder
	restarts := 0
	code := Run([]string{"--env-file", envPath, "--dry-run"}, Options{
		Stdout:      &stdout,
		Stderr:      &stderr,
		Getenv:      envGetter(map[string]string{"NIWARI_LLM_BASE_URL": server.URL, "NIWARI_OTARI_MASTER_KEY": "k", "NIWARI_MODEL_SYNC_EXCLUDE": "contributor-off"}),
		UserHomeDir: func() (string, error) { return dir, nil },
		RunCommand: func(name string, args []string, env []string) (CommandResult, error) {
			restarts++
			return CommandResult{}, nil
		},
	})
	if code != 0 {
		t.Fatalf("code = %d, stderr = %s", code, stderr.String())
	}
	if patches != 0 || restarts != 0 {
		t.Errorf("dry-run performed patches=%d restarts=%d", patches, restarts)
	}
	after, _ := os.ReadFile(envPath)
	if string(before) != string(after) {
		t.Errorf("dry-run changed env file: %q", after)
	}
	out := stdout.String()
	if !strings.Contains(out, "model sync: [dry-run] enable contributor-alpha on OpenCode Go") ||
		!strings.Contains(out, "model sync: [dry-run] disable contributor-off on OpenCode Go") ||
		!strings.Contains(out, "model sync: [dry-run] NIWARI_LLM_MODELS -> old,contributor-alpha\n") {
		t.Errorf("unexpected dry-run stdout:\n%s", out)
	}

	// A default model that would be dropped must abort before any API write.
	envPath2 := writeEnvFile(t, t.TempDir(), "NIWARI_LLM_MODELS=old\nNIWARI_LLM_MODEL=keeper\n")
	stdout.Reset()
	stderr.Reset()
	code = Run([]string{"--env-file", envPath2}, Options{
		Stdout:      &stdout,
		Stderr:      &stderr,
		Getenv:      envGetter(map[string]string{"NIWARI_LLM_BASE_URL": server.URL, "NIWARI_OTARI_MASTER_KEY": "k"}),
		UserHomeDir: func() (string, error) { return dir, nil },
		RunCommand: func(name string, args []string, env []string) (CommandResult, error) {
			t.Fatal("restart must not run after refusal")
			return CommandResult{}, nil
		},
	})
	if code != 1 {
		t.Fatalf("refusal code = %d", code)
	}
	if !strings.Contains(stderr.String(), "model sync: error: refusing to drop the default model keeper from NIWARI_LLM_MODELS") {
		t.Errorf("stderr = %s", stderr.String())
	}
	if patches != 0 {
		t.Errorf("patches = %d, want 0", patches)
	}
}

func TestErrorsUsageAndRestartFailure(t *testing.T) {
	dir := t.TempDir()

	t.Run("missing env file", func(t *testing.T) {
		testModelSyncMissingEnvFile(t, dir)
	})
	t.Run("missing config", func(t *testing.T) {
		testModelSyncMissingConfig(t, dir)
	})
	t.Run("api status error", func(t *testing.T) {
		testModelSyncAPIStatusError(t, dir)
	})
	t.Run("restart failure", func(t *testing.T) {
		testModelSyncRestartFailure(t, dir)
	})
	t.Run("help", func(t *testing.T) { testModelSyncHelp(t, dir) })
	t.Run("bad flag", func(t *testing.T) { testModelSyncBadFlag(t, dir) })
	t.Run("extra arg", func(t *testing.T) { testModelSyncExtraArg(t, dir) })
}

func testModelSyncMissingEnvFile(t *testing.T, dir string) {
	var stdout, stderr strings.Builder
	code := Run([]string{"--env-file", filepath.Join(dir, "missing.env")}, Options{
		Stdout: &stdout, Stderr: &stderr,
		Getenv: envGetter(nil), UserHomeDir: func() (string, error) { return dir, nil },
	})
	if code != 1 || !strings.Contains(stderr.String(), "model sync: error: env file not found: ") {
		t.Errorf("code=%d stderr=%s", code, stderr.String())
	}
}

func testModelSyncMissingConfig(t *testing.T, dir string) {
	envPath := writeEnvFile(t, dir, "NIWARI_LLM_MODELS=x\n")
	var stdout, stderr strings.Builder
	code := Run([]string{"--env-file", envPath}, Options{
		Stdout: &stdout, Stderr: &stderr,
		Getenv: envGetter(map[string]string{}), UserHomeDir: func() (string, error) { return dir, nil },
	})
	if code != 1 || !strings.Contains(stderr.String(), "NIWARI_OTARI_ADMIN_URL (or NIWARI_LLM_BASE_URL) is not set") {
		t.Errorf("code=%d stderr=%s", code, stderr.String())
	}
}

func testModelSyncAPIStatusError(t *testing.T, dir string) {
	envPath := writeEnvFile(t, dir, "NIWARI_LLM_MODELS=x\n")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("boom-detail"))
	}))
	defer server.Close()
	var stdout, stderr strings.Builder
	code := Run([]string{"--env-file", envPath}, Options{
		Stdout: &stdout, Stderr: &stderr,
		Getenv:      envGetter(map[string]string{"NIWARI_OTARI_ADMIN_URL": server.URL, "NIWARI_OTARI_MASTER_KEY": "k"}),
		UserHomeDir: func() (string, error) { return dir, nil },
	})
	if code != 1 || !strings.Contains(stderr.String(), "-> 500: boom-detail") {
		t.Errorf("code=%d stderr=%s", code, stderr.String())
	}
}

func testModelSyncRestartFailure(t *testing.T, dir string) {
	envPath := writeEnvFile(t, dir, "NIWARI_LLM_MODELS=old\n")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`{"data":[{"id":"1","model":"contributor-alpha","enabled":true}]}`))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	var stdout, stderr strings.Builder
	code := Run([]string{"--env-file", envPath}, Options{
		Stdout: &stdout, Stderr: &stderr,
		Getenv:      envGetter(map[string]string{"NIWARI_LLM_BASE_URL": server.URL, "NIWARI_OTARI_MASTER_KEY": "k"}),
		UserHomeDir: func() (string, error) { return dir, nil },
		RunCommand: func(name string, args []string, env []string) (CommandResult, error) {
			return CommandResult{Stderr: "unit failed\n", ExitCode: 1}, nil
		},
	})
	if code != 1 || !strings.Contains(stderr.String(), "systemctl restart niwari.service failed: unit failed") {
		t.Errorf("code=%d stderr=%s", code, stderr.String())
	}
	data, _ := os.ReadFile(envPath)
	if !strings.Contains(string(data), "NIWARI_LLM_MODELS=old,contributor-alpha\n") {
		t.Errorf("env file should still be rewritten before restart failure: %s", data)
	}
}

func testModelSyncHelp(t *testing.T, dir string) {
	var stdout, stderr strings.Builder
	code := Run([]string{"--help"}, Options{Stdout: &stdout, Stderr: &stderr, UserHomeDir: func() (string, error) { return dir, nil }})
	if code != 0 || !strings.Contains(stdout.String(), "usage: otari-model-sync") || !strings.Contains(stdout.String(), "--dry-run") {
		t.Errorf("code=%d stdout=%s", code, stdout.String())
	}
}

func testModelSyncBadFlag(t *testing.T, dir string) {
	var stdout, stderr strings.Builder
	code := Run([]string{"--nope"}, Options{Stdout: &stdout, Stderr: &stderr, UserHomeDir: func() (string, error) { return dir, nil }})
	if code != 2 || stderr.Len() == 0 {
		t.Errorf("code=%d stderr=%s", code, stderr.String())
	}
}

func testModelSyncExtraArg(t *testing.T, dir string) {
	var stdout, stderr strings.Builder
	code := Run([]string{"extra"}, Options{Stdout: &stdout, Stderr: &stderr, UserHomeDir: func() (string, error) { return dir, nil }})
	if code != 2 || !strings.Contains(stderr.String(), "usage: otari-model-sync") {
		t.Errorf("code=%d stderr=%s", code, stderr.String())
	}
}
