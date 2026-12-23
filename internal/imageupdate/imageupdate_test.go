package imageupdate

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runImageUpdate(t *testing.T, fe Executor, env map[string]string, home string, args ...string) (int, string, string) {
	t.Helper()
	if env == nil {
		env = map[string]string{}
	}
	var stdout, stderr strings.Builder
	opts := Options{
		Stdout:      &stdout,
		Stderr:      &stderr,
		Getenv:      func(key string) string { return env[key] },
		LookupEnv:   func(key string) (string, bool) { value, ok := env[key]; return value, ok },
		UserHomeDir: func() (string, error) { return home, nil },
		UID:         func() int { return 1000 },
		Now:         fixedNow,
		Executor:    fe,
		RepoRoot:    home,
	}
	code := Run(args, opts)
	return code, stdout.String(), stderr.String()
}

func writeTestFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func healthServer(t *testing.T, statusFn func() int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		status := statusFn()
		if status == 0 {
			status = http.StatusOK
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func repeatID(ch string) string { return strings.Repeat(ch, 64) }

func readJSONMap(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("parse %s: %v\n%s", path, err, data)
	}
	return out
}

func readRunSummaries(t *testing.T, path string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		var item map[string]any
		if err := json.Unmarshal([]byte(line), &item); err != nil {
			t.Fatalf("parse run summary %q: %v", line, err)
		}
		out = append(out, item)
	}
	return out
}

func resultByName(t *testing.T, summary map[string]any, service string) map[string]any {
	t.Helper()
	results, ok := summary["results"].([]any)
	if !ok {
		t.Fatalf("summary results = %#v", summary["results"])
	}
	for _, raw := range results {
		item, _ := raw.(map[string]any)
		if item["service"] == service {
			return item
		}
	}
	t.Fatalf("result for service %q not found in %#v", service, results)
	return nil
}

func requireContainsAll(t *testing.T, label, actual string, wants []string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(actual, want) {
			t.Errorf("%s missing %q:\n%s", label, want, actual)
		}
	}
}

func assertMapFields(t *testing.T, label string, got, want map[string]any) {
	t.Helper()
	for key, value := range want {
		if got[key] != value {
			t.Errorf("%s = %#v", label, got)
			return
		}
	}
}

func assertFileModes(t *testing.T, modes map[string]os.FileMode) {
	t.Helper()
	for path, wantMode := range modes {
		info, statErr := os.Stat(path)
		if statErr != nil {
			if strings.Contains(path, "build-opencode") && os.IsNotExist(statErr) {
				continue
			}
			t.Fatalf("stat %s: %v", path, statErr)
		}
		if info.Mode().Perm() != wantMode {
			t.Errorf("%s mode = %o, want %o", path, info.Mode().Perm(), wantMode)
		}
	}
}

func assertNoDryRunCommands(t *testing.T, fe *fakeExecutor) {
	t.Helper()
	for _, call := range fe.commandCalls() {
		switch {
		case call.Name == "systemctl":
			t.Errorf("dry-run ran systemctl: %#v", call)
		case call.Name == "git":
			t.Errorf("dry-run ran git: %#v", call)
		case len(call.Args) > 0 && contains([]string{"pull", "build", "tag", "run", "rmi", "rm", "volume"}, call.Args[0]):
			t.Errorf("dry-run ran mutating command: %#v", call)
		}
	}
}

func TestDryRunPlansAllServicesWithoutSideEffects(t *testing.T) {
	fe := newFakeExecutor()
	fe.images[otariStable] = repeatID("1")
	fe.images[openCodeStable] = repeatID("2")
	fe.images[dshStable] = repeatID("3")
	fe.dangling = []string{"dangling-1", "dangling-2"}
	home := t.TempDir()
	stateDir := filepath.Join(home, "state")
	envPath := filepath.Join(home, "image-update.env")
	commit := "0123456789abcdef0123456789abcdef01234567"
	writeTestFile(t, envPath, "OPENCODE_PIN=v1.2.3\nDSH_PIN="+commit+"\n", 0o600)

	code, stdout, stderr := runImageUpdate(t, fe, nil, home,
		"--dry-run", "--state-dir", stateDir, "--env-file", envPath,
		"--service", "otari", "--service", "opencode", "--service", "dsh")
	if code != 0 {
		t.Fatalf("code = %d, stderr = %s", code, stderr)
	}
	requireContainsAll(t, "stdout", stdout, []string{
		"[INFO] [otari] would pull " + otariStable + ", preflight and restart otari.service (current image " + repeatID("1") + ")",
		"[INFO] [opencode] would build ghcr.io/anomalyco/opencode:1.2.3 as a candidate, preflight it and promote to localhost/opencode-dev:local (current image " + repeatID("2") + ")",
		"[INFO] [dsh] would build https://github.com/shiguredo/deepseek-harness.git@" + commit + " as a candidate, preflight it and promote to localhost/dsh-web:local (current image " + repeatID("3") + ")",
		"would prune dangling images (2 currently dangling)",
	})
	if strings.Contains(stdout, "pulling ") || strings.Contains(stdout, "building candidate:") {
		t.Errorf("dry-run printed non-dry operation lines:\n%s", stdout)
	}
	assertNoDryRunCommands(t, fe)
	if _, err := os.Stat(stateDir); !os.IsNotExist(err) {
		t.Errorf("dry-run created state dir (err=%v)", err)
	}
	if stderr != "" {
		t.Errorf("unexpected stderr: %s", stderr)
	}
}

func assertRetainedTagsContain(t *testing.T, entry map[string]any, wants ...string) {
	t.Helper()
	retained, _ := entry["retained_tags"].([]any)
	retainedText := []string{}
	for _, tag := range retained {
		retainedText = append(retainedText, tag.(string))
	}
	joined := strings.Join(retainedText, ",")
	for _, want := range wants {
		if !strings.Contains(joined, want) {
			t.Errorf("retained tags = %v", retainedText)
		}
	}
}

func assertOtariUpdatedState(t *testing.T, stateDir, oldID, newID string) {
	t.Helper()
	state := readJSONMap(t, filepath.Join(stateDir, "state.json"))
	otari := state["services"].(map[string]any)["otari"].(map[string]any)
	assertMapFields(t, "current state", otari["current"].(map[string]any), map[string]any{
		"image_id":   newID,
		"version":    "latest",
		"source":     otariStable,
		"tag":        "localhost/otari-release:" + shortID(newID),
		"updated_at": "2026-01-02T03:04:05+00:00",
	})
	assertMapFields(t, "previous state", otari["previous"].(map[string]any), map[string]any{
		"image_id":   oldID,
		"version":    "previous",
		"source":     otariStable,
		"tag":        "localhost/otari-release:" + shortID(oldID),
		"updated_at": "2026-01-02T03:04:05+00:00",
	})
	assertRetainedTagsContain(t, otari,
		"localhost/otari-release:"+shortID(oldID),
		"localhost/otari-release:"+shortID(newID))
}

func assertOtariUpdatedArtifacts(t *testing.T, stateDir, oldID, newID string) {
	t.Helper()
	logData, err := os.ReadFile(filepath.Join(stateDir, "updates.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logData), "2026-01-02T03:04:05+00:00 [INFO] [otari] updated: aaaaaaaaaaaa -> bbbbbbbbbbbb") {
		t.Errorf("updates.log = %s", logData)
	}
	assertFileModes(t, map[string]os.FileMode{
		stateDir:                                      0o700,
		filepath.Join(stateDir, "updates.log"):        0o600,
		filepath.Join(stateDir, "runs.jsonl"):         0o600,
		filepath.Join(stateDir, "last-run.json"):      0o600,
		filepath.Join(stateDir, "build-opencode.log"): 0o600,
	})
	summaries := readRunSummaries(t, filepath.Join(stateDir, "runs.jsonl"))
	if len(summaries) != 1 || summaries[0]["ok"] != true {
		t.Fatalf("summaries = %#v", summaries)
	}
	assertMapFields(t, "update result", resultByName(t, summaries[0], "otari"), map[string]any{
		"status":  "updated",
		"from":    oldID,
		"to":      newID,
		"version": "latest",
	})
	assertMapFields(t, "cleanup result", resultByName(t, summaries[0], "cleanup"), map[string]any{
		"status":          "cleaned",
		"pruned_tags":     float64(0),
		"dangling_before": float64(0),
		"dangling_after":  float64(0),
	})
	lastRun := readJSONMap(t, filepath.Join(stateDir, "last-run.json"))
	assertMapFields(t, "last-run", lastRun, map[string]any{
		"ok":   true,
		"time": "2026-01-02T03:04:05+00:00",
	})
}

func TestOtariUpdateThenUnchanged(t *testing.T) {
	oldID := repeatID("a")
	newID := repeatID("b")
	fe := newFakeExecutor()
	fe.images[otariStable] = oldID
	fe.pulled[otariStable] = newID
	home := t.TempDir()
	stateDir := filepath.Join(home, "state")
	envPath := filepath.Join(home, "image-update.env")
	writeTestFile(t, envPath, "", 0o600)
	health := healthServer(t, func() int { return http.StatusOK })

	code, stdout, stderr := runImageUpdate(t, fe, map[string]string{"OTARI_HEALTH_URL": health.URL}, home,
		"--state-dir", stateDir, "--env-file", envPath, "--service", "otari")
	if code != 0 {
		t.Fatalf("code = %d, stderr = %s, stdout = %s", code, stderr, stdout)
	}
	requireContainsAll(t, "stdout", stdout, []string{
		"pulling " + otariStable,
		"updated: aaaaaaaaaaaa -> bbbbbbbbbbbb",
		"restarted otari.service",
		"cleanup: removed 0 old tags; dangling images 0 -> 0",
	})
	if stderr != "" {
		t.Errorf("unexpected stderr: %s", stderr)
	}
	assertOtariUpdatedState(t, stateDir, oldID, newID)
	assertOtariUpdatedArtifacts(t, stateDir, oldID, newID)

	runsBefore := len(fe.commandCalls("podman", "run"))
	restartsBefore := len(fe.commandCalls("systemctl"))
	code, stdout, stderr = runImageUpdate(t, fe, map[string]string{"OTARI_HEALTH_URL": health.URL}, home,
		"--state-dir", stateDir, "--env-file", envPath, "--service", "otari")
	if code != 0 {
		t.Fatalf("second code = %d, stderr = %s", code, stderr)
	}
	if !strings.Contains(stdout, "unchanged: "+otariStable+" is already bbbbbbbbbbbb") {
		t.Errorf("second stdout missing unchanged line:\n%s", stdout)
	}
	if len(fe.commandCalls("podman", "run")) != runsBefore {
		t.Errorf("unchanged run started a preflight container")
	}
	if len(fe.commandCalls("systemctl")) != restartsBefore {
		t.Errorf("unchanged run restarted a service")
	}
	summaries := readRunSummaries(t, filepath.Join(stateDir, "runs.jsonl"))
	if len(summaries) != 2 {
		t.Fatalf("expected 2 summaries, got %d", len(summaries))
	}
	if resultByName(t, summaries[1], "otari")["status"] != "unchanged" {
		t.Errorf("second summary = %#v", summaries[1])
	}
}

func TestOtariPreflightFailureRestoresStableTag(t *testing.T) {
	oldID := repeatID("1")
	newID := repeatID("2")
	fe := newFakeExecutor()
	fe.images[otariStable] = oldID
	fe.pulled[otariStable] = newID
	fe.rootStatus = http.StatusNotFound
	home := t.TempDir()
	stateDir := filepath.Join(home, "state")
	envPath := filepath.Join(home, "image-update.env")
	writeTestFile(t, envPath, "IMAGE_UPDATE_PRUNE=0\n", 0o600)

	code, stdout, stderr := runImageUpdate(t, fe, nil, home,
		"--state-dir", stateDir, "--env-file", envPath, "--service", "otari")
	if code != 1 {
		t.Fatalf("code = %d, want 1\nstdout=%s\nstderr=%s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "preflight Otari dashboard root did not return 2xx") ||
		!strings.Contains(stdout, "restored "+otariStable+" tag to 111111111111") ||
		!strings.Contains(stdout, "cleanup skipped (IMAGE_UPDATE_PRUNE is disabled)") {
		t.Errorf("unexpected stdout:\n%s", stdout)
	}
	if fe.currentImage(otariStable) != oldID {
		t.Errorf("stable tag = %q, want old image", fe.currentImage(otariStable))
	}
	if fe.hasImage("localhost/otari-release:222222222222") {
		t.Errorf("candidate release tag was not removed")
	}
	if len(fe.commandCalls("systemctl")) != 0 {
		t.Errorf("preflight failure must not restart otari")
	}
	if _, err := os.Stat(filepath.Join(stateDir, "state.json")); !os.IsNotExist(err) {
		t.Errorf("state.json should not exist after preflight failure (err=%v)", err)
	}
	summaries := readRunSummaries(t, filepath.Join(stateDir, "runs.jsonl"))
	if len(summaries) != 1 || summaries[0]["ok"] != false {
		t.Fatalf("summaries = %#v", summaries)
	}
	result := resultByName(t, summaries[0], "otari")
	if result["status"] != "failed" || !strings.Contains(result["message"].(string), "preflight failed for localhost/otari-release:222222222222") {
		t.Errorf("otari result = %#v", result)
	}
	logData, _ := os.ReadFile(filepath.Join(stateDir, "updates.log"))
	if !strings.Contains(string(logData), "[WARN] [otari] preflight container logs:\ncontainer log") ||
		!strings.Contains(string(logData), "[ERROR] [otari] preflight failed for") {
		t.Errorf("updates.log = %s", logData)
	}
}

func TestOtariHealthFailureRollsBackAndMarksRolledBack(t *testing.T) {
	oldID := repeatID("3")
	newID := repeatID("4")
	fe := newFakeExecutor()
	fe.images[otariStable] = oldID
	fe.pulled[otariStable] = newID
	health := healthServer(t, func() int {
		if fe.currentImage(otariStable) == oldID {
			return http.StatusOK
		}
		return http.StatusServiceUnavailable
	})
	home := t.TempDir()
	stateDir := filepath.Join(home, "state")
	envPath := filepath.Join(home, "image-update.env")
	writeTestFile(t, envPath, "IMAGE_UPDATE_PRUNE=0\nIMAGE_UPDATE_HEALTH_TIMEOUT=0\n", 0o600)

	code, stdout, stderr := runImageUpdate(t, fe, map[string]string{"OTARI_HEALTH_URL": health.URL}, home,
		"--state-dir", stateDir, "--env-file", envPath, "--service", "otari")
	if code != 1 {
		t.Fatalf("code = %d, want 1\nstdout=%s\nstderr=%s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "rolled back otari.service to 333333333333") {
		t.Errorf("stdout missing rollback message:\n%s", stdout)
	}
	if fe.currentImage(otariStable) != oldID {
		t.Errorf("stable tag was not restored to old image")
	}
	if len(fe.commandCalls("systemctl")) != 2 {
		t.Errorf("systemctl calls = %d, want 2 (restart + rollback restart)", len(fe.commandCalls("systemctl")))
	}
	summaries := readRunSummaries(t, filepath.Join(stateDir, "runs.jsonl"))
	result := resultByName(t, summaries[0], "otari")
	if result["status"] != "rolled_back" || !strings.Contains(result["message"].(string), "rolled back otari.service to 333333333333") {
		t.Errorf("otari result = %#v", result)
	}
	if summaries[0]["ok"] != false {
		t.Errorf("rolled back summary ok = %v, want false", summaries[0]["ok"])
	}
}

func buildTagArg(args []string) string {
	candidate := ""
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "-t" {
			candidate = args[i+1]
		}
	}
	return candidate
}

func assertOpenCodeBuild(t *testing.T, fe *fakeExecutor, home string) string {
	t.Helper()
	buildCalls := fe.commandCalls("podman", "build")
	if len(buildCalls) != 1 {
		t.Fatalf("build calls = %#v", buildCalls)
	}
	args := buildCalls[0].Args
	candidate := buildTagArg(args)
	if !strings.HasPrefix(candidate, "localhost/opencode-dev:candidate-") || len(strings.TrimPrefix(candidate, "localhost/opencode-dev:candidate-")) != 10 {
		t.Errorf("candidate = %q", candidate)
	}
	if args[len(args)-1] != home {
		t.Errorf("build context = %q, want %q", args[len(args)-1], home)
	}
	return candidate
}

func assertOpenCodePreflightRun(t *testing.T, fe *fakeExecutor) {
	t.Helper()
	runCalls := fe.commandCalls("podman", "run")
	if len(runCalls) != 1 {
		t.Fatalf("preflight run calls = %d", len(runCalls))
	}
	runArgs := strings.Join(runCalls[0].Args, " ")
	requireContainsAll(t, "preflight run args", runArgs, []string{
		"--publish 127.0.0.1:", ":4096", "--user 1000:1000", "--read-only", "--cap-drop ALL",
		"--security-opt no-new-privileges", "--env OPENCODE_PASSWORD=", " serve --hostname 0.0.0.0 --port 4096",
	})
}

func assertOpenCodeUpdated(t *testing.T, fe *fakeExecutor, stateDir, candidate, oldID, newID string) {
	t.Helper()
	buildLogData, err := os.ReadFile(filepath.Join(stateDir, "build-opencode.log"))
	if err != nil {
		t.Fatal(err)
	}
	if string(buildLogData) != "step one\nstep two\n" {
		t.Errorf("build log = %q", buildLogData)
	}
	if info, _ := os.Stat(filepath.Join(stateDir, "build-opencode.log")); info.Mode().Perm() != 0o600 {
		t.Errorf("build log mode = %o", info.Mode().Perm())
	}
	if fe.currentImage(openCodeStable) != newID {
		t.Errorf("stable image = %q, want new", fe.currentImage(openCodeStable))
	}
	if fe.hasImage(candidate) {
		t.Errorf("candidate tag %s was not removed", candidate)
	}
	if !fe.hasImage("localhost/opencode-dev:release-555555555555") || !fe.hasImage("localhost/opencode-dev:release-666666666666") {
		t.Errorf("release tags not retained")
	}
	state := readJSONMap(t, filepath.Join(stateDir, "state.json"))
	opencode := state["services"].(map[string]any)["opencode"].(map[string]any)
	assertMapFields(t, "current", opencode["current"].(map[string]any), map[string]any{
		"version": "1.2.3",
		"source":  "ghcr.io/anomalyco/opencode:1.2.3",
		"tag":     "localhost/opencode-dev:release-" + shortID(newID),
	})
	assertMapFields(t, "previous", opencode["previous"].(map[string]any), map[string]any{
		"image_id": oldID,
		"version":  "previous",
		"source":   openCodeStable,
		"tag":      "localhost/opencode-dev:release-" + shortID(oldID),
	})
}

func TestOpenCodeUpdateUnchangedAndForceRebuild(t *testing.T) {
	oldID := repeatID("5")
	newID := repeatID("6")
	fe := newFakeExecutor()
	fe.images[openCodeStable] = oldID
	fe.buildID = newID
	fe.buildOutput = "step one\nstep two\n"
	home := t.TempDir()
	stateDir := filepath.Join(home, "state")
	envPath := filepath.Join(home, "image-update.env")
	writeTestFile(t, envPath, "OPENCODE_PIN=v1.2.3\nIMAGE_UPDATE_PRUNE=0\n", 0o600)

	code, stdout, stderr := runImageUpdate(t, fe, nil, home,
		"--state-dir", stateDir, "--env-file", envPath, "--service", "opencode")
	if code != 0 {
		t.Fatalf("code = %d, stderr = %s, stdout = %s", code, stderr, stdout)
	}
	requireContainsAll(t, "stdout", stdout, []string{
		"building candidate: podman build -f " + filepath.Join(home, "deploy", "opencode-dev.Containerfile") +
			" --build-arg OPENCODE_BASE=ghcr.io/anomalyco/opencode:1.2.3 -t localhost/opencode-dev:candidate-",
		"updated: 555555555555 -> 666666666666 (1.2.3); running containers keep their current image, next cold start uses the new one",
	})
	if stderr != "" {
		t.Errorf("unexpected stderr: %s", stderr)
	}
	candidate := assertOpenCodeBuild(t, fe, home)
	assertOpenCodePreflightRun(t, fe)
	assertOpenCodeUpdated(t, fe, stateDir, candidate, oldID, newID)

	// Second run: same version/source/image is an early no-op.
	code, stdout, stderr = runImageUpdate(t, fe, nil, home,
		"--state-dir", stateDir, "--env-file", envPath, "--service", "opencode")
	if code != 0 {
		t.Fatalf("second code = %d, stderr = %s", code, stderr)
	}
	if !strings.Contains(stdout, "unchanged: 1.2.3 is already installed as 666666666666") {
		t.Errorf("second stdout = %s", stdout)
	}
	if len(fe.commandCalls("podman", "build")) != 1 {
		t.Errorf("unchanged run rebuilt image")
	}

	// --force clears the recorded version in memory, so even an identical
	// rebuild runs and records an empty version (matching the original script).
	code, stdout, stderr = runImageUpdate(t, fe, nil, home,
		"--state-dir", stateDir, "--env-file", envPath, "--service", "opencode", "--force")
	if code != 0 {
		t.Fatalf("force code = %d, stderr = %s", code, stderr)
	}
	if !strings.Contains(stdout, "unchanged: rebuilt image is identical (666666666666)") {
		t.Errorf("force stdout = %s", stdout)
	}
	if len(fe.commandCalls("podman", "build")) != 2 {
		t.Errorf("force did not rebuild")
	}
	state := readJSONMap(t, filepath.Join(stateDir, "state.json"))
	current := state["services"].(map[string]any)["opencode"].(map[string]any)["current"].(map[string]any)
	if current["version"] != "" || current["image_id"] != newID {
		t.Errorf("force current state = %#v", current)
	}
}

func captureDshPatch(name string, args []string) (path, content string, mode os.FileMode, found bool) {
	if !strings.Contains(name, "-dsh-") {
		return "", "", 0, false
	}
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "--volume" && strings.Contains(args[i+1], "/config/dsh-provider.patch.yml:ro") {
			path = strings.TrimSuffix(args[i+1], ":/config/dsh-provider.patch.yml:ro")
			data, _ := os.ReadFile(path)
			content = string(data)
			if info, err := os.Stat(path); err == nil {
				mode = info.Mode().Perm()
			}
			found = true
		}
	}
	return path, content, mode, found
}

func assertDshGitAndBuild(t *testing.T, fe *fakeExecutor, home, repo, commit string) {
	t.Helper()
	gitCalls := fe.commandCalls("git")
	if len(gitCalls) != 1 || strings.Join(gitCalls[0].Args, " ") != "ls-remote "+repo+" HEAD" {
		t.Errorf("git calls = %#v", gitCalls)
	}
	buildCalls := fe.commandCalls("podman", "build")
	if len(buildCalls) != 1 {
		t.Fatalf("build calls = %#v", buildCalls)
	}
	buildArgs := strings.Join(buildCalls[0].Args, " ")
	requireContainsAll(t, "build args", buildArgs, []string{
		"-f " + filepath.Join(home, "deploy", "dsh.Containerfile"),
		"--build-arg DSH_FORK_COMMIT=" + commit,
		"--build-arg DSH_FORK_REPO=" + repo,
	})
	if !strings.Contains(buildArgs, "--build-arg DSH_FORK_COMMIT="+commit) || strings.Contains(buildArgs, strings.ToUpper(commit)) {
		t.Errorf("commit was not lowercased: %s", buildArgs)
	}
}

func assertDshPatchAndRun(t *testing.T, fe *fakeExecutor, patchPath, patchContent string, patchMode os.FileMode) {
	t.Helper()
	if patchContent != dshPreflightPatch || patchMode != 0o600 {
		t.Errorf("patch content/mode mismatch: mode=%o content=%q", patchMode, patchContent)
	}
	if _, err := os.Stat(patchPath); !os.IsNotExist(err) {
		t.Errorf("preflight patch temp file was not removed (err=%v)", err)
	}
	runCalls := fe.commandCalls("podman", "run")
	if len(runCalls) != 1 {
		t.Fatalf("run calls = %d", len(runCalls))
	}
	runArgs := runCalls[0].Args
	if runArgs[len(runArgs)-3] != "/bin/sh" || runArgs[len(runArgs)-2] != "-c" || runArgs[len(runArgs)-1] != dshLaunch {
		t.Errorf("dsh launch args = %#v", runArgs[len(runArgs)-3:])
	}
	joinedRun := strings.Join(runArgs, " ")
	requireContainsAll(t, "dsh run args", joinedRun, []string{
		"--publish 127.0.0.1:", ":3080", "--userns=keep-id", "--env NIWARI_LLM_API_KEY=preflight-placeholder",
		"--env NIWARI_PORT=3080", "http://127.0.0.1:", "/dsh/",
	})
}

func assertDshUpdatedState(t *testing.T, stateDir, repo, commit string) {
	t.Helper()
	state := readJSONMap(t, filepath.Join(stateDir, "state.json"))
	current := state["services"].(map[string]any)["dsh"].(map[string]any)["current"].(map[string]any)
	assertMapFields(t, "dsh current", current, map[string]any{
		"version": commit,
		"source":  repo + "@" + commit,
	})
}

func TestDshUpdateWithGitAndPreflightPatch(t *testing.T) {
	oldID := repeatID("7")
	newID := repeatID("8")
	repo := "https://example.test/fork/dsh.git"
	commit := "abcdef0123456789abcdef0123456789abcdef01"
	fe := newFakeExecutor()
	fe.images[dshStable] = oldID
	fe.gitOutput = strings.ToUpper(commit) + "\tHEAD\n"
	fe.buildID = newID
	var patchPath string
	var patchContent string
	var patchMode os.FileMode
	fe.onRun = func(name string, args []string) {
		if path, content, mode, found := captureDshPatch(name, args); found {
			patchPath, patchContent, patchMode = path, content, mode
		}
	}
	home := t.TempDir()
	stateDir := filepath.Join(home, "state")
	envPath := filepath.Join(home, "image-update.env")
	writeTestFile(t, envPath, "IMAGE_UPDATE_PRUNE=0\n", 0o600)

	code, stdout, stderr := runImageUpdate(t, fe, map[string]string{"DSH_FORK_REPO": repo}, home,
		"--state-dir", stateDir, "--env-file", envPath, "--service", "dsh")
	if code != 0 {
		t.Fatalf("code = %d, stderr = %s, stdout = %s", code, stderr, stdout)
	}
	if stderr != "" {
		t.Errorf("unexpected stderr: %s", stderr)
	}
	assertDshGitAndBuild(t, fe, home, repo, commit)
	assertDshPatchAndRun(t, fe, patchPath, patchContent, patchMode)
	if !strings.Contains(stdout, "updated: 777777777777 -> 888888888888 ("+commit+")") {
		t.Errorf("stdout = %s", stdout)
	}
	assertDshUpdatedState(t, stateDir, repo, commit)
}

func TestDshPreflightMissingTokenFailsAndRemovesCandidate(t *testing.T) {
	oldID := repeatID("9")
	newID := repeatID("a")
	fe := newFakeExecutor()
	fe.images[dshStable] = oldID
	fe.buildID = newID
	fe.dshLogs = "starting without token\n"
	home := t.TempDir()
	stateDir := filepath.Join(home, "state")
	envPath := filepath.Join(home, "image-update.env")
	commit := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	writeTestFile(t, envPath, "DSH_PIN="+commit+"\nIMAGE_UPDATE_PRUNE=0\n", 0o600)

	code, stdout, stderr := runImageUpdate(t, fe, nil, home,
		"--state-dir", stateDir, "--env-file", envPath, "--service", "dsh")
	if code != 1 {
		t.Fatalf("code = %d, want 1\nstdout=%s\nstderr=%s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "dsh startup token line (dsh web:) was not printed") ||
		!strings.Contains(stdout, "preflight container logs:\nstarting without token") {
		t.Errorf("stdout = %s", stdout)
	}
	if fe.currentImage(dshStable) != oldID {
		t.Errorf("stable tag changed on failed preflight")
	}
	if fe.hasImage("localhost/dsh-web:candidate-") {
		t.Errorf("unexpected candidate tag")
	}
	for tag := range fe.images {
		if strings.HasPrefix(tag, "localhost/dsh-web:candidate-") {
			t.Errorf("candidate tag %s was not removed", tag)
		}
	}
	summaries := readRunSummaries(t, filepath.Join(stateDir, "runs.jsonl"))
	if resultByName(t, summaries[0], "dsh")["status"] != "failed" {
		t.Errorf("summaries = %#v", summaries)
	}
}

func assertRollbackDryRun(t *testing.T, fe *fakeExecutor, stdout, stateDir string) {
	t.Helper()
	if !strings.Contains(stdout, "would restore "+openCodeStable+" from cccccccccccc to dddddddddddd") {
		t.Errorf("dry-run stdout = %s", stdout)
	}
	if len(fe.commandCalls("podman", "tag")) != 0 {
		t.Errorf("dry-run rollback tagged image")
	}
	if _, err := os.Stat(filepath.Join(stateDir, "runs.jsonl")); !os.IsNotExist(err) {
		t.Errorf("dry-run wrote runs.jsonl")
	}
}

func assertRollbackSuccess(t *testing.T, fe *fakeExecutor, stdout, stateDir, newID, oldID string) {
	t.Helper()
	if !strings.Contains(stdout, "rolled back "+openCodeStable+": cccccccccccc -> dddddddddddd") {
		t.Errorf("stdout = %s", stdout)
	}
	if fe.currentImage(openCodeStable) != oldID {
		t.Errorf("stable tag = %q, want old image", fe.currentImage(openCodeStable))
	}
	state := readJSONMap(t, filepath.Join(stateDir, "state.json"))
	entry := state["services"].(map[string]any)["opencode"].(map[string]any)
	if entry["current"].(map[string]any)["image_id"] != oldID || entry["previous"].(map[string]any)["image_id"] != newID {
		t.Errorf("state not swapped: %#v", entry)
	}
	summaries := readRunSummaries(t, filepath.Join(stateDir, "runs.jsonl"))
	if len(summaries) != 1 {
		t.Fatalf("summaries = %#v", summaries)
	}
	assertMapFields(t, "rollback result", resultByName(t, summaries[0], "opencode"), map[string]any{
		"status":  "rolled_back",
		"message": "rollback completed",
		"from":    newID,
		"to":      oldID,
		"version": "1.0",
	})
	// The original script classifies rolled_back summaries as failed even for
	// an explicit successful --rollback invocation.
	if summaries[0]["ok"] != false {
		t.Errorf("summary ok = %v, want false", summaries[0]["ok"])
	}
}

func assertRollbackMissingPrevious(t *testing.T, stdout, emptyDir string) {
	t.Helper()
	if !strings.Contains(stdout, "[ERROR] [dsh] no previous image recorded for rollback") {
		t.Errorf("stdout = %s", stdout)
	}
	summaries := readRunSummaries(t, filepath.Join(emptyDir, "runs.jsonl"))
	if resultByName(t, summaries[0], "dsh")["status"] != "failed" {
		t.Errorf("summaries = %#v", summaries)
	}
}

func TestRollbackSuccessDryRunAndMissingPrevious(t *testing.T) {
	newID := repeatID("c")
	oldID := repeatID("d")
	home := t.TempDir()
	stateDir := filepath.Join(home, "state")
	envPath := filepath.Join(home, "image-update.env")
	writeTestFile(t, envPath, "", 0o600)
	stateJSON := `{
  "version": 1,
  "services": {
    "opencode": {
      "current": {"image_id": "` + newID + `", "version": "2.0", "source": "src-new", "tag": "localhost/opencode-dev:release-cccccccccccc", "updated_at": "t2"},
      "previous": {"image_id": "` + oldID + `", "version": "1.0", "source": "src-old", "tag": "localhost/opencode-dev:release-dddddddddddd", "updated_at": "t1"},
      "retained_tags": ["localhost/opencode-dev:release-cccccccccccc", "localhost/opencode-dev:release-dddddddddddd"]
    }
  }
}`
	writeTestFile(t, filepath.Join(stateDir, "state.json"), stateJSON, 0o600)
	fe := newFakeExecutor()
	fe.images[openCodeStable] = newID
	fe.images["localhost/opencode-dev:release-dddddddddddd"] = oldID

	// Dry-run prints the plan and changes nothing.
	code, stdout, stderr := runImageUpdate(t, fe, nil, home,
		"--state-dir", stateDir, "--env-file", envPath, "--rollback", "opencode", "--dry-run")
	if code != 0 {
		t.Fatalf("dry-run code = %d, stderr = %s", code, stderr)
	}
	assertRollbackDryRun(t, fe, stdout, stateDir)

	code, stdout, stderr = runImageUpdate(t, fe, nil, home,
		"--state-dir", stateDir, "--env-file", envPath, "--rollback", "opencode")
	if code != 0 {
		t.Fatalf("rollback code = %d, stderr = %s, stdout = %s", code, stderr, stdout)
	}
	assertRollbackSuccess(t, fe, stdout, stateDir, newID, oldID)

	emptyDir := filepath.Join(home, "empty-state")
	code, stdout, stderr = runImageUpdate(t, fe, nil, home,
		"--state-dir", emptyDir, "--env-file", envPath, "--rollback", "dsh")
	if code != 1 {
		t.Fatalf("missing previous code = %d, stderr = %s", code, stderr)
	}
	assertRollbackMissingPrevious(t, stdout, emptyDir)
}

func assertSingleRetainedTag(t *testing.T, label string, entry map[string]any, want string) {
	t.Helper()
	retained := entry["retained_tags"].([]any)
	if len(retained) != 1 || retained[0] != want {
		t.Errorf("%s retained tags = %#v", label, retained)
	}
}

func assertCleanupPruneResult(t *testing.T, fe *fakeExecutor, stdout, stderr, stateDir string) {
	t.Helper()
	requireContainsAll(t, "stdout", stdout, []string{
		"unchanged: v1 is already installed as eeeeeeeeeeee",
		"pruned old image tag ghcr.io/anomalyco/opencode:old",
		"pruned old image tag localhost/dsh-web:release-stale",
		"pruned old image tag localhost/opencode-dev:release-stale",
		"pruned old image tag localhost/otari-release:dead",
		"could not remove old image tag localhost/opencode-dev:candidate-keep (still in use?)",
		"cleanup: removed 4 old tags; dangling images 2 -> 0",
	})
	if stderr != "" {
		t.Errorf("unexpected stderr: %s", stderr)
	}
	for _, gone := range []string{
		"ghcr.io/anomalyco/opencode:old", "localhost/dsh-web:release-stale",
		"localhost/opencode-dev:release-stale", "localhost/otari-release:dead",
	} {
		if fe.hasImage(gone) {
			t.Errorf("stale tag %s should have been removed", gone)
		}
	}
	for _, kept := range []string{
		openCodeStable, "localhost/opencode-dev:release-eeeeeeeeeeee",
		"localhost/opencode-dev:release-ffffffffffff", "localhost/opencode-dev:candidate-keep",
		"ghcr.io/anomalyco/opencode:v1", "ghcr.io/anomalyco/opencode:v0",
		"ghcr.io/other/image:1", dshStable, "localhost/dsh-web:release-dsh",
	} {
		if !fe.hasImage(kept) {
			t.Errorf("tag %s should have been kept", kept)
		}
	}
	if len(fe.commandCalls("podman", "image", "prune", "-f")) != 1 {
		t.Errorf("image prune was not invoked once")
	}
	state := readJSONMap(t, filepath.Join(stateDir, "state.json"))
	services := state["services"].(map[string]any)
	assertSingleRetainedTag(t, "opencode", services["opencode"].(map[string]any), "localhost/opencode-dev:release-ffffffffffff")
	assertSingleRetainedTag(t, "dsh", services["dsh"].(map[string]any), "localhost/dsh-web:release-dsh")
	cleanup := resultByName(t, readRunSummaries(t, filepath.Join(stateDir, "runs.jsonl"))[0], "cleanup")
	assertMapFields(t, "cleanup result", cleanup, map[string]any{
		"status":          "cleaned",
		"pruned_tags":     float64(4),
		"dangling_before": float64(2),
		"dangling_after":  float64(0),
	})
}

func TestCleanupPrunesStaleTagsAndFiltersRetained(t *testing.T) {
	currentID := repeatID("e")
	previousID := repeatID("f")
	dshID := repeatID("1")
	home := t.TempDir()
	stateDir := filepath.Join(home, "state")
	envPath := filepath.Join(home, "image-update.env")
	writeTestFile(t, envPath, "OPENCODE_PIN=ghcr.io/anomalyco/opencode:v1\n", 0o600)
	stateJSON := `{
  "version": 1,
  "services": {
    "opencode": {
      "current": {"image_id": "` + currentID + `", "version": "v1", "source": "ghcr.io/anomalyco/opencode:v1", "tag": "localhost/opencode-dev:release-eeeeeeeeeeee", "updated_at": "t2"},
      "previous": {"image_id": "` + previousID + `", "version": "v0", "source": "ghcr.io/anomalyco/opencode:v0", "tag": "localhost/opencode-dev:release-ffffffffffff", "updated_at": "t1"},
      "retained_tags": ["localhost/opencode-dev:release-ffffffffffff", "localhost/opencode-dev:release-stale"]
    },
    "dsh": {
      "current": {"image_id": "` + dshID + `", "version": "rev", "source": "repo@rev", "tag": "localhost/dsh-web:release-dsh", "updated_at": "t2"},
      "retained_tags": ["localhost/opencode-dev:release-stale", "localhost/dsh-web:release-dsh"]
    }
  }
}`
	writeTestFile(t, filepath.Join(stateDir, "state.json"), stateJSON, 0o600)
	fe := newFakeExecutor()
	fe.images[openCodeStable] = currentID
	fe.images["localhost/opencode-dev:release-eeeeeeeeeeee"] = currentID
	fe.images["localhost/opencode-dev:release-ffffffffffff"] = previousID
	fe.images["localhost/opencode-dev:release-stale"] = previousID
	fe.images["localhost/opencode-dev:candidate-keep"] = repeatID("2")
	fe.images["ghcr.io/anomalyco/opencode:v1"] = currentID
	fe.images["ghcr.io/anomalyco/opencode:v0"] = previousID
	fe.images["ghcr.io/anomalyco/opencode:old"] = repeatID("3")
	fe.images["ghcr.io/other/image:1"] = repeatID("4")
	fe.images[dshStable] = dshID
	fe.images["localhost/dsh-web:release-dsh"] = dshID
	fe.images["localhost/dsh-web:release-stale"] = dshID
	fe.images["localhost/otari-release:dead"] = repeatID("5")
	fe.images["localhost/opencode-dev:local"] = currentID
	fe.extraTags = []string{"localhost/opencode-dev:<none>"}
	fe.rmiFail["localhost/opencode-dev:candidate-keep"] = true
	fe.dangling = []string{"d1", "d2"}

	code, stdout, stderr := runImageUpdate(t, fe, nil, home,
		"--state-dir", stateDir, "--env-file", envPath, "--service", "opencode")
	if code != 0 {
		t.Fatalf("code = %d, stderr = %s\nstdout=%s", code, stderr, stdout)
	}
	assertCleanupPruneResult(t, fe, stdout, stderr, stateDir)
}

func TestCleanupPruneFailureFailsRun(t *testing.T) {
	currentID := repeatID("e")
	home := t.TempDir()
	stateDir := filepath.Join(home, "state")
	envPath := filepath.Join(home, "image-update.env")
	writeTestFile(t, envPath, "OPENCODE_PIN=ghcr.io/anomalyco/opencode:v1\n", 0o600)
	stateJSON := `{"version":1,"services":{"opencode":{"current":{"image_id":"` + currentID + `","version":"v1","source":"ghcr.io/anomalyco/opencode:v1","tag":"localhost/opencode-dev:release-eeeeeeeeeeee","updated_at":"t2"},"retained_tags":["localhost/opencode-dev:release-stale"]}}}`
	writeTestFile(t, filepath.Join(stateDir, "state.json"), stateJSON, 0o600)
	fe := newFakeExecutor()
	fe.images[openCodeStable] = currentID
	fe.images["localhost/opencode-dev:release-eeeeeeeeeeee"] = currentID
	fe.images["localhost/opencode-dev:release-stale"] = repeatID("f")
	fe.pruneFail = true
	fe.pruneStderr = "prune boom\n"

	code, stdout, stderr := runImageUpdate(t, fe, nil, home,
		"--state-dir", stateDir, "--env-file", envPath, "--service", "opencode")
	if code != 1 {
		t.Fatalf("code = %d, stderr = %s", code, stderr)
	}
	if !strings.Contains(stdout, "[ERROR] [cleanup] podman image prune failed: prune boom") {
		t.Errorf("stdout = %s", stdout)
	}
	summaries := readRunSummaries(t, filepath.Join(stateDir, "runs.jsonl"))
	if summaries[0]["ok"] != false {
		t.Errorf("summary ok = %v", summaries[0]["ok"])
	}
	if resultByName(t, summaries[0], "cleanup")["status"] != "failed" {
		t.Errorf("cleanup result = %#v", summaries[0])
	}
	// State is only saved after a successful prune.
	state := readJSONMap(t, filepath.Join(stateDir, "state.json"))
	retained := state["services"].(map[string]any)["opencode"].(map[string]any)["retained_tags"].([]any)
	if len(retained) != 1 || retained[0] != "localhost/opencode-dev:release-stale" {
		t.Errorf("state should not have been saved after prune failure: %#v", retained)
	}
}

func testCorruptState(t *testing.T, home, envPath string) {
	t.Helper()
	stateDir := filepath.Join(home, "corrupt-state")
	writeTestFile(t, filepath.Join(stateDir, "state.json"), "{not json", 0o600)
	code, stdout, stderr := runImageUpdate(t, newFakeExecutor(), nil, home,
		"--state-dir", stateDir, "--env-file", envPath)
	if code != 1 {
		t.Fatalf("code = %d, stderr = %s", code, stderr)
	}
	if !strings.Contains(stdout, "[ERROR] cannot read state file "+filepath.Join(stateDir, "state.json")) {
		t.Errorf("stdout = %s", stdout)
	}
	summaries := readRunSummaries(t, filepath.Join(stateDir, "runs.jsonl"))
	result := resultByName(t, summaries[0], "updater")
	if result["status"] != "failed" || summaries[0]["ok"] != false {
		t.Errorf("summaries = %#v", summaries)
	}
	if last := readJSONMap(t, filepath.Join(stateDir, "last-run.json")); last["ok"] != false {
		t.Errorf("last-run = %#v", last)
	}
}

func testStateWrongShape(t *testing.T, home, envPath string) {
	t.Helper()
	stateDir := filepath.Join(home, "bad-shape")
	writeTestFile(t, filepath.Join(stateDir, "state.json"), `{"version":1,"services":[]}`, 0o600)
	code, stdout, _ := runImageUpdate(t, newFakeExecutor(), nil, home,
		"--state-dir", stateDir, "--env-file", envPath)
	if code != 1 || !strings.Contains(stdout, "unexpected state file format") {
		t.Errorf("code=%d stdout=%s", code, stdout)
	}
}

func testMissingPodmanBinary(t *testing.T, home, envPath string) {
	t.Helper()
	stateDir := filepath.Join(home, "missing-bin")
	code, stdout, stderr := runImageUpdate(t, nil, map[string]string{"PODMAN_BIN": "/definitely/not/a/podman"}, home,
		"--state-dir", stateDir, "--env-file", envPath, "--service", "otari")
	if code != 1 {
		t.Fatalf("code = %d, stderr = %s", code, stderr)
	}
	if !strings.Contains(stdout, "[ERROR] [otari] command not found: /definitely/not/a/podman") {
		t.Errorf("stdout = %s", stdout)
	}
}

func testInvalidTimeout(t *testing.T) {
	t.Helper()
	home2 := t.TempDir()
	stateDir := filepath.Join(home2, "invalid-timeout")
	env2 := filepath.Join(home2, "image-update.env")
	writeTestFile(t, env2, "IMAGE_UPDATE_HEALTH_TIMEOUT=bad\nIMAGE_UPDATE_PRUNE=0\n", 0o600)
	fe := newFakeExecutor()
	fe.images[otariStable] = repeatID("1")
	fe.pulled[otariStable] = repeatID("2")
	code, stdout, _ := runImageUpdate(t, fe, nil, home2,
		"--state-dir", stateDir, "--env-file", env2, "--service", "otari")
	if code != 1 {
		t.Fatalf("code = %d, stdout = %s", code, stdout)
	}
	if !strings.Contains(stdout, "[ERROR] [otari] unexpected error: invalid literal for int() with base 10: 'bad'") {
		t.Errorf("stdout = %s", stdout)
	}
}

func testBuildFailure(t *testing.T) {
	t.Helper()
	home2 := t.TempDir()
	stateDir := filepath.Join(home2, "build-fail")
	env2 := filepath.Join(home2, "image-update.env")
	writeTestFile(t, env2, "OPENCODE_PIN=v1.2.3\nIMAGE_UPDATE_PRUNE=0\n", 0o600)
	fe := newFakeExecutor()
	fe.images[openCodeStable] = repeatID("1")
	fe.buildFail = 3
	fe.buildOutput = "line1\nline2\n"
	code, stdout, _ := runImageUpdate(t, fe, nil, home2,
		"--state-dir", stateDir, "--env-file", env2, "--service", "opencode")
	if code != 1 {
		t.Fatalf("code = %d, stdout = %s", code, stdout)
	}
	if !strings.Contains(stdout, "build failed (exit 3, log: "+filepath.Join(stateDir, "build-opencode.log")+")") ||
		!strings.Contains(stdout, "line1") || !strings.Contains(stdout, "line2") {
		t.Errorf("stdout = %s", stdout)
	}
	summaries := readRunSummaries(t, filepath.Join(stateDir, "runs.jsonl"))
	if resultByName(t, summaries[0], "opencode")["status"] != "failed" {
		t.Errorf("summaries = %#v", summaries)
	}
}

func testHelpAndUsageErrors(t *testing.T, home string) {
	t.Helper()
	code, stdout, _ := runImageUpdate(t, newFakeExecutor(), nil, home, "--help")
	if code != 0 || !strings.Contains(stdout, "usage: image-update") || !strings.Contains(stdout, "--rollback") {
		t.Errorf("help code=%d stdout=%s", code, stdout)
	}
	for _, args := range [][]string{
		{"--bogus"},
		{"--rollback", "bad"},
		{"--service", "bad"},
		{"positional"},
	} {
		code, _, stderr := runImageUpdate(t, newFakeExecutor(), nil, home, args...)
		if code != 2 || stderr == "" {
			t.Errorf("args %v: code=%d stderr=%q", args, code, stderr)
		}
	}
}

func TestStateAndCommandErrorsAndCLI(t *testing.T) {
	home := t.TempDir()
	envPath := filepath.Join(home, "image-update.env")
	writeTestFile(t, envPath, "IMAGE_UPDATE_PRUNE=0\n", 0o600)

	t.Run("corrupt state", func(t *testing.T) {
		testCorruptState(t, home, envPath)
	})
	t.Run("state wrong shape", func(t *testing.T) {
		testStateWrongShape(t, home, envPath)
	})
	t.Run("missing podman binary", func(t *testing.T) {
		testMissingPodmanBinary(t, home, envPath)
	})
	t.Run("invalid timeout is unexpected error", func(t *testing.T) {
		testInvalidTimeout(t)
	})
	t.Run("build failure includes log tail", func(t *testing.T) {
		testBuildFailure(t)
	})
	t.Run("help and usage errors", func(t *testing.T) {
		testHelpAndUsageErrors(t, home)
	})
}
