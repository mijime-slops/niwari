package imageupdate

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"time"
)

func versionOutcome(status string, from, to any, version string) *outcome {
	return &outcome{status: status, fields: []field{
		{Key: "from", Value: from},
		{Key: "to", Value: to},
		{Key: "version", Value: version},
	}}
}

func (a *app) updateLocalImage(run *runner, cfg *config, st *state, service, stable, version, source string, spec buildSpec, preflight preflightFunc) (*outcome, error) {
	entry := getService(st, service)
	var oldCurrent *imageState
	if entry != nil {
		oldCurrent = entry.Current
	}
	oldID, err := a.getImageID(cfg, stable, true)
	if err != nil {
		return nil, err
	}
	if run.dryRun {
		run.info(fmt.Sprintf("would build %s as a candidate, preflight it and promote to %s (current image %s)",
			source, stable, idOrNone(oldID)), service)
		return versionOutcome("planned", nullableID(oldID), nil, version), nil
	}
	if oldID != "" && oldCurrent != nil && oldCurrent.Version == version &&
		oldCurrent.Source == source && oldCurrent.ImageID == oldID {
		run.info(fmt.Sprintf("unchanged: %s is already installed as %s", version, shortID(oldID)), service)
		return versionOutcome("unchanged", nullableID(oldID), oldID, version), nil
	}

	candidate, newID, err := a.buildLocalCandidate(run, cfg, service, stable, spec, preflight)
	if err != nil {
		return nil, err
	}
	if oldID == newID {
		return a.recordIdenticalLocalImage(run, cfg, st, service, stable, version, source, candidate, oldID, newID, entry, oldCurrent)
	}
	return a.promoteLocalImage(run, cfg, st, service, stable, version, source, candidate, oldID, newID, oldCurrent)
}

func (a *app) recordIdenticalLocalImage(run *runner, cfg *config, st *state, service, stable, version, source, candidate, oldID, newID string, entry *serviceState, oldCurrent *imageState) (*outcome, error) {
	if _, err := a.removeTag(cfg, candidate); err != nil {
		return nil, err
	}
	if oldCurrent == nil || oldCurrent.ImageID != newID {
		if entry == nil {
			entry = &serviceState{}
		}
		entry.Current = &imageState{
			ImageID:   newID,
			Version:   version,
			Source:    source,
			Tag:       stableBase(stable) + ":release-" + shortID(newID),
			UpdatedAt: a.nowISO(),
		}
	}
	if err := a.pruneTags(run, cfg, service, st, stateKeepTags(entry)); err != nil {
		return nil, err
	}
	if err := saveState(run, st); err != nil {
		return nil, err
	}
	run.info(fmt.Sprintf("unchanged: rebuilt image is identical (%s)", shortID(newID)), service)
	return versionOutcome("unchanged", nullableID(oldID), newID, version), nil
}

func (a *app) promoteLocalImage(run *runner, cfg *config, st *state, service, stable, version, source, candidate, oldID, newID string, oldCurrent *imageState) (*outcome, error) {
	newTag := stableBase(stable) + ":release-" + shortID(newID)
	oldTag := ""
	if oldID != "" {
		oldTag = stableBase(stable) + ":release-" + shortID(oldID)
		if err := a.snapshotTag(run, cfg, service, st, oldID, oldTag); err != nil {
			return nil, err
		}
	}
	if err := a.snapshotTag(run, cfg, service, st, newID, newTag); err != nil {
		return nil, err
	}
	if err := a.tagImage(cfg, newID, stable); err != nil {
		return nil, err
	}
	if candidate != newTag {
		if _, err := a.removeTag(cfg, candidate); err != nil {
			return nil, err
		}
	}

	newCurrent := &imageState{
		ImageID:   newID,
		Version:   version,
		Source:    source,
		Tag:       newTag,
		UpdatedAt: a.nowISO(),
	}
	previous := a.buildPrevious(oldCurrent, oldID, stable, oldTag)
	stateEntry := ensureService(st, service)
	stateEntry.Current = newCurrent
	stateEntry.Previous = previous
	if err := a.pruneTags(run, cfg, service, st, stateKeepTags(stateEntry)); err != nil {
		return nil, err
	}
	if err := saveState(run, st); err != nil {
		return nil, err
	}
	run.info(fmt.Sprintf("updated: %s -> %s (%s); running containers keep their current image, next cold start uses the new one",
		shortIDOrNone(oldID), shortID(newID), version), service)
	return versionOutcome("updated", nullableID(oldID), newID, version), nil
}

// buildLocalCandidate builds a uniquely tagged candidate image, resolves its
// ID and runs the preflight check. Failed update candidates are removed.
func (a *app) buildLocalCandidate(run *runner, cfg *config, service, stable string, spec buildSpec, preflight preflightFunc) (candidate, newID string, err error) {
	random, err := randomHex(16)
	if err != nil {
		return "", "", err
	}
	candidate = stableBase(stable) + ":candidate-" + random[:10]
	buildArgs := []string{cfg.podman(), "build", "-f", filepath.Join(spec.context, "deploy", spec.file)}
	for _, arg := range spec.args {
		buildArgs = append(buildArgs, "--build-arg", arg.key+"="+arg.value)
	}
	buildArgs = append(buildArgs, "-t", candidate, spec.context)

	buildErr := a.runBuild(run, cfg, service, buildArgs)
	if buildErr == nil {
		newID, buildErr = a.getImageID(cfg, candidate, false)
	}
	if buildErr == nil {
		buildErr = preflight(run, cfg, candidate)
	}
	if buildErr != nil {
		if isUpdateError(buildErr) {
			if _, err := a.removeTag(cfg, candidate); err != nil {
				return candidate, "", err
			}
		}
		return candidate, "", buildErr
	}
	return candidate, newID, nil
}

func (a *app) resolveOpenCode(cfg *config) (string, string, error) {
	pin := strings.TrimSpace(cfg.get("OPENCODE_PIN", ""))
	if pin != "" {
		if strings.ContainsAny(pin, "/@:") {
			base := pin
			var version string
			if _, after, ok := strings.Cut(pin, "@"); ok {
				version = after
			} else {
				idx := strings.LastIndex(pin, ":")
				version = pin[idx+1:]
			}
			return version, base, nil
		}
		version := strings.TrimPrefix(pin, "v")
		return version, openCodeBasePrefix + version, nil
	}

	headers := map[string]string{
		"Accept":     "application/vnd.github+json",
		"User-Agent": "niwari-image-update",
	}
	if token := cfg.get("GITHUB_TOKEN", ""); token != "" {
		headers["Authorization"] = "Bearer " + token
	}
	apiURL := a.opts.OpenCodeURL
	if apiURL == "" {
		apiURL = openCodeRepoAPI
	}
	resp, err := a.doRequest(http.MethodGet, apiURL, headers, nil, nil, 30*time.Second)
	if err != nil {
		return "", "", newUpdateError("resolve OpenCode latest release: " + describeRequestError(err))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
		return "", "", newUpdateError(fmt.Sprintf("resolve OpenCode latest release: HTTP Error %d: %s",
			resp.StatusCode, http.StatusText(resp.StatusCode)))
	}
	payload, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if readErr != nil {
		return "", "", newUpdateError("resolve OpenCode latest release: " + readErr.Error())
	}
	var object map[string]any
	if err := json.Unmarshal(payload, &object); err != nil {
		return "", "", newUpdateError("resolve OpenCode latest release: " + err.Error())
	}
	tag := pythonStringOrEmpty(object["tag_name"])
	if tag == "" {
		return "", "", newUpdateError("OpenCode release response has no tag_name")
	}
	version := strings.TrimPrefix(tag, "v")
	return version, openCodeBasePrefix + version, nil
}

func pythonStringOrEmpty(value any) string {
	if value == nil {
		return ""
	}
	if text, ok := value.(string); ok {
		return strings.TrimSpace(text)
	}
	if truthy(value) {
		return strings.TrimSpace(fmt.Sprint(value))
	}
	return ""
}

func truthy(value any) bool {
	switch v := value.(type) {
	case nil:
		return false
	case bool:
		return v
	case string:
		return v != ""
	case float64:
		return v != 0
	case []any:
		return len(v) > 0
	case map[string]any:
		return len(v) > 0
	default:
		return true
	}
}

func (a *app) updateOpenCode(run *runner, cfg *config, st *state) (*outcome, error) {
	version, base, err := a.resolveOpenCode(cfg)
	if err != nil {
		return nil, err
	}
	spec := buildSpec{
		file:    "opencode-dev.Containerfile",
		args:    []buildArg{{key: "OPENCODE_BASE", value: base}},
		context: a.repoRoot(),
	}
	return a.updateLocalImage(run, cfg, st, "opencode", openCodeStable, version, base, spec, a.preflightOpenCode)
}

func (a *app) resolveDsh(cfg *config) (string, string, error) {
	pin := strings.TrimSpace(cfg.get("DSH_PIN", ""))
	if pin != "" {
		if !isHex(pin, 40) {
			return "", "", newUpdateError("DSH_PIN must be a full 40-character git commit")
		}
		commit := strings.ToLower(pin)
		return commit, commit, nil
	}
	res, err := a.runCmd([]string{"git", "ls-remote", cfg.dshRepo(), "HEAD"}, 60*time.Second, true)
	if err != nil {
		return "", "", err
	}
	trimmed := strings.TrimSpace(res.Stdout)
	if trimmed == "" {
		return "", "", newUpdateError("could not resolve HEAD from " + cfg.dshRepo())
	}
	firstLine := strings.Split(trimmed, "\n")[0]
	fields := strings.Fields(firstLine)
	if len(fields) < 1 {
		return "", "", newUpdateError("could not resolve HEAD from " + cfg.dshRepo())
	}
	commit := strings.ToLower(fields[0])
	if !isHex(commit, 40) {
		return "", "", newUpdateError("unexpected git ls-remote output: " + firstRunes(res.Stdout, 200))
	}
	return commit, commit, nil
}

func firstRunes(s string, n int) string {
	runes := []rune(s)
	if len(runes) <= n {
		return s
	}
	return string(runes[:n])
}

func (a *app) updateDsh(run *runner, cfg *config, st *state) (*outcome, error) {
	version, commit, err := a.resolveDsh(cfg)
	if err != nil {
		return nil, err
	}
	repo := cfg.dshRepo()
	args := []buildArg{{key: "DSH_FORK_COMMIT", value: commit}}
	if repo != defaultDshRepo {
		args = append(args, buildArg{key: "DSH_FORK_REPO", value: repo})
	}
	spec := buildSpec{
		file:    "dsh.Containerfile",
		args:    args,
		context: a.repoRoot(),
	}
	return a.updateLocalImage(run, cfg, st, "dsh", dshStable, version, repo+"@"+commit, spec, a.preflightDsh)
}
