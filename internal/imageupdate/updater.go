package imageupdate

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type preflightFunc func(run *runner, cfg *config, image string) error

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(value string) error {
	switch value {
	case "otari", "opencode", "dsh":
		*s = append(*s, value)
		return nil
	default:
		return fmt.Errorf("invalid choice: %q (choose from 'otari', 'opencode', 'dsh')", value)
	}
}

func contains(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

func isHex(value string, length int) bool {
	if len(value) != length {
		return false
	}
	for _, r := range value {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F') {
			continue
		}
		return false
	}
	return true
}

func shortID(id string) string {
	if len(id) <= 12 {
		return id
	}
	return id[:12]
}

func idOrNone(id string) string {
	if id == "" {
		return "none"
	}
	return id
}

func shortIDOrNone(id string) string {
	if id == "" {
		return "none"
	}
	return shortID(id)
}

func nullableID(id string) any {
	if id == "" {
		return nil
	}
	return id
}

func stableBase(ref string) string {
	idx := strings.LastIndex(ref, ":")
	if idx < 0 {
		return ref
	}
	return ref[:idx]
}

// Run executes one image-update invocation and returns the process exit code.
func Run(args []string, opts Options) int {
	opts = opts.withDefaults()
	stateDefault := defaultStateDir
	if value, ok := opts.LookupEnv("IMAGE_UPDATE_STATE_DIR"); ok {
		stateDefault = value
	}

	fs := flag.NewFlagSet("image-update", flag.ContinueOnError)
	var usage bytes.Buffer
	fs.SetOutput(&usage)
	printUsage := func(w io.Writer) {
		_, _ = fmt.Fprintln(w, "usage: image-update [-h] [--env-file ENV_FILE] [--state-dir STATE_DIR]")
		_, _ = fmt.Fprintln(w, "                     [--service {otari,opencode,dsh}] [--rollback {otari,opencode,dsh}]")
		_, _ = fmt.Fprintln(w, "                     [--dry-run] [--force]")
		_, _ = fmt.Fprintln(w)
		_, _ = fmt.Fprintln(w, "Refresh the Otari, OpenCode and dsh images on the gateway host.")
		_, _ = fmt.Fprintln(w)
		_, _ = fmt.Fprintln(w, "options:")
		_, _ = fmt.Fprintln(w, "  -h, --help            show this help message and exit")
		_, _ = fmt.Fprintf(w, "  --env-file ENV_FILE   pin/config file (default: %s)\n", defaultEnvFile)
		_, _ = fmt.Fprintf(w, "  --state-dir STATE_DIR\n                        state and log directory (default: %s)\n", stateDefault)
		_, _ = fmt.Fprintln(w, "  --service {otari,opencode,dsh}")
		_, _ = fmt.Fprintln(w, "                        only update this service (repeatable; default: all)")
		_, _ = fmt.Fprintln(w, "  --rollback {otari,opencode,dsh}")
		_, _ = fmt.Fprintln(w, "                        restore the recorded previous image for one service")
		_, _ = fmt.Fprintln(w, "  --dry-run             resolve and print the plan without pulling, building or tagging")
		_, _ = fmt.Fprintln(w, "  --force               rebuild local images even when the recorded version is unchanged")
	}
	fs.Usage = func() { printUsage(&usage) }
	envFile := fs.String("env-file", defaultEnvFile, "pin/config file")
	stateDir := fs.String("state-dir", stateDefault, "state and log directory")
	var servicesFlag stringList
	fs.Var(&servicesFlag, "service", "only update this service (repeatable; default: all)")
	rollback := fs.String("rollback", "", "restore the recorded previous image for one service")
	dryRun := fs.Bool("dry-run", false, "resolve and print the plan without pulling, building or tagging")
	force := fs.Bool("force", false, "rebuild local images even when the recorded version is unchanged")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, _ = fmt.Fprint(opts.Stdout, usage.String())
			return 0
		}
		_, _ = fmt.Fprint(opts.Stderr, usage.String())
		return 2
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(opts.Stderr, "usage: image-update [-h] [--env-file ENV_FILE] [--state-dir STATE_DIR] [--service {otari,opencode,dsh}] [--rollback {otari,opencode,dsh}] [--dry-run] [--force]")
		return 2
	}
	if *rollback != "" && *rollback != "otari" && *rollback != "opencode" && *rollback != "dsh" {
		_, _ = fmt.Fprintf(opts.Stderr, "usage: argument --rollback: invalid choice: %q (choose from 'otari', 'opencode', 'dsh')\n", *rollback)
		return 2
	}

	a := newApp(opts)
	cfg, err := newConfig(a, *envFile)
	if err != nil {
		_, _ = fmt.Fprintln(opts.Stderr, "image-update: "+err.Error())
		return 1
	}
	run := newRunner(a, *stateDir, *dryRun)
	st, err := loadState(run)
	if err != nil {
		if isUpdateError(err) {
			run.error(err.Error(), "")
			run.record("updater", "failed", err.Error())
			run.finish()
			return 1
		}
		_, _ = fmt.Fprintln(opts.Stderr, "image-update: "+err.Error())
		return 1
	}

	if *rollback != "" {
		out, err := a.rollbackService(run, cfg, st, *rollback)
		if err != nil {
			if isUpdateError(err) {
				run.error(err.Error(), *rollback)
				run.record(*rollback, "failed", err.Error())
				run.finish()
				return 1
			}
			_, _ = fmt.Fprintln(opts.Stderr, "image-update: "+err.Error())
			return 1
		}
		run.record(*rollback, out.status, "rollback completed", out.fields...)
		run.finish()
		return 0
	}

	services := []string(servicesFlag)
	if len(services) == 0 {
		services = []string{"otari", "opencode", "dsh"}
	}
	if *force && contains(services, "opencode") {
		if entry := getService(st, "opencode"); entry != nil && entry.Current != nil {
			entry.Current.Version = ""
		}
	}
	if *force && contains(services, "dsh") {
		if entry := getService(st, "dsh"); entry != nil && entry.Current != nil {
			entry.Current.Version = ""
		}
	}

	failed := false
	for _, service := range services {
		var out *outcome
		var serviceErr error
		switch service {
		case "otari":
			out, serviceErr = a.updateOtari(run, cfg, st)
		case "opencode":
			out, serviceErr = a.updateOpenCode(run, cfg, st)
		case "dsh":
			out, serviceErr = a.updateDsh(run, cfg, st)
		}
		if serviceErr != nil {
			failed = true
			if isUpdateError(serviceErr) {
				status := "failed"
				if isRolledBack(serviceErr) {
					status = "rolled_back"
				}
				run.error(serviceErr.Error(), service)
				run.record(service, status, serviceErr.Error())
			} else {
				message := "unexpected error: " + serviceErr.Error()
				run.error(message, service)
				run.record(service, "failed", message)
			}
			continue
		}
		run.record(service, out.status, "ok", out.fields...)
	}

	prune := strings.ToLower(strings.TrimSpace(cfg.get("IMAGE_UPDATE_PRUNE", "1")))
	switch prune {
	case "0", "false", "no", "off":
		run.info("cleanup skipped (IMAGE_UPDATE_PRUNE is disabled)", "")
	default:
		out, cleanupErr := a.cleanupImages(run, cfg, st)
		if cleanupErr != nil {
			failed = true
			if isUpdateError(cleanupErr) {
				run.error(cleanupErr.Error(), "cleanup")
				run.record("cleanup", "failed", cleanupErr.Error())
			} else {
				message := "unexpected error: " + cleanupErr.Error()
				run.error(message, "cleanup")
				run.record("cleanup", "failed", message)
			}
		} else {
			run.record("cleanup", out.status, "ok", out.fields...)
		}
	}
	run.finish()
	if failed {
		return 1
	}
	return 0
}

func (a *app) snapshotTag(run *runner, cfg *config, service string, st *state, imageID, tag string) error {
	if imageID == "" || tag == "" {
		return nil
	}
	if err := a.tagImage(cfg, imageID, tag); err != nil {
		return err
	}
	entry := ensureService(st, service)
	if entry.RetainedTags == nil {
		entry.RetainedTags = []string{}
	}
	for _, existing := range entry.RetainedTags {
		if existing == tag {
			return nil
		}
	}
	entry.RetainedTags = append(entry.RetainedTags, tag)
	return nil
}

func (a *app) pruneTags(run *runner, cfg *config, service string, st *state, keep []string) error {
	entry := ensureService(st, service)
	keepSet := make(map[string]bool, len(keep))
	for _, tag := range keep {
		keepSet[tag] = true
	}
	var remaining []string
	for _, tag := range entry.RetainedTags {
		if keepSet[tag] {
			remaining = append(remaining, tag)
			continue
		}
		ok, err := a.removeTag(cfg, tag)
		if err != nil {
			return err
		}
		if ok {
			run.info("pruned old image tag "+tag, service)
		} else {
			remaining = append(remaining, tag)
		}
	}
	combined := make([]string, 0, len(keep)+len(remaining))
	seen := make(map[string]bool, len(keep)+len(remaining))
	for _, tag := range append(append([]string{}, keep...), remaining...) {
		if !seen[tag] {
			seen[tag] = true
			combined = append(combined, tag)
		}
	}
	entry.RetainedTags = combined
	return nil
}

func (a *app) restartOtariAndCheck(run *runner, cfg *config) error {
	if err := a.restartUnit(run, cfg, "otari.service"); err != nil {
		return err
	}
	healthTimeout, err := cfg.healthTimeout()
	if err != nil {
		return err
	}
	return a.waitHTTP(cfg.otariHealth(), time.Duration(healthTimeout)*time.Second, http.MethodGet, nil)
}

// resolveOtariDesired resolves the Otari image reference from the configured
// pin: a digest, a full image reference, or the rolling stable tag.
func resolveOtariDesired(cfg *config) (pin, desired string) {
	pin = strings.TrimSpace(cfg.get("OTARI_PIN", ""))
	switch {
	case strings.HasPrefix(pin, "sha256:"):
		desired = "docker.io/mzdotai/otari@" + pin
	case isHex(pin, 64):
		desired = "docker.io/mzdotai/otari@sha256:" + strings.ToLower(pin)
	case pin != "":
		desired = pin
	default:
		desired = otariStable
	}
	return pin, desired
}

// prepareOtariCandidate snapshots the previous image and pulls or tags the
// desired Otari image into the stable tag.
func (a *app) prepareOtariCandidate(run *runner, cfg *config, service string, st *state, oldID, desired string) (oldTag, newID, newTag string, err error) {
	if oldID != "" {
		oldTag = "localhost/otari-release:" + shortID(oldID)
		if err := a.snapshotTag(run, cfg, service, st, oldID, oldTag); err != nil {
			return "", "", "", err
		}
	}
	if desired != otariStable {
		if err := a.pullImage(run, cfg, desired); err != nil {
			return "", "", "", err
		}
		pinnedID, err := a.getImageID(cfg, desired, false)
		if err != nil {
			return "", "", "", err
		}
		if err := a.tagImage(cfg, pinnedID, otariStable); err != nil {
			return "", "", "", err
		}
	} else if err := a.pullImage(run, cfg, otariStable); err != nil {
		return "", "", "", err
	}
	newID, err = a.getImageID(cfg, otariStable, false)
	if err != nil {
		return "", "", "", err
	}
	newTag = "localhost/otari-release:" + shortID(newID)
	if err := a.snapshotTag(run, cfg, service, st, newID, newTag); err != nil {
		return "", "", "", err
	}
	return oldTag, newID, newTag, nil
}

// cleanupFailedOtariCandidate restores the stable tag and drops the candidate
// snapshot after a candidate preflight failure.
func (a *app) cleanupFailedOtariCandidate(run *runner, cfg *config, service, oldID, newTag string, preflightErr error) error {
	if !isUpdateError(preflightErr) {
		return preflightErr
	}
	if oldID != "" {
		if tagErr := a.tagImage(cfg, oldID, otariStable); tagErr != nil {
			return tagErr
		}
		run.warn(fmt.Sprintf("restored %s tag to %s", otariStable, shortID(oldID)), service)
	} else {
		if _, removeErr := a.removeTag(cfg, otariStable); removeErr != nil {
			return removeErr
		}
	}
	if _, removeErr := a.removeTag(cfg, newTag); removeErr != nil {
		return removeErr
	}
	return preflightErr
}

// restoreOtariAfterRestartFailure tags and restarts the previous Otari image
// when a health-checked restart of the candidate fails.
func (a *app) restoreOtariAfterRestartFailure(run *runner, cfg *config, oldID string, healthErr error) error {
	if !isUpdateError(healthErr) {
		return healthErr
	}
	if oldID == "" {
		return newUpdateError(healthErr.Error() + "; no previous Otari image to roll back to")
	}
	if err := a.tagImage(cfg, oldID, otariStable); err != nil {
		return err
	}
	if rollbackErr := a.restartOtariAndCheck(run, cfg); rollbackErr != nil {
		if !isUpdateError(rollbackErr) {
			return rollbackErr
		}
		return newUpdateError(healthErr.Error() + "; rollback to " + shortID(oldID) +
			" also failed: " + rollbackErr.Error())
	}
	return &updateError{
		message:    healthErr.Error() + "; rolled back otari.service to " + shortID(oldID),
		rolledBack: true,
	}
}

func (a *app) updateOtari(run *runner, cfg *config, st *state) (*outcome, error) {
	service := "otari"
	pin, desired := resolveOtariDesired(cfg)
	entry := getService(st, service)
	var oldCurrent *imageState
	if entry != nil {
		oldCurrent = entry.Current
	}
	oldID, err := a.getImageID(cfg, otariStable, true)
	if err != nil {
		return nil, err
	}
	if run.dryRun {
		run.info(fmt.Sprintf("would pull %s, preflight and restart otari.service (current image %s)",
			desired, idOrNone(oldID)), service)
		return &outcome{status: "planned", fields: []field{
			{Key: "from", Value: nullableID(oldID)},
			{Key: "to", Value: nil},
		}}, nil
	}

	oldTag, newID, newTag, err := a.prepareOtariCandidate(run, cfg, service, st, oldID, desired)
	if err != nil {
		return nil, err
	}

	version := pin
	if version == "" {
		version = "latest"
	}

	if newID == oldID {
		if oldCurrent == nil || oldCurrent.ImageID != newID {
			if entry == nil {
				entry = &serviceState{}
			}
			entry.Current = &imageState{
				ImageID:   newID,
				Version:   version,
				Source:    desired,
				Tag:       newTag,
				UpdatedAt: a.nowISO(),
			}
		}
		if err := a.pruneTags(run, cfg, service, st, stateKeepTags(entry)); err != nil {
			return nil, err
		}
		if err := saveState(run, st); err != nil {
			return nil, err
		}
		run.info(fmt.Sprintf("unchanged: %s is already %s", otariStable, shortID(newID)), service)
		return &outcome{status: "unchanged", fields: []field{
			{Key: "from", Value: nullableID(oldID)},
			{Key: "to", Value: newID},
		}}, nil
	}

	if err := a.preflightOtari(run, cfg, newTag); err != nil {
		return nil, a.cleanupFailedOtariCandidate(run, cfg, service, oldID, newTag, err)
	}

	newCurrent := &imageState{
		ImageID:   newID,
		Version:   version,
		Source:    desired,
		Tag:       newTag,
		UpdatedAt: a.nowISO(),
	}

	if healthErr := a.restartOtariAndCheck(run, cfg); healthErr != nil {
		return nil, a.restoreOtariAfterRestartFailure(run, cfg, oldID, healthErr)
	}

	previous := a.buildPrevious(oldCurrent, oldID, otariStable, oldTag)
	stateEntry := ensureService(st, service)
	stateEntry.Current = newCurrent
	stateEntry.Previous = previous
	if err := a.pruneTags(run, cfg, service, st, stateKeepTags(stateEntry)); err != nil {
		return nil, err
	}
	if err := saveState(run, st); err != nil {
		return nil, err
	}
	run.info(fmt.Sprintf("updated: %s -> %s", shortIDOrNone(oldID), shortID(newID)), service)
	return &outcome{status: "updated", fields: []field{
		{Key: "from", Value: nullableID(oldID)},
		{Key: "to", Value: newID},
		{Key: "version", Value: newCurrent.Version},
	}}, nil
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
		return &outcome{status: "planned", fields: []field{
			{Key: "from", Value: nullableID(oldID)},
			{Key: "to", Value: nil},
			{Key: "version", Value: version},
		}}, nil
	}
	if oldID != "" && oldCurrent != nil && oldCurrent.Version == version &&
		oldCurrent.Source == source && oldCurrent.ImageID == oldID {
		run.info(fmt.Sprintf("unchanged: %s is already installed as %s", version, shortID(oldID)), service)
		return &outcome{status: "unchanged", fields: []field{
			{Key: "from", Value: nullableID(oldID)},
			{Key: "to", Value: oldID},
			{Key: "version", Value: version},
		}}, nil
	}

	candidate, newID, err := a.buildLocalCandidate(run, cfg, service, stable, spec, preflight)
	if err != nil {
		return nil, err
	}

	if oldID == newID {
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
		return &outcome{status: "unchanged", fields: []field{
			{Key: "from", Value: nullableID(oldID)},
			{Key: "to", Value: newID},
			{Key: "version", Value: version},
		}}, nil
	}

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
	return &outcome{status: "updated", fields: []field{
		{Key: "from", Value: nullableID(oldID)},
		{Key: "to", Value: newID},
		{Key: "version", Value: version},
	}}, nil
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

func (a *app) rollbackService(run *runner, cfg *config, st *state, service string) (*outcome, error) {
	stable := map[string]string{
		"otari":    otariStable,
		"opencode": openCodeStable,
		"dsh":      dshStable,
	}[service]
	entry := getService(st, service)
	var current, previous *imageState
	if entry != nil {
		current = entry.Current
		previous = entry.Previous
	}
	if previous == nil || previous.ImageID == "" {
		return nil, newUpdateError("no previous image recorded for rollback")
	}
	if run.dryRun {
		fromDisplay := "none"
		var fromValue any
		if current != nil {
			fromDisplay = shortIDOrNone(current.ImageID)
			fromValue = nullableID(current.ImageID)
		}
		run.info(fmt.Sprintf("would restore %s from %s to %s",
			stable, fromDisplay, shortID(previous.ImageID)), service)
		return &outcome{status: "planned", fields: []field{
			{Key: "from", Value: fromValue},
			{Key: "to", Value: previous.ImageID},
			{Key: "version", Value: previous.Version},
		}}, nil
	}

	target := previous.Tag
	if target == "" {
		target = previous.ImageID
	}
	exists, err := a.getImageID(cfg, target, true)
	if err != nil {
		return nil, err
	}
	if exists == "" {
		return nil, newUpdateError(fmt.Sprintf("previous image %s is no longer available", target))
	}
	oldID := ""
	if current != nil {
		oldID = current.ImageID
	}
	if err := a.tagImage(cfg, target, stable); err != nil {
		return nil, err
	}

	if service == "otari" {
		if healthErr := a.restartOtariAndCheck(run, cfg); healthErr != nil {
			if !isUpdateError(healthErr) {
				return nil, healthErr
			}
			if oldID != "" {
				if err := a.tagImage(cfg, oldID, stable); err != nil {
					return nil, err
				}
				if restoreErr := a.restartOtariAndCheck(run, cfg); restoreErr != nil {
					if !isUpdateError(restoreErr) {
						return nil, restoreErr
					}
					return nil, newUpdateError("rollback failed: " + healthErr.Error() +
						"; restoring previous state also failed: " + restoreErr.Error())
				}
			}
			return nil, newUpdateError("rollback failed; restored previous image: " + healthErr.Error())
		}
	}

	stateEntry := ensureService(st, service)
	stateEntry.Current = previous
	stateEntry.Previous = current
	if err := saveState(run, st); err != nil {
		return nil, err
	}
	run.info(fmt.Sprintf("rolled back %s: %s -> %s",
		stable, shortIDOrNone(oldID), shortID(previous.ImageID)), service)
	return &outcome{status: "rolled_back", fields: []field{
		{Key: "from", Value: nullableID(oldID)},
		{Key: "to", Value: previous.ImageID},
		{Key: "version", Value: previous.Version},
	}}, nil
}

func (a *app) listImageTags(run *runner, cfg *config) ([]string, error) {
	res, err := a.podman(cfg, []string{"images", "--format", "{{.Repository}}:{{.Tag}}"}, 60*time.Second, true)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool)
	var tags []string
	for _, line := range strings.Split(res.Stdout, "\n") {
		tag := strings.TrimSpace(line)
		if tag == "" || strings.Contains(tag, "<none>") {
			continue
		}
		if !seen[tag] {
			seen[tag] = true
			tags = append(tags, tag)
		}
	}
	sort.Strings(tags)
	return tags, nil
}

func (a *app) countDanglingImages(run *runner, cfg *config) (int, error) {
	res, err := a.podman(cfg, []string{"images", "--filter", "dangling=true", "--format", "{{.ID}}"}, 60*time.Second, true)
	if err != nil {
		return 0, err
	}
	count := 0
	for _, line := range strings.Split(res.Stdout, "\n") {
		if strings.TrimSpace(line) != "" {
			count++
		}
	}
	return count, nil
}

func cleanupKeepImages(st *state) (keepTags, keepBases map[string]bool) {
	keepTags = make(map[string]bool)
	keepBases = make(map[string]bool)
	for _, entry := range st.Services {
		if entry == nil {
			continue
		}
		for _, item := range []*imageState{entry.Current, entry.Previous} {
			if item == nil {
				continue
			}
			if item.Tag != "" {
				keepTags[item.Tag] = true
			}
			if strings.HasPrefix(item.Source, openCodeBasePrefix) {
				keepBases[item.Source] = true
			}
		}
	}
	return keepTags, keepBases
}

func staleManagedTags(tags []string, keepTags, keepBases map[string]bool) []string {
	var stale []string
	for _, tag := range tags {
		if keepTags[tag] {
			continue
		}
		managed := false
		for _, prefix := range managedTagPrefixes {
			if strings.HasPrefix(tag, prefix) {
				managed = true
				break
			}
		}
		if managed {
			stale = append(stale, tag)
		} else if len(keepBases) > 0 && strings.HasPrefix(tag, openCodeBasePrefix) && !keepBases[tag] {
			stale = append(stale, tag)
		}
	}
	return stale
}

func (a *app) removeStaleTags(run *runner, cfg *config, stale []string) ([]string, error) {
	var removed []string
	for _, tag := range stale {
		ok, err := a.removeTag(cfg, tag)
		if err != nil {
			return nil, err
		}
		if ok {
			removed = append(removed, tag)
			run.info("pruned old image tag "+tag, "")
		} else {
			run.warn(fmt.Sprintf("could not remove old image tag %s (still in use?)", tag), "")
		}
	}
	return removed, nil
}

func forgetRemovedRetainedTags(st *state, removed []string) {
	if len(removed) == 0 {
		return
	}
	removedSet := make(map[string]bool, len(removed))
	for _, tag := range removed {
		removedSet[tag] = true
	}
	for _, entry := range st.Services {
		if entry == nil || len(entry.RetainedTags) == 0 {
			continue
		}
		filtered := make([]string, 0, len(entry.RetainedTags))
		for _, tag := range entry.RetainedTags {
			if !removedSet[tag] {
				filtered = append(filtered, tag)
			}
		}
		entry.RetainedTags = filtered
	}
}

func (a *app) cleanupImages(run *runner, cfg *config, st *state) (*outcome, error) {
	keepTags, keepBases := cleanupKeepImages(st)
	tags, err := a.listImageTags(run, cfg)
	if err != nil {
		return nil, err
	}
	stale := staleManagedTags(tags, keepTags, keepBases)
	danglingBefore, err := a.countDanglingImages(run, cfg)
	if err != nil {
		return nil, err
	}
	if run.dryRun {
		if len(stale) > 0 {
			run.info("would prune old tags: "+strings.Join(stale, ", "), "")
		}
		run.info(fmt.Sprintf("would prune dangling images (%d currently dangling)", danglingBefore), "")
		return &outcome{status: "planned", fields: []field{
			{Key: "pruned_tags", Value: len(stale)},
			{Key: "dangling_before", Value: danglingBefore},
		}}, nil
	}

	removed, err := a.removeStaleTags(run, cfg, stale)
	if err != nil {
		return nil, err
	}
	forgetRemovedRetainedTags(st, removed)

	res, err := a.podman(cfg, []string{"image", "prune", "-f"}, 300*time.Second, false)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		detail := lastRunes(combinedDetail(res), 1200)
		return nil, newUpdateError("podman image prune failed: " + detail)
	}
	danglingAfter, err := a.countDanglingImages(run, cfg)
	if err != nil {
		return nil, err
	}
	if err := saveState(run, st); err != nil {
		return nil, err
	}
	run.info(fmt.Sprintf("cleanup: removed %d old tags; dangling images %d -> %d",
		len(removed), danglingBefore, danglingAfter), "")
	return &outcome{status: "cleaned", fields: []field{
		{Key: "pruned_tags", Value: len(removed)},
		{Key: "dangling_before", Value: danglingBefore},
		{Key: "dangling_after", Value: danglingAfter},
	}}, nil
}
