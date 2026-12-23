package imageupdate

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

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
		return a.recordUnchangedOtari(run, cfg, service, st, entry, oldCurrent, oldID, newID, version, desired, newTag)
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

func (a *app) recordUnchangedOtari(run *runner, cfg *config, service string, st *state, entry *serviceState, oldCurrent *imageState, oldID, newID, version, desired, newTag string) (*outcome, error) {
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
