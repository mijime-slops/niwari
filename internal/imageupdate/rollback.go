package imageupdate

import "fmt"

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
