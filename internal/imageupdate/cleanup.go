package imageupdate

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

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
