package imageupdate

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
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
