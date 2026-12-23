package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/mijime-slops/niwari/internal/deployer"
	"github.com/mijime-slops/niwari/internal/deployer/client"
)

func deployClientCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("deploy", flag.ContinueOnError)
	service := fs.String("service", "", "service name")
	branch := fs.String("branch", "", "source branch to merge into target_branch")
	actor := fs.String("actor", "", "actor recorded in audit log")
	c, _, rest, err := newClient(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 0 {
		return fmt.Errorf("unexpected arguments: %v", rest)
	}
	if *service == "" || *branch == "" {
		return errors.New("--service and --branch are required")
	}
	job, err := c.Deploy(ctx, *service, *branch, *actor)
	if err != nil {
		return err
	}
	fmt.Printf("job %s started for service %s branch %s\n", job.ID, job.Service, job.Branch)
	return nil
}

func rollbackClientCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("rollback", flag.ContinueOnError)
	service := fs.String("service", "", "service name")
	actor := fs.String("actor", "", "actor recorded in audit log")
	c, _, rest, err := newClient(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 0 {
		return fmt.Errorf("unexpected arguments: %v", rest)
	}
	if *service == "" {
		return errors.New("--service is required")
	}
	job, err := c.Rollback(ctx, *service, *actor)
	if err != nil {
		return err
	}
	fmt.Printf("job %s started for rollback of %s\n", job.ID, job.Service)
	return nil
}

func unitClientCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("unit", flag.ContinueOnError)
	service := fs.String("service", "", "service manifest name")
	unit := fs.String("unit", "", "allowed unit name (defaults to manifest unit)")
	action := fs.String("action", "", "restart, start, stop or status")
	actor := fs.String("actor", "", "actor recorded in audit log")
	c, _, rest, err := newClient(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 0 {
		return fmt.Errorf("unexpected arguments: %v", rest)
	}
	if *service == "" || *action == "" {
		return errors.New("--service and --action are required")
	}
	job, err := c.UnitOp(ctx, *service, *unit, *action, *actor)
	if err != nil {
		return err
	}
	fmt.Printf("job %s started for unit %s %s on %s\n", job.ID, job.Unit, job.Action, job.Service)
	return nil
}

func statusClientCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	c, _, rest, err := newClient(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return errors.New("usage: status <job-id>")
	}
	job, err := c.GetJob(ctx, rest[0])
	if err != nil {
		return err
	}
	printJSON(job)
	return nil
}

// printSingleResult runs a client command that takes one positional ID and
// prints the returned text verbatim.
func printSingleResult(name, usage string, args []string, fetch func(*client.Client, string) (string, error)) error {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	c, _, rest, err := newClient(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return errors.New(usage)
	}
	value, err := fetch(c, rest[0])
	if err != nil {
		return err
	}
	fmt.Print(value)
	return nil
}

func logsClientCommand(ctx context.Context, args []string) error {
	return printSingleResult("logs", "usage: logs <job-id>", args, func(c *client.Client, id string) (string, error) {
		return c.Logs(ctx, id)
	})
}

func jobsClientCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("jobs", flag.ContinueOnError)
	service := fs.String("service", "", "filter by service")
	limit := fs.Int("limit", 20, "maximum jobs")
	c, _, rest, err := newClient(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 0 {
		return fmt.Errorf("unexpected arguments: %v", rest)
	}
	jobs, err := c.ListJobs(ctx, *service, *limit)
	if err != nil {
		return err
	}
	printJSON(jobs)
	return nil
}

func servicesClientCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("services", flag.ContinueOnError)
	c, _, rest, err := newClient(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 0 {
		return fmt.Errorf("unexpected arguments: %v", rest)
	}
	services, err := c.ListServices(ctx)
	if err != nil {
		return err
	}
	for _, svc := range services {
		fmt.Printf("%s\ttarget=%s\tunit=%s\tunits=%s\toperations=%s\n",
			svc.Name, svc.TargetBranch, svc.Unit, strings.Join(svc.Units, ","), strings.Join(svc.Operations, ","))
	}
	return nil
}

func auditClientCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	limit := fs.Int("limit", 50, "maximum entries")
	c, _, rest, err := newClient(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 0 {
		return fmt.Errorf("unexpected arguments: %v", rest)
	}
	entries, err := c.ListAudit(ctx, *limit)
	if err != nil {
		return err
	}
	printJSON(entries)
	return nil
}

func secretCommand(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: secret <list|set|get|delete|import-env> ...")
	}
	switch args[0] {
	case "list":
		return secretListCommand(ctx, args[1:])
	case "set":
		return secretSetCommand(ctx, args[1:])
	case "get":
		return secretGetCommand(ctx, args[1:])
	case "delete":
		return secretDeleteCommand(ctx, args[1:])
	case "import-env":
		return secretImportEnvCommand(ctx, args[1:])
	default:
		return fmt.Errorf("unknown secret command %q", args[0])
	}
}

func secretListCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("secret list", flag.ContinueOnError)
	c, _, rest, err := newClient(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 0 {
		return fmt.Errorf("unexpected arguments: %v", rest)
	}
	secrets, err := c.ListSecrets(ctx)
	if err != nil {
		return err
	}
	printJSON(secrets)
	return nil
}

func secretSetCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("secret set", flag.ContinueOnError)
	valueFile := fs.String("value-file", "", "file containing the secret value (default stdin)")
	var grants stringList
	fs.Var(&grants, "grant", "permission grant principal=read,update,delete (repeatable)")
	c, _, rest, err := newClient(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return errors.New("usage: secret set [--value-file path] [--grant principal=actions] <name>")
	}
	var raw []byte
	if *valueFile != "" {
		raw, err = os.ReadFile(*valueFile)
	} else {
		raw, err = io.ReadAll(os.Stdin)
	}
	if err != nil {
		return err
	}
	value := strings.TrimRight(string(raw), "\r\n")
	if value == "" {
		return errors.New("secret value is empty")
	}
	perms, err := parseGrants(grants)
	if err != nil {
		return err
	}
	created, err := c.PutSecret(ctx, rest[0], value, perms)
	if err != nil {
		return err
	}
	if created {
		fmt.Printf("created secret %s\n", rest[0])
	} else {
		fmt.Printf("updated secret %s\n", rest[0])
	}
	return nil
}

func secretGetCommand(ctx context.Context, args []string) error {
	return printSingleResult("secret get", "usage: secret get <name>", args, func(c *client.Client, name string) (string, error) {
		return c.GetSecret(ctx, name)
	})
}

func secretDeleteCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("secret delete", flag.ContinueOnError)
	c, _, rest, err := newClient(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return errors.New("usage: secret delete <name>")
	}
	if err := c.DeleteSecret(ctx, rest[0]); err != nil {
		return err
	}
	fmt.Printf("deleted secret %s\n", rest[0])
	return nil
}

func secretImportEnvCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("secret import-env", flag.ContinueOnError)
	file := fs.String("file", "", "dotenv file to import")
	prefix := fs.String("prefix", "", "prefix added to each variable name")
	dryRun := fs.Bool("dry-run", false, "list variable names without importing")
	c, _, rest, err := newClient(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 0 {
		return fmt.Errorf("unexpected arguments: %v", rest)
	}
	if *file == "" {
		return errors.New("--file is required")
	}
	entries, err := deployer.ParseEnvFile(*file)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := *prefix + entry.Key
		if !deployer.ValidSecretName(name) {
			return fmt.Errorf("imported name %q is invalid", name)
		}
		if *dryRun {
			fmt.Printf("would import %s\n", name)
			continue
		}
		if _, err := c.PutSecret(ctx, name, entry.Value, nil); err != nil {
			return fmt.Errorf("import %s: %w", name, err)
		}
		fmt.Printf("imported %s\n", name)
	}
	return nil
}
