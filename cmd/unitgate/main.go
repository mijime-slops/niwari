package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/mijime-slops/niwari/internal/deployer"
	"github.com/mijime-slops/niwari/internal/deployer/client"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		printHelp()
		return nil
	}
	switch args[0] {
	case "serve":
		return serve(args[1:])
	case "deploy", "rollback", "unit", "status", "logs", "jobs", "services", "audit", "secret":
		return clientCommand(args[0], args[1:])
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func defaultConfigArg() string {
	if v := strings.TrimSpace(os.Getenv("UNITGATE_CONFIG")); v != "" {
		return v
	}
	home, _ := os.UserHomeDir()
	return home + "/.config/unitgate/unitgate.toml"
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	var configPath string
	fs.StringVar(&configPath, "config", defaultConfigArg(), "unitgate config file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := deployer.LoadConfig(deployer.ConfigPathOrDefault(configPath))
	if err != nil {
		return err
	}
	manifests, err := deployer.LoadManifests(cfg.ServicesDir)
	if err != nil {
		return err
	}
	secrets, err := deployer.OpenSecretStore(cfg.StateDir)
	if err != nil {
		return err
	}
	audit, err := deployer.OpenAuditLog(cfg.AuditPath(), func(s string) string {
		return deployer.Redact(s, secrets.AllValues())
	})
	if err != nil {
		return err
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	execPath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve unitgate executable: %w", err)
	}
	updater, err := deployer.NewSelfUpdater(execPath, logger)
	if err != nil {
		return err
	}
	engine, err := deployer.NewEngine(cfg, manifests, secrets, audit, logger)
	if err != nil {
		return err
	}
	srv := deployer.NewServer(cfg, manifests, secrets, audit, engine, logger)
	if err := srv.Listen(); err != nil {
		return err
	}
	logger.Info("unitgate listening", "socket", cfg.Socket, "services", len(manifests))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()
	go deployer.RunSelfUpdateLoop(ctx, engine, updater, os.Args, os.Environ(), logger)
	return srv.Serve()
}

type clientFlags struct {
	configPath string
	callerName string
	socket     string
	tokenFile  string
}

func newClient(fs *flag.FlagSet, args []string) (*client.Client, deployer.Config, []string, error) {
	cf := &clientFlags{}
	fs.StringVar(&cf.configPath, "config", defaultConfigArg(), "unitgate config file")
	fs.StringVar(&cf.callerName, "caller", "operator", "caller principal name")
	fs.StringVar(&cf.socket, "socket", "", "unitgate unix socket (overrides config)")
	fs.StringVar(&cf.tokenFile, "token-file", "", "caller token file (overrides config)")
	if err := fs.Parse(args); err != nil {
		return nil, deployer.Config{}, nil, err
	}
	cfg, err := deployer.LoadConfig(deployer.ConfigPathOrDefault(cf.configPath))
	if err != nil {
		return nil, deployer.Config{}, nil, err
	}
	callerCfg, err := cfg.ClientCaller(cf.callerName)
	if err != nil {
		return nil, deployer.Config{}, nil, err
	}
	socket := cfg.Socket
	if cf.socket != "" {
		socket = cf.socket
	}
	token := callerCfg.Token()
	if cf.tokenFile != "" {
		raw, err := os.ReadFile(cf.tokenFile)
		if err != nil {
			return nil, deployer.Config{}, nil, err
		}
		token = strings.TrimSpace(string(raw))
	}
	return client.New(socket, cf.callerName, token, deployer.DefaultClientTimeout), cfg, fs.Args(), nil
}

func clientCommand(command string, args []string) error {
	ctx := context.Background()
	switch command {
	case "deploy":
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
	case "rollback":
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
	case "unit":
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
	case "status":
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
	case "logs":
		fs := flag.NewFlagSet("logs", flag.ContinueOnError)
		c, _, rest, err := newClient(fs, args)
		if err != nil {
			return err
		}
		if len(rest) != 1 {
			return errors.New("usage: logs <job-id>")
		}
		logs, err := c.Logs(ctx, rest[0])
		if err != nil {
			return err
		}
		fmt.Print(logs)
		return nil
	case "jobs":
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
	case "services":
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
	case "audit":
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
	case "secret":
		return secretCommand(ctx, args)
	}
	return fmt.Errorf("unknown command %q", command)
}

func secretCommand(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: secret <list|set|get|delete|import-env> ...")
	}
	switch args[0] {
	case "list":
		fs := flag.NewFlagSet("secret list", flag.ContinueOnError)
		c, _, rest, err := newClient(fs, args[1:])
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
	case "set":
		fs := flag.NewFlagSet("secret set", flag.ContinueOnError)
		valueFile := fs.String("value-file", "", "file containing the secret value (default stdin)")
		var grants stringList
		fs.Var(&grants, "grant", "permission grant principal=read,update,delete (repeatable)")
		c, _, rest, err := newClient(fs, args[1:])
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
	case "get":
		fs := flag.NewFlagSet("secret get", flag.ContinueOnError)
		c, _, rest, err := newClient(fs, args[1:])
		if err != nil {
			return err
		}
		if len(rest) != 1 {
			return errors.New("usage: secret get <name>")
		}
		value, err := c.GetSecret(ctx, rest[0])
		if err != nil {
			return err
		}
		fmt.Print(value)
		return nil
	case "delete":
		fs := flag.NewFlagSet("secret delete", flag.ContinueOnError)
		c, _, rest, err := newClient(fs, args[1:])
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
	case "import-env":
		fs := flag.NewFlagSet("secret import-env", flag.ContinueOnError)
		file := fs.String("file", "", "dotenv file to import")
		prefix := fs.String("prefix", "", "prefix added to each variable name")
		dryRun := fs.Bool("dry-run", false, "list variable names without importing")
		c, _, rest, err := newClient(fs, args[1:])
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
	default:
		return fmt.Errorf("unknown secret command %q", args[0])
	}
}

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(value string) error {
	*s = append(*s, value)
	return nil
}

func parseGrants(grants []string) (map[string][]string, error) {
	if len(grants) == 0 {
		return nil, nil
	}
	out := make(map[string][]string)
	for _, grant := range grants {
		principal, actions, ok := strings.Cut(grant, "=")
		principal = strings.TrimSpace(principal)
		if !ok || principal == "" || strings.TrimSpace(actions) == "" {
			return nil, fmt.Errorf("invalid --grant %q (want principal=read,update,delete)", grant)
		}
		for _, action := range strings.Split(actions, ",") {
			action = strings.TrimSpace(action)
			if action != deployer.PermRead && action != deployer.PermUpdate && action != deployer.PermDelete {
				return nil, fmt.Errorf("invalid permission action %q", action)
			}
			out[principal] = append(out[principal], action)
		}
	}
	return out, nil
}

func printJSON(v any) {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		fmt.Println(v)
		return
	}
	fmt.Println(string(data))
}

func printHelp() {
	fmt.Println(`unitgate - limited systemd user unit deploy agent

Commands:
  serve                              Run the daemon (unix socket only)
  services                           List configured services and allowed units/operations
  deploy --service X --branch B      Start an async deploy (merge B into target)
  rollback --service X               Roll back to the previous successful generation
  unit --service X --action A [--unit U]
                                     Run an allowed fixed systemd --user action
                                     (restart / start / stop / status)
  status <job>                       Show job status
  logs <job>                         Show redacted job logs
  jobs [--service X]                 List recent jobs
  audit [--limit N]                  Show audit entries
  secret list                        List secret metadata (never values)
  secret set [--value-file F] [--grant p=read,update] <name>
  secret get <name>                  Read a secret (requires secrets.use + read ACL)
  secret delete <name>               Delete a secret (requires delete ACL)
  secret import-env --file F [--prefix P] [--dry-run]

All client commands accept --config and --caller (default: operator).`)
}
