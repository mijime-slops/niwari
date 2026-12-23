package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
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
	if v := strings.TrimSpace(os.Getenv("NIWAMON_CONFIG")); v != "" {
		return v
	}
	home, _ := os.UserHomeDir()
	return home + "/.config/niwamon/niwamon.toml"
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	var configPath string
	fs.StringVar(&configPath, "config", defaultConfigArg(), "niwamon config file")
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
		return fmt.Errorf("resolve niwamon executable: %w", err)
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
	logger.Info("niwamon listening", "socket", cfg.Socket, "services", len(manifests))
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
	fs.StringVar(&cf.configPath, "config", defaultConfigArg(), "niwamon config file")
	fs.StringVar(&cf.callerName, "caller", "operator", "caller principal name")
	fs.StringVar(&cf.socket, "socket", "", "niwamon unix socket (overrides config)")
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
		return deployClientCommand(ctx, args)
	case "rollback":
		return rollbackClientCommand(ctx, args)
	case "unit":
		return unitClientCommand(ctx, args)
	case "status":
		return statusClientCommand(ctx, args)
	case "logs":
		return logsClientCommand(ctx, args)
	case "jobs":
		return jobsClientCommand(ctx, args)
	case "services":
		return servicesClientCommand(ctx, args)
	case "audit":
		return auditClientCommand(ctx, args)
	case "secret":
		return secretCommand(ctx, args)
	}
	return fmt.Errorf("unknown command %q", command)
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
	fmt.Println(`niwamon - limited systemd user unit deploy agent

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
