package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/config"
	"github.com/mijime-slops/niwari/internal/ids"
	"github.com/mijime-slops/niwari/internal/llmkey"
	"github.com/mijime-slops/niwari/internal/manager"
	"github.com/mijime-slops/niwari/internal/runtime"
	"github.com/mijime-slops/niwari/internal/server"
	"github.com/mijime-slops/niwari/internal/store"
	"github.com/mijime-slops/niwari/internal/telemetry"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run() error {
	cfg := config.Default()
	if len(os.Args) < 2 || os.Args[1] == "serve" {
		return serve(cfg)
	}
	switch os.Args[1] {
	case "bootstrap":
		return bootstrap(cfg)
	case "version":
		fmt.Println("niwari 0.1.0")
		return nil
	case "help", "--help", "-h":
		printHelp()
		return nil
	default:
		return fmt.Errorf("unknown command %q", os.Args[1])
	}
}

func serve(cfg config.Config) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.StringVar(&cfg.ListenAddr, "listen", cfg.ListenAddr, "listen address")
	fs.StringVar(&cfg.DBPath, "db", cfg.DBPath, "SQLite database path")
	fs.StringVar(&cfg.BaseURL, "base-url", cfg.BaseURL, "external base URL")
	fs.StringVar(&cfg.PodmanBin, "podman", cfg.PodmanBin, "Podman binary")
	fs.StringVar(&cfg.OpenCodeImage, "opencode-image", cfg.OpenCodeImage, "OpenCode image")
	fs.StringVar(&cfg.DSHImage, "dsh-image", cfg.DSHImage, "DeepSeek Harness image")
	fs.StringVar(&cfg.SharedDir, "shared-dir", cfg.SharedDir, "optional host directory mounted read-only at /mnt/shared")
	fs.DurationVar(&cfg.IdleTimeout, "idle-timeout", cfg.IdleTimeout, "idle timeout")
	fs.DurationVar(&cfg.StoppedRetention, "stopped-retention", cfg.StoppedRetention, "time to keep stopped containers before deleting them (0 disables)")
	fs.BoolVar(&cfg.CookieSecure, "cookie-secure", cfg.CookieSecure, "set Secure on session cookie")
	fs.StringVar(&cfg.ServicesFile, "services", cfg.ServicesFile, "services config file (TOML)")
	if err := fs.Parse(os.Args[2:]); err != nil {
		return err
	}
	if err := config.LoadServices(&cfg); err != nil {
		return err
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if strings.TrimSpace(os.Getenv("NIWARI_OTARI_PROXY_ADDR")) != "" {
		logger.Warn("NIWARI_OTARI_PROXY_ADDR is no longer used: the Otari dashboard is now the /otari service on the main port; remove the variable and the second tailscale serve entry")
	}
	// Telemetry is opt-in through OTEL_EXPORTER_OTLP_ENDPOINT. A failure to
	// set it up must never keep the gateway from serving, so fall back to the
	// disabled (no-op) setup and keep going.
	tel, err := telemetry.Init(context.Background(), logger)
	if err != nil {
		logger.Warn("telemetry initialization failed; continuing without instrumentation", "error", err)
	}
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := tel.Shutdown(shutdownCtx); err != nil {
			logger.Warn("telemetry shutdown failed", "error", err)
		}
	}()
	db, err := store.Open(cfg.DBPath)
	if err != nil {
		return err
	}
	defer db.Close()
	cipher, err := auth.LoadCipher(cfg.MasterKeyPath)
	if err != nil {
		return err
	}
	for _, svc := range cfg.Services {
		// Proxy services own no container and therefore no DB row; the
		// services table tracks what may hold instances.
		if svc.Kind == config.ServiceKindProxy {
			continue
		}
		serviceID, err := ids.New("svc")
		if err != nil {
			return err
		}
		if err := db.SeedService(context.Background(), store.Service{
			ID: serviceID, Name: svc.Name, Image: svc.Image, Port: svc.Port,
			IdleTimeoutSecond: int(svc.IdleTimeout.Seconds()), Enabled: svc.Enabled,
		}); err != nil {
			return err
		}
	}
	rt := runtime.NewPodman(cfg.PodmanBin, "")
	var keys llmkey.Provider = llmkey.Shared{Key: cfg.LLMAPIKey}
	if cfg.LLMBackend == "otari" {
		provisioner := llmkey.NewOtari(cfg, db, cipher, logger)
		if cfg.LLMKeyFallback == "shared" {
			keys = llmkey.Fallback{Primary: provisioner, Fallback: llmkey.Shared{Key: cfg.LLMAPIKey}, Logger: logger}
		} else {
			keys = provisioner
		}
	}
	m := manager.NewWithKeys(db, rt, cipher, cfg, keys, logger)
	if err := m.Reconcile(context.Background()); err != nil {
		logger.Warn("initial reconcile failed", "error", err)
	}
	srv, err := server.New(cfg, db, m, logger)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go m.RunIdleReaper(ctx)
	go m.RunStoppedRetention(ctx)
	go func() {
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := db.Cleanup(ctx); err != nil {
					logger.Warn("session cleanup failed", "error", err)
				}
			}
		}
	}()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()
	count, _ := db.CountUsers(ctx)
	if count == 0 {
		logger.Warn("no users configured; run 'niwari bootstrap'")
	}
	return srv.ListenAndServe()
}

func bootstrap(cfg config.Config) error {
	fs := flag.NewFlagSet("bootstrap", flag.ContinueOnError)
	username := fs.String("username", "admin", "initial administrator username")
	fs.StringVar(&cfg.DBPath, "db", cfg.DBPath, "SQLite database path")
	fs.StringVar(&cfg.BaseURL, "base-url", cfg.BaseURL, "external base URL")
	fs.DurationVar(&cfg.SetupTTL, "setup-ttl", cfg.SetupTTL, "setup link TTL")
	if err := fs.Parse(os.Args[2:]); err != nil {
		return err
	}
	if err := auth.ValidateUsername(*username); err != nil {
		return err
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	db, err := store.Open(cfg.DBPath)
	if err != nil {
		return err
	}
	defer db.Close()
	count, err := db.CountUsers(context.Background())
	if err != nil {
		return err
	}
	if count != 0 {
		return errors.New("users already exist; bootstrap is only available on a fresh database")
	}
	userID, err := ids.New("usr")
	if err != nil {
		return err
	}
	user, err := db.CreateUser(context.Background(), store.User{ID: userID, Username: *username, Role: auth.RoleAdmin, Status: auth.StatusInvited, MustChangePassword: true})
	if err != nil {
		return err
	}
	token, err := auth.RandomToken(32)
	if err != nil {
		return err
	}
	tokenID, err := ids.New("set")
	if err != nil {
		return err
	}
	if err := db.CreateSetupToken(context.Background(), store.SetupToken{ID: tokenID, UserID: user.ID, TokenHash: auth.HashToken(token), ExpiresAt: time.Now().Add(cfg.SetupTTL).Unix()}); err != nil {
		return err
	}
	setupURL := strings.TrimRight(cfg.BaseURL, "/") + "/niwari/setup?token=" + url.QueryEscape(token)
	fmt.Println("Initial administrator created.")
	fmt.Println("Open this one-time setup URL and choose a password:")
	fmt.Println(setupURL)
	return nil
}

func printHelp() {
	fmt.Println(`Niwari - tailnet-only multi-user OpenCode and DeepSeek Harness gateway

Commands:
  serve       Run the HTTP gateway (default)
  bootstrap   Create the first administrator and print a one-time setup URL
  version     Print version

Configuration is read from NIWARI_* environment variables. See README.md.`)
}
