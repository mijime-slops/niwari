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
	"github.com/mijime-slops/niwari/internal/manager"
	"github.com/mijime-slops/niwari/internal/runtime"
	"github.com/mijime-slops/niwari/internal/server"
	"github.com/mijime-slops/niwari/internal/store"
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
	fs.DurationVar(&cfg.IdleTimeout, "idle-timeout", cfg.IdleTimeout, "idle timeout")
	fs.BoolVar(&cfg.CookieSecure, "cookie-secure", cfg.CookieSecure, "set Secure on session cookie")
	if err := fs.Parse(os.Args[2:]); err != nil {
		return err
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	db, err := store.Open(cfg.DBPath)
	if err != nil {
		return err
	}
	defer db.Close()
	cipher, err := auth.LoadCipher(cfg.MasterKeyPath)
	if err != nil {
		return err
	}
	serviceID, err := ids.New("svc")
	if err != nil {
		return err
	}
	if err := db.SeedService(context.Background(), store.Service{
		ID: serviceID, Name: "opencode", Image: cfg.OpenCodeImage, Port: 4096,
		IdleTimeoutSecond: int(cfg.IdleTimeout.Seconds()), Enabled: true,
	}); err != nil {
		return err
	}
	rt := runtime.NewPodman(cfg.PodmanBin, "")
	m := manager.New(db, rt, cipher, cfg, logger)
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
	setupURL := strings.TrimRight(cfg.BaseURL, "/") + "/setup?token=" + url.QueryEscape(token)
	fmt.Println("Initial administrator created.")
	fmt.Println("Open this one-time setup URL and choose a password:")
	fmt.Println(setupURL)
	return nil
}

func printHelp() {
	fmt.Println(`Niwari - tailnet-only multi-user OpenCode gateway

Commands:
  serve       Run the HTTP gateway (default)
  bootstrap   Create the first administrator and print a one-time setup URL
  version     Print version

Configuration is read from NIWARI_* environment variables. See README.md.`)
}
