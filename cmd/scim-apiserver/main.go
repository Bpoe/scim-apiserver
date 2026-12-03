package main

import (
	"context"
	"errors"
	"io"
	stdlog "log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Bpoe/scim-apiserver/internal/authn"
	"github.com/Bpoe/scim-apiserver/internal/config"
	"github.com/Bpoe/scim-apiserver/internal/directory"
	"github.com/Bpoe/scim-apiserver/internal/httpapi"
	"github.com/Bpoe/scim-apiserver/internal/server"
	"github.com/Bpoe/scim-apiserver/internal/store/postgres"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	err := run(ctx, os.Args[1:], log)
	stop()
	if err != nil {
		log.Error("scim-apiserver stopped", "error", err.Error())
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, log *slog.Logger) error {
	mode := "serve"
	if len(args) == 1 {
		mode = args[0]
	}
	if len(args) > 1 || (mode != "serve" && mode != "migrate" && mode != "bootstrap" && mode != "ready" && mode != "recover") {
		return errors.New("usage: scim-apiserver [serve|migrate|bootstrap|ready|recover]")
	}
	cfg, err := config.Load(mode)
	if err != nil {
		return err
	}
	start, done := context.WithTimeout(ctx, time.Minute)
	defer done()
	store, err := postgres.Open(start, cfg.Database)
	if err != nil {
		return err
	}
	defer store.Close()
	if mode == "migrate" {
		if err := store.Migrate(start); err != nil {
			return err
		}
		if cfg.RuntimeRole != "" {
			return store.GrantRuntime(start, cfg.RuntimeRole)
		}
		return nil
	}
	if err := store.CheckSchema(start); err != nil {
		return err
	}
	if mode == "ready" {
		return store.CheckOperator(start)
	}
	passwords, err := authn.NewPasswords(cfg.Hash, cfg.PasswordMax, cfg.HashConcurrency)
	if err != nil {
		return err
	}
	service := directory.Service{Repo: store, Passwords: passwords}
	if mode == "recover" {
		input, err := config.ReadAdmin(cfg.BootstrapFile)
		if err != nil {
			return err
		}
		return service.RecoverOperator(start, input)
	}
	if mode == "bootstrap" || cfg.BootstrapFile != "" {
		err := service.Bootstrap(start, func() (directory.NewAdmin, error) {
			return config.ReadAdmin(cfg.BootstrapFile)
		})
		if err != nil || mode == "bootstrap" {
			return err
		}
	}
	if err := store.CheckOperator(start); err != nil {
		return err
	}
	done()
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", cfg.Listen)
	if err != nil {
		return errors.New("cannot listen on configured HTTP address")
	}
	defer listener.Close()

	observer := &httpapi.Observer{Log: log}
	authentication := authn.Middleware{Store: store, Passwords: passwords, Audit: store}
	httpServer := &http.Server{
		Addr: cfg.Listen, Handler: server.NewHandler(service, cfg.BaseURL, authentication, observer),
		ErrorLog:          stdlog.New(io.Discard, "", 0),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second,
		IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10,
		TLSConfig: cfg.TLS,
	}
	background, stopBackground := context.WithCancel(ctx)
	defer stopBackground()
	go observer.Metrics(background)
	go pruneAudit(background, store, log, cfg.AuditRetention)
	log.Info("scim-apiserver started")
	return serve(ctx, httpServer, listener)
}

func serve(ctx context.Context, server *http.Server, listener net.Listener) error {
	errs := make(chan error, 1)
	go func() {
		if server.TLSConfig != nil {
			errs <- server.ServeTLS(listener, "", "")
			return
		}
		errs <- server.Serve(listener)
	}()
	select {
	case err := <-errs:
		if !errors.Is(err, http.ErrServerClosed) {
			return errors.New("HTTP server failed")
		}
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if server.Shutdown(shutdown) != nil {
			_ = server.Close()
			return errors.New("HTTP server shutdown timed out")
		}
	}
	return nil
}

func pruneAudit(ctx context.Context, store *postgres.Store, log *slog.Logger, retention time.Duration) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		run, cancel := context.WithTimeout(ctx, time.Minute)
		n, err := store.PruneAudit(run, time.Now().Add(-retention))
		cancel()
		if err != nil && ctx.Err() == nil {
			log.Warn("audit retention failed")
		} else if n > 0 {
			log.Info("audit retention", "deleted_events", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
