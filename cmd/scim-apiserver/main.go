package main

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	stdlog "log"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Bpoe/scim-apiserver/internal/admin"
	"github.com/Bpoe/scim-apiserver/internal/authn"
	"github.com/Bpoe/scim-apiserver/internal/config"
	"github.com/Bpoe/scim-apiserver/internal/directory"
	"github.com/Bpoe/scim-apiserver/internal/httpapi"
	"github.com/Bpoe/scim-apiserver/internal/scim"
	"github.com/Bpoe/scim-apiserver/internal/store/postgres"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(os.Args[1:], log); err != nil {
		log.Error("scim-apiserver stopped", "error", err.Error())
		os.Exit(1)
	}
}

func run(args []string, log *slog.Logger) error {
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
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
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
	service := directory.Service{Provisioner: store, Management: store, Passwords: passwords}
	if mode == "recover" {
		input, err := config.ReadAdmin(cfg.BootstrapFile)
		if err != nil {
			return err
		}
		credential, err := service.PrepareAdmin(start, input)
		if err != nil {
			return err
		}
		if credential.Domain != authn.SystemDomain {
			return directory.ErrInvalid
		}
		return store.RecoverOperator(start, credential)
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
	limiter, err := authn.NewLimiter(cfg.Limits)
	if err != nil {
		return err
	}
	authentication := authn.Middleware{Store: store, Passwords: passwords, Limiter: limiter, Audit: store, Error: httpapi.Error}
	adminAPI := admin.Handler{Directory: service, Audit: store}
	scimAPI := scim.Handler{Users: store, Groups: store, Passwords: passwords, Audit: store, BaseURL: cfg.BaseURL}
	routes := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if httpapi.IsSCIM(r) {
			scimAPI.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/admin/v1/") {
			adminAPI.ServeHTTP(w, r)
			return
		}
		httpapi.Error(w, r, http.StatusNotFound, "Resource does not exist.")
	})
	key, err := tls.LoadX509KeyPair(cfg.TLSCert, cfg.TLSKey)
	if err != nil {
		return errors.New("cannot load configured TLS credentials")
	}
	observer := &httpapi.Observer{Log: log}
	go observer.Metrics(ctx)
	go pruneAudit(ctx, store, log, cfg.AuditRetention)
	server := &http.Server{
		Addr: cfg.Listen, Handler: httpapi.Request(observer.Wrap(authentication.Wrap(routes))),
		ErrorLog:          stdlog.New(io.Discard, "", 0),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second,
		IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{key}},
	}
	errs := make(chan error, 1)
	go func() { errs <- server.ListenAndServeTLS("", "") }()
	log.Info("scim-apiserver started")
	select {
	case err := <-errs:
		if !errors.Is(err, http.ErrServerClosed) {
			return errors.New("HTTPS server failed")
		}
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if server.Shutdown(shutdown) != nil {
			_ = server.Close()
			return errors.New("HTTPS server shutdown timed out")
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
