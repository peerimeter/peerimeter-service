package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/peerimeter/peerimeter-service/internal/api"
	"github.com/peerimeter/peerimeter-service/internal/config"
	"github.com/peerimeter/peerimeter-service/internal/configstore"
	"github.com/peerimeter/peerimeter-service/internal/endpointaudit"
	"github.com/peerimeter/peerimeter-service/internal/postgresstore"
)

const defaultFileStoreQueueSize = 128

func runServer() error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load configuration: %w", err)
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: cfg.SlogLevel()}))
	store, closeStore, err := openStore(cfg, logger)
	if err != nil {
		return err
	}
	defer closeStore()

	server := &http.Server{
		Addr:              net.JoinHostPort(cfg.ListenAddr, cfg.Port),
		Handler:           newAPIHandler(cfg, logger, store),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	stopAudit := startAuditRetention(ctx, store, cfg.EndpointAuditCleanupEnabled, cfg.EndpointAuditMaxRows, logger)
	defer stopAudit()
	shutdownResult := make(chan error, 1)
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		shutdownResult <- server.Shutdown(shutdownCtx)
	}()

	startupAttrs := []any{"addr", server.Addr, "storage_backend", cfg.StorageBackend}
	if cfg.StorageBackend == "file" {
		startupAttrs = append(startupAttrs, "data_file", cfg.DataFile)
	}
	logger.Info("starting peerimeter service", startupAttrs...)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serve HTTP: %w", err)
	}
	if err := <-shutdownResult; err != nil {
		return fmt.Errorf("shutdown HTTP server: %w", err)
	}
	return nil
}

func newAPIHandler(cfg config.Config, logger *slog.Logger, store api.ConfigStore) http.Handler {
	return api.NewWithAuth(api.Options{
		Key:                cfg.APIKey,
		PublicURL:          cfg.PublicAPIURL,
		Store:              store,
		Logger:             logger,
		RequireHTTPS:       cfg.RequireHTTPS,
		CORSAllowedOrigins: strings.Split(cfg.CORSAllowedOrigins, ","),
		TrustedProxyCIDRs:  strings.Split(cfg.TrustedProxyCIDRs, ","),
		Auth: api.AuthOptions{
			PasswordLogin: cfg.IsPasswordLoginEnabled(),
			SessionSecret: cfg.AuthSessionSecret,
			DashboardURL:  cfg.DashboardURL,
			GitHub: api.GitHubConfig{
				ClientID: cfg.GitHubClientID, ClientSecret: cfg.GitHubClientSecret,
				Organization: cfg.GitHubOrganization, Team: cfg.GitHubTeam,
				DashboardURL: cfg.GitHubDashboardURL, SessionSecret: cfg.AuthSessionSecret,
			},
		},
	})
}

func startAuditRetention(ctx context.Context, store api.ConfigStore, enabled bool, maxRows int, logger *slog.Logger) func() {
	if !enabled {
		logger.Info("endpoint audit cleanup is disabled")
		return func() {}
	}
	pruner, ok := store.(interface {
		PruneEndpointAudit(context.Context, time.Time, int) error
	})
	if !ok {
		return func() {}
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(time.Hour)
		defer tick.Stop()
		for ctx.Err() == nil {
			pruneCtx, finish := context.WithTimeout(ctx, 30*time.Second)
			err := pruner.PruneEndpointAudit(pruneCtx, time.Now().UTC().Add(-endpointaudit.Retention), maxRows)
			finish()
			if err != nil && ctx.Err() == nil {
				logger.Warn("prune endpoint audit", "error", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

func openStore(cfg config.Config, logger *slog.Logger) (api.ConfigStore, func(), error) {
	if cfg.StorageBackend == "postgres" {
		var db *postgresstore.Store
		var err error
		tlsOptions := postgresstore.TLSOptions{
			CACertPEM:           cfg.DatabaseCACert,
			AllowSSLModeRequire: cfg.DatabaseAllowSSLModeRequire,
		}
		if cfg.AutoMigrate {
			db, err = postgresstore.Open(cfg.DatabaseURL, tlsOptions)
		} else {
			logger.Info("automatic PostgreSQL migrations are disabled")
			db, err = postgresstore.OpenWithoutMigrations(cfg.DatabaseURL, tlsOptions)
		}
		if err != nil {
			return nil, nil, fmt.Errorf("open PostgreSQL store: %w", err)
		}
		return db, func() { _ = db.Close() }, nil
	}
	if cfg.StorageBackend == "file" {
		fileStore, err := configstore.Open(cfg.DataFile, defaultFileStoreQueueSize)
		if err != nil {
			return nil, nil, fmt.Errorf("open configuration store: %w", err)
		}
		return fileStore, fileStore.Close, nil
	}
	return nil, nil, errors.New("unsupported storage backend")
}

func migrateFromEnvironment() error {
	cfg, err := config.LoadMigrate()
	if err != nil {
		return err
	}
	return postgresstore.Migrate(cfg.DatabaseURL, postgresstore.TLSOptions{
		CACertPEM:           cfg.DatabaseCACert,
		AllowSSLModeRequire: cfg.AllowSSLModeRequire,
	})
}
