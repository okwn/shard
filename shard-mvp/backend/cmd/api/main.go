package main

import (
	"context"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/shardhq/shard-mvp/backend/internal/audit"
	"github.com/shardhq/shard-mvp/backend/internal/auth"
	"github.com/shardhq/shard-mvp/backend/internal/config"
	"github.com/shardhq/shard-mvp/backend/internal/crypto"
	"github.com/shardhq/shard-mvp/backend/internal/db"
	"github.com/shardhq/shard-mvp/backend/internal/db/sqlc"
	"github.com/shardhq/shard-mvp/backend/internal/environments"
	httpapi "github.com/shardhq/shard-mvp/backend/internal/http"
	"github.com/shardhq/shard-mvp/backend/internal/logger"
	"github.com/shardhq/shard-mvp/backend/internal/middleware"
	"github.com/shardhq/shard-mvp/backend/internal/orgs"
	"github.com/shardhq/shard-mvp/backend/internal/projects"
	"github.com/shardhq/shard-mvp/backend/internal/secrets"
	"github.com/shardhq/shard-mvp/backend/internal/tokens"
)

func main() {
	ctx := context.Background()

	cfg, err := config.Load()
	if err != nil {
		logger.New("INFO").Error("load_config_failed", "error", err)
		os.Exit(1)
	}

	log := logger.New(cfg.LogLevel)

	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		log.Error("database_open_failed", "error", err)
		os.Exit(1)
	}
	defer pool.Close()

	if cfg.AutoMigrate {
		if err := db.RunMigrations(ctx, pool); err != nil {
			log.Error("migration_failed", "error", err)
			os.Exit(1)
		}
	}

	limiter := middleware.NewLimiter(cfg.RedisAddr, cfg.RedisPassword, cfg.RedisDB)
	defer limiter.Close()
	if err := limiter.Ping(ctx); err != nil {
		log.Error("redis_ping_failed", "error", err)
		os.Exit(1)
	}

	cryptoService, err := crypto.NewService(cfg.EncryptionKey)
	if err != nil {
		log.Error("crypto_key_invalid", "error", err)
		os.Exit(1)
	}

	tokenManager, err := auth.NewTokenManager(cfg.JWTIssuer, cfg.AccessTokenTTL, cfg.RefreshTokenTTL, cfg.JWTSigningKey)
	if err != nil {
		log.Error("token_manager_init_failed", "error", err)
		os.Exit(1)
	}

	queries := sqlc.New(pool)
	auditService := audit.NewService()
	passwords := auth.NewPasswordManager(cfg.PasswordPepper)

	server := &http.Server{
		Addr: cfg.HTTPAddr,
		Handler: httpapi.NewServer(
			log,
			auth.NewService(pool, queries, passwords, tokenManager, auditService, limiter, cfg.LoginRateLimit, cfg.SensitiveRateLimit),
			queries,
			orgs.NewService(pool, queries, auditService),
			projects.NewService(pool, queries, auditService),
			environments.NewService(pool, queries, auditService),
			secrets.NewService(pool, queries, cryptoService, auditService, limiter, cfg.SensitiveRateLimit),
			auditService,
			tokens.NewService(pool, queries, auditService, limiter, cfg.SensitiveRateLimit),
			tokenManager,
			cfg.RefreshCookieName,
			cfg.RefreshTokenTTL,
			cfg.CookieSecure,
			cfg.FrontendOrigin,
		),
		ReadTimeout:       cfg.RequestTimeout,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      cfg.RequestTimeout,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		log.Info("api_listening", "addr", cfg.HTTPAddr)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Error("server_stopped", "error", err)
			os.Exit(1)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		log.Error("server_shutdown_failed", "error", err)
		os.Exit(1)
	}
}
