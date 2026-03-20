package main

import (
	"context"
	"os"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/shardhq/shard-mvp/backend/internal/auth"
	"github.com/shardhq/shard-mvp/backend/internal/config"
	"github.com/shardhq/shard-mvp/backend/internal/crypto"
	"github.com/shardhq/shard-mvp/backend/internal/db"
	"github.com/shardhq/shard-mvp/backend/internal/db/sqlc"
	"github.com/shardhq/shard-mvp/backend/internal/logger"
	"github.com/shardhq/shard-mvp/backend/internal/rbac"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		log := logger.New("INFO")
		log.Error("load_config_failed", "error", err)
		os.Exit(1)
	}
	log := logger.New(cfg.LogLevel)

	pool, err := db.Open(context.Background(), cfg.DatabaseURL)
	if err != nil {
		log.Error("database_open_failed", "error", err)
		os.Exit(1)
	}
	defer pool.Close()

	if err := db.RunMigrations(context.Background(), pool); err != nil {
		log.Error("migration_failed", "error", err)
		os.Exit(1)
	}

	queries := sqlc.New(pool)
	passwords := auth.NewPasswordManager(cfg.PasswordPepper)
	cryptoService, err := crypto.NewService(cfg.EncryptionKey)
	if err != nil {
		log.Error("crypto_key_invalid", "error", err)
		os.Exit(1)
	}

	email := getenv("SHARD_SEED_EMAIL", "owner@example.com")
	fullName := getenv("SHARD_SEED_FULL_NAME", "Seed Owner")
	password := getenv("SHARD_SEED_PASSWORD", "ChangeThisPassword123!")
	orgName := getenv("SHARD_SEED_ORG_NAME", "Seed Organization")
	orgSlug := getenv("SHARD_SEED_ORG_SLUG", "seed-organization")
	projectName := getenv("SHARD_SEED_PROJECT_NAME", "platform")
	projectSlug := getenv("SHARD_SEED_PROJECT_SLUG", "platform")
	environmentName := getenv("SHARD_SEED_ENV_NAME", "development")
	environmentSlug := getenv("SHARD_SEED_ENV_SLUG", "development")
	secretKey := getenv("SHARD_SEED_SECRET_KEY", "EXAMPLE_API_KEY")
	secretValue := getenv("SHARD_SEED_SECRET_VALUE", "replace-me")

	hash, err := passwords.Hash(password)
	if err != nil {
		log.Error("password_hash_failed", "error", err)
		os.Exit(1)
	}

	if err := db.WithTx(context.Background(), pool, func(q *sqlc.Queries, _ pgx.Tx) error {
		user, err := q.CreateUser(context.Background(), strings.ToLower(email), hash, fullName)
		if err != nil {
			if !db.IsUniqueViolation(err) {
				return err
			}
			user, err = q.GetUserByEmail(context.Background(), email)
			if err != nil {
				return err
			}
		}

		org, err := q.CreateOrganization(context.Background(), orgSlug, orgName, user.ID)
		if err != nil {
			if !db.IsUniqueViolation(err) {
				return err
			}
			org, err = q.GetOrganizationBySlug(context.Background(), orgSlug)
			if err != nil {
				return err
			}
		}

		if _, err := q.CreateOrganizationMember(context.Background(), org.ID, user.ID, rbac.RoleOwner, user.ID); err != nil && !db.IsUniqueViolation(err) {
			return err
		}

		project, err := q.CreateProject(context.Background(), org.ID, projectSlug, projectName, "Seeded project", user.ID)
		if err != nil {
			if !db.IsUniqueViolation(err) {
				return err
			}
			project, err = q.GetProjectBySlug(context.Background(), org.ID, projectSlug)
			if err != nil {
				return err
			}
		}

		environment, err := q.CreateEnvironment(context.Background(), project.ID, environmentSlug, environmentName, user.ID)
		if err != nil {
			if !db.IsUniqueViolation(err) {
				return err
			}
			environment, err = q.GetEnvironmentBySlug(context.Background(), project.ID, environmentSlug)
			if err != nil {
				return err
			}
		}

		secret, err := q.CreateSecret(context.Background(), project.ID, environment.ID, secretKey, "Seed secret", 1, user.ID)
		if err != nil {
			if !db.IsUniqueViolation(err) {
				return err
			}
			return nil
		}

		encrypted, err := cryptoService.EncryptSecret(crypto.SecretInput{
			SecretID: secret.ID,
			Version:  1,
			Value:    secretValue,
		})
		if err != nil {
			return err
		}
		if _, err := q.CreateSecretVersion(context.Background(), secret.ID, 1, encrypted.Ciphertext, encrypted.Nonce, encrypted.KeyVersion, user.ID); err != nil {
			return err
		}
		return nil
	}); err != nil {
		log.Error("seed_failed", "error", err)
		os.Exit(1)
	}

	log.Info("seed_complete", "email", email)
}

func getenv(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}
