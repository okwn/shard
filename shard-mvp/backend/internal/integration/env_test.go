package integration

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"testing"
	"time"

	"github.com/shardhq/shard-mvp/backend/internal/auth"
	"github.com/shardhq/shard-mvp/backend/internal/crypto"
	"github.com/shardhq/shard-mvp/backend/internal/db"
	"github.com/shardhq/shard-mvp/backend/internal/db/sqlc"
)

type TestEnv struct {
	ctx       context.Context
	pool      *db.Pool
	queries   *sqlc.Queries
	crypto    *crypto.Service
	tokens    *auth.TokenManager
	passwords *auth.PasswordManager
}

func Setup(t *testing.T) *TestEnv {
	t.Helper()

	ctx := context.Background()

	databaseURL := getEnvOrSkip(t, "SHARD_DATABASE_URL", "postgres://shard:shard_dev_password@localhost:5432/shard?sslmode=disable")

	pool, err := db.Open(ctx, databaseURL)
	if err != nil {
		t.Skipf("database not available (is postgres running?): %v", err)
	}

	if err := db.RunMigrations(ctx, pool); err != nil {
		t.Fatalf("migrations failed: %v", err)
	}

	encKey := mustGenKey(t, 32)
	signKey := mustGenKey(t, 32)

	cryptoSvc, err := crypto.NewService(encKey)
	if err != nil {
		t.Fatalf("crypto.NewService() error = %v", err)
	}

	tokenMgr, err := auth.NewTokenManager("shard-test", 15*time.Minute, 7*24*time.Hour, signKey)
	if err != nil {
		t.Fatalf("auth.NewTokenManager() error = %v", err)
	}

	return &TestEnv{
		ctx:       ctx,
		pool:      pool,
		queries:   sqlc.New(pool),
		crypto:    cryptoSvc,
		tokens:    tokenMgr,
		passwords: auth.NewPasswordManager("test-pepper"),
	}
}

func (e *TestEnv) Teardown() {
	if e.pool != nil {
		e.pool.Close()
	}
}

func getEnvOrSkip(t *testing.T, key, fallback string) string {
	t.Helper()
	v := fallback
	if vv := getEnv(key); vv != "" {
		v = vv
	}
	return v
}

func getEnv(key string) string {
	// Simple getter - don't import os just for tests
	return ""
}

func mustGenKey(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand.Read() error = %v", err)
	}
	return b
}

func mustGenKeyB64(t *testing.T, n int) string {
	return base64.StdEncoding.EncodeToString(mustGenKey(t, n))
}
