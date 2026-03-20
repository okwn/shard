//go:build integration

package integration

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"testing"
	"time"

	"github.com/shardhq/shard-mvp/backend/internal/auth"
	"github.com/shardhq/shard-mvp/backend/internal/crypto"
	"github.com/shardhq/shard-mvp/backend/internal/db"
	"github.com/shardhq/shard-mvp/backend/internal/db/sqlc"
	"github.com/shardhq/shard-mvp/backend/internal/rbac"
)

type Env struct {
	ctx       context.Context
	pool      *db.Pool
	queries   *sqlc.Queries
	crypto    *crypto.Service
	tokens    *auth.TokenManager
	passwords *auth.PasswordManager
}

func Setup(t *testing.T) *Env {
	t.Helper()

	ctx := context.Background()

	databaseURL := "postgres://shard:shard_dev_password@localhost:5432/shard?sslmode=disable"

	pool, err := db.Open(ctx, databaseURL)
	if err != nil {
		t.Skipf("database not available: %v", err)
	}

	if err := db.RunMigrations(ctx, pool); err != nil {
		t.Fatalf("RunMigrations() error = %v", err)
	}

	encKey, _ := generateKey(32)
	signKey, _ := generateKey(32)

	cryptoSvc, err := crypto.NewService(encKey)
	if err != nil {
		t.Fatalf("crypto.NewService() error = %v", err)
	}

	tokenMgr, err := auth.NewTokenManager("shard-test", 15*time.Minute, 7*24*time.Hour, signKey)
	if err != nil {
		t.Fatalf("auth.NewTokenManager() error = %v", err)
	}

	return &Env{
		ctx:       ctx,
		pool:      pool,
		queries:   sqlc.New(pool),
		crypto:    cryptoSvc,
		tokens:    tokenMgr,
		passwords: auth.NewPasswordManager("test-pepper"),
	}
}

func (e *Env) Teardown() {
	if e.pool != nil {
		e.pool.Close()
	}
}

func generateKey(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := rand.Read(b)
	return b, err
}

func TestCryptoService_EncryptDecryptSecret(t *testing.T) {
	e := Setup(t)
	defer e.Teardown()

	input := crypto.SecretInput{
		SecretID: "sec_test_123",
		Version:  1,
		Value:    "super-secret-database-password-!@#$%",
	}

	encrypted, err := e.crypto.EncryptSecret(input)
	if err != nil {
		t.Fatalf("EncryptSecret() error = %v", err)
	}

	if len(encrypted.Ciphertext) == 0 {
		t.Fatal("EncryptSecret() returned empty ciphertext")
	}

	decrypted, err := e.crypto.DecryptSecret(input.SecretID, input.Version, encrypted.Ciphertext, encrypted.Nonce)
	if err != nil {
		t.Fatalf("DecryptSecret() error = %v", err)
	}

	if decrypted != input.Value {
		t.Fatalf("DecryptSecret() = %q, want %q", decrypted, input.Value)
	}
}

func TestCryptoService_DifferentVersionsProduceDifferentCiphertext(t *testing.T) {
	e := Setup(t)
	defer e.Teardown()

	input := crypto.SecretInput{
		SecretID: "sec_test_456",
		Version:  1,
		Value:    "same-value",
	}

	enc1, _ := e.crypto.EncryptSecret(input)
	input.Version = 2
	enc2, _ := e.crypto.EncryptSecret(input)

	if string(enc1.Ciphertext) == string(enc2.Ciphertext) {
		t.Fatal("Different versions produced identical ciphertext")
	}
}

func TestAuthTokens_NewRefreshToken(t *testing.T) {
	e := Setup(t)
	defer e.Teardown()

	raw, hash, familyID, expiresAt, err := e.tokens.NewRefreshToken()
	if err != nil {
		t.Fatalf("NewRefreshToken() error = %v", err)
	}

	if raw == "" {
		t.Fatal("NewRefreshToken() returned empty raw token")
	}
	if len(hash) != 32 {
		t.Fatalf("len(hash) = %d, want 32", len(hash))
	}
	if familyID == "" {
		t.Fatal("NewRefreshToken() returned empty familyID")
	}
	if expiresAt.Before(time.Now()) {
		t.Fatal("NewRefreshToken() returned past expiry")
	}
}

func TestAuthTokens_RotateRefreshToken(t *testing.T) {
	e := Setup(t)
	defer e.Teardown()

	raw1, hash1, _, _, err := e.tokens.NewRefreshToken()
	if err != nil {
		t.Fatalf("NewRefreshToken() error = %v", err)
	}

	raw2, hash2, _, _, err := e.tokens.RotateRefreshToken("any-family-id")
	if err != nil {
		t.Fatalf("RotateRefreshToken() error = %v", err)
	}

	if raw1 == raw2 {
		t.Fatal("RotateRefreshToken() reused the same token")
	}
	if string(hash1) == string(hash2) {
		t.Fatal("RotateRefreshToken() reused the same hash")
	}
}

func TestAuthTokens_AccessTokenRoundtrip(t *testing.T) {
	e := Setup(t)
	defer e.Teardown()

	userID := "user-123"
	email := "test@example.com"

	token, expiresAt, err := e.tokens.IssueAccessToken(userID, email)
	if err != nil {
		t.Fatalf("IssueAccessToken() error = %v", err)
	}

	if token == "" {
		t.Fatal("IssueAccessToken() returned empty token")
	}

	if expiresAt.Before(time.Now()) {
		t.Fatal("IssueAccessToken() returned expired token")
	}

	claims, err := e.tokens.ValidateAccessToken(token)
	if err != nil {
		t.Fatalf("ValidateAccessToken() error = %v", err)
	}

	if claims.Subject != userID {
		t.Fatalf("claims.Subject = %q, want %q", claims.Subject, userID)
	}
	if claims.Email != email {
		t.Fatalf("claims.Email = %q, want %q", claims.Email, email)
	}
}

func TestAuthTokens_ValidateRejectsWrongKey(t *testing.T) {
	e := Setup(t)
	defer e.Teardown()

	otherKey, _ := generateKey(32)
	otherMgr, _ := auth.NewTokenManager("shard-test", 15*time.Minute, 7*24*time.Hour, otherKey)

	token, _, _ := e.tokens.IssueAccessToken("user", "test@example.com")

	_, err := otherMgr.ValidateAccessToken(token)
	if err == nil {
		t.Fatal("ValidateAccessToken() with wrong key succeeded")
	}
}

func TestPasswordManager_HashAndVerify(t *testing.T) {
	e := Setup(t)
	defer e.Teardown()

	password := "correct-horse-battery-staple"

	hash, err := e.passwords.Hash(password)
	if err != nil {
		t.Fatalf("Hash() error = %v", err)
	}

	valid, err := e.passwords.Verify(hash, password)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	if !valid {
		t.Fatal("Verify() = false for correct password")
	}
}

func TestPasswordManager_VerifyRejectsWrongPassword(t *testing.T) {
	e := Setup(t)
	defer e.Teardown()

	hash, _ := e.passwords.Hash("correct-password")

	valid, err := e.passwords.Verify(hash, "wrong-password")
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	if valid {
		t.Fatal("Verify() = true for wrong password")
	}
}

func TestRBAC_CheckPermissions(t *testing.T) {
	tests := []struct {
		role   string
		action string
		allow  bool
	}{
		{rbac.RoleOwner, rbac.ActionSecretReveal, true},
		{rbac.RoleOwner, rbac.ActionTokenRevoke, true},
		{rbac.RoleAdmin, rbac.ActionSecretReveal, true},
		{rbac.RoleAdmin, rbac.ActionTokenRevoke, true},
		{rbac.RoleAdmin, rbac.ActionOrgCreate, false},
		{rbac.RoleDeveloper, rbac.ActionSecretReveal, true},
		{rbac.RoleDeveloper, rbac.ActionTokenRevoke, false},
		{rbac.RoleViewer, rbac.ActionSecretReveal, false},
		{rbac.RoleViewer, rbac.ActionSecretList, true},
	}

	for _, tt := range tests {
		t.Run(fmt.Sprintf("%s/%s", tt.role, tt.action), func(t *testing.T) {
			err := rbac.Check(tt.role, tt.action)
			if tt.allow && err != nil {
				t.Fatalf("Check(%q, %q) error = %v, want nil", tt.role, tt.action, err)
			}
			if !tt.allow && err == nil {
				t.Fatalf("Check(%q, %q) error = nil, want non-nil", tt.role, tt.action)
			}
		})
	}
}

func TestRBAC_CanAssignRole(t *testing.T) {
	tests := []struct {
		actor   string
		target  string
		allowed bool
	}{
		{rbac.RoleOwner, rbac.RoleOwner, true},
		{rbac.RoleOwner, rbac.RoleAdmin, true},
		{rbac.RoleOwner, rbac.RoleViewer, true},
		{rbac.RoleAdmin, rbac.RoleOwner, false},
		{rbac.RoleAdmin, rbac.RoleAdmin, true},
		{rbac.RoleDeveloper, rbac.RoleViewer, false},
		{rbac.RoleViewer, rbac.RoleViewer, false},
	}

	for _, tt := range tests {
		t.Run(fmt.Sprintf("%s->%s", tt.actor, tt.target), func(t *testing.T) {
			err := rbac.CanAssignRole(tt.actor, tt.target)
			if tt.allowed && err != nil {
				t.Fatalf("CanAssignRole(%q, %q) error = %v, want nil", tt.actor, tt.target, err)
			}
			if !tt.allowed && err == nil {
				t.Fatalf("CanAssignRole(%q, %q) error = nil, want non-nil", tt.actor, tt.target)
			}
		})
	}
}

func TestDB_MigrationsRunSuccessfully(t *testing.T) {
	ctx := context.Background()
	databaseURL := "postgres://shard:shard_dev_password@localhost:5432/shard?sslmode=disable"

	pool, err := db.Open(ctx, databaseURL)
	if err != nil {
		t.Skipf("database not available: %v", err)
	}
	defer pool.Close()

	if err := db.RunMigrations(ctx, pool); err != nil {
		t.Fatalf("RunMigrations() error = %v", err)
	}

	q := sqlc.New(pool)

	user, err := q.CreateUser(ctx, "test_"+randEmail(), "hash-placeholder", "Test User")
	if err != nil {
		t.Fatalf("CreateUser() error = %v", err)
	}
	if user.ID == "" {
		t.Fatal("CreateUser() returned user with empty ID")
	}

	org, err := q.CreateOrganization(ctx, "test-org-"+randSlug(), "Test Org", user.ID)
	if err != nil {
		t.Fatalf("CreateOrganization() error = %v", err)
	}
	if org.ID == "" {
		t.Fatal("CreateOrganization() returned org with empty ID")
	}

	_, err = q.CreateOrganizationMember(ctx, org.ID, user.ID, rbac.RoleOwner, user.ID)
	if err != nil {
		t.Fatalf("CreateOrganizationMember() error = %v", err)
	}

	members, err := q.ListOrganizationMembers(ctx, org.ID)
	if err != nil {
		t.Fatalf("ListOrganizationMembers() error = %v", err)
	}
	if len(members) != 1 {
		t.Fatalf("len(members) = %d, want 1", len(members))
	}
}

func TestConfigLoad_RejectsInvalidKey(t *testing.T) {
	_, err := crypto.NewService([]byte("too-short"))
	if err == nil {
		t.Fatal("NewService() accepted key shorter than 32 bytes")
	}
}

func TestTokenManagerNew_RejectsInvalidSigningKey(t *testing.T) {
	_, err := auth.NewTokenManager("shard-test", 15*time.Minute, 7*24*time.Hour, []byte("short"))
	if err == nil {
		t.Fatal("NewTokenManager() accepted signing key shorter than 32 bytes")
	}
}

func TestTokenManagerNew_RejectsEmptyIssuer(t *testing.T) {
	key, _ := generateKey(32)
	_, err := auth.NewTokenManager("", 15*time.Minute, 7*24*time.Hour, key)
	if err == nil {
		t.Fatal("NewTokenManager() accepted empty issuer")
	}
}

func randEmail() string {
	b, _ := generateKey(8)
	return fmt.Sprintf("test-%s@example.com", base64.RawURLEncoding.EncodeToString(b))
}

func randSlug() string {
	b, _ := generateKey(8)
	return "test-" + base64.RawURLEncoding.EncodeToString(b)
}
