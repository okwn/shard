package secrets

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/shardhq/shard-mvp/backend/internal/audit"
	"github.com/shardhq/shard-mvp/backend/internal/crypto"
	"github.com/shardhq/shard-mvp/backend/internal/db"
	"github.com/shardhq/shard-mvp/backend/internal/db/sqlc"
	httpapi "github.com/shardhq/shard-mvp/backend/internal/http"
	"github.com/shardhq/shard-mvp/backend/internal/middleware"
	"github.com/shardhq/shard-mvp/backend/internal/rbac"
)

type Service struct {
	pool               *pgxpool.Pool
	queries            *sqlc.Queries
	crypto             *crypto.Service
	audit              *audit.Service
	limiter            *middleware.Limiter
	sensitiveRateLimit int64
}

type CreateSecretRequest struct {
	Key         string `json:"key"`
	Description string `json:"description"`
	Value       string `json:"value"`
}

type RotateSecretRequest struct {
	Value string `json:"value"`
}

type RevealedSecret struct {
	SecretID string `json:"secret_id"`
	Key      string `json:"key"`
	Value    string `json:"value"`
	Version  int32  `json:"version"`
}

func NewService(pool *pgxpool.Pool, queries *sqlc.Queries, cryptoService *crypto.Service, auditService *audit.Service, limiter *middleware.Limiter, sensitiveRateLimit int64) *Service {
	return &Service{
		pool:               pool,
		queries:            queries,
		crypto:             cryptoService,
		audit:              auditService,
		limiter:            limiter,
		sensitiveRateLimit: sensitiveRateLimit,
	}
}

func (s *Service) Create(ctx context.Context, actor audit.Actor, environmentID string, req CreateSecretRequest) (sqlc.Secret, error) {
	req.Key = strings.TrimSpace(req.Key)
	req.Description = strings.TrimSpace(req.Description)
	if req.Key == "" {
		return sqlc.Secret{}, httpapi.NewError(http.StatusBadRequest, "validation_error", "key is required", nil)
	}
	if req.Value == "" {
		return sqlc.Secret{}, httpapi.NewError(http.StatusBadRequest, "validation_error", "value is required", nil)
	}

	environment, project, err := s.loadScope(ctx, actor, environmentID)
	if err != nil {
		return sqlc.Secret{}, err
	}

	// Authorize based on actor type
	if actor.IsServiceToken() {
		scope, err := s.getTokenScope(ctx, actor.TokenID)
		if err != nil {
			return sqlc.Secret{}, err
		}
		if err := rbac.CheckServiceToken(actor.ToRBAC(), scope, project.ID, rbac.ActionSecretCreate); err != nil {
			return sqlc.Secret{}, err
		}
		// Rate limit by token
		if err := s.limit(ctx, "create:"+actor.TokenID+":"+environmentID); err != nil {
			return sqlc.Secret{}, err
		}
	} else {
		if err := rbac.CheckUser(ctx, s.queries, actor.ToRBAC(), project.OrganizationID, rbac.ActionSecretCreate); err != nil {
			return sqlc.Secret{}, err
		}
		// Rate limit by user
		if err := s.limit(ctx, "create:"+actor.UserID+":"+environmentID); err != nil {
			return sqlc.Secret{}, err
		}
	}

	var created sqlc.Secret
	if err := db.WithTx(ctx, s.pool, func(q *sqlc.Queries, _ pgx.Tx) error {
		secret, err := q.CreateSecret(ctx, project.ID, environment.ID, req.Key, req.Description, 1, actor.UserID)
		if err != nil {
			if db.IsUniqueViolation(err) {
				return httpapi.NewError(http.StatusConflict, "secret_key_in_use", "secret key already exists in this environment", err)
			}
			return httpapi.NewError(http.StatusInternalServerError, "secret_create_failed", "failed to create secret", err)
		}

		ciphertext, nonce, err := s.crypto.Encrypt([]byte(req.Value), []byte(aad(secret.ID, 1)))
		if err != nil {
			return httpapi.NewError(http.StatusInternalServerError, "secret_encrypt_failed", "failed to encrypt secret value", err)
		}

		if _, err := q.CreateSecretVersion(ctx, secret.ID, 1, ciphertext, nonce, 1, actor.UserID); err != nil {
			return httpapi.NewError(http.StatusInternalServerError, "secret_version_failed", "failed to create secret version", err)
		}

		if err := s.audit.Write(ctx, q, actor, audit.Entry{
			OrganizationID: project.OrganizationID,
			Action:        "secret.created",
			ResourceType:  "secret",
			ResourceID:    secret.ID,
			ProjectID:     project.ID,
			EnvironmentID: environment.ID,
			Metadata: map[string]any{
				"key":     secret.Key,
				"version": 1,
			},
		}); err != nil {
			return httpapi.NewError(http.StatusInternalServerError, "audit_log_failed", "failed to write audit event", err)
		}

		created = secret
		return nil
	}); err != nil {
		return sqlc.Secret{}, err
	}

	return created, nil
}

func (s *Service) List(ctx context.Context, actor audit.Actor, environmentID string) ([]sqlc.Secret, error) {
	_, _, err := s.loadScope(ctx, actor, environmentID)
	if err != nil {
		return nil, err
	}

	environment, err := s.queries.GetEnvironmentByID(ctx, environmentID)
	if err != nil {
		if db.IsNotFound(err) {
			return nil, httpapi.NewError(http.StatusNotFound, "environment_not_found", "environment not found", err)
		}
		return nil, httpapi.NewError(http.StatusInternalServerError, "environment_lookup_failed", "failed to load environment", err)
	}
	project, err := s.queries.GetProjectByID(ctx, environment.ProjectID)
	if err != nil {
		return nil, httpapi.NewError(http.StatusInternalServerError, "project_lookup_failed", "failed to load project", err)
	}

	// Authorize based on actor type
	if actor.IsServiceToken() {
		scope, err := s.getTokenScope(ctx, actor.TokenID)
		if err != nil {
			return nil, err
		}
		if err := rbac.CheckServiceToken(actor.ToRBAC(), scope, project.ID, rbac.ActionSecretList); err != nil {
			return nil, err
		}
	} else {
		if err := rbac.CheckUser(ctx, s.queries, actor.ToRBAC(), project.OrganizationID, rbac.ActionSecretList); err != nil {
			return nil, err
		}
	}

	items, err := s.queries.ListSecretsByEnvironment(ctx, environmentID)
	if err != nil {
		return nil, httpapi.NewError(http.StatusInternalServerError, "secret_list_failed", "failed to list secrets", err)
	}
	return items, nil
}

func (s *Service) Reveal(ctx context.Context, actor audit.Actor, secretID string) (RevealedSecret, error) {
	secret, err := s.queries.GetSecretByID(ctx, secretID)
	if err != nil {
		if db.IsNotFound(err) {
			return RevealedSecret{}, httpapi.NewError(http.StatusNotFound, "secret_not_found", "secret not found", err)
		}
		return RevealedSecret{}, httpapi.NewError(http.StatusInternalServerError, "secret_lookup_failed", "failed to load secret", err)
	}
	project, err := s.queries.GetProjectByID(ctx, secret.ProjectID)
	if err != nil {
		return RevealedSecret{}, httpapi.NewError(http.StatusInternalServerError, "project_lookup_failed", "failed to load project", err)
	}

	// Authorize based on actor type
	if actor.IsServiceToken() {
		scope, err := s.getTokenScope(ctx, actor.TokenID)
		if err != nil {
			return RevealedSecret{}, err
		}
		if err := rbac.CheckServiceToken(actor.ToRBAC(), scope, project.ID, rbac.ActionSecretReveal); err != nil {
			return RevealedSecret{}, err
		}
		// Rate limit by token
		if err := s.limit(ctx, "reveal:"+actor.TokenID+":"+secretID); err != nil {
			return RevealedSecret{}, err
		}
	} else {
		if err := rbac.CheckUser(ctx, s.queries, actor.ToRBAC(), project.OrganizationID, rbac.ActionSecretReveal); err != nil {
			return RevealedSecret{}, err
		}
		// Rate limit by user
		if err := s.limit(ctx, "reveal:"+actor.UserID+":"+secretID); err != nil {
			return RevealedSecret{}, err
		}
	}

	version, err := s.queries.GetLatestSecretVersion(ctx, secret.ID)
	if err != nil {
		return RevealedSecret{}, httpapi.NewError(http.StatusInternalServerError, "secret_version_lookup_failed", "failed to load latest version", err)
	}

	plaintext, err := s.crypto.DecryptSecretWithKeyVersion(secret.ID, version.Version, version.KeyVersion, version.Ciphertext, version.Nonce)
	if err != nil {
		return RevealedSecret{}, httpapi.NewError(http.StatusInternalServerError, "secret_decrypt_failed", "failed to decrypt secret value", err)
	}

	if err := db.WithTx(ctx, s.pool, func(q *sqlc.Queries, _ pgx.Tx) error {
		return s.audit.Write(ctx, q, actor, audit.Entry{
			OrganizationID: project.OrganizationID,
			Action:        "secret.revealed",
			ResourceType:  "secret",
			ResourceID:    secret.ID,
			ProjectID:     secret.ProjectID,
			EnvironmentID: secret.EnvironmentID,
			Metadata: map[string]any{
				"key":     secret.Key,
				"version": version.Version,
			},
		})
	}); err != nil {
		return RevealedSecret{}, err
	}

	return RevealedSecret{
		SecretID: secret.ID,
		Key:      secret.Key,
		Value:    string(plaintext),
		Version:  version.Version,
	}, nil
}

func (s *Service) Rotate(ctx context.Context, actor audit.Actor, secretID string, req RotateSecretRequest) (sqlc.Secret, error) {
	if req.Value == "" {
		return sqlc.Secret{}, httpapi.NewError(http.StatusBadRequest, "validation_error", "value is required", nil)
	}

	secret, err := s.queries.GetSecretByID(ctx, secretID)
	if err != nil {
		if db.IsNotFound(err) {
			return sqlc.Secret{}, httpapi.NewError(http.StatusNotFound, "secret_not_found", "secret not found", err)
		}
		return sqlc.Secret{}, httpapi.NewError(http.StatusInternalServerError, "secret_lookup_failed", "failed to load secret", err)
	}
	project, err := s.queries.GetProjectByID(ctx, secret.ProjectID)
	if err != nil {
		return sqlc.Secret{}, httpapi.NewError(http.StatusInternalServerError, "project_lookup_failed", "failed to load project", err)
	}

	// Authorize based on actor type
	if actor.IsServiceToken() {
		scope, err := s.getTokenScope(ctx, actor.TokenID)
		if err != nil {
			return sqlc.Secret{}, err
		}
		if err := rbac.CheckServiceToken(actor.ToRBAC(), scope, project.ID, rbac.ActionSecretUpdate); err != nil {
			return sqlc.Secret{}, err
		}
		// Rate limit by token
		if err := s.limit(ctx, "rotate:"+actor.TokenID+":"+secretID); err != nil {
			return sqlc.Secret{}, err
		}
	} else {
		if err := rbac.CheckUser(ctx, s.queries, actor.ToRBAC(), project.OrganizationID, rbac.ActionSecretUpdate); err != nil {
			return sqlc.Secret{}, err
		}
		// Rate limit by user
		if err := s.limit(ctx, "rotate:"+actor.UserID+":"+secretID); err != nil {
			return sqlc.Secret{}, err
		}
	}

	nextVersion := secret.LatestVersion + 1
	ciphertext, nonce, err := s.crypto.Encrypt([]byte(req.Value), []byte(aad(secret.ID, nextVersion)))
	if err != nil {
		return sqlc.Secret{}, httpapi.NewError(http.StatusInternalServerError, "secret_encrypt_failed", "failed to encrypt secret value", err)
	}

	var updated sqlc.Secret
	if err := db.WithTx(ctx, s.pool, func(q *sqlc.Queries, _ pgx.Tx) error {
		if _, err := q.CreateSecretVersion(ctx, secret.ID, nextVersion, ciphertext, nonce, 1, actor.UserID); err != nil {
			return httpapi.NewError(http.StatusInternalServerError, "secret_version_failed", "failed to create secret version", err)
		}
		if err := q.UpdateSecretLatestVersion(ctx, secret.ID, nextVersion); err != nil {
			return httpapi.NewError(http.StatusInternalServerError, "secret_update_failed", "failed to update latest version", err)
		}
		if err := s.audit.Write(ctx, q, actor, audit.Entry{
			OrganizationID: project.OrganizationID,
			Action:        "secret.updated",
			ResourceType:  "secret",
			ResourceID:    secret.ID,
			ProjectID:     secret.ProjectID,
			EnvironmentID: secret.EnvironmentID,
			Metadata: map[string]any{
				"key":     secret.Key,
				"version": nextVersion,
			},
		}); err != nil {
			return httpapi.NewError(http.StatusInternalServerError, "audit_log_failed", "failed to write audit event", err)
		}
		updated = secret
		updated.LatestVersion = nextVersion
		return nil
	}); err != nil {
		return sqlc.Secret{}, err
	}

	return updated, nil
}

func (s *Service) Delete(ctx context.Context, actor audit.Actor, secretID string) error {
	secret, err := s.queries.GetSecretByID(ctx, secretID)
	if err != nil {
		if db.IsNotFound(err) {
			return httpapi.NewError(http.StatusNotFound, "secret_not_found", "secret not found", err)
		}
		return httpapi.NewError(http.StatusInternalServerError, "secret_lookup_failed", "failed to load secret", err)
	}
	project, err := s.queries.GetProjectByID(ctx, secret.ProjectID)
	if err != nil {
		return httpapi.NewError(http.StatusInternalServerError, "project_lookup_failed", "failed to load project", err)
	}

	// Authorize based on actor type
	if actor.IsServiceToken() {
		scope, err := s.getTokenScope(ctx, actor.TokenID)
		if err != nil {
			return err
		}
		if err := rbac.CheckServiceToken(actor.ToRBAC(), scope, project.ID, rbac.ActionSecretDelete); err != nil {
			return err
		}
	} else {
		if err := rbac.CheckUser(ctx, s.queries, actor.ToRBAC(), project.OrganizationID, rbac.ActionSecretDelete); err != nil {
			return err
		}
	}

	return db.WithTx(ctx, s.pool, func(q *sqlc.Queries, _ pgx.Tx) error {
		if err := q.SoftDeleteSecret(ctx, secretID); err != nil {
			return httpapi.NewError(http.StatusInternalServerError, "secret_delete_failed", "failed to soft delete secret", err)
		}
		return s.audit.Write(ctx, q, actor, audit.Entry{
			OrganizationID: project.OrganizationID,
			Action:        "secret.deleted",
			ResourceType:  "secret",
			ResourceID:    secret.ID,
			ProjectID:     secret.ProjectID,
			EnvironmentID: secret.EnvironmentID,
			Metadata: map[string]any{
				"key": secret.Key,
			},
		})
	})
}

func (s *Service) loadScope(ctx context.Context, actor audit.Actor, environmentID string) (sqlc.Environment, sqlc.Project, error) {
	environment, err := s.queries.GetEnvironmentByID(ctx, environmentID)
	if err != nil {
		if db.IsNotFound(err) {
			return sqlc.Environment{}, sqlc.Project{}, httpapi.NewError(http.StatusNotFound, "environment_not_found", "environment not found", err)
		}
		return sqlc.Environment{}, sqlc.Project{}, httpapi.NewError(http.StatusInternalServerError, "environment_lookup_failed", "failed to load environment", err)
	}
	project, err := s.queries.GetProjectByID(ctx, environment.ProjectID)
	if err != nil {
		return sqlc.Environment{}, sqlc.Project{}, httpapi.NewError(http.StatusInternalServerError, "project_lookup_failed", "failed to load project", err)
	}
	return environment, project, nil
}

// getTokenScope retrieves the scope for a service token.
func (s *Service) getTokenScope(ctx context.Context, tokenID string) (rbac.TokenScope, error) {
	token, err := s.queries.GetAPITokenByID(ctx, tokenID)
	if err != nil {
		if db.IsNotFound(err) {
			return rbac.TokenScope{}, httpapi.NewError(http.StatusNotFound, "token_not_found", "service token not found", err)
		}
		return rbac.TokenScope{}, httpapi.NewError(http.StatusInternalServerError, "token_lookup_failed", "failed to load token", err)
	}
	if token.RevokedAt != nil {
		return rbac.TokenScope{}, httpapi.NewError(http.StatusUnauthorized, "token_revoked", "service token has been revoked", nil)
	}
	return rbac.TokenScope{
		OrganizationID: token.OrganizationID,
		ProjectID:      token.ProjectID,
	}, nil
}

func (s *Service) limit(ctx context.Context, key string) error {
	allowed, err := s.limiter.Allow(ctx, key, s.sensitiveRateLimit, time.Minute)
	if err != nil {
		return httpapi.NewError(http.StatusServiceUnavailable, "rate_limit_unavailable", "rate limiter unavailable", err)
	}
	if !allowed {
		return httpapi.NewError(http.StatusTooManyRequests, "rate_limited", "too many requests", nil)
	}
	return nil
}

func aad(secretID string, version int32) string {
	return fmt.Sprintf("secret:%s:v%d", secretID, version)
}

type SecretVersion struct {
	ID        string `json:"id"`
	SecretID  string `json:"secret_id"`
	Version   int32  `json:"version"`
	KeyVersion int32  `json:"key_version"`
	CreatedBy string `json:"created_by"`
	CreatedAt string `json:"created_at"`
}

func (s *Service) ListVersions(ctx context.Context, actor audit.Actor, secretID string) ([]SecretVersion, error) {
	secret, err := s.queries.GetSecretByID(ctx, secretID)
	if err != nil {
		if db.IsNotFound(err) {
			return nil, httpapi.NewError(http.StatusNotFound, "secret_not_found", "secret not found", err)
		}
		return nil, httpapi.NewError(http.StatusInternalServerError, "secret_lookup_failed", "failed to load secret", err)
	}
	project, err := s.queries.GetProjectByID(ctx, secret.ProjectID)
	if err != nil {
		return nil, httpapi.NewError(http.StatusInternalServerError, "project_lookup_failed", "failed to load project", err)
	}

	// Authorize based on actor type
	if actor.IsServiceToken() {
		scope, err := s.getTokenScope(ctx, actor.TokenID)
		if err != nil {
			return nil, err
		}
		if err := rbac.CheckServiceToken(actor.ToRBAC(), scope, project.ID, rbac.ActionSecretList); err != nil {
			return nil, err
		}
	} else {
		if err := rbac.CheckUser(ctx, s.queries, actor.ToRBAC(), project.OrganizationID, rbac.ActionSecretList); err != nil {
			return nil, err
		}
	}

	versions, err := s.queries.ListSecretVersions(ctx, secretID)
	if err != nil {
		return nil, httpapi.NewError(http.StatusInternalServerError, "version_list_failed", "failed to list secret versions", err)
	}

	result := make([]SecretVersion, len(versions))
	for i, v := range versions {
		result[i] = SecretVersion{
			ID:        v.ID,
			SecretID:  v.SecretID,
			Version:   v.Version,
			KeyVersion: v.KeyVersion,
			CreatedBy: v.CreatedBy,
			CreatedAt: v.CreatedAt,
		}
	}
	return result, nil
}
