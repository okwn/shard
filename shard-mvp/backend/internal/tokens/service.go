package tokens

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/shardhq/shard-mvp/backend/internal/audit"
	authn "github.com/shardhq/shard-mvp/backend/internal/auth"
	"github.com/shardhq/shard-mvp/backend/internal/db"
	"github.com/shardhq/shard-mvp/backend/internal/db/sqlc"
	httpapi "github.com/shardhq/shard-mvp/backend/internal/http"
	"github.com/shardhq/shard-mvp/backend/internal/middleware"
	"github.com/shardhq/shard-mvp/backend/internal/rbac"
)

type Service struct {
	pool               *pgxpool.Pool
	queries            *sqlc.Queries
	audit              *audit.Service
	limiter            *middleware.Limiter
	sensitiveRateLimit int64
}

type CreateTokenRequest struct {
	Name      string  `json:"name"`
	Role      string  `json:"role"`
	ProjectID *string `json:"project_id"`
	ExpiresAt *string `json:"expires_at"`
}

type CreatedToken struct {
	Token          sqlc.APIToken `json:"token"`
	PlaintextToken string        `json:"plaintext_token"`
}

func NewService(pool *pgxpool.Pool, queries *sqlc.Queries, auditService *audit.Service, limiter *middleware.Limiter, sensitiveRateLimit int64) *Service {
	return &Service{
		pool:               pool,
		queries:            queries,
		audit:              auditService,
		limiter:            limiter,
		sensitiveRateLimit: sensitiveRateLimit,
	}
}

func (s *Service) Create(ctx context.Context, actor audit.Actor, organizationID string, req CreateTokenRequest) (CreatedToken, error) {
	req.Name = strings.TrimSpace(req.Name)
	req.Role = strings.TrimSpace(req.Role)
	if req.Name == "" {
		return CreatedToken{}, httpapi.NewError(http.StatusBadRequest, "validation_error", "name is required", nil)
	}
	if req.Role != rbac.RoleAdmin && req.Role != rbac.RoleDeveloper && req.Role != rbac.RoleViewer {
		return CreatedToken{}, httpapi.NewError(http.StatusBadRequest, "validation_error", "role must be admin, developer, or viewer", nil)
	}

	if err := rbac.CheckUser(ctx, s.queries, actor.ToRBAC(), organizationID, rbac.ActionTokenCreate); err != nil {
		return CreatedToken{}, err
	}
	// Rate limit token creation
	if err := s.limit(ctx, "token_create:"+actor.UserID+":"+organizationID); err != nil {
		return CreatedToken{}, err
	}

	var projectID string
	if req.ProjectID != nil {
		projectID = strings.TrimSpace(*req.ProjectID)
		project, err := s.queries.GetProjectByID(ctx, projectID)
		if err != nil {
			if db.IsNotFound(err) {
				return CreatedToken{}, httpapi.NewError(http.StatusNotFound, "project_not_found", "project not found", err)
			}
			return CreatedToken{}, httpapi.NewError(http.StatusInternalServerError, "project_lookup_failed", "failed to load project", err)
		}
		if project.OrganizationID != organizationID {
			return CreatedToken{}, httpapi.NewError(http.StatusBadRequest, "scope_mismatch", "project does not belong to organization", nil)
		}
	}

	var expiry *pgtype.Timestamptz
	if req.ExpiresAt != nil && strings.TrimSpace(*req.ExpiresAt) != "" {
		parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(*req.ExpiresAt))
		if err != nil {
			return CreatedToken{}, httpapi.NewError(http.StatusBadRequest, "validation_error", "expires_at must be RFC3339", nil)
		}
		expiry = &pgtype.Timestamptz{Time: parsed, Valid: true}
	}

	raw, hash, prefix, err := authn.NewServiceToken()
	if err != nil {
		return CreatedToken{}, httpapi.NewError(http.StatusInternalServerError, "token_issue_failed", "failed to issue token", err)
	}

	var created sqlc.APIToken
	if err := db.WithTx(ctx, s.pool, func(q *sqlc.Queries, _ pgx.Tx) error {
		token, err := q.CreateAPIToken(ctx, organizationID, projectID, req.Name, prefix, hash, req.Role, actor.UserID, expiry)
		if err != nil {
			return httpapi.NewError(http.StatusInternalServerError, "token_create_failed", "failed to create token", err)
		}
		if err := s.audit.Write(ctx, q, actor, audit.Entry{
			OrganizationID: organizationID,
			Action:         "token.created",
			ResourceType:   "api_token",
			ResourceID:     token.ID,
			ProjectID:      projectID,
			Metadata: map[string]any{
				"name": token.Name,
				"role": token.Role,
			},
		}); err != nil {
			return httpapi.NewError(http.StatusInternalServerError, "audit_log_failed", "failed to write audit event", err)
		}
		created = token
		return nil
	}); err != nil {
		return CreatedToken{}, err
	}

	return CreatedToken{Token: created, PlaintextToken: raw}, nil
}

func (s *Service) List(ctx context.Context, actor audit.Actor, organizationID string) ([]sqlc.APIToken, error) {
	if err := rbac.CheckUser(ctx, s.queries, actor.ToRBAC(), organizationID, rbac.ActionTokenList); err != nil {
		return nil, err
	}

	items, err := s.queries.ListAPITokensByOrganization(ctx, organizationID)
	if err != nil {
		return nil, httpapi.NewError(http.StatusInternalServerError, "token_list_failed", "failed to list tokens", err)
	}
	return items, nil
}

func (s *Service) Revoke(ctx context.Context, actor audit.Actor, tokenID string) error {
	token, err := s.queries.GetAPITokenByID(ctx, tokenID)
	if err != nil {
		if db.IsNotFound(err) {
			return httpapi.NewError(http.StatusNotFound, "token_not_found", "token not found", err)
		}
		return httpapi.NewError(http.StatusInternalServerError, "token_lookup_failed", "failed to load token", err)
	}

	if err := rbac.CheckUser(ctx, s.queries, actor.ToRBAC(), token.OrganizationID, rbac.ActionTokenRevoke); err != nil {
		return err
	}

	return db.WithTx(ctx, s.pool, func(q *sqlc.Queries, _ pgx.Tx) error {
		if err := q.RevokeAPIToken(ctx, tokenID); err != nil {
			return httpapi.NewError(http.StatusInternalServerError, "token_revoke_failed", "failed to revoke token", err)
		}
		return s.audit.Write(ctx, q, actor, audit.Entry{
			OrganizationID: token.OrganizationID,
			Action:         "token.revoked",
			ResourceType:   "api_token",
			ResourceID:     token.ID,
			Metadata: map[string]any{
				"name": token.Name,
			},
		})
	})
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
