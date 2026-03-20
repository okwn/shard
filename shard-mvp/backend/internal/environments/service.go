package environments

import (
	"context"
	"net/http"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/shardhq/shard-mvp/backend/internal/audit"
	"github.com/shardhq/shard-mvp/backend/internal/db"
	"github.com/shardhq/shard-mvp/backend/internal/db/sqlc"
	httpapi "github.com/shardhq/shard-mvp/backend/internal/http"
	"github.com/shardhq/shard-mvp/backend/internal/rbac"
)

var slugPattern = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

type Service struct {
	pool    *pgxpool.Pool
	queries *sqlc.Queries
	audit   *audit.Service
}

type CreateEnvironmentRequest struct {
	Name string `json:"name"`
	Slug string `json:"slug"`
}

func NewService(pool *pgxpool.Pool, queries *sqlc.Queries, auditService *audit.Service) *Service {
	return &Service{pool: pool, queries: queries, audit: auditService}
}

func (s *Service) Create(ctx context.Context, actor audit.Actor, projectID string, req CreateEnvironmentRequest) (sqlc.Environment, error) {
	req.Name = strings.TrimSpace(req.Name)
	req.Slug = strings.ToLower(strings.TrimSpace(req.Slug))
	if req.Name == "" {
		return sqlc.Environment{}, httpapi.NewError(http.StatusBadRequest, "validation_error", "name is required", nil)
	}
	if !slugPattern.MatchString(req.Slug) {
		return sqlc.Environment{}, httpapi.NewError(http.StatusBadRequest, "validation_error", "slug must be lowercase kebab-case", nil)
	}

	project, err := s.queries.GetProjectByID(ctx, projectID)
	if err != nil {
		if db.IsNotFound(err) {
			return sqlc.Environment{}, httpapi.NewError(http.StatusNotFound, "project_not_found", "project not found", err)
		}
		return sqlc.Environment{}, httpapi.NewError(http.StatusInternalServerError, "project_lookup_failed", "failed to load project", err)
	}

	// Environment create is a scoped action - authorize based on actor type
	if actor.IsServiceToken() {
		scope, err := s.getTokenScope(ctx, actor.TokenID)
		if err != nil {
			return sqlc.Environment{}, err
		}
		if err := rbac.CheckServiceToken(actor.ToRBAC(), scope, projectID, rbac.ActionEnvironmentCreate); err != nil {
			return sqlc.Environment{}, err
		}
	} else {
		if err := rbac.CheckUser(ctx, s.queries, actor.ToRBAC(), project.OrganizationID, rbac.ActionEnvironmentCreate); err != nil {
			return sqlc.Environment{}, err
		}
	}

	var created sqlc.Environment
	if err := db.WithTx(ctx, s.pool, func(q *sqlc.Queries, _ pgx.Tx) error {
		environment, err := q.CreateEnvironment(ctx, projectID, req.Slug, req.Name, actor.UserID)
		if err != nil {
			if db.IsUniqueViolation(err) {
				return httpapi.NewError(http.StatusConflict, "environment_slug_in_use", "environment slug is already in use", err)
			}
			return httpapi.NewError(http.StatusInternalServerError, "environment_create_failed", "failed to create environment", err)
		}

		if err := s.audit.Write(ctx, q, actor, audit.Entry{
			OrganizationID: project.OrganizationID,
			Action:        "environment.created",
			ResourceType:  "environment",
			ResourceID:    environment.ID,
			ProjectID:     project.ID,
			EnvironmentID: environment.ID,
			Metadata: map[string]any{
				"slug": environment.Slug,
			},
		}); err != nil {
			return httpapi.NewError(http.StatusInternalServerError, "audit_log_failed", "failed to write audit event", err)
		}

		created = environment
		return nil
	}); err != nil {
		return sqlc.Environment{}, err
	}

	return created, nil
}

func (s *Service) List(ctx context.Context, actor audit.Actor, projectID string) ([]sqlc.Environment, error) {
	project, err := s.queries.GetProjectByID(ctx, projectID)
	if err != nil {
		if db.IsNotFound(err) {
			return nil, httpapi.NewError(http.StatusNotFound, "project_not_found", "project not found", err)
		}
		return nil, httpapi.NewError(http.StatusInternalServerError, "project_lookup_failed", "failed to load project", err)
	}

	// Environment list is a scoped action - authorize based on actor type
	if actor.IsServiceToken() {
		scope, err := s.getTokenScope(ctx, actor.TokenID)
		if err != nil {
			return nil, err
		}
		if err := rbac.CheckServiceToken(actor.ToRBAC(), scope, projectID, rbac.ActionEnvironmentList); err != nil {
			return nil, err
		}
	} else {
		if err := rbac.CheckUser(ctx, s.queries, actor.ToRBAC(), project.OrganizationID, rbac.ActionEnvironmentList); err != nil {
			return nil, err
		}
	}

	environments, err := s.queries.ListEnvironmentsByProject(ctx, projectID)
	if err != nil {
		return nil, httpapi.NewError(http.StatusInternalServerError, "environments_list_failed", "failed to list environments", err)
	}
	return environments, nil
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
