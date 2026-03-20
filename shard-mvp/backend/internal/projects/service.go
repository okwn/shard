package projects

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

type CreateProjectRequest struct {
	Name        string `json:"name"`
	Slug        string `json:"slug"`
	Description string `json:"description"`
}

type UpdateProjectRequest struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

func NewService(pool *pgxpool.Pool, queries *sqlc.Queries, auditService *audit.Service) *Service {
	return &Service{pool: pool, queries: queries, audit: auditService}
}

func (s *Service) Create(ctx context.Context, actor audit.Actor, organizationID string, req CreateProjectRequest) (sqlc.Project, error) {
	req.Name = strings.TrimSpace(req.Name)
	req.Slug = strings.ToLower(strings.TrimSpace(req.Slug))
	req.Description = strings.TrimSpace(req.Description)

	if req.Name == "" {
		return sqlc.Project{}, httpapi.NewError(http.StatusBadRequest, "validation_error", "name is required", nil)
	}
	if !slugPattern.MatchString(req.Slug) {
		return sqlc.Project{}, httpapi.NewError(http.StatusBadRequest, "validation_error", "slug must be lowercase kebab-case", nil)
	}

	// Project creation is an org-wide action, use CheckUser
	if err := rbac.CheckUser(ctx, s.queries, actor.ToRBAC(), organizationID, rbac.ActionProjectCreate); err != nil {
		return sqlc.Project{}, err
	}

	var created sqlc.Project
	if err := db.WithTx(ctx, s.pool, func(q *sqlc.Queries, _ pgx.Tx) error {
		project, err := q.CreateProject(ctx, organizationID, req.Slug, req.Name, req.Description, actor.UserID)
		if err != nil {
			if db.IsUniqueViolation(err) {
				return httpapi.NewError(http.StatusConflict, "project_slug_in_use", "project slug is already in use", err)
			}
			return httpapi.NewError(http.StatusInternalServerError, "project_create_failed", "failed to create project", err)
		}

		if err := s.audit.Write(ctx, q, actor, audit.Entry{
			OrganizationID: organizationID,
			Action:        "project.created",
			ResourceType:  "project",
			ResourceID:    project.ID,
			ProjectID:     project.ID,
			Metadata: map[string]any{
				"slug": project.Slug,
			},
		}); err != nil {
			return httpapi.NewError(http.StatusInternalServerError, "audit_log_failed", "failed to write audit event", err)
		}

		created = project
		return nil
	}); err != nil {
		return sqlc.Project{}, err
	}

	return created, nil
}

func (s *Service) List(ctx context.Context, actor audit.Actor, organizationID string) ([]sqlc.Project, error) {
	// Project listing is an org-wide action, use CheckUser
	if err := rbac.CheckUser(ctx, s.queries, actor.ToRBAC(), organizationID, rbac.ActionProjectList); err != nil {
		return nil, err
	}

	projects, err := s.queries.ListProjectsByOrganization(ctx, organizationID)
	if err != nil {
		return nil, httpapi.NewError(http.StatusInternalServerError, "projects_list_failed", "failed to list projects", err)
	}
	return projects, nil
}

func (s *Service) Update(ctx context.Context, actor audit.Actor, projectID string, req UpdateProjectRequest) (sqlc.Project, error) {
	req.Name = strings.TrimSpace(req.Name)
	req.Description = strings.TrimSpace(req.Description)
	if req.Name == "" {
		return sqlc.Project{}, httpapi.NewError(http.StatusBadRequest, "validation_error", "name is required", nil)
	}

	project, err := s.queries.GetProjectByID(ctx, projectID)
	if err != nil {
		if db.IsNotFound(err) {
			return sqlc.Project{}, httpapi.NewError(http.StatusNotFound, "project_not_found", "project not found", err)
		}
		return sqlc.Project{}, httpapi.NewError(http.StatusInternalServerError, "project_lookup_failed", "failed to load project", err)
	}

	// Project update is a scoped action - authorize based on actor type
	if actor.IsServiceToken() {
		scope, err := s.getTokenScope(ctx, actor.TokenID)
		if err != nil {
			return sqlc.Project{}, err
		}
		if err := rbac.CheckServiceToken(actor.ToRBAC(), scope, projectID, rbac.ActionProjectUpdate); err != nil {
			return sqlc.Project{}, err
		}
	} else {
		if err := rbac.CheckUser(ctx, s.queries, actor.ToRBAC(), project.OrganizationID, rbac.ActionProjectUpdate); err != nil {
			return sqlc.Project{}, err
		}
	}

	var updated sqlc.Project
	if err := db.WithTx(ctx, s.pool, func(q *sqlc.Queries, _ pgx.Tx) error {
		next, err := q.UpdateProject(ctx, projectID, req.Name, req.Description)
		if err != nil {
			return httpapi.NewError(http.StatusInternalServerError, "project_update_failed", "failed to update project", err)
		}

		if err := s.audit.Write(ctx, q, actor, audit.Entry{
			OrganizationID: project.OrganizationID,
			Action:        "project.updated",
			ResourceType:  "project",
			ResourceID:    next.ID,
			ProjectID:     next.ID,
			Metadata: map[string]any{
				"name": next.Name,
			},
		}); err != nil {
			return httpapi.NewError(http.StatusInternalServerError, "audit_log_failed", "failed to write audit event", err)
		}

		updated = next
		return nil
	}); err != nil {
		return sqlc.Project{}, err
	}

	return updated, nil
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
