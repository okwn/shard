package orgs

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

type CreateOrganizationRequest struct {
	Name string `json:"name"`
	Slug string `json:"slug"`
}

type InviteMemberRequest struct {
	Email string `json:"email"`
	Role  string `json:"role"`
}

type UpdateMemberRoleRequest struct {
	Role string `json:"role"`
}

func NewService(pool *pgxpool.Pool, queries *sqlc.Queries, auditService *audit.Service) *Service {
	return &Service{
		pool:    pool,
		queries: queries,
		audit:   auditService,
	}
}

func (s *Service) CreateOrganization(ctx context.Context, actor audit.Actor, req CreateOrganizationRequest) (sqlc.Organization, error) {
	req.Name = strings.TrimSpace(req.Name)
	req.Slug = strings.ToLower(strings.TrimSpace(req.Slug))

	if req.Name == "" {
		return sqlc.Organization{}, httpapi.NewError(http.StatusBadRequest, "validation_error", "name is required", nil)
	}
	if !slugPattern.MatchString(req.Slug) {
		return sqlc.Organization{}, httpapi.NewError(http.StatusBadRequest, "validation_error", "slug must be lowercase kebab-case", nil)
	}

	var created sqlc.Organization
	if err := db.WithTx(ctx, s.pool, func(q *sqlc.Queries, _ pgx.Tx) error {
		org, err := q.CreateOrganization(ctx, req.Slug, req.Name, actor.UserID)
		if err != nil {
			if db.IsUniqueViolation(err) {
				return httpapi.NewError(http.StatusConflict, "org_slug_in_use", "organization slug is already in use", err)
			}
			return httpapi.NewError(http.StatusInternalServerError, "org_create_failed", "failed to create organization", err)
		}

		if _, err := q.CreateOrganizationMember(ctx, org.ID, actor.UserID, rbac.RoleOwner, actor.UserID); err != nil {
			return httpapi.NewError(http.StatusInternalServerError, "member_create_failed", "failed to create owner membership", err)
		}

		if err := s.audit.Write(ctx, q, actor, audit.Entry{
			OrganizationID: org.ID,
			Action:         "org.created",
			ResourceType:   "organization",
			ResourceID:     org.ID,
			Metadata: map[string]any{
				"slug": org.Slug,
			},
		}); err != nil {
			return httpapi.NewError(http.StatusInternalServerError, "audit_log_failed", "failed to write audit event", err)
		}

		created = org
		return nil
	}); err != nil {
		return sqlc.Organization{}, err
	}

	return created, nil
}

func (s *Service) InviteMember(ctx context.Context, actor audit.Actor, organizationID string, req InviteMemberRequest) (sqlc.OrganizationMemberWithUser, error) {
	// NOTE: Member invite is a user-only action. Service tokens cannot invite members.
	// This is an intentional security design decision - member management is inherently
	// a user-only operation that requires human judgment.
	if actor.IsServiceToken() {
		return sqlc.OrganizationMemberWithUser{}, httpapi.NewError(http.StatusForbidden, "forbidden", "service tokens cannot invite members", nil)
	}

	req.Email = strings.ToLower(strings.TrimSpace(req.Email))
	req.Role = strings.TrimSpace(req.Role)
	if req.Email == "" {
		return sqlc.OrganizationMemberWithUser{}, httpapi.NewError(http.StatusBadRequest, "validation_error", "email is required", nil)
	}
	if err := validateRole(req.Role); err != nil {
		return sqlc.OrganizationMemberWithUser{}, err
	}

	actorRole, err := rbac.EffectiveRole(ctx, s.queries, actor.ToRBAC(), organizationID)
	if err != nil {
		return sqlc.OrganizationMemberWithUser{}, err
	}
	if err := rbac.Check(actorRole, rbac.ActionMemberInvite); err != nil {
		return sqlc.OrganizationMemberWithUser{}, httpapi.NewError(http.StatusForbidden, "forbidden", "insufficient permissions", err)
	}
	if err := rbac.CanAssignRole(actorRole, req.Role); err != nil {
		return sqlc.OrganizationMemberWithUser{}, httpapi.NewError(http.StatusForbidden, "forbidden", "cannot assign requested role", err)
	}

	user, err := s.queries.GetUserByEmail(ctx, req.Email)
	if err != nil {
		if db.IsNotFound(err) {
			return sqlc.OrganizationMemberWithUser{}, httpapi.NewError(http.StatusNotFound, "user_not_found", "user must register before they can be invited", err)
		}
		return sqlc.OrganizationMemberWithUser{}, httpapi.NewError(http.StatusInternalServerError, "user_lookup_failed", "failed to load invite target", err)
	}

	if _, err := s.queries.GetOrganizationMember(ctx, organizationID, user.ID); err == nil {
		return sqlc.OrganizationMemberWithUser{}, httpapi.NewError(http.StatusConflict, "member_exists", "user is already a member", nil)
	} else if !db.IsNotFound(err) {
		return sqlc.OrganizationMemberWithUser{}, httpapi.NewError(http.StatusInternalServerError, "member_lookup_failed", "failed to load existing membership", err)
	}

	var result sqlc.OrganizationMemberWithUser
	if err := db.WithTx(ctx, s.pool, func(q *sqlc.Queries, _ pgx.Tx) error {
		member, err := q.CreateOrganizationMember(ctx, organizationID, user.ID, req.Role, actor.UserID)
		if err != nil {
			if db.IsUniqueViolation(err) {
				return httpapi.NewError(http.StatusConflict, "member_exists", "user is already a member", err)
			}
			return httpapi.NewError(http.StatusInternalServerError, "member_create_failed", "failed to create organization member", err)
		}

		if err := s.audit.Write(ctx, q, actor, audit.Entry{
			OrganizationID: organizationID,
			Action:        "member.invited",
			ResourceType: "organization_member",
			ResourceID:    member.ID,
			Metadata: map[string]any{
				"email": req.Email,
				"role":  req.Role,
			},
		}); err != nil {
			return httpapi.NewError(http.StatusInternalServerError, "audit_log_failed", "failed to write audit event", err)
		}

		result = sqlc.OrganizationMemberWithUser{
			ID:             member.ID,
			OrganizationID: member.OrganizationID,
			UserID:         member.UserID,
			Role:           member.Role,
			Email:          user.Email,
			FullName:       user.FullName,
			CreatedAt:      member.CreatedAt,
			UpdatedAt:      member.UpdatedAt,
		}
		return nil
	}); err != nil {
		return sqlc.OrganizationMemberWithUser{}, err
	}

	return result, nil
}

func (s *Service) ListMembers(ctx context.Context, actor audit.Actor, organizationID string) ([]sqlc.OrganizationMemberWithUser, error) {
	// NOTE: Member list is a user-only action. Service tokens cannot list members.
	// This is an intentional security design decision - member list reveals organizational
	// structure that should not be accessible to automated services.
	if actor.IsServiceToken() {
		return nil, httpapi.NewError(http.StatusForbidden, "forbidden", "service tokens cannot list members", nil)
	}

	if err := rbac.CheckUser(ctx, s.queries, actor.ToRBAC(), organizationID, rbac.ActionMemberList); err != nil {
		return nil, err
	}

	members, err := s.queries.ListOrganizationMembers(ctx, organizationID)
	if err != nil {
		return nil, httpapi.NewError(http.StatusInternalServerError, "members_list_failed", "failed to list members", err)
	}
	return members, nil
}

func (s *Service) AssignRole(ctx context.Context, actor audit.Actor, organizationID, memberID string, req UpdateMemberRoleRequest) (sqlc.OrganizationMember, error) {
	// NOTE: Role assignment is a user-only action. Service tokens cannot assign roles.
	// This is an intentional security design decision - role assignment is inherently
	// a user-only operation that requires human judgment.
	if actor.IsServiceToken() {
		return sqlc.OrganizationMember{}, httpapi.NewError(http.StatusForbidden, "forbidden", "service tokens cannot assign roles", nil)
	}

	req.Role = strings.TrimSpace(req.Role)
	if err := validateRole(req.Role); err != nil {
		return sqlc.OrganizationMember{}, err
	}

	actorRole, err := rbac.EffectiveRole(ctx, s.queries, actor.ToRBAC(), organizationID)
	if err != nil {
		return sqlc.OrganizationMember{}, err
	}
	if err := rbac.Check(actorRole, rbac.ActionMemberRoleAssign); err != nil {
		return sqlc.OrganizationMember{}, httpapi.NewError(http.StatusForbidden, "forbidden", "insufficient permissions", err)
	}
	if err := rbac.CanAssignRole(actorRole, req.Role); err != nil {
		return sqlc.OrganizationMember{}, httpapi.NewError(http.StatusForbidden, "forbidden", "cannot assign requested role", err)
	}

	member, err := s.queries.GetOrganizationMemberByID(ctx, memberID)
	if err != nil {
		if db.IsNotFound(err) {
			return sqlc.OrganizationMember{}, httpapi.NewError(http.StatusNotFound, "member_not_found", "member not found", err)
		}
		return sqlc.OrganizationMember{}, httpapi.NewError(http.StatusInternalServerError, "member_lookup_failed", "failed to load member", err)
	}
	if member.OrganizationID != organizationID {
		return sqlc.OrganizationMember{}, httpapi.NewError(http.StatusBadRequest, "scope_mismatch", "member does not belong to organization", nil)
	}

	var updated sqlc.OrganizationMember
	if err := db.WithTx(ctx, s.pool, func(q *sqlc.Queries, _ pgx.Tx) error {
		next, err := q.UpdateOrganizationMemberRole(ctx, memberID, req.Role)
		if err != nil {
			return httpapi.NewError(http.StatusInternalServerError, "member_update_failed", "failed to update member role", err)
		}

		if err := s.audit.Write(ctx, q, actor, audit.Entry{
			OrganizationID: organizationID,
			Action:        "member.role_changed",
			ResourceType: "organization_member",
			ResourceID:   next.ID,
			Metadata: map[string]any{
				"role": req.Role,
			},
		}); err != nil {
			return httpapi.NewError(http.StatusInternalServerError, "audit_log_failed", "failed to write audit event", err)
		}

		updated = next
		return nil
	}); err != nil {
		return sqlc.OrganizationMember{}, err
	}

	return updated, nil
}

func validateRole(role string) error {
	switch role {
	case rbac.RoleOwner, rbac.RoleAdmin, rbac.RoleDeveloper, rbac.RoleViewer:
		return nil
	default:
		return httpapi.NewError(http.StatusBadRequest, "validation_error", "role must be owner, admin, developer, or viewer", nil)
	}
}
