package rbac

import (
	"context"
	"errors"
	"fmt"

	"github.com/shardhq/shard-mvp/backend/internal/db"
	"github.com/shardhq/shard-mvp/backend/internal/db/sqlc"
	"github.com/shardhq/shard-mvp/backend/internal/httpapi"
)

// ActorType represents the type of actor making a request.
type ActorType string

const (
	ActorTypeUser         ActorType = "user"
	ActorTypeServiceToken ActorType = "service_token"
)

// Actor represents the entity making an authorization decision.
// Use [Actor.NewUser] or [Actor.NewServiceToken] to construct.
type Actor struct {
	Type ActorType

	// UserID is set for ActorTypeUser actors.
	// For service tokens, this is empty.
	UserID string

	// TokenID is set for ActorTypeServiceToken actors.
	TokenID string

	// TokenRole is the role assigned to a service token.
	// This is only meaningful for service token actors.
	TokenRole string
}

// NewUser creates an Actor for a human user based on membership.
func NewUser(userID string) Actor {
	return Actor{
		Type:   ActorTypeUser,
		UserID: userID,
	}
}

// NewServiceToken creates an Actor for a service token.
func NewServiceToken(tokenID, tokenRole string) Actor {
	return Actor{
		Type:     ActorTypeServiceToken,
		TokenID:  tokenID,
		TokenRole: tokenRole,
	}
}

// IsServiceToken returns true if this is a service token actor.
func (a Actor) IsServiceToken() bool {
	return a.Type == ActorTypeServiceToken
}

// IsUser returns true if this is a user actor.
func (a Actor) IsUser() bool {
	return a.Type == ActorTypeUser
}

// String returns a string representation of the actor for logging.
func (a Actor) String() string {
	switch a.Type {
	case ActorTypeServiceToken:
		return fmt.Sprintf("service_token:%s:%s", a.TokenID, a.TokenRole)
	case ActorTypeUser:
		return fmt.Sprintf("user:%s", a.UserID)
	default:
		return "unknown_actor"
	}
}

// TokenScope defines the scope of a service token's permissions.
type TokenScope struct {
	OrganizationID string
	ProjectID      *string // nil means org-wide scope
}

// NewOrgScope creates an organization-wide scope.
func NewOrgScope(organizationID string) TokenScope {
	return TokenScope{
		OrganizationID: organizationID,
		ProjectID:      nil,
	}
}

// NewProjectScope creates a project-specific scope.
func NewProjectScope(organizationID, projectID string) TokenScope {
	return TokenScope{
		OrganizationID: organizationID,
		ProjectID:      &projectID,
	}
}

// IsProjectScoped returns true if this is a project-scoped token.
func (s TokenScope) IsProjectScoped() bool {
	return s.ProjectID != nil
}

// ContainsProject returns true if the scope contains the given project.
// Org-wide scopes contain all projects.
func (s TokenScope) ContainsProject(projectID string) bool {
	if s.ProjectID == nil {
		return true // org-wide scope contains all projects
	}
	return *s.ProjectID == projectID
}

// ErrNoMembership indicates the actor is not a member of the organization.
var ErrNoMembership = errors.New("no organization membership")

// ErrNoRole indicates the actor has no assigned role.
var ErrNoRole = errors.New("actor has no assigned role")

// ErrUnknownActorType indicates an unknown actor type.
var ErrUnknownActorType = errors.New("unknown actor type")

// ErrScopeDenied indicates the token's scope does not permit the requested resource.
var ErrScopeDenied = errors.New("token scope does not permit access to this resource")

// EffectiveRole returns the role for a user actor in an organization.
// This function only works for user actors; use CheckServiceTokenRole for service tokens.
func EffectiveRole(ctx context.Context, queries *sqlc.Queries, actor Actor, organizationID string) (string, error) {
	if actor.Type != ActorTypeUser {
		return "", fmt.Errorf("EffectiveRole only supports user actors, use CheckServiceTokenRole for service tokens")
	}

	membership, err := queries.GetOrganizationMember(ctx, organizationID, actor.UserID)
	if err != nil {
		if db.IsNotFound(err) {
			return "", httpapi.NewError(403, "membership_required", "organization membership required", ErrNoMembership)
		}
		return "", httpapi.NewError(500, "membership_lookup_failed", "failed to load membership", err)
	}
	return membership.Role, nil
}

// CheckUser checks if a user actor has permission to perform an action in an organization.
// This combines membership lookup with permission check.
func CheckUser(ctx context.Context, queries *sqlc.Queries, actor Actor, organizationID string, action string) error {
	if actor.Type != ActorTypeUser {
		return fmt.Errorf("CheckUser only supports user actors")
	}

	role, err := EffectiveRole(ctx, queries, actor, organizationID)
	if err != nil {
		return err
	}
	if err := Check(role, action); err != nil {
		return httpapi.NewError(403, "forbidden", "insufficient permissions", err)
	}
	return nil
}

// CheckServiceToken checks if a service token actor has permission to perform an action.
// The scope is validated against the token's assigned scope.
func CheckServiceToken(actor Actor, scope TokenScope, projectID string, action string) error {
	if actor.Type != ActorTypeServiceToken {
		return fmt.Errorf("CheckServiceToken only supports service token actors")
	}

	// Validate scope
	if scope.OrganizationID == "" {
		return httpapi.NewError(500, "invalid_scope", "token scope organization_id is required", nil)
	}

	// For project-specific actions, verify scope contains the project
	if projectID != "" && !scope.ContainsProject(projectID) {
		return httpapi.NewError(403, "scope_denied", "token scope does not permit access to this project", ErrScopeDenied)
	}

	// Check role permission
	if err := Check(actor.TokenRole, action); err != nil {
		return httpapi.NewError(403, "forbidden", "insufficient permissions", err)
	}
	return nil
}

// CheckServiceTokenOrgWide checks if a service token actor has permission for an org-wide action.
func CheckServiceTokenOrgWide(actor Actor, scope TokenScope, action string) error {
	return CheckServiceToken(actor, scope, "", action)
}

// Authorize is the unified authorization function.
// It dispatches to the appropriate check based on actor type.
func Authorize(ctx context.Context, queries *sqlc.Queries, actor Actor, organizationID string, scope TokenScope, projectID string, action string) error {
	switch actor.Type {
	case ActorTypeUser:
		return CheckUser(ctx, queries, actor, organizationID, action)
	case ActorTypeServiceToken:
		// Validate token is for this organization
		if scope.OrganizationID != organizationID {
			return httpapi.NewError(403, "scope_denied", "token is not valid for this organization", ErrScopeDenied)
		}
		return CheckServiceToken(actor, scope, projectID, action)
	default:
		return httpapi.NewError(400, "invalid_actor", "unknown actor type", ErrUnknownActorType)
	}
}

const (
	RoleOwner     = "owner"
	RoleAdmin     = "admin"
	RoleDeveloper = "developer"
	RoleViewer    = "viewer"
)

const (
	ActionOrgCreate          = "org.create"
	ActionOrgRead            = "org.read"
	ActionMemberInvite       = "member.invite"
	ActionMemberList         = "member.list"
	ActionMemberRoleAssign   = "member.role.assign"
	ActionProjectCreate      = "project.create"
	ActionProjectList        = "project.list"
	ActionProjectUpdate      = "project.update"
	ActionEnvironmentCreate  = "environment.create"
	ActionEnvironmentList    = "environment.list"
	ActionSecretCreate       = "secret.create"
	ActionSecretList         = "secret.list"
	ActionSecretReveal       = "secret.reveal"
	ActionSecretUpdate      = "secret.update"
	ActionSecretDelete       = "secret.delete"
	ActionAuditList          = "audit.list"
	ActionTokenCreate        = "token.create"
	ActionTokenList          = "token.list"
	ActionTokenRevoke        = "token.revoke"
)

// ScopedActions are actions that require project scoping for service tokens.
// These actions can only be performed within the token's project scope.
var ScopedActions = map[string]bool{
	ActionSecretCreate:  true,
	ActionSecretList:    true,
	ActionSecretReveal:  true,
	ActionSecretUpdate:  true,
	ActionSecretDelete:  true,
	ActionProjectUpdate: true,
	ActionEnvironmentCreate: true,
	ActionEnvironmentList:   true,
}

// IsScopedAction returns true if the action requires project scope validation.
func IsScopedAction(action string) bool {
	return ScopedActions[action]
}

// OrgWideActions are actions that apply across the entire organization.
// Service tokens cannot be restricted to org-wide actions.
var OrgWideActions = map[string]bool{
	ActionOrgCreate:        true,
	ActionOrgRead:          true,
	ActionMemberInvite:     true,
	ActionMemberList:       true,
	ActionMemberRoleAssign: true,
	ActionProjectCreate:    true,
	ActionProjectList:      true,
	ActionAuditList:        true,
	ActionTokenCreate:      true,
	ActionTokenList:        true,
	ActionTokenRevoke:      true,
}

// IsOrgWideAction returns true if the action is org-wide and not project-scoped.
func IsOrgWideAction(action string) bool {
	return OrgWideActions[action]
}

var permissions = map[string]map[string]struct{}{
	RoleOwner: {
		ActionOrgCreate:         {},
		ActionOrgRead:           {},
		ActionMemberInvite:      {},
		ActionMemberList:        {},
		ActionMemberRoleAssign:  {},
		ActionProjectCreate:     {},
		ActionProjectList:       {},
		ActionProjectUpdate:     {},
		ActionEnvironmentCreate: {},
		ActionEnvironmentList:  {},
		ActionSecretCreate:      {},
		ActionSecretList:        {},
		ActionSecretReveal:      {},
		ActionSecretUpdate:      {},
		ActionSecretDelete:      {},
		ActionAuditList:         {},
		ActionTokenCreate:       {},
		ActionTokenList:         {},
		ActionTokenRevoke:       {},
	},
	RoleAdmin: {
		ActionOrgRead:           {},
		ActionMemberInvite:      {},
		ActionMemberList:        {},
		ActionMemberRoleAssign:  {},
		ActionProjectCreate:     {},
		ActionProjectList:       {},
		ActionProjectUpdate:     {},
		ActionEnvironmentCreate: {},
		ActionEnvironmentList:  {},
		ActionSecretCreate:      {},
		ActionSecretList:        {},
		ActionSecretReveal:      {},
		ActionSecretUpdate:      {},
		ActionSecretDelete:      {},
		ActionAuditList:         {},
		ActionTokenCreate:       {},
		ActionTokenList:         {},
		ActionTokenRevoke:       {},
	},
	RoleDeveloper: {
		ActionOrgRead:           {},
		ActionMemberList:        {},
		ActionProjectList:       {},
		ActionEnvironmentCreate: {},
		ActionEnvironmentList:  {},
		ActionSecretCreate:      {},
		ActionSecretList:        {},
		ActionSecretReveal:      {},
		ActionSecretUpdate:      {},
	},
	RoleViewer: {
		ActionOrgRead:         {},
		ActionMemberList:      {},
		ActionProjectList:     {},
		ActionEnvironmentList: {},
		ActionSecretList:      {},
	},
}

func Check(role, action string) error {
	rolePermissions, ok := permissions[role]
	if !ok {
		return fmt.Errorf("unknown role %q", role)
	}
	if _, ok := rolePermissions[action]; !ok {
		return fmt.Errorf("role %q cannot perform %q", role, action)
	}
	return nil
}

func CanAssignRole(actorRole, targetRole string) error {
	switch actorRole {
	case RoleOwner:
		return nil
	case RoleAdmin:
		if targetRole == RoleOwner {
			return fmt.Errorf("admin cannot assign owner")
		}
		return nil
	default:
		return fmt.Errorf("role %q cannot assign roles", actorRole)
	}
}

// ValidateRole returns true if the role is a valid RBAC role.
func ValidateRole(role string) bool {
	switch role {
	case RoleOwner, RoleAdmin, RoleDeveloper, RoleViewer:
		return true
	default:
		return false
	}
}

// ServiceTokenRoles returns the roles that can be assigned to service tokens.
// Note: Owner cannot be assigned to service tokens.
func ServiceTokenRoles() []string {
	return []string{RoleAdmin, RoleDeveloper, RoleViewer}
}

// IsValidServiceTokenRole returns true if a role can be assigned to a service token.
func IsValidServiceTokenRole(role string) bool {
	switch role {
	case RoleOwner:
		return false // Service tokens cannot be owners
	case RoleAdmin, RoleDeveloper, RoleViewer:
		return true
	default:
		return false
	}
}
