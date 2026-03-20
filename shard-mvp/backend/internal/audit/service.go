package audit

import (
	"context"
	"encoding/json"

	"github.com/shardhq/shard-mvp/backend/internal/db/sqlc"
	httpapi "github.com/shardhq/shard-mvp/backend/internal/http"
	"github.com/shardhq/shard-mvp/backend/internal/rbac"
)

// Actor represents the entity making an authorization decision for audit purposes.
// This mirrors rbac.Actor but includes additional audit-specific fields.
type Actor struct {
	Type rbac.ActorType

	// UserID is set for user actors.
	UserID string

	// Email is set for user actors.
	Email string

	RequestID string
	IPAddress string
	UserAgent string

	// TokenID is set for service token actors.
	TokenID string

	// TokenRole is set for service token actors.
	TokenRole string
}

// NewUserActor creates an Actor for a human user.
func NewUserActor(userID, email string) Actor {
	return Actor{
		Type:   rbac.ActorTypeUser,
		UserID: userID,
		Email:  email,
	}
}

// NewServiceTokenActor creates an Actor for a service token.
func NewServiceTokenActor(tokenID, tokenRole string) Actor {
	return Actor{
		Type:     rbac.ActorTypeServiceToken,
		TokenID:  tokenID,
		TokenRole: tokenRole,
	}
}

// ToRBAC converts this audit.Actor to an rbac.Actor.
func (a Actor) ToRBAC() rbac.Actor {
	return rbac.Actor{
		Type:     a.Type,
		UserID:   a.UserID,
		TokenID:  a.TokenID,
		TokenRole: a.TokenRole,
	}
}

// ActorID returns a string identifier for this actor suitable for audit logging.
// For user actors, returns UserID. For service token actors, returns TokenID.
func (a Actor) ActorID() string {
	if a.Type == rbac.ActorTypeServiceToken {
		return a.TokenID
	}
	return a.UserID
}

// IsServiceToken returns true if this is a service token actor.
func (a Actor) IsServiceToken() bool {
	return a.Type == rbac.ActorTypeServiceToken
}

type Entry struct {
	OrganizationID string
	ActorUserID    string
	ActorType      string
	Action         string
	ResourceType   string
	ResourceID     string
	ProjectID      string
	EnvironmentID  string
	RequestID      string
	IPAddress      string
	UserAgent      string
	Metadata       map[string]any
}

type Service struct{}

func NewService() *Service {
	return &Service{}
}

func (s *Service) Write(ctx context.Context, queries *sqlc.Queries, actor Actor, entry Entry) error {
	if entry.ActorUserID == "" {
		entry.ActorUserID = actor.ActorID()
	}
	if entry.ActorType == "" {
		entry.ActorType = string(actor.Type)
	}
	if entry.RequestID == "" {
		entry.RequestID = actor.RequestID
	}
	if entry.IPAddress == "" {
		entry.IPAddress = actor.IPAddress
	}
	if entry.UserAgent == "" {
		entry.UserAgent = actor.UserAgent
	}
	if entry.Metadata == nil {
		entry.Metadata = map[string]any{}
	}

	// Add actor info to metadata for service tokens
	if actor.IsServiceToken() {
		if entry.Metadata == nil {
			entry.Metadata = make(map[string]any)
		}
		entry.Metadata["token_id"] = actor.TokenID
		entry.Metadata["token_role"] = actor.TokenRole
	}

	metadataBytes, err := json.Marshal(entry.Metadata)
	if err != nil {
		return err
	}

	return queries.CreateAuditLog(
		ctx,
		entry.OrganizationID,
		entry.ActorUserID,
		entry.Action,
		entry.ResourceType,
		entry.ResourceID,
		entry.ProjectID,
		entry.EnvironmentID,
		entry.RequestID,
		entry.IPAddress,
		entry.UserAgent,
		string(metadataBytes),
	)
}

func (s *Service) List(ctx context.Context, queries *sqlc.Queries, organizationID string, limit int32) ([]sqlc.AuditLog, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	return queries.ListAuditLogs(ctx, organizationID, limit)
}

func (s *Service) ListForActor(ctx context.Context, queries *sqlc.Queries, actor Actor, organizationID string, limit int32) ([]sqlc.AuditLog, error) {
	if actor.Type == rbac.ActorTypeUser {
		if err := rbac.CheckUser(ctx, queries, actor.ToRBAC(), organizationID, rbac.ActionAuditList); err != nil {
			return nil, err
		}
	} else {
		// For service tokens, check org-wide
		if err := rbac.CheckServiceTokenOrgWide(actor.ToRBAC(), rbac.NewOrgScope(organizationID), rbac.ActionAuditList); err != nil {
			return nil, err
		}
	}
	return s.List(ctx, queries, organizationID, limit)
}
