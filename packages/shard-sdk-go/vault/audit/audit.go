package vault

import (
	"context"
	"fmt"
	"net/http"
)

type AuditService struct {
	client *Client
}

type AuditLog struct {
	ID            int64             `json:"id"`
	OrganizationID *string          `json:"organization_id,omitempty"`
	ActorUserID  *string           `json:"actor_user_id,omitempty"`
	Action       string             `json:"action"`
	ResourceType string             `json:"resource_type"`
	ResourceID   *string            `json:"resource_id,omitempty"`
	IPAddress    *string            `json:"ip_address,omitempty"`
	Metadata     map[string]any    `json:"metadata"`
	CreatedAt    string             `json:"created_at"`
}

type ListAuditInput struct {
	Limit      int
	Action     string
	ResourceID string
}

func (s *AuditService) List(ctx context.Context, orgID string, opts ...ListOption) ([]AuditLog, error) {
	cfg := listConfig{limit: 50}
	for _, opt := range opts {
		opt(&cfg)
	}

	path := fmt.Sprintf("/v1/orgs/%s/audit?limit=%d", orgID, cfg.limit)
	if cfg.action != "" {
		path += "&action=" + cfg.action
	}
	if cfg.resourceID != "" {
		path += "&resource_id=" + cfg.resourceID
	}

	var resp ListResponse[AuditLog]
	err := s.client.do(ctx, http.MethodGet, path, nil, &resp)
	return resp.Items, err
}

type ListOption func(*listConfig)
type listConfig struct {
	limit      int
	action     string
	resourceID string
}

func WithLimit(n int) ListOption {
	return func(c *listConfig) { c.limit = n }
}

func WithAction(action string) ListOption {
	return func(c *listConfig) { c.action = action }
}

func WithResourceID(id string) ListOption {
	return func(c *listConfig) { c.resourceID = id }
}
