// Package audit provides the SHARD audit log client.
//
// Audit logs record all security-sensitive operations including secret
// reveals, token creation, token revocation, and RBAC changes.
// Logs are append-only and cannot be modified or deleted.
//
// Example:
//
//	entries, _ := sdk.Audit.List(ctx, &audit.ListOptions{
//	    OrgID:   "org-1",
//	    Action:  "secret.reveal",
//	    Since:   time.Now().Add(-24 * time.Hour),
//	})
//	for _, e := range entries {
//	    fmt.Printf("%s %s by %s on %s\n",
//	        e.Timestamp, e.Action, e.ActorID, e.ResourceID)
//	}
package audit

import (
	"context"
	"fmt"
	"net/url"
	"time"

	"github.com/shardhq/shard-sdk-go/client"
)

// Client is the SHARD audit log client.
type Client struct {
	http  *client.Client
	orgID string
}

// NewClient creates a new audit client.
func NewClient(httpClient *client.Client, orgID string) *Client {
	return &Client{http: httpClient, orgID: orgID}
}

// Entry represents a single audit log entry.
type Entry struct {
	ID           string            `json:"id"`
	Timestamp    time.Time         `json:"timestamp"`
	OrgID        string            `json:"organization_id"`
	ActorID      string            `json:"actor_id"`
	ActorEmail   string            `json:"actor_email"`
	ActorType    string            `json:"actor_type"` // "user" or "service"
	Action       string            `json:"action"`
	ResourceType string            `json:"resource_type"`
	ResourceID   string            `json:"resource_id"`
	IPAddress    string            `json:"ip_address,omitempty"`
	UserAgent    string            `json:"user_agent,omitempty"`
	Metadata     map[string]string `json:"metadata,omitempty"`
	Status       string            `json:"status"` // "success", "failure"
}

// ListOptions configures audit log listing.
type ListOptions struct {
	OrgID       string
	ProjectID   string
	Action      string
	ResourceID  string
	ActorID     string
	Since       time.Time
	Until       time.Time
	Cursor      string
	Limit       int
}

// List retrieves audit log entries matching the given filters.
func (c *Client) List(ctx context.Context, opts *ListOptions) ([]Entry, *client.ListResponse[Entry], error) {
	query := url.Values{}
	if opts != nil {
		if opts.Action != "" {
			query.Set("action", opts.Action)
		}
		if opts.ResourceID != "" {
			query.Set("resource_id", opts.ResourceID)
		}
		if opts.ActorID != "" {
			query.Set("actor_id", opts.ActorID)
		}
		if opts.ProjectID != "" {
			query.Set("project_id", opts.ProjectID)
		}
		if !opts.Since.IsZero() {
			query.Set("since", opts.Since.Format(time.RFC3339))
		}
		if !opts.Until.IsZero() {
			query.Set("until", opts.Until.Format(time.RFC3339))
		}
		if opts.Cursor != "" {
			query.Set("cursor", opts.Cursor)
		}
		if opts.Limit > 0 {
			query.Set("limit", fmt.Sprintf("%d", opts.Limit))
		}
	}

	orgID := c.orgID
	if opts != nil && opts.OrgID != "" {
		orgID = opts.OrgID
	}

	resp, err := c.http.GET(ctx, "/audit", query, orgID)
	if err != nil {
		return nil, nil, err
	}
	var result struct {
		Items      []Entry `json:"items"`
		NextCursor string  `json:"next_cursor,omitempty"`
		HasMore    bool    `json:"has_more"`
		TotalCount int     `json:"total_count"`
	}
	if err := client.ParseJSON(resp.Body, &result); err != nil {
		return nil, nil, fmt.Errorf("audit: parse response: %w", err)
	}
	pagination := &client.ListResponse[Entry]{
		HasMore:    result.HasMore,
		NextCursor: result.NextCursor,
		TotalCount: result.TotalCount,
	}
	return result.Items, pagination, nil
}
