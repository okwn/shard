// Package environments provides the SHARD environments API client.
package environments

import (
	"context"
	"fmt"

	"github.com/shardhq/shard-sdk-go/client"
)

// Client is the SHARD environments API client.
type Client struct {
	http       *client.Client
	orgID     string
}

// NewClient creates a new environments client.
func NewClient(httpClient *client.Client, orgID string) *Client {
	return &Client{http: httpClient, orgID: orgID}
}

// Environment represents a SHARD environment (e.g., "production", "staging").
type Environment struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	ProjectID  string `json:"project_id"`
	OrgID      string `json:"organization_id"`
	CreatedAt  string `json:"created_at,omitempty"`
}

// List lists all environments for a project.
func (c *Client) List(ctx context.Context, projectID string) ([]Environment, error) {
	resp, err := c.http.GET(ctx, fmt.Sprintf("/projects/%s/environments", projectID), nil, c.orgID)
	if err != nil {
		return nil, err
	}
	var result struct {
		Items []Environment `json:"items"`
	}
	if err := client.ParseJSON(resp.Body, &result); err != nil {
		return nil, fmt.Errorf("environments: parse response: %w", err)
	}
	return result.Items, nil
}
