// Package projects provides the SHARD projects API client.
package projects

import (
	"context"
	"fmt"

	"github.com/shardhq/shard-sdk-go/client"
)

// Client is the SHARD projects API client.
type Client struct {
	http  *client.Client
	orgID string
}

// NewClient creates a new projects client.
func NewClient(httpClient *client.Client, orgID string) *Client {
	return &Client{http: httpClient, orgID: orgID}
}

// List lists all projects in an organization.
func (c *Client) List(ctx context.Context) ([]Project, error) {
	resp, err := c.http.GET(ctx, "/projects", nil, c.orgID)
	if err != nil {
		return nil, err
	}
	var result struct {
		Items []Project `json:"items"`
	}
	if err := client.ParseJSON(resp.Body, &result); err != nil {
		return nil, fmt.Errorf("projects: parse response: %w", err)
	}
	return result.Items, nil
}

// Get retrieves a single project by ID.
func (c *Client) Get(ctx context.Context, projectID string) (*Project, error) {
	resp, err := c.http.GET(ctx, fmt.Sprintf("/projects/%s", projectID), nil, c.orgID)
	if err != nil {
		return nil, err
	}
	var project Project
	if err := client.ParseJSON(resp.Body, &project); err != nil {
		return nil, fmt.Errorf("projects: parse response: %w", err)
	}
	return &project, nil
}

// NewClient creates a new projects client.
func NewClient(httpClient *client.Client) *Client {
	return &Client{http: httpClient}
}

// Project represents a SHARD project.
type Project struct {
	ID          string `json:"id"`
	Slug        string `json:"slug"`
	Name        string `json:"name"`
	OrgID       string `json:"organization_id"`
	Environments []string `json:"environments,omitempty"`
	CreatedAt   string `json:"created_at,omitempty"`
	UpdatedAt   string `json:"updated_at,omitempty"`
}

// List lists all projects in an organization.
func (c *Client) List(ctx context.Context, orgID string) ([]Project, error) {
	resp, err := c.http.GET(ctx, "/projects", nil, orgID)
	if err != nil {
		return nil, err
	}
	var result struct {
		Items []Project `json:"items"`
	}
	if err := client.ParseJSON(resp.Body, &result); err != nil {
		return nil, fmt.Errorf("projects: parse response: %w", err)
	}
	return result.Items, nil
}

// Get retrieves a single project by ID.
func (c *Client) Get(ctx context.Context, orgID, projectID string) (*Project, error) {
	resp, err := c.http.GET(ctx, fmt.Sprintf("/projects/%s", projectID), nil, orgID)
	if err != nil {
		return nil, err
	}
	var project Project
	if err := client.ParseJSON(resp.Body, &project); err != nil {
		return nil, fmt.Errorf("projects: parse response: %w", err)
	}
	return &project, nil
}
