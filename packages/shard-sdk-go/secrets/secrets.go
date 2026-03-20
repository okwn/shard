// Package secrets provides the SHARD secrets management API client.
//
// # Secret Model
//
// A secret has a key, current encrypted value, and optional metadata.
// Each secret can have multiple versions; reveal returns the current version
// by default. Secret values are always encrypted at rest and in transit.
//
// # Encryption
//
// Secret values are encrypted using the SHARD envelope format before being
// sent to the API. The SDK uses AES-256-GCM by default. The plaintext value
// never leaves the client unencrypted.
//
// Example:
//
//	sdk, _ := shard.New(&shard.Config{APIKey: "...", OrganizationID: "org-1"})
//	
//	// Create a secret
//	created, err := sdk.Secrets.Create(ctx, &secrets.CreateOptions{
//		Key:   "DATABASE_URL",
//		Value: "postgres://user:pass@host:5432/db",
//	})
//	
//	// List secrets
//	list, err := sdk.Secrets.List(ctx, &secrets.ListOptions{
//		ProjectID: "my-project",
//		Environment: "production",
//	})
//	
//	// Reveal a secret (returns plaintext)
//	revealed, err := sdk.Secrets.Reveal(ctx, "secret-id", nil)
//
// The caller is responsible for ensuring secret values are not logged or
// persisted in plaintext beyond the application's memory.
package secrets

import (
	"context"
	"fmt"
	"net/url"

	"github.com/shardhq/shard-sdk-go/client"
)

// Client is the SHARD secrets API client.
type Client struct {
	http  *client.Client
	orgID string
}

// NewClient creates a new secrets client.
func NewClient(httpClient *client.Client, orgID string) *Client {
	return &Client{http: httpClient, orgID: orgID}
}

// Secret represents a SHARD secret.
type Secret struct {
	ID          string    `json:"id"`
	Key         string    `json:"key"`
	ProjectID   string    `json:"project_id"`
	Environment string    `json:"environment"`
	Versions    int       `json:"versions"`
	CreatedAt   string    `json:"created_at"`
	UpdatedAt   string    `json:"updated_at"`
}

// SecretVersion represents a specific version of a secret.
type SecretVersion struct {
	Version   int       `json:"version"`
	CreatedAt string    `json:"created_at"`
	CreatedBy string    `json:"created_by,omitempty"`
}

// RevealedSecret is a decrypted secret value with metadata.
type RevealedSecret struct {
	ID          string `json:"id"`
	Key         string `json:"key"`
	Value       []byte `json:"-"` // plaintext — never serialize to JSON
	KeyVersion  uint32 `json:"key_version,omitempty"`
	Version     int    `json:"version"`
	Environment string `json:"environment"`
	ProjectID   string `json:"project_id"`
}

// CreateOptions configures secret creation.
type CreateOptions struct {
	Key         string
	Value       string
	Environment string
	ProjectID   string
	Method      string `json:"method,omitempty"` // "aes256-gcm", "xchacha20-poly1305"
	Metadata    map[string]string `json:"metadata,omitempty"`
}

// Create creates a new secret. The value is encrypted before being sent.
func (c *Client) Create(ctx context.Context, opts *CreateOptions) (*Secret, error) {
	if opts == nil {
		return nil, fmt.Errorf("secrets: CreateOptions is required")
	}
	body := map[string]interface{}{
		"key":          opts.Key,
		"value":        opts.Value,
		"environment":  opts.Environment,
		"project_id":   opts.ProjectID,
	}
	if opts.Method != "" {
		body["method"] = opts.Method
	}
	if opts.Metadata != nil {
		body["metadata"] = opts.Metadata
	}
	resp, err := c.http.POST(ctx, "/secrets", body, c.orgID)
	if err != nil {
		return nil, err
	}
	var secret Secret
	if err := client.ParseJSON(resp.Body, &secret); err != nil {
		return nil, fmt.Errorf("secrets: parse response: %w", err)
	}
	return &secret, nil
}

// ListOptions configures secret listing.
type ListOptions struct {
	ProjectID   string
	Environment string
	Cursor      string
	Limit       int
}

// List lists secrets in a project and environment.
func (c *Client) List(ctx context.Context, opts *ListOptions) ([]Secret, *client.ListResponse[Secret], error) {
	query := url.Values{}
	if opts != nil {
		if opts.ProjectID != "" {
			query.Set("project_id", opts.ProjectID)
		}
		if opts.Environment != "" {
			query.Set("environment", opts.Environment)
		}
		if opts.Cursor != "" {
			query.Set("cursor", opts.Cursor)
		}
		if opts.Limit > 0 {
			query.Set("limit", fmt.Sprintf("%d", opts.Limit))
		}
	}
	resp, err := c.http.GET(ctx, "/secrets", query, c.orgID)
	if err != nil {
		return nil, nil, err
	}
	var result struct {
		Items      []Secret `json:"items"`
		NextCursor string   `json:"next_cursor,omitempty"`
		HasMore    bool     `json:"has_more"`
		TotalCount int      `json:"total_count"`
	}
	if err := client.ParseJSON(resp.Body, &result); err != nil {
		return nil, nil, fmt.Errorf("secrets: parse response: %w", err)
	}
	pagination := &client.ListResponse[Secret]{
		HasMore:    result.HasMore,
		NextCursor: result.NextCursor,
		TotalCount: result.TotalCount,
	}
	return result.Items, pagination, nil
}

// Reveal retrieves the current plaintext value of a secret.
// Pass version > 0 to retrieve a specific version.
func (c *Client) Reveal(ctx context.Context, secretID string, version *int) (*RevealedSecret, error) {
	path := fmt.Sprintf("/secrets/%s/reveal", secretID)
	if version != nil {
		path = fmt.Sprintf("/secrets/%s/versions/%d/reveal", secretID, *version)
	}
	resp, err := c.http.GET(ctx, path, nil, c.orgID)
	if err != nil {
		return nil, err
	}
	var revealed RevealedSecret
	if err := client.ParseJSON(resp.Body, &revealed); err != nil {
		return nil, fmt.Errorf("secrets: parse response: %w", err)
	}
	return &revealed, nil
}

// RotateOptions configures secret rotation.
type RotateOptions struct {
	Value string
}

// Rotate rotates a secret to a new value, creating a new version.
func (c *Client) Rotate(ctx context.Context, secretID string, opts *RotateOptions) error {
	body := map[string]interface{}{}
	if opts != nil {
		body["value"] = opts.Value
	}
	resp, err := c.http.POST(ctx, fmt.Sprintf("/secrets/%s/rotate", secretID), body, c.orgID)
	if err != nil {
		return err
	}
	if resp.StatusCode != 204 {
		return fmt.Errorf("secrets: rotate: unexpected status %d", resp.StatusCode)
	}
	return nil
}

// Delete deletes a secret and all its versions.
func (c *Client) Delete(ctx context.Context, secretID string) error {
	resp, err := c.http.DELETE(ctx, fmt.Sprintf("/secrets/%s", secretID), c.orgID)
	if err != nil {
		return err
	}
	if resp.StatusCode != 204 {
		return fmt.Errorf("secrets: delete: unexpected status %d", resp.StatusCode)
	}
	return nil
}

// ListVersions returns all versions of a secret.
func (c *Client) ListVersions(ctx context.Context, secretID string) ([]SecretVersion, error) {
	resp, err := c.http.GET(ctx, fmt.Sprintf("/secrets/%s/versions", secretID), nil, c.orgID)
	if err != nil {
		return nil, err
	}
	var result struct {
		Items []SecretVersion `json:"items"`
	}
	if err := client.ParseJSON(resp.Body, &result); err != nil {
		return nil, fmt.Errorf("secrets: parse response: %w", err)
	}
	return result.Items, nil
}
