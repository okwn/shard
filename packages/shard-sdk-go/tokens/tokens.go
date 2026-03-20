// Package tokens provides the SHARD API token management client.
//
// SHARD supports two types of tokens:
//
//   - User tokens — obtained via OAuth or username/password login.
//     Used for human-in-the-loop workflows. Subject to refresh token rotation.
//
//   - Service tokens — long-lived API keys with a `shd_st_` prefix.
//     Used for automated pipelines, CI/CD, and service accounts.
//     Not subject to refresh rotation; can be revoked at any time.
//
// Example — create a service token:
//
//	sdk, _ := shard.New(&shard.Config{APIKey: "..."})
//	
//	token, err := sdk.Tokens.CreateServiceToken(ctx, &tokens.CreateServiceTokenOptions{
//		Name:        "ci-pipeline",
//		Role:        "secret-reader",
//		ExpiresAt:   "2026-01-01T00:00:00Z",
//	})
//	fmt.Println(token.Token) // only returned once; store securely
//
// Example — list and revoke tokens:
//
//	tokens, _ := sdk.Tokens.ListServiceTokens(ctx, "org-1")
//	for _, t := range tokens {
//	    if t.ExpiresAt.Before(time.Now()) {
//	        sdk.Tokens.Revoke(ctx, t.ID)
//	    }
//	}
package tokens

import (
	"context"
	"fmt"
	"net/url"
	"time"

	"github.com/shardhq/shard-sdk-go/client"
)

// Client is the SHARD tokens API client.
type Client struct {
	http  *client.Client
	orgID string
}

// NewClient creates a new tokens client.
func NewClient(httpClient *client.Client, orgID string) *Client {
	return &Client{http: httpClient, orgID: orgID}
}

// TokenType distinguishes user tokens from service tokens.
type TokenType string

const (
	TokenTypeUser    TokenType = "user"
	TokenTypeService TokenType = "service"
)

// Token represents an API token.
type Token struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Type        TokenType `json:"type"`
	Role        string    `json:"role,omitempty"`
	OrgID       string    `json:"organization_id"`
	ProjectID   string    `json:"project_id,omitempty"`
	ExpiresAt   time.Time `json:"expires_at,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	LastUsedAt  time.Time `json:"last_used_at,omitempty"`
	Prefix      string    `json:"prefix,omitempty"`      // first 8 chars of token
	Description string    `json:"description,omitempty"`
}

// ServiceToken is a service token with the full token value.
// The Token field is only populated immediately after creation.
type ServiceToken struct {
	Token
	Token string `json:"token,omitempty"` // only returned on creation
}

// CreateServiceTokenOptions configures service token creation.
type CreateServiceTokenOptions struct {
	Name        string
	Role        string
	OrgID       string
	ProjectID   string
	ExpiresAt   string
	Description string
}

// CreateServiceToken creates a new service token.
// The raw token value is only returned once — the caller must store it securely.
func (c *Client) CreateServiceToken(ctx context.Context, opts *CreateServiceTokenOptions) (*ServiceToken, error) {
	body := map[string]interface{}{
		"name":        opts.Name,
		"type":       string(TokenTypeService),
		"role":       opts.Role,
		"expires_at": opts.ExpiresAt,
	}
	if opts.OrgID != "" {
		body["organization_id"] = opts.OrgID
	}
	if opts.ProjectID != "" {
		body["project_id"] = opts.ProjectID
	}
	if opts.Description != "" {
		body["description"] = opts.Description
	}
	resp, err := c.http.POST(ctx, "/tokens", body, opts.OrgID)
	if err != nil {
		return nil, err
	}
	var st ServiceToken
	if err := client.ParseJSON(resp.Body, &st); err != nil {
		return nil, fmt.Errorf("tokens: parse response: %w", err)
	}
	return &st, nil
}

// ListServiceTokens lists all service tokens for an organization.
func (c *Client) ListServiceTokens(ctx context.Context, orgID string, query url.Values) ([]Token, error) {
	resp, err := c.http.GET(ctx, "/tokens", query, orgID)
	if err != nil {
		return nil, err
	}
	var result struct {
		Items []Token `json:"items"`
	}
	if err := client.ParseJSON(resp.Body, &result); err != nil {
		return nil, fmt.Errorf("tokens: parse response: %w", err)
	}
	return result.Items, nil
}

// Revoke revokes a token by ID.
func (c *Client) Revoke(ctx context.Context, tokenID, orgID string) error {
	resp, err := c.http.DELETE(ctx, fmt.Sprintf("/tokens/%s", tokenID), orgID)
	if err != nil {
		return err
	}
	if resp.StatusCode != 204 {
		return fmt.Errorf("tokens: revoke: unexpected status %d", resp.StatusCode)
	}
	return nil
}

// List lists all tokens for an organization.
func (c *Client) List(ctx context.Context, orgID string, query url.Values) ([]Token, error) {
	resp, err := c.http.GET(ctx, "/tokens", query, orgID)
	if err != nil {
		return nil, err
	}
	var result struct {
		Items []Token `json:"items"`
	}
	if err := client.ParseJSON(resp.Body, &result); err != nil {
		return nil, fmt.Errorf("tokens: parse response: %w", err)
	}
	return result.Items, nil
}
