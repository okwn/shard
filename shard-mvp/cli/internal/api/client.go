package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/shardhq/shard-mvp/cli/internal/config"
)

const ServiceTokenPrefix = "shd_st_"

type Client struct {
	BaseURL    string
	AuthToken  string
	HTTPClient *http.Client
}

type ErrorResponse struct {
	Error ErrorDetail `json:"error"`
}

type ErrorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *ErrorDetail) Error() string {
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

func NewClient(baseURL, authToken string) *Client {
	return &Client{
		BaseURL:    baseURL,
		AuthToken: authToken,
		HTTPClient: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

func (c *Client) do(method, path string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequest(method, c.BaseURL+path, body)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")
	if c.AuthToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.AuthToken)
	}

	return c.HTTPClient.Do(req)
}

func (c *Client) Get(path string, v any) error {
	resp, err := c.do("GET", path, nil)
	if err != nil {
		return fmt.Errorf("GET %s: %w", path, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return c.parseError(resp)
	}

	if v != nil {
		if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
	}
	return nil
}

func (c *Client) Post(path string, body io.Reader, v any) error {
	resp, err := c.do("POST", path, body)
	if err != nil {
		return fmt.Errorf("POST %s: %w", path, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return c.parseError(resp)
	}

	if v != nil && resp.StatusCode != http.StatusNoContent {
		if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
	}
	return nil
}

func (c *Client) PostJSON(path string, req, resp any) error {
	body, err := json.Marshal(req)
	if err != nil {
		return fmt.Errorf("encode request: %w", err)
	}
	return c.Post(path, bytes.NewReader(body), resp)
}

func (c *Client) Delete(path string) error {
	resp, err := c.do("DELETE", path, nil)
	if err != nil {
		return fmt.Errorf("DELETE %s: %w", path, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return c.parseError(resp)
	}
	return nil
}

func (c *Client) parseError(resp *http.Response) error {
	var errResp ErrorResponse
	if err := json.NewDecoder(resp.Body).Decode(&errResp); err != nil {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return &errResp.Error
}

// =============================================================================
// API Response Types
// =============================================================================

type Session struct {
	AccessToken string    `json:"access_token"`
	User        User      `json:"user"`
	Memberships []Membership `json:"memberships"`
}

type User struct {
	ID       string `json:"id"`
	Email    string `json:"email"`
	FullName string `json:"full_name"`
}

type Membership struct {
	ID               string `json:"id"`
	OrganizationID   string `json:"organization_id"`
	Role             string `json:"role"`
	OrganizationName string `json:"organization_name"`
	OrganizationSlug string `json:"organization_slug"`
}

type Organization struct {
	ID   string `json:"id"`
	Slug string `json:"slug"`
	Name string `json:"name"`
}

type Project struct {
	ID             string  `json:"id"`
	OrganizationID string  `json:"organization_id"`
	Slug           string  `json:"slug"`
	Name           string  `json:"name"`
	Description    string  `json:"description"`
	ArchivedAt     *string `json:"archived_at,omitempty"`
}

type Environment struct {
	ID          string  `json:"id"`
	ProjectID   string  `json:"project_id"`
	Slug        string  `json:"slug"`
	Name        string  `json:"name"`
	ArchivedAt  *string `json:"archived_at,omitempty"`
}

type Secret struct {
	ID             string `json:"id"`
	ProjectID      string `json:"project_id"`
	EnvironmentID  string `json:"environment_id"`
	Key            string `json:"key"`
	Description    string `json:"description"`
	LatestVersion  int    `json:"latest_version"`
	ArchivedAt     *string `json:"archived_at,omitempty"`
}

type RevealedSecret struct {
	SecretID string `json:"secret_id"`
	Key      string `json:"key"`
	Value    string `json:"value"`
	Version  int    `json:"version"`
}

type APIToken struct {
	ID             string  `json:"id"`
	Name           string  `json:"name"`
	TokenPrefix    string  `json:"token_prefix"`
	Role           string  `json:"role"`
	ExpiresAt      *string `json:"expires_at,omitempty"`
	RevokedAt      *string `json:"revoked_at,omitempty"`
}

type AuditLog struct {
	ID             int64             `json:"id"`
	Action         string            `json:"action"`
	ResourceType   string            `json:"resource_type"`
	ResourceID     *string           `json:"resource_id,omitempty"`
	ActorUserID    *string           `json:"actor_user_id,omitempty"`
	IPAddress      *string           `json:"ip_address,omitempty"`
	Metadata       map[string]any   `json:"metadata"`
	CreatedAt      string            `json:"created_at"`
}

type ListResponse[T any] struct {
	Items []T `json:"items"`
}

type AuthMethod int

const (
	AuthMethodNone AuthMethod = iota
	AuthMethodUser
	AuthMethodServiceToken
)

type ClientAuth struct {
	Client   *Client
	OrgID    string
	AuthType AuthMethod
}

func NewClientFromCommand(cmd *cobra.Command) (*Client, string, error) {
	apiURL, _ := cmd.Root().Flags().GetString("api-url")
	tokenFlag, _ := cmd.Root().Flags().GetString("token")
	authTokenFlag, _ := cmd.Root().Flags().GetString("auth-token")
	orgIDFlag, _ := cmd.Root().Flags().GetString("org-id")

	if tokenFlag != "" {
		if !strings.HasPrefix(tokenFlag, ServiceTokenPrefix) {
			return nil, "", fmt.Errorf("--token must be a service token (starts with %s)", ServiceTokenPrefix)
		}
		if orgIDFlag == "" {
			return nil, "", fmt.Errorf("--org-id is required when using --token")
		}
		return NewClient(apiURL, tokenFlag), orgIDFlag, nil
	}

	if authTokenFlag != "" {
		client := NewClient(apiURL, authTokenFlag)
		if orgIDFlag != "" {
			return client, orgIDFlag, nil
		}
		cred, err := config.LoadCredentials(config.DefaultCredentialsPath())
		if err != nil {
			return client, "", nil
		}
		return client, cred.OrgID, nil
	}

	cred, err := config.LoadCredentials(config.DefaultCredentialsPath())
	if err != nil {
		return nil, "", fmt.Errorf("not logged in: run 'shard auth login' or use --token for service authentication")
	}
	return NewClient(apiURL, cred.AccessToken), cred.OrgID, nil
}
