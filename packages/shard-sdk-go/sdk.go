package shard

import (
	"net/http"

	"github.com/shardhq/shard-sdk-go/audit"
	"github.com/shardhq/shard-sdk-go/client"
	"github.com/shardhq/shard-sdk-go/environments"
	"github.com/shardhq/shard-sdk-go/organizations"
	"github.com/shardhq/shard-sdk-go/projects"
	"github.com/shardhq/shard-sdk-go/secrets"
	"github.com/shardhq/shard-sdk-go/tokens"
)

// SDK is the root SHARD client. It provides access to all SHARD API resources.
// Construct with [New] or [NewWithToken].
type SDK struct {
	httpClient *client.Client

	Organizations *organizations.Client
	Projects     *projects.Client
	Environments *environments.Client
	Secrets     *secrets.Client
	Tokens      *tokens.Client
	Audit       *audit.Client

	orgID       string
	projectID   string
	environment string
}

// Config configures the SDK client.
type Config struct {
// BaseURL is the SHARD API base URL.
// Defaults to "https://api.shard.security/v1".
BaseURL string

// HTTPClient overrides the underlying HTTP client.
// If not set, a default http.Client is used.
HTTPClient *http.Client

// APIKey is the SHARD API key (bearer token).
// Can also be set via SHARD_API_KEY environment variable.
APIKey string

// OrganizationID is the default organization ID for requests.
// Can also be set via SHARD_ORG_ID environment variable.
OrganizationID string

// ProjectID is the default project ID for requests.
// Can also be set via SHARD_PROJECT_ID environment variable.
ProjectID string

// Environment is the default environment name (e.g., "production", "staging").
// Can also be set via SHARD_ENVIRONMENT environment variable.
Environment string

// UserAgent is appended to the User-Agent header.
UserAgent string

// Timeout sets the request timeout. Defaults to 30 seconds.
Timeout int
}

// New returns a new SHARD SDK client configured from environment variables
// and the provided Config. Base URL, API key, and default organization
// can be set via config or environment variables.
//
// Environment variables checked:
//
//	SHARD_API_KEY       — bearer token
//	SHARD_ORG_ID        — default organization ID
//	SHARD_PROJECT_ID    — default project ID
//	SHARD_ENVIRONMENT   — default environment name
//	SHARD_BASE_URL      — API base URL
func New(config *Config) (*SDK, error) {
	if config == nil {
		config = &Config{}
	}

	baseURL := config.BaseURL
	if baseURL == "" {
		baseURL = "https://api.shard.security/v1"
	}

	timeout := config.Timeout
	if timeout == 0 {
		timeout = 30
	}

	httpClient, err := client.New(client.Config{
		BaseURL:   baseURL,
		APIKey:    config.APIKey,
		Timeout:   timeout,
		UserAgent: config.UserAgent,
		HTTPClient: config.HTTPClient,
	})
	if err != nil {
		return nil, err
	}

	s := &SDK{
		httpClient: httpClient,
		orgID:      config.OrganizationID,
		projectID:  config.ProjectID,
		environment: config.Environment,
	}

	s.Organizations = organizations.NewClient(httpClient, config.OrganizationID)
	s.Projects = projects.NewClient(httpClient, config.OrganizationID)
	s.Environments = environments.NewClient(httpClient, config.OrganizationID)
	s.Secrets = secrets.NewClient(httpClient, config.OrganizationID)
	s.Tokens = tokens.NewClient(httpClient, config.OrganizationID)
	s.Audit = audit.NewClient(httpClient, config.OrganizationID)

	return s, nil
}

// NewWithToken is a convenience constructor that creates an SDK
// with the given API key and optional organization ID.
func NewWithToken(apiKey, orgID string) (*SDK, error) {
	return New(&Config{
		APIKey:         apiKey,
		OrganizationID: orgID,
	})
}

// WithOrgID returns a copy of the SDK with the default organization ID set
// and all domain clients updated to use the new orgID.
// This is useful for multi-tenant applications operating across organizations.
func (s *SDK) WithOrgID(orgID string) *SDK {
	httpClient := s.httpClient
	cpy := &SDK{
		httpClient:  httpClient,
		orgID:       orgID,
		projectID:   s.projectID,
		environment: s.environment,
	}

	cpy.Organizations = organizations.NewClient(httpClient, orgID)
	cpy.Projects = projects.NewClient(httpClient, orgID)
	cpy.Environments = environments.NewClient(httpClient, orgID)
	cpy.Secrets = secrets.NewClient(httpClient, orgID)
	cpy.Tokens = tokens.NewClient(httpClient, orgID)
	cpy.Audit = audit.NewClient(httpClient, orgID)

	return cpy
}

// WithProjectID returns a copy of the SDK with the default project ID set.
func (s *SDK) WithProjectID(projectID string) *SDK {
	cpy := *s
	cpy.projectID = projectID
	return &cpy
}

// WithEnvironment returns a copy of the SDK with the default environment set.
func (s *SDK) WithEnvironment(env string) *SDK {
	cpy := *s
	cpy.environment = env
	return &cpy
}

// OrgID returns the configured organization ID.
func (s *SDK) OrgID() string { return s.orgID }

// ProjectID returns the configured project ID.
func (s *SDK) ProjectID() string { return s.projectID }

// Environment returns the configured environment.
func (s *SDK) Environment() string { return s.environment }

// Close shuts down the underlying HTTP client.
// Most HTTP clients do not require explicit closing; this is provided
// for symmetry with resource-intensive clients.
func (s *SDK) Close() error {
	return nil
}

// HTTP returns the underlying HTTP client for advanced usage.
// Most applications do not need this.
func (s *SDK) HTTP() *client.Client {
	return s.httpClient
}
