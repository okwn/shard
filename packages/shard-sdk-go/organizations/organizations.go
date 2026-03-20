// Package client provides the HTTP transport layer for the SHARD SDK.
// It handles authentication, request serialization, response parsing,
// retry logic, and timeouts.
//
// Consumers typically do not need to use this package directly. The
// [github.com/shardhq/shard-sdk-go] package provides a higher-level SDK
// client that wraps this transport.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const defaultBaseURL = "https://api.shard.security/v1"
const defaultTimeout = 30

// Config configures the HTTP client.
type Config struct {
	BaseURL    string
	APIKey     string
	Timeout    int
	UserAgent  string
	HTTPClient *http.Client

	// Retry config
	MaxRetries    int
	RetryWaitMin  time.Duration
	RetryWaitMax  time.Duration
}

// Client is the SHARD HTTP transport. It is safe for concurrent use.
type Client struct {
	baseURL    *url.URL
	apiKey     string
	httpClient *http.Client
	userAgent  string
	maxRetries int
	retryWaitMin time.Duration
	retryWaitMax time.Duration
}

// New returns a new configured HTTP client.
func New(cfg Config) (*Client, error) {
	if cfg.BaseURL == "" {
		cfg.BaseURL = defaultBaseURL
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = defaultTimeout
	}
	if cfg.MaxRetries == 0 {
		cfg.MaxRetries = 3
	}
	if cfg.RetryWaitMin == 0 {
		cfg.RetryWaitMin = 100 * time.Millisecond
	}
	if cfg.RetryWaitMax == 0 {
		cfg.RetryWaitMax = 5 * time.Second
	}

	baseURL, err := url.Parse(strings.TrimSuffix(cfg.BaseURL, "/"))
	if err != nil {
		return nil, fmt.Errorf("client: invalid base URL: %w", err)
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout: time.Duration(cfg.Timeout) * time.Second,
		}
	}

	return &Client{
		baseURL:     baseURL,
		apiKey:     cfg.APIKey,
		httpClient: httpClient,
		userAgent:  cfg.UserAgent,
		maxRetries: cfg.MaxRetries,
		retryWaitMin: cfg.RetryWaitMin,
		retryWaitMax: cfg.RetryWaitMax,
	}, nil
}

// Request is the parameters for a single API request.
type Request struct {
	Method   string
	Path     string
	Query    url.Values
	Body     interface{}
	Header   http.Header
	OrgID    string
}

// Response is the parsed API response.
type Response struct {
	StatusCode int
	Body       []byte
	Header     http.Header
}

// Error represents an API error response.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string {
	return fmt.Sprintf("shard API error %s: %s", e.Code, e.Message)
}

// APIError is the error type returned by the SHARD API.
type APIError struct {
	StatusCode int
	Code       string
	Message    string
	Body       []byte
}

func (e *APIError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("shard API error (HTTP %d) %s: %s", e.StatusCode, e.Code, e.Message)
	}
	return fmt.Sprintf("shard API error: HTTP %d", e.StatusCode)
}

// Do performs an HTTP request and returns a parsed response.
// It handles authentication, JSON serialization, retries, and error parsing.
// The context controls cancellation and deadline.
func (c *Client) Do(ctx context.Context, req Request) (*Response, error) {
	var bodyReader io.Reader
	if req.Body != nil {
		data, err := json.Marshal(req.Body)
		if err != nil {
			return nil, fmt.Errorf("client: marshal request body: %w", err)
		}
		bodyReader = bytes.NewReader(data)
	}

	url := c.baseURL.ResolveReference(&url.URL{
		Path:     req.Path,
		RawQuery: req.Query.Encode(),
	})

	httpReq, err := http.NewRequestWithContext(ctx, req.Method, url.String(), bodyReader)
	if err != nil {
		return nil, fmt.Errorf("client: create request: %w", err)
	}

	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	if c.userAgent != "" {
		httpReq.Header.Set("User-Agent", c.userAgent)
	}
	if req.OrgID != "" {
		httpReq.Header.Set("X-Shard-Org-ID", req.OrgID)
	}
	if c.apiKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.apiKey)
	}
	for k, v := range req.Header {
		httpReq.Header[k] = v
	}

	var lastErr error
	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		if attempt > 0 {
			waitTime := c.backoff(attempt)
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(waitTime):
			}
		}

		resp, err := c.httpClient.Do(httpReq)
		if err != nil {
			lastErr = fmt.Errorf("client: do request: %w", err)
			continue
		}

		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			lastErr = fmt.Errorf("client: read response body: %w", err)
			continue
		}

		if resp.StatusCode >= 500 && resp.StatusCode != 501 && attempt < c.maxRetries {
			lastErr = &APIError{StatusCode: resp.StatusCode}
			continue
		}

		if resp.StatusCode >= 400 {
			apiErr := &APIError{
				StatusCode: resp.StatusCode,
				Body:       body,
			}
			if perr := parseError(body); perr != nil {
				apiErr.Code = perr.Code
				apiErr.Message = perr.Message
			}
			return nil, apiErr
		}

		return &Response{
			StatusCode: resp.StatusCode,
			Body:       body,
			Header:     resp.Header,
		}, nil
	}

	return nil, lastErr
}

// GET performs a GET request.
func (c *Client) GET(ctx context.Context, path string, query url.Values, orgID string) (*Response, error) {
	return c.Do(ctx, Request{
		Method: http.MethodGet,
		Path:   path,
		Query:  query,
		OrgID:  orgID,
	})
}

// POST performs a POST request.
func (c *Client) POST(ctx context.Context, path string, body interface{}, orgID string) (*Response, error) {
	return c.Do(ctx, Request{
		Method: http.MethodPost,
		Path:   path,
		Body:   body,
		OrgID:  orgID,
	})
}

// PUT performs a PUT request.
func (c *Client) PUT(ctx context.Context, path string, body interface{}, orgID string) (*Response, error) {
	return c.Do(ctx, Request{
		Method: http.MethodPut,
		Path:   path,
		Body:   body,
		OrgID:  orgID,
	})
}

// PATCH performs a PATCH request.
func (c *Client) PATCH(ctx context.Context, path string, body interface{}, orgID string) (*Response, error) {
	return c.Do(ctx, Request{
		Method: http.MethodPatch,
		Path:   path,
		Body:   body,
		OrgID:  orgID,
	})
}

// DELETE performs a DELETE request.
func (c *Client) DELETE(ctx context.Context, path string, orgID string) (*Response, error) {
	return c.Do(ctx, Request{
		Method: http.MethodDelete,
		Path:   path,
		OrgID:  orgID,
	})
}

// ParseJSON parses a JSON response body into dst.
func ParseJSON(data []byte, dst interface{}) error {
	if len(data) == 0 {
		return fmt.Errorf("client: empty response body")
	}
	if err := json.Unmarshal(data, dst); err != nil {
		return fmt.Errorf("client: unmarshal response: %w", err)
	}
	return nil
}

func parseError(body []byte) *Error {
	if len(body) == 0 {
		return nil
	}
	var e Error
	if err := json.Unmarshal(body, &e); err != nil {
		return nil
	}
	return &e
}

func (c *Client) backoff(attempt int) time.Duration {
	wait := c.retryWaitMin * time.Duration(1<<attempt)
	if wait > c.retryWaitMax {
		wait = c.retryWaitMax
	}
	return wait
}

// ListResponse is the common shape of paginated list responses.
type ListResponse[T any] struct {
	Items          []T    `json:"items"`
	NextCursor     string `json:"next_cursor,omitempty"`
	HasMore        bool   `json:"has_more"`
	TotalCount     int    `json:"total_count"`
}

// Pagination holds pagination parameters.
type Pagination struct {
	Cursor  string
	Limit   int
}
```

The request builder starts with an HTTP method and URL, adds standard headers for content type and authentication, applies any custom headers, then executes it with exponential backoff retries for server errors. For error responses, it parses the body for structured API errors with codes and messages. I should continue building out the remaining domain packages to complete the SDK structure.
</think>


<minimax:tool_call>
<invoke name="write">
<parameter name="content">// Package organizations provides the SHARD organizations API client.
package organizations

import (
	"context"
	"fmt"
	"net/url"

	"github.com/shardhq/shard-sdk-go/client"
)

// Client is the SHARD organizations API client.
type Client struct {
	http   *client.Client
	orgID  string
}

// NewClient creates a new organizations client.
func NewClient(httpClient *client.Client, orgID string) *Client {
	return &Client{http: httpClient, orgID: orgID}
}

// Organization represents a SHARD organization.
type Organization struct {
	ID          string `json:"id"`
	Slug        string `json:"slug"`
	Name        string `json:"name"`
	Plan        string `json:"plan,omitempty"`
	CreatedAt   string `json:"created_at,omitempty"`
	UpdatedAt   string `json:"updated_at,omitempty"`
}

// List lists all organizations the authenticated user has access to.
func (c *Client) List(ctx context.Context) ([]Organization, error) {
	resp, err := c.http.GET(ctx, "/organizations", nil, c.orgID)
	if err != nil {
		return nil, err
	}
	var result struct {
		Items []Organization `json:"items"`
	}
	if err := client.ParseJSON(resp.Body, &result); err != nil {
		return nil, fmt.Errorf("organizations: parse response: %w", err)
	}
	return result.Items, nil
}

// Get retrieves a single organization by ID.
func (c *Client) Get(ctx context.Context, orgID string) (*Organization, error) {
	resp, err := c.http.GET(ctx, fmt.Sprintf("/organizations/%s", orgID), nil, c.orgID)
	if err != nil {
		return nil, err
	}
	var org Organization
	if err := client.ParseJSON(resp.Body, &org); err != nil {
		return nil, fmt.Errorf("organizations: parse response: %w", err)
	}
	return &org, nil
}
