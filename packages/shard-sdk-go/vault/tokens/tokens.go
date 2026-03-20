package vault

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
)

type TokensService struct {
	client *Client
}

type APIToken struct {
	ID             string  `json:"id"`
	OrganizationID string  `json:"organization_id"`
	ProjectID      *string `json:"project_id,omitempty"`
	Name           string  `json:"name"`
	TokenPrefix    string  `json:"token_prefix"`
	Role           string  `json:"role"`
	CreatedBy      string  `json:"created_by"`
	ExpiresAt      *string `json:"expires_at,omitempty"`
	RevokedAt      *string `json:"revoked_at,omitempty"`
	CreatedAt      string  `json:"created_at"`
}

type CreatedToken struct {
	Token          APIToken `json:"token"`
	PlaintextToken string   `json:"plaintext_token"`
}

type CreateTokenInput struct {
	Name      string  `json:"name"`
	Role      string  `json:"role"`
	ProjectID *string `json:"project_id,omitempty"`
	ExpiresAt *string `json:"expires_at,omitempty"`
}

func (s *TokensService) List(ctx context.Context, orgID string) ([]APIToken, error) {
	var resp ListResponse[APIToken]
	err := s.client.do(ctx, http.MethodGet, fmt.Sprintf("/v1/orgs/%s/tokens", orgID), nil, &resp)
	return resp.Items, err
}

func (s *TokensService) Create(ctx context.Context, orgID string, in CreateTokenInput) (*CreatedToken, error) {
	body, err := json.Marshal(in)
	if err != nil {
		return nil, fmt.Errorf("marshal CreateTokenInput: %w", err)
	}
	var out CreatedToken
	err = s.client.do(ctx, http.MethodPost, fmt.Sprintf("/v1/orgs/%s/tokens", orgID), body, &out)
	return &out, err
}

func (s *TokensService) Revoke(ctx context.Context, tokenID string) error {
	return s.client.do(ctx, http.MethodDelete, fmt.Sprintf("/v1/tokens/%s", tokenID), nil, nil)
}
