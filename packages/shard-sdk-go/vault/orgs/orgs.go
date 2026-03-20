package vault

import (
	"context"
	"fmt"
	"net/http"
)

type OrgsService struct {
	client *Client
}

type Organization struct {
	ID   string `json:"id"`
	Slug string `json:"slug"`
	Name string `json:"name"`
}

type Membership struct {
	ID               string `json:"id"`
	OrganizationID   string `json:"organization_id"`
	Role             string `json:"role"`
	OrganizationName string `json:"organization_name"`
	OrganizationSlug string `json:"organization_slug"`
}

func (s *OrgsService) List(ctx context.Context) ([]Membership, error) {
	type meResp struct {
		Memberships []Membership `json:"memberships"`
	}
	var out meResp
	err := s.client.do(ctx, http.MethodGet, "/v1/me", nil, &out)
	return out.Memberships, err
}

func (s *OrgsService) Get(ctx context.Context, orgID string) (*Organization, error) {
	type orgResp struct {
		Items []Organization `json:"items"`
	}
	var out orgResp
	err := s.client.do(ctx, http.MethodGet, fmt.Sprintf("/v1/orgs/%s", orgID), nil, &out)
	if len(out.Items) > 0 {
		return &out.Items[0], err
	}
	return nil, err
}
