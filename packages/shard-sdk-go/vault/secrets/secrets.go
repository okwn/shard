package vault

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
)

type SecretsService struct {
	client *Client
}

type Secret struct {
	ID            string  `json:"id"`
	ProjectID    string  `json:"project_id"`
	EnvironmentID string `json:"environment_id"`
	Key          string  `json:"key"`
	Description  string  `json:"description"`
	LatestVersion int    `json:"latest_version"`
	ArchivedAt    *string `json:"archived_at,omitempty"`
}

type RevealedSecret struct {
	SecretID string `json:"secret_id"`
	Key      string `json:"key"`
	Value    string `json:"value"`
	Version  int    `json:"version"`
}

type ListResponse[T any] struct {
	Items []T `json:"items"`
}

type CreateSecretInput struct {
	Key         string `json:"key"`
	Description string `json:"description,omitempty"`
	Value       string `json:"value"`
}

type RotateSecretInput struct {
	Value string `json:"value"`
}

func (s *SecretsService) List(ctx context.Context, environmentID string) ([]Secret, error) {
	var resp ListResponse[Secret]
	err := s.client.do(ctx, http.MethodGet, fmt.Sprintf("/v1/environments/%s/secrets", environmentID), nil, &resp)
	return resp.Items, err
}

func (s *SecretsService) Reveal(ctx context.Context, secretID string) (*RevealedSecret, error) {
	var out RevealedSecret
	err := s.client.do(ctx, http.MethodPost, fmt.Sprintf("/v1/secrets/%s/reveal", secretID), nil, &out)
	return &out, err
}

func (s *SecretsService) Create(ctx context.Context, environmentID string, in CreateSecretInput) (*Secret, error) {
	body, err := json.Marshal(in)
	if err != nil {
		return nil, fmt.Errorf("marshal CreateSecretInput: %w", err)
	}
	var out Secret
	err = s.client.do(ctx, http.MethodPost, fmt.Sprintf("/v1/environments/%s/secrets", environmentID), bytesReader(body), &out)
	return &out, err
}

func (s *SecretsService) Rotate(ctx context.Context, secretID string, in RotateSecretInput) (*Secret, error) {
	body, err := json.Marshal(in)
	if err != nil {
		return nil, fmt.Errorf("marshal RotateSecretInput: %w", err)
	}
	var out Secret
	err = s.client.do(ctx, http.MethodPost, fmt.Sprintf("/v1/secrets/%s/versions", secretID), bytesReader(body), &out)
	return &out, err
}

func (s *SecretsService) Delete(ctx context.Context, secretID string) error {
	return s.client.do(ctx, http.MethodDelete, fmt.Sprintf("/v1/secrets/%s", secretID), nil, nil)
}

type bytesReader struct{ b []byte }

func (r bytesReader) Read(p []byte) (int, error) {
	n := copy(p, r.b)
	return n, nil
}

func bytesReader[b []byte](b []byte) io.Reader {
	return &bytesReader{b}
}
