package client

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestClientDefaults(t *testing.T) {
	c, err := New(Config{})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	if c == nil {
		t.Fatal("Client is nil")
	}
}

func TestClientCustomBaseURL(t *testing.T) {
	c, err := New(Config{BaseURL: "https://custom.example.com/api/v1"})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	_ = c // baseURL is used in Do()
}

func TestGETRequest(t *testing.T) {
	var receivedMethod, receivedPath string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedMethod = r.Method
		receivedPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	}))
	defer server.Close()

	c, _ := New(Config{BaseURL: server.URL})
	_, err := c.GET(context.Background(), "/secrets", nil, "")
	if err != nil {
		t.Fatalf("GET failed: %v", err)
	}
	if receivedMethod != http.MethodGet {
		t.Errorf("Method: got %s, want GET", receivedMethod)
	}
	if receivedPath != "/secrets" {
		t.Errorf("Path: got %s, want /secrets", receivedPath)
	}
}

func TestPOSTRequest(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("Method: got %s, want POST", r.Method)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"id": "new-secret"})
	}))
	defer server.Close()

	c, _ := New(Config{BaseURL: server.URL})
	_, err := c.POST(context.Background(), "/secrets", map[string]string{"key": "API_KEY"}, "")
	if err != nil {
		t.Fatalf("POST failed: %v", err)
	}
}

func TestAuthHeader(t *testing.T) {
	var receivedAuth string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{})
	}))
	defer server.Close()

	c, _ := New(Config{BaseURL: server.URL, APIKey: "test-token"})
	_, err := c.GET(context.Background(), "/", nil, "")
	if err != nil {
		t.Fatalf("GET failed: %v", err)
	}
	if receivedAuth != "Bearer test-token" {
		t.Errorf("Authorization header: got %q, want %q", receivedAuth, "Bearer test-token")
	}
}

func TestOrgIDHeader(t *testing.T) {
	var receivedOrgID string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedOrgID = r.Header.Get("X-Shard-Org-ID")
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{})
	}))
	defer server.Close()

	c, _ := New(Config{BaseURL: server.URL})
	_, err := c.GET(context.Background(), "/", nil, "my-org-123")
	if err != nil {
		t.Fatalf("GET failed: %v", err)
	}
	if receivedOrgID != "my-org-123" {
		t.Errorf("X-Shard-Org-ID header: got %q, want %q", receivedOrgID, "my-org-123")
	}
}

func TestAPIErrorResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"code":    "not_found",
			"message": "Secret not found",
		})
	}))
	defer server.Close()

	c, _ := New(Config{BaseURL: server.URL})
	_, err := c.GET(context.Background(), "/secrets/nonexistent", nil, "")
	if err == nil {
		t.Fatal("Expected API error, got nil")
	}

	apiErr, ok := err.(*APIError)
	if !ok {
		t.Fatalf("Error type: got %T, want *APIError", err)
	}
	if apiErr.StatusCode != 404 {
		t.Errorf("StatusCode: got %d, want 404", apiErr.StatusCode)
	}
	if apiErr.Code != "not_found" {
		t.Errorf("Code: got %s, want not_found", apiErr.Code)
	}
}

func TestParseJSON(t *testing.T) {
	data := []byte(`{"items":[{"id":"s1","key":"API_KEY"}],"has_more":false}`)
	var result struct {
		Items   []struct{ ID, Key string }
		HasMore bool
	}
	err := ParseJSON(data, &result)
	if err != nil {
		t.Fatalf("ParseJSON failed: %v", err)
	}
	if len(result.Items) != 1 {
		t.Errorf("Items count: got %d, want 1", len(result.Items))
	}
	if result.Items[0].Key != "API_KEY" {
		t.Errorf("Item key: got %s, want API_KEY", result.Items[0].Key)
	}
}

func TestParseJSONEmptyBody(t *testing.T) {
	var result map[string]string
	err := ParseJSON([]byte{}, &result)
	if err == nil {
		t.Error("ParseJSON with empty body: expected error")
	}
}

func TestParseJSONInvalidJSON(t *testing.T) {
	var result map[string]string
	err := ParseJSON([]byte("not json"), &result)
	if err == nil {
		t.Error("ParseJSON with invalid JSON: expected error")
	}
}

func TestListResponse(t *testing.T) {
	lr := &ListResponse[string]{
		Items:      []string{"a", "b"},
		HasMore:    true,
		NextCursor: "cursor-123",
		TotalCount: 50,
	}
	data, err := json.Marshal(lr)
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}
	var parsed ListResponse[string]
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("Unmarshal failed: %v", err)
	}
	if len(parsed.Items) != 2 {
		t.Errorf("Items: got %d, want 2", len(parsed.Items))
	}
	if parsed.HasMore != true {
		t.Errorf("HasMore: got %v, want true", parsed.HasMore)
	}
	if parsed.NextCursor != "cursor-123" {
		t.Errorf("NextCursor: got %s, want cursor-123", parsed.NextCursor)
	}
}
