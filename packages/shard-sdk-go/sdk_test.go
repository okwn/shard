package sdk

import (
	"os"
	"testing"
)

func TestNewConfigDefaults(t *testing.T) {
	// Ensure SHARD_API_KEY is not set in test environment
	os.Unsetenv("SHARD_API_KEY")
	os.Unsetenv("SHARD_ORG_ID")
	os.Unsetenv("SHARD_PROJECT_ID")
	os.Unsetenv("SHARD_ENVIRONMENT")

	sdk, err := New(&Config{
		APIKey: "test-key",
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	if sdk == nil {
		t.Fatal("SDK is nil")
	}
	if sdk.Organizations == nil {
		t.Error("Organizations client is nil")
	}
	if sdk.Projects == nil {
		t.Error("Projects client is nil")
	}
	if sdk.Environments == nil {
		t.Error("Environments client is nil")
	}
	if sdk.Secrets == nil {
		t.Error("Secrets client is nil")
	}
	if sdk.Tokens == nil {
		t.Error("Tokens client is nil")
	}
	if sdk.Audit == nil {
		t.Error("Audit client is nil")
	}
}

func TestNewWithToken(t *testing.T) {
	sdk, err := NewWithToken("test-api-key", "test-org")
	if err != nil {
		t.Fatalf("NewWithToken failed: %v", err)
	}
	if sdk.OrgID() != "test-org" {
		t.Errorf("OrgID: got %s, want test-org", sdk.OrgID())
	}
}

func TestSDKWithOptions(t *testing.T) {
	sdk, err := New(&Config{
		APIKey:         "test-key",
		OrganizationID: "org-1",
		ProjectID:       "proj-1",
		Environment:     "production",
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	if sdk.OrgID() != "org-1" {
		t.Errorf("OrgID: got %s, want org-1", sdk.OrgID())
	}
	if sdk.ProjectID() != "proj-1" {
		t.Errorf("ProjectID: got %s, want proj-1", sdk.ProjectID())
	}
	if sdk.Environment() != "production" {
		t.Errorf("Environment: got %s, want production", sdk.Environment())
	}
}

func TestWithOrgID(t *testing.T) {
	sdk, _ := New(&Config{APIKey: "key"})
	org2 := sdk.WithOrgID("org-2")
	if sdk.OrgID() != "" {
		t.Errorf("Original OrgID: got %s, want empty", sdk.OrgID())
	}
	if org2.OrgID() != "org-2" {
		t.Errorf("Copy OrgID: got %s, want org-2", org2.OrgID())
	}
}

func TestWithProjectID(t *testing.T) {
	sdk, _ := New(&Config{APIKey: "key"})
	proj2 := sdk.WithProjectID("proj-2")
	if sdk.ProjectID() != "" {
		t.Errorf("Original ProjectID: got %s", sdk.ProjectID())
	}
	if proj2.ProjectID() != "proj-2" {
		t.Errorf("Copy ProjectID: got %s, want proj-2", proj2.ProjectID())
	}
}

func TestWithEnvironment(t *testing.T) {
	sdk, _ := New(&Config{APIKey: "key"})
	staging := sdk.WithEnvironment("staging")
	if sdk.Environment() != "" {
		t.Errorf("Original Environment: got %s", sdk.Environment())
	}
	if staging.Environment() != "staging" {
		t.Errorf("Copy Environment: got %s, want staging", staging.Environment())
	}
}

func TestSDKCopyIsIndependent(t *testing.T) {
	sdk1, _ := New(&Config{APIKey: "key", OrganizationID: "org-1"})
	sdk2 := sdk1.WithOrgID("org-2")
	if sdk1.OrgID() == sdk2.OrgID() {
		t.Error("SDK copies share the same OrgID")
	}
}
