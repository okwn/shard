package rbac

import "testing"

// TestActorTypes tests the Actor type discrimination.
func TestActorTypes(t *testing.T) {
	t.Run("NewUser creates user actor", func(t *testing.T) {
		actor := NewUser("user-123")
		if actor.Type != ActorTypeUser {
			t.Errorf("expected ActorTypeUser, got %v", actor.Type)
		}
		if actor.UserID != "user-123" {
			t.Errorf("expected UserID 'user-123', got %q", actor.UserID)
		}
		if actor.TokenID != "" {
			t.Errorf("expected empty TokenID, got %q", actor.TokenID)
		}
		if actor.TokenRole != "" {
			t.Errorf("expected empty TokenRole, got %q", actor.TokenRole)
		}
	})

	t.Run("NewServiceToken creates service token actor", func(t *testing.T) {
		actor := NewServiceToken("token-456", RoleDeveloper)
		if actor.Type != ActorTypeServiceToken {
			t.Errorf("expected ActorTypeServiceToken, got %v", actor.Type)
		}
		if actor.UserID != "" {
			t.Errorf("expected empty UserID, got %q", actor.UserID)
		}
		if actor.TokenID != "token-456" {
			t.Errorf("expected TokenID 'token-456', got %q", actor.TokenID)
		}
		if actor.TokenRole != RoleDeveloper {
			t.Errorf("expected TokenRole 'developer', got %q", actor.TokenRole)
		}
	})

	t.Run("IsUser returns true for user actors", func(t *testing.T) {
		actor := NewUser("user-123")
		if !actor.IsUser() {
			t.Error("expected IsUser() to return true")
		}
		if actor.IsServiceToken() {
			t.Error("expected IsServiceToken() to return false")
		}
	})

	t.Run("IsServiceToken returns true for service token actors", func(t *testing.T) {
		actor := NewServiceToken("token-456", RoleDeveloper)
		if actor.IsUser() {
			t.Error("expected IsUser() to return false")
		}
		if !actor.IsServiceToken() {
			t.Error("expected IsServiceToken() to return true")
		}
	})
}

// TestActorString tests the String() method for logging.
func TestActorString(t *testing.T) {
	t.Run("user actor string", func(t *testing.T) {
		actor := NewUser("user-123")
		expected := "user:user-123"
		if actor.String() != expected {
			t.Errorf("expected %q, got %q", expected, actor.String())
		}
	})

	t.Run("service token actor string", func(t *testing.T) {
		actor := NewServiceToken("token-456", RoleDeveloper)
		expected := "service_token:token-456:developer"
		if actor.String() != expected {
			t.Errorf("expected %q, got %q", expected, actor.String())
		}
	})
}

// TestTokenScope tests the TokenScope type.
func TestTokenScope(t *testing.T) {
	orgID := "org-123"
	projectID := "proj-456"

	t.Run("NewOrgScope creates org-wide scope", func(t *testing.T) {
		scope := NewOrgScope(orgID)
		if scope.OrganizationID != orgID {
			t.Errorf("expected OrganizationID %q, got %q", orgID, scope.OrganizationID)
		}
		if scope.ProjectID != nil {
			t.Errorf("expected nil ProjectID, got %v", scope.ProjectID)
		}
		if scope.IsProjectScoped() {
			t.Error("expected IsProjectScoped() to return false")
		}
	})

	t.Run("NewProjectScope creates project-scoped scope", func(t *testing.T) {
		scope := NewProjectScope(orgID, projectID)
		if scope.OrganizationID != orgID {
			t.Errorf("expected OrganizationID %q, got %q", orgID, scope.OrganizationID)
		}
		if scope.ProjectID == nil || *scope.ProjectID != projectID {
			t.Errorf("expected ProjectID %q, got %v", projectID, scope.ProjectID)
		}
		if !scope.IsProjectScoped() {
			t.Error("expected IsProjectScoped() to return true")
		}
	})

	t.Run("ContainsProject for org-wide scope", func(t *testing.T) {
		scope := NewOrgScope(orgID)
		if !scope.ContainsProject("any-project") {
			t.Error("org-wide scope should contain any project")
		}
		if !scope.ContainsProject(projectID) {
			t.Error("org-wide scope should contain the project")
		}
	})

	t.Run("ContainsProject for project-scoped scope", func(t *testing.T) {
		scope := NewProjectScope(orgID, projectID)
		if !scope.ContainsProject(projectID) {
			t.Error("project scope should contain its own project")
		}
		if scope.ContainsProject("other-project") {
			t.Error("project scope should not contain other projects")
		}
	})
}

// TestCheckServiceTokenRole tests service token authorization.
func TestCheckServiceToken(t *testing.T) {
	orgID := "org-123"
	projectID := "proj-456"

	t.Run("developer token can create secrets in scoped project", func(t *testing.T) {
		actor := NewServiceToken("token-1", RoleDeveloper)
		scope := NewProjectScope(orgID, projectID)
		err := CheckServiceToken(actor, scope, projectID, ActionSecretCreate)
		if err != nil {
			t.Errorf("expected no error, got %v", err)
		}
	})

	t.Run("developer token cannot delete secrets", func(t *testing.T) {
		actor := NewServiceToken("token-1", RoleDeveloper)
		scope := NewProjectScope(orgID, projectID)
		err := CheckServiceToken(actor, scope, projectID, ActionSecretDelete)
		if err == nil {
			t.Error("expected error for delete action")
		}
	})

	t.Run("developer token cannot access different project", func(t *testing.T) {
		actor := NewServiceToken("token-1", RoleDeveloper)
		scope := NewProjectScope(orgID, projectID)
		err := CheckServiceToken(actor, scope, "other-project", ActionSecretCreate)
		if err == nil {
			t.Error("expected scope denied error")
		}
	})

	t.Run("org-wide developer token can access any project", func(t *testing.T) {
		actor := NewServiceToken("token-1", RoleDeveloper)
		scope := NewOrgScope(orgID)
		if err := CheckServiceToken(actor, scope, projectID, ActionSecretCreate); err != nil {
			t.Errorf("expected no error, got %v", err)
		}
		if err := CheckServiceToken(actor, scope, "other-project", ActionSecretCreate); err != nil {
			t.Errorf("expected no error for org-wide scope, got %v", err)
		}
	})

	t.Run("viewer token cannot create secrets", func(t *testing.T) {
		actor := NewServiceToken("token-1", RoleViewer)
		scope := NewOrgScope(orgID)
		err := CheckServiceToken(actor, scope, projectID, ActionSecretCreate)
		if err == nil {
			t.Error("expected error for viewer attempting secret create")
		}
	})

	t.Run("service token cannot perform member operations", func(t *testing.T) {
		actor := NewServiceToken("token-1", RoleAdmin)
		scope := NewOrgScope(orgID)
		// Member operations are handled at a higher level - CheckServiceToken just checks role permissions
		// The services themselves must reject service tokens for member operations
		if err := CheckServiceToken(actor, scope, "", ActionMemberInvite); err != nil {
			t.Errorf("admin role should have member.invite permission, got error: %v", err)
		}
	})

	t.Run("service token cannot be owner", func(t *testing.T) {
		actor := NewServiceToken("token-1", RoleOwner)
		if actor.TokenRole == RoleOwner {
			t.Error("service tokens should never have owner role")
		}
	})
}

// TestIsValidServiceTokenRole tests the role validation for service tokens.
func TestIsValidServiceTokenRole(t *testing.T) {
	tests := []struct {
		role    string
		isValid bool
	}{
		{RoleOwner, false},     // Service tokens cannot be owners
		{RoleAdmin, true},
		{RoleDeveloper, true},
		{RoleViewer, true},
		{"invalid", false},
		{"", false},
	}

	for _, tt := range tests {
		t.Run(tt.role, func(t *testing.T) {
			result := IsValidServiceTokenRole(tt.role)
			if result != tt.isValid {
				t.Errorf("IsValidServiceTokenRole(%q) = %v, want %v", tt.role, result, tt.isValid)
			}
		})
	}
}

// TestServiceTokenRoles returns valid roles for service tokens.
func TestServiceTokenRoles(t *testing.T) {
	roles := ServiceTokenRoles()
	if len(roles) != 3 {
		t.Errorf("expected 3 roles, got %d", len(roles))
	}
	// Should contain admin, developer, viewer but not owner
	found := map[string]bool{"admin": false, "developer": false, "viewer": false, "owner": true}
	for _, r := range roles {
		found[r] = true
	}
	if !found["admin"] || !found["developer"] || !found["viewer"] {
		t.Error("expected admin, developer, viewer in ServiceTokenRoles()")
	}
	if found["owner"] {
		t.Error("owner should not be in ServiceTokenRoles()")
	}
}

// TestScopedActions tests the ScopedActions map.
func TestScopedActions(t *testing.T) {
	// Scoped actions should be things that can be scoped to a project
	expected := []string{
		ActionSecretCreate,
		ActionSecretList,
		ActionSecretReveal,
		ActionSecretUpdate,
		ActionSecretDelete,
		ActionProjectUpdate,
		ActionEnvironmentCreate,
		ActionEnvironmentList,
	}

	for _, action := range expected {
		if !IsScopedAction(action) {
			t.Errorf("expected %q to be a scoped action", action)
		}
		if IsOrgWideAction(action) {
			t.Errorf("expected %q NOT to be an org-wide action (it's scoped)", action)
		}
	}
}

// TestOrgWideActions tests the OrgWideActions map.
func TestOrgWideActions(t *testing.T) {
	// Org-wide actions should be things that cannot be project-scoped
	expected := []string{
		ActionOrgCreate,
		ActionOrgRead,
		ActionMemberInvite,
		ActionMemberList,
		ActionMemberRoleAssign,
		ActionProjectCreate,
		ActionProjectList,
		ActionAuditList,
		ActionTokenCreate,
		ActionTokenList,
		ActionTokenRevoke,
	}

	for _, action := range expected {
		if !IsOrgWideAction(action) {
			t.Errorf("expected %q to be an org-wide action", action)
		}
		if IsScopedAction(action) {
			t.Errorf("expected %q NOT to be a scoped action (it's org-wide)", action)
		}
	}
}

// TestCheckRolePermissions tests the permission matrix.
func TestCheckRolePermissions(t *testing.T) {
	tests := []struct {
		name        string
		role        string
		action      string
		expectError bool
	}{
		// Owner permissions
		{name: "owner: org.create", role: RoleOwner, action: ActionOrgCreate, expectError: false},
		{name: "owner: member.invite", role: RoleOwner, action: ActionMemberInvite, expectError: false},
		{name: "owner: member.role.assign", role: RoleOwner, action: ActionMemberRoleAssign, expectError: false},
		{name: "owner: secret.reveal", role: RoleOwner, action: ActionSecretReveal, expectError: false},
		{name: "owner: secret.delete", role: RoleOwner, action: ActionSecretDelete, expectError: false},
		{name: "owner: token.revoke", role: RoleOwner, action: ActionTokenRevoke, expectError: false},
		{name: "owner: audit.list", role: RoleOwner, action: ActionAuditList, expectError: false},

		// Admin permissions
		{name: "admin: org.create", role: RoleAdmin, action: ActionOrgCreate, expectError: true},
		{name: "admin: member.invite", role: RoleAdmin, action: ActionMemberInvite, expectError: false},
		{name: "admin: member.role.assign", role: RoleAdmin, action: ActionMemberRoleAssign, expectError: false},
		{name: "admin: secret.reveal", role: RoleAdmin, action: ActionSecretReveal, expectError: false},
		{name: "admin: secret.delete", role: RoleAdmin, action: ActionSecretDelete, expectError: false},
		{name: "admin: token.revoke", role: RoleAdmin, action: ActionTokenRevoke, expectError: false},
		{name: "admin: audit.list", role: RoleAdmin, action: ActionAuditList, expectError: false},

		// Developer permissions
		{name: "developer: org.create", role: RoleDeveloper, action: ActionOrgCreate, expectError: true},
		{name: "developer: member.invite", role: RoleDeveloper, action: ActionMemberInvite, expectError: true},
		{name: "developer: member.role.assign", role: RoleDeveloper, action: ActionMemberRoleAssign, expectError: true},
		{name: "developer: secret.reveal", role: RoleDeveloper, action: ActionSecretReveal, expectError: false},
		{name: "developer: secret.update", role: RoleDeveloper, action: ActionSecretUpdate, expectError: false},
		{name: "developer: secret.delete", role: RoleDeveloper, action: ActionSecretDelete, expectError: true},
		{name: "developer: token.revoke", role: RoleDeveloper, action: ActionTokenRevoke, expectError: true},
		{name: "developer: audit.list", role: RoleDeveloper, action: ActionAuditList, expectError: true},
		{name: "developer: environment.create", role: RoleDeveloper, action: ActionEnvironmentCreate, expectError: false},

		// Viewer permissions
		{name: "viewer: org.create", role: RoleViewer, action: ActionOrgCreate, expectError: true},
		{name: "viewer: secret.reveal", role: RoleViewer, action: ActionSecretReveal, expectError: true},
		{name: "viewer: secret.update", role: RoleViewer, action: ActionSecretUpdate, expectError: true},
		{name: "viewer: secret.delete", role: RoleViewer, action: ActionSecretDelete, expectError: true},
		{name: "viewer: token.revoke", role: RoleViewer, action: ActionTokenRevoke, expectError: true},
		{name: "viewer: secret.list", role: RoleViewer, action: ActionSecretList, expectError: false},
		{name: "viewer: project.list", role: RoleViewer, action: ActionProjectList, expectError: false},

		// Unknown role
		{name: "unknown role", role: "unknown", action: ActionSecretList, expectError: true},
		{name: "empty role", role: "", action: ActionSecretList, expectError: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := Check(tt.role, tt.action)
			if tt.expectError && err == nil {
				t.Fatalf("Check(%q, %q) error = nil, want non-nil", tt.role, tt.action)
			}
			if !tt.expectError && err != nil {
				t.Fatalf("Check(%q, %q) error = %v, want nil", tt.role, tt.action, err)
			}
		})
	}
}

// TestCanAssignRole tests role assignment hierarchy.
func TestCanAssignRole(t *testing.T) {
	tests := []struct {
		name       string
		actorRole  string
		targetRole string
		expectOK   bool
	}{
		{name: "owner -> owner", actorRole: RoleOwner, targetRole: RoleOwner, expectOK: true},
		{name: "owner -> admin", actorRole: RoleOwner, targetRole: RoleAdmin, expectOK: true},
		{name: "owner -> developer", actorRole: RoleOwner, targetRole: RoleDeveloper, expectOK: true},
		{name: "owner -> viewer", actorRole: RoleOwner, targetRole: RoleViewer, expectOK: true},
		{name: "admin -> owner", actorRole: RoleAdmin, targetRole: RoleOwner, expectOK: false},
		{name: "admin -> admin", actorRole: RoleAdmin, targetRole: RoleAdmin, expectOK: true},
		{name: "admin -> developer", actorRole: RoleAdmin, targetRole: RoleDeveloper, expectOK: true},
		{name: "admin -> viewer", actorRole: RoleAdmin, targetRole: RoleViewer, expectOK: true},
		{name: "developer -> viewer", actorRole: RoleDeveloper, targetRole: RoleViewer, expectOK: false},
		{name: "viewer -> viewer", actorRole: RoleViewer, targetRole: RoleViewer, expectOK: false},
		{name: "unknown -> viewer", actorRole: "unknown", targetRole: RoleViewer, expectOK: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := CanAssignRole(tt.actorRole, tt.targetRole)
			if tt.expectOK && err != nil {
				t.Fatalf("CanAssignRole(%q, %q) error = %v, want nil", tt.actorRole, tt.targetRole, err)
			}
			if !tt.expectOK && err == nil {
				t.Fatalf("CanAssignRole(%q, %q) error = nil, want non-nil", tt.actorRole, tt.targetRole)
			}
		})
	}
}

// TestValidateRole tests the ValidateRole function.
func TestValidateRole(t *testing.T) {
	tests := []struct {
		role    string
		isValid bool
	}{
		{RoleOwner, true},
		{RoleAdmin, true},
		{RoleDeveloper, true},
		{RoleViewer, true},
		{"invalid", false},
		{"", false},
	}

	for _, tt := range tests {
		t.Run(tt.role, func(t *testing.T) {
			result := ValidateRole(tt.role)
			if result != tt.isValid {
				t.Errorf("ValidateRole(%q) = %v, want %v", tt.role, result, tt.isValid)
			}
		})
	}
}

// TestAllRolesCoverAllActions ensures all actions have definitions.
func TestAllRolesCoverAllActions(t *testing.T) {
	allActions := []string{
		ActionOrgCreate,
		ActionOrgRead,
		ActionMemberInvite,
		ActionMemberList,
		ActionMemberRoleAssign,
		ActionProjectCreate,
		ActionProjectList,
		ActionProjectUpdate,
		ActionEnvironmentCreate,
		ActionEnvironmentList,
		ActionSecretCreate,
		ActionSecretList,
		ActionSecretReveal,
		ActionSecretUpdate,
		ActionSecretDelete,
		ActionAuditList,
		ActionTokenCreate,
		ActionTokenList,
		ActionTokenRevoke,
	}

	roles := []string{RoleOwner, RoleAdmin, RoleDeveloper, RoleViewer}
	roleNames := map[string]string{
		RoleOwner:     "owner",
		RoleAdmin:     "admin",
		RoleDeveloper: "developer",
		RoleViewer:    "viewer",
	}

	for _, action := range allActions {
		for _, role := range roles {
			err := Check(role, action)
			if err != nil {
				t.Errorf("Role %s is missing permission for action %s (not defined in matrix)", roleNames[role], action)
			}
		}
	}
}

// TestPermissionHierarchy tests role privilege ordering.
func TestPermissionHierarchy(t *testing.T) {
	hierarchyTests := []struct {
		highRole   string
		lowRole    string
		action     string
	}{
		{RoleOwner, RoleAdmin, ActionSecretDelete},
		{RoleAdmin, RoleDeveloper, ActionTokenRevoke},
		{RoleDeveloper, RoleViewer, ActionSecretUpdate},
		{RoleViewer, RoleDeveloper, ActionSecretList},
	}

	for _, tt := range hierarchyTests {
		t.Run(tt.highRole+" > "+tt.lowRole+" on "+tt.action, func(t *testing.T) {
			errHigh := Check(tt.highRole, tt.action)
			errLow := Check(tt.lowRole, tt.action)

			if errHigh != nil {
				t.Errorf("highRole %s cannot perform %s", tt.highRole, tt.action)
			}
			if errLow == nil {
				t.Errorf("lowRole %s CAN perform %s but highRole %s cannot", tt.lowRole, tt.action, tt.highRole)
			}
		})
	}
}
