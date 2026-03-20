import { apiClient } from "./client";
import type {
  ApiToken,
  AuditLog,
  CreatedToken,
  Environment,
  ListResponse,
  Membership,
  Organization,
  OrganizationMember,
  Project,
  RevealedSecret,
  Secret,
  Session
} from "../types/api";

export const shardApi = {
  register(input: { email: string; password: string; full_name: string }) {
    return apiClient.request<Session>("/v1/auth/register", {
      method: "POST",
      body: JSON.stringify(input)
    }, false);
  },

  login(input: { email: string; password: string }) {
    return apiClient.request<Session>("/v1/auth/login", {
      method: "POST",
      body: JSON.stringify(input)
    }, false);
  },

  refresh() {
    return apiClient.request<Session>("/v1/auth/refresh", { method: "POST" }, false);
  },

  logout() {
    return apiClient.request<void>("/v1/auth/logout", { method: "POST" }, false);
  },

  me() {
    return apiClient.request<Omit<Session, "access_token" | "access_token_expires_at">>("/v1/me");
  },

  createOrganization(input: { name: string; slug: string }) {
    return apiClient.request<Organization>("/v1/orgs", {
      method: "POST",
      body: JSON.stringify(input)
    });
  },

  listMembers(orgId: string) {
    return apiClient.request<ListResponse<OrganizationMember>>(`/v1/orgs/${orgId}/members`);
  },

  inviteMember(orgId: string, input: { email: string; role: Membership["role"] }) {
    return apiClient.request<OrganizationMember>(`/v1/orgs/${orgId}/members/invite`, {
      method: "POST",
      body: JSON.stringify(input)
    });
  },

  updateMemberRole(orgId: string, memberId: string, input: { role: Membership["role"] }) {
    return apiClient.request<OrganizationMember>(`/v1/orgs/${orgId}/members/${memberId}`, {
      method: "PATCH",
      body: JSON.stringify(input)
    });
  },

  listProjects(orgId: string) {
    return apiClient.request<ListResponse<Project>>(`/v1/orgs/${orgId}/projects`);
  },

  createProject(orgId: string, input: { name: string; slug: string; description: string }) {
    return apiClient.request<Project>(`/v1/orgs/${orgId}/projects`, {
      method: "POST",
      body: JSON.stringify(input)
    });
  },

  updateProject(projectId: string, input: { name: string; description: string }) {
    return apiClient.request<Project>(`/v1/projects/${projectId}`, {
      method: "PATCH",
      body: JSON.stringify(input)
    });
  },

  listEnvironments(projectId: string) {
    return apiClient.request<ListResponse<Environment>>(`/v1/projects/${projectId}/environments`);
  },

  createEnvironment(projectId: string, input: { name: string; slug: string }) {
    return apiClient.request<Environment>(`/v1/projects/${projectId}/environments`, {
      method: "POST",
      body: JSON.stringify(input)
    });
  },

  listSecrets(environmentId: string) {
    return apiClient.request<ListResponse<Secret>>(`/v1/environments/${environmentId}/secrets`);
  },

  createSecret(environmentId: string, input: { key: string; description: string; value: string }) {
    return apiClient.request<Secret>(`/v1/environments/${environmentId}/secrets`, {
      method: "POST",
      body: JSON.stringify(input)
    });
  },

  revealSecret(secretId: string) {
    return apiClient.request<RevealedSecret>(`/v1/secrets/${secretId}/reveal`, {
      method: "POST"
    });
  },

  rotateSecret(secretId: string, input: { value: string }) {
    return apiClient.request<Secret>(`/v1/secrets/${secretId}/versions`, {
      method: "POST",
      body: JSON.stringify(input)
    });
  },

  deleteSecret(secretId: string) {
    return apiClient.request<void>(`/v1/secrets/${secretId}`, {
      method: "DELETE"
    });
  },

  listTokens(orgId: string) {
    return apiClient.request<ListResponse<ApiToken>>(`/v1/orgs/${orgId}/tokens`);
  },

  createToken(
    orgId: string,
    input: { name: string; role: Membership["role"]; project_id?: string; expires_at?: string }
  ) {
    return apiClient.request<CreatedToken>(`/v1/orgs/${orgId}/tokens`, {
      method: "POST",
      body: JSON.stringify(input)
    });
  },

  revokeToken(tokenId: string) {
    return apiClient.request<void>(`/v1/tokens/${tokenId}/revoke`, {
      method: "POST"
    });
  },

  listAudit(orgId: string, limit = 50) {
    return apiClient.request<ListResponse<AuditLog>>(`/v1/orgs/${orgId}/audit?limit=${limit}`);
  }
};
