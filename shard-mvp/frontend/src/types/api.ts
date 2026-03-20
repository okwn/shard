export type Role = "owner" | "admin" | "developer" | "viewer";

export type User = {
  id: string;
  email: string;
  full_name: string;
  created_at: string;
  updated_at: string;
};

export type Membership = {
  id: string;
  organization_id: string;
  user_id: string;
  role: Role;
  organization_name: string;
  organization_slug: string;
  created_at: string;
  updated_at: string;
};

export type Session = {
  access_token?: string;
  access_token_expires_at?: string;
  user: User;
  memberships: Membership[];
};

export type Organization = {
  id: string;
  slug: string;
  name: string;
  created_by: string;
  created_at: string;
  updated_at: string;
};

export type OrganizationMember = {
  id: string;
  organization_id: string;
  user_id: string;
  role: Role;
  email: string;
  full_name: string;
  created_at: string;
  updated_at: string;
};

export type Project = {
  id: string;
  organization_id: string;
  slug: string;
  name: string;
  description: string;
  created_by: string;
  archived_at?: string;
  created_at: string;
  updated_at: string;
};

export type Environment = {
  id: string;
  project_id: string;
  slug: string;
  name: string;
  created_by: string;
  archived_at?: string;
  created_at: string;
  updated_at: string;
};

export type Secret = {
  id: string;
  project_id: string;
  environment_id: string;
  key: string;
  description: string;
  latest_version: number;
  created_by: string;
  archived_at?: string;
  created_at: string;
  updated_at: string;
};

export type RevealedSecret = {
  secret_id: string;
  key: string;
  value: string;
  version: number;
};

export type ApiToken = {
  id: string;
  organization_id: string;
  project_id?: string;
  name: string;
  token_prefix: string;
  role: Role;
  created_by: string;
  last_used_at?: string;
  expires_at?: string;
  revoked_at?: string;
  created_at: string;
};

export type CreatedToken = {
  token: ApiToken;
  plaintext_token: string;
};

export type AuditLog = {
  id: number;
  organization_id?: string;
  actor_user_id?: string;
  action: string;
  resource_type: string;
  resource_id?: string;
  project_id?: string;
  environment_id?: string;
  request_id: string;
  ip_address?: string;
  user_agent: string;
  metadata: Record<string, unknown>;
  created_at: string;
};

export type ListResponse<T> = {
  items: T[];
};

export type ApiErrorPayload = {
  error?: {
    code?: string;
    message?: string;
  };
};
