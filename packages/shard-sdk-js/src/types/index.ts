export interface Organization {
  id: string;
  name: string;
  createdAt: string;
  updatedAt: string;
}

export interface Project {
  id: string;
  organizationId: string;
  name: string;
  createdAt: string;
  updatedAt: string;
}

export interface Environment {
  id: string;
  projectId: string;
  name: string;
  createdAt: string;
  updatedAt: string;
}

export interface SecretVersion {
  version: number;
  createdAt: string;
  createdBy: string;
}

export interface Secret {
  id: string;
  organizationId: string;
  projectId: string;
  environmentId: string;
  keyId: string;
  name: string;
  createdAt: string;
  updatedAt: string;
  currentVersion: number;
  versions?: SecretVersion[];
}

export interface RevealedSecret {
  id: string;
  keyId: string;
  name: string;
  value: string;
  version: number;
  revealedAt: string;
  revealedBy: string;
}

export interface TokenType {
  id: string;
  organizationId: string;
  name: string;
  prefix: string;
  createdAt: string;
  expiresAt?: string;
  lastUsedAt?: string;
}

export interface ServiceToken {
  id: string;
  organizationId: string;
  name: string;
  prefix: string;
  createdAt: string;
  expiresAt?: string;
  lastUsedAt?: string;
}

export interface AuditEntry {
  id: string;
  organizationId: string;
  actorId: string;
  actorType: string;
  action: string;
  resourceType: string;
  resourceId: string;
  metadata?: Record<string, unknown>;
  timestamp: string;
}

export interface APIError {
  code: string;
  message: string;
  details?: Record<string, unknown>;
}

export interface CreateSecretOptions {
  name: string;
  value: string;
  environmentId: string;
  aad?: string;
}

export interface ListSecretsOptions {
  environmentId: string;
  limit?: number;
  cursor?: string;
}

export interface RevealOptions {
  version?: number;
}

export interface RotateSecretOptions {
  value: string;
  aad?: string;
}

export interface CreateServiceTokenOptions {
  name: string;
  expiresAt?: string;
}

export interface ListAuditOptions {
  limit?: number;
  cursor?: string;
  actorId?: string;
  action?: string;
  resourceType?: string;
  resourceId?: string;
}
