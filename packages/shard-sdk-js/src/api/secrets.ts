import { Client } from './client.js';
import type {
  Secret,
  SecretVersion,
  RevealedSecret,
  CreateSecretOptions,
  ListSecretsOptions,
  RotateSecretOptions,
} from '../types/index.js';

interface ListSecretsResponse {
  secrets: Secret[];
  nextCursor?: string;
}

export class SecretsClient {
  constructor(private client: Client) {}

  async create(orgId: string, opts: CreateSecretOptions): Promise<Secret> {
    return this.client.POST<Secret>(
      `/v1/organizations/${orgId}/secrets`,
      opts
    );
  }

  async list(orgId: string, opts: ListSecretsOptions): Promise<{
    secrets: Secret[];
    nextCursor?: string;
  }> {
    const params = new URLSearchParams({ environmentId: opts.environmentId });
    if (opts.limit) params.set('limit', String(opts.limit));
    if (opts.cursor) params.set('cursor', opts.cursor);
    return this.client.GET<ListSecretsResponse>(
      `/v1/organizations/${orgId}/secrets?${params}`
    );
  }

  async reveal(
    orgId: string,
    secretId: string,
    version?: number
  ): Promise<RevealedSecret> {
    const params = version !== undefined ? `?version=${version}` : '';
    return this.client.POST<RevealedSecret>(
      `/v1/organizations/${orgId}/secrets/${secretId}/reveal${params}`
    );
  }

  async rotate(
    orgId: string,
    secretId: string,
    opts: RotateSecretOptions
  ): Promise<Secret> {
    return this.client.POST<Secret>(
      `/v1/organizations/${orgId}/secrets/${secretId}/rotate`,
      opts
    );
  }

  async delete(orgId: string, secretId: string): Promise<void> {
    return this.client.DELETE<void>(`/v1/organizations/${orgId}/secrets/${secretId}`);
  }

  async listVersions(orgId: string, secretId: string): Promise<SecretVersion[]> {
    return this.client.GET<SecretVersion[]>(
      `/v1/organizations/${orgId}/secrets/${secretId}/versions`
    );
  }
}
