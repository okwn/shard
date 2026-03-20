import { Client } from './client.js';
import type { TokenType, ServiceToken, CreateServiceTokenOptions } from '../types/index.js';

export class TokensClient {
  constructor(private client: Client) {}

  async createServiceToken(
    orgId: string,
    opts: CreateServiceTokenOptions
  ): Promise<ServiceToken> {
    return this.client.POST<ServiceToken>(
      `/v1/organizations/${orgId}/tokens/service`,
      opts
    );
  }

  async listServiceTokens(orgId: string): Promise<ServiceToken[]> {
    return this.client.GET<ServiceToken[]>(
      `/v1/organizations/${orgId}/tokens/service`
    );
  }

  async list(orgId: string): Promise<TokenType[]> {
    return this.client.GET<TokenType[]>(`/v1/organizations/${orgId}/tokens`);
  }

  async revoke(orgId: string, tokenId: string): Promise<void> {
    return this.client.DELETE<void>(`/v1/organizations/${orgId}/tokens/${tokenId}`);
  }
}
