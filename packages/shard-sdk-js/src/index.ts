import { Client } from './api/client.js';
import {
  OrganizationsClient,
  ProjectsClient,
  EnvironmentsClient,
  SecretsClient,
  TokensClient,
  AuditClient,
} from './api/index.js';
import { encrypt, decrypt, decryptWithRing, KeyRing } from './crypto/index.js';

export interface SDKConfig {
  apiKey?: string;
  orgId?: string;
  baseURL?: string;
  timeout?: number;
}

const DEFAULT_BASE_URL = 'https://api.shard.security';

function getEnv(key: string, fallback?: string): string | undefined {
  return process.env[key] ?? fallback;
}

export class ShardSDK {
  private client: Client;
  public readonly organizations: OrganizationsClient;
  public readonly projects: ProjectsClient;
  public readonly environments: EnvironmentsClient;
  public readonly secrets: SecretsClient;
  public readonly tokens: TokensClient;
  public readonly audit: AuditClient;

  constructor(config: SDKConfig) {
    const apiKey = config.apiKey ?? getEnv('SHARD_API_KEY');
    const orgId = config.orgId ?? getEnv('SHARD_ORG_ID');
    const baseURL = config.baseURL ?? getEnv('SHARD_BASE_URL') ?? DEFAULT_BASE_URL;

    if (!apiKey) {
      throw new Error('SHARD_API_KEY is required');
    }

    this.client = new Client({ baseURL, apiKey, orgId, timeout: config.timeout });

    this.organizations = new OrganizationsClient(this.client);
    this.projects = new ProjectsClient(this.client);
    this.environments = new EnvironmentsClient(this.client);
    this.secrets = new SecretsClient(this.client);
    this.tokens = new TokensClient(this.client);
    this.audit = new AuditClient(this.client);
  }

  withOrgId(orgId: string): ShardSDK {
    this.client.setOrgId(orgId);
    return this;
  }
}

export function createSDK(config?: SDKConfig): ShardSDK {
  return new ShardSDK(config ?? {});
}

export { encrypt, decrypt, decryptWithRing, KeyRing };
