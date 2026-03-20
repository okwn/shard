import { Client } from './client.js';
import type { Environment } from '../types/index.js';

export class EnvironmentsClient {
  constructor(private client: Client) {}

  async list(orgId: string, projectId: string): Promise<Environment[]> {
    return this.client.GET<Environment[]>(
      `/v1/organizations/${orgId}/projects/${projectId}/environments`
    );
  }
}
