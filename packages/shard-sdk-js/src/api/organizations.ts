import { Client } from './client.js';
import type { Organization } from '../types/index.js';

export class OrganizationsClient {
  constructor(private client: Client) {}

  async list(): Promise<Organization[]> {
    return this.client.GET<Organization[]>('/v1/organizations');
  }

  async get(orgId: string): Promise<Organization> {
    return this.client.GET<Organization>(`/v1/organizations/${orgId}`);
  }
}
