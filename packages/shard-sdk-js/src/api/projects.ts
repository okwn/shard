import { Client } from './client.js';
import type { Project } from '../types/index.js';

export class ProjectsClient {
  constructor(private client: Client) {}

  async list(orgId: string): Promise<Project[]> {
    return this.client.GET<Project[]>(`/v1/organizations/${orgId}/projects`);
  }

  async get(orgId: string, projectId: string): Promise<Project> {
    return this.client.GET<Project>(`/v1/organizations/${orgId}/projects/${projectId}`);
  }
}
