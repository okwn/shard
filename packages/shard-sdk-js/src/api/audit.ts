import { Client } from './client.js';
import type { AuditEntry, ListAuditOptions } from '../types/index.js';

interface ListAuditResponse {
  entries: AuditEntry[];
  nextCursor?: string;
}

export class AuditClient {
  constructor(private client: Client) {}

  async list(
    orgId: string,
    opts?: ListAuditOptions
  ): Promise<{ entries: AuditEntry[]; nextCursor?: string }> {
    const params = new URLSearchParams();
    if (opts?.limit) params.set('limit', String(opts.limit));
    if (opts?.cursor) params.set('cursor', opts.cursor);
    if (opts?.actorId) params.set('actorId', opts.actorId);
    if (opts?.action) params.set('action', opts.action);
    if (opts?.resourceType) params.set('resourceType', opts.resourceType);
    if (opts?.resourceId) params.set('resourceId', opts.resourceId);
    const query = params.toString();
    return this.client.GET<ListAuditResponse>(
      `/v1/organizations/${orgId}/audit${query ? `?${query}` : ''}`
    );
  }
}
