export interface ClientConfig {
  baseURL: string;
  apiKey: string;
  orgId?: string;
  timeout?: number;
}

const DEFAULT_TIMEOUT = 30000;
const MAX_RETRIES = 3;
const RETRY_DELAY_BASE = 500;

export class ClientError extends Error {
  constructor(
    message: string,
    public statusCode: number,
    public code: string,
    public details?: Record<string, unknown>
  ) {
    super(message);
    this.name = 'ClientError';
  }
}

export class APIResponseError extends Error {
  constructor(
    message: string,
    public statusCode: number,
    public code: string,
    public details?: Record<string, unknown>
  ) {
    super(message);
    this.name = 'APIResponseError';
  }
}

export class Client {
  private baseURL: string;
  private apiKey: string;
  private orgId?: string;
  private timeout: number;

  constructor(config: ClientConfig) {
    this.baseURL = config.baseURL.replace(/\/$/, '');
    this.apiKey = config.apiKey;
    this.orgId = config.orgId;
    this.timeout = config.timeout ?? DEFAULT_TIMEOUT;
  }

  setOrgId(orgId: string): void {
    this.orgId = orgId;
  }

  private buildHeaders(): HeadersInit {
    const headers: HeadersInit = {
      'Authorization': `Bearer ${this.apiKey}`,
      'Content-Type': 'application/json',
    };
    if (this.orgId) {
      headers['X-Shard-Org-ID'] = this.orgId;
    }
    return headers;
  }

  private parseError(status: number, responseBody: unknown): APIResponseError {
    if (typeof responseBody === 'object' && responseBody !== null && 'code' in responseBody && 'message' in responseBody) {
      const err = responseBody as { code: string; message: string; details?: Record<string, unknown> };
      return new APIResponseError(err.message, status, err.code, err.details);
    }
    return new APIResponseError(`HTTP ${status}`, status, 'UNKNOWN_ERROR');
  }

  private async fetchWithTimeout(url: string, init: RequestInit): Promise<Response> {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), this.timeout);
    try {
      const response = await fetch(url, {
        ...init,
        signal: controller.signal,
      });
      return response;
    } finally {
      clearTimeout(timeoutId);
    }
  }

  private async do<T>(
    method: string,
    path: string,
    payload?: unknown,
    retries = 0
  ): Promise<T> {
    const url = `${this.baseURL}${path}`;
    const options: RequestInit = {
      method,
      headers: this.buildHeaders(),
      body: payload !== undefined ? JSON.stringify(payload) : undefined,
    };

    const response = await this.fetchWithTimeout(url, options);

    if (response.status >= 500 && retries < MAX_RETRIES) {
      const delay = RETRY_DELAY_BASE * Math.pow(2, retries);
      await new Promise(resolve => setTimeout(resolve, delay));
      return this.do<T>(method, path, payload, retries + 1);
    }

    const contentType = response.headers.get('content-type') ?? '';
    const isJSON = contentType.includes('application/json');
    const responseBody = isJSON ? await response.json() : await response.text();

    if (!response.ok) {
      throw this.parseError(response.status, responseBody);
    }

    if (response.status === 204) {
      return undefined as T;
    }

    return responseBody as T;
  }

  async GET<T>(path: string): Promise<T> {
    return this.do<T>('GET', path);
  }

  async POST<T>(path: string, body?: unknown): Promise<T> {
    return this.do<T>('POST', path, body);
  }

  async PUT<T>(path: string, body?: unknown): Promise<T> {
    return this.do<T>('PUT', path, body);
  }

  async PATCH<T>(path: string, body?: unknown): Promise<T> {
    return this.do<T>('PATCH', path, body);
  }

  async DELETE<T>(path: string): Promise<T> {
    return this.do<T>('DELETE', path);
  }
}
