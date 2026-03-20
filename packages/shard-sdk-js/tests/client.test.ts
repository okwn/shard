import { describe, it, expect, vi, beforeEach } from 'vitest';
import { Client, APIResponseError } from '../src/api/client.js';

const mockFetch = vi.fn();

vi.stubGlobal('fetch', mockFetch);

describe('api/client', () => {
  beforeEach(() => {
    mockFetch.mockReset();
  });

  it('creates client with defaults', () => {
    const client = new Client({
      baseURL: 'https://api.example.com',
      apiKey: 'test-key',
    });
    expect(client).toBeDefined();
  });

  it('sets org ID', () => {
    const client = new Client({
      baseURL: 'https://api.example.com',
      apiKey: 'test-key',
    });
    client.setOrgId('org-123');
  });

  it('GET requests return parsed JSON', async () => {
    const response = {
      ok: true,
      status: 200,
      headers: new Map([['content-type', 'application/json']]),
      json: () => Promise.resolve({ id: '1', name: 'Test' }),
    };
    mockFetch.mockResolvedValue(response);

    const client = new Client({
      baseURL: 'https://api.example.com',
      apiKey: 'test-key',
    });
    const result = await client.GET<{ id: string; name: string }>('/v1/test');
    expect(result).toEqual({ id: '1', name: 'Test' });
  });

  it('POST requests send JSON body', async () => {
    const response = {
      ok: true,
      status: 201,
      headers: new Map([['content-type', 'application/json']]),
      json: () => Promise.resolve({ id: '1' }),
    };
    mockFetch.mockResolvedValue(response);

    const client = new Client({
      baseURL: 'https://api.example.com',
      apiKey: 'test-key',
    });
    await client.POST('/v1/test', { name: 'Test' });
    expect(mockFetch).toHaveBeenCalledWith(
      'https://api.example.com/v1/test',
      expect.objectContaining({
        method: 'POST',
        body: JSON.stringify({ name: 'Test' }),
      })
    );
  });

  it('throws APIError on 4xx response', async () => {
    const response = {
      ok: false,
      status: 404,
      headers: new Map([['content-type', 'application/json']]),
      json: () => Promise.resolve({ code: 'NOT_FOUND', message: 'Resource not found' }),
    };
    mockFetch.mockResolvedValue(response);

    const client = new Client({
      baseURL: 'https://api.example.com',
      apiKey: 'test-key',
    });
    await expect(client.GET('/v1/test')).rejects.toThrow(APIResponseError);
  });

  it('retries on 5xx with exponential backoff', async () => {
    let callCount = 0;
    mockFetch.mockImplementation(async () => {
      callCount++;
      if (callCount < 3) {
        return {
          ok: false,
          status: 503,
          headers: new Map(),
          json: () => Promise.resolve({}),
        };
      }
      return {
        ok: true,
        status: 200,
        headers: new Map([['content-type', 'application/json']]),
        json: () => Promise.resolve({ success: true }),
      };
    });

    const client = new Client({
      baseURL: 'https://api.example.com',
      apiKey: 'test-key',
    });
    const result = await client.GET<{ success: boolean }>('/v1/test');
    expect(result).toEqual({ success: true });
    expect(mockFetch).toHaveBeenCalledTimes(3);
  });
});
