import { describe, expect, it, vi } from 'vitest';
import { ApiClientError, createApiClient } from '../lib/api';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('createApiClient', () => {
  it('attaches Authorization Bearer token and parses JSON and 204 responses', async () => {
    const fetchMock = vi.fn<typeof fetch>();
    fetchMock
      .mockResolvedValueOnce(
        jsonResponse({
          user: {
            id: 'u1',
            email: 'researcher@example.com',
            displayName: null,
            role: 'RESEARCHER',
          },
        }),
      )
      .mockResolvedValueOnce(new Response(null, { status: 204 }));

    const client = createApiClient({
      baseUrl: 'http://localhost:4000/api/v1',
      getAccessToken: async () => 'token-123',
      fetchFn: fetchMock,
    });

    const me = await client.getMe();
    expect(me.user.email).toBe('researcher@example.com');
    expect(fetchMock.mock.calls[0]?.[1]?.headers).toEqual({
      Accept: 'application/json',
      Authorization: 'Bearer token-123',
    });

    await expect(client.deleteProject('proj-1')).resolves.toBeUndefined();
  });

  it('performs one coordinated refresh-and-retry on 401 TOKEN_EXPIRED across concurrent calls', async () => {
    let currentToken = 'expired-token';
    const refreshAccessToken = vi.fn(async () => {
      currentToken = 'fresh-token';
      return currentToken;
    });
    const onAuthFailure = vi.fn();

    const fetchMock = vi.fn<typeof fetch>(async (_input, init) => {
      const headers = init?.headers as Record<string, string>;
      if (headers.Authorization === 'Bearer expired-token') {
        return jsonResponse(
          { error: { code: 'TOKEN_EXPIRED', message: 'Expired', requestId: 'req-1' } },
          401,
        );
      }
      return jsonResponse({
        user: { id: 'u1', email: 'a@example.com', displayName: null, role: 'RESEARCHER' },
      });
    });

    const client = createApiClient({
      baseUrl: 'http://localhost:4000/api/v1',
      getAccessToken: async () => currentToken,
      refreshAccessToken,
      onAuthFailure,
      fetchFn: fetchMock,
    });

    const [r1, r2] = await Promise.all([client.getMe(), client.getMe()]);
    expect(r1.user.id).toBe('u1');
    expect(r2.user.id).toBe('u1');
    expect(refreshAccessToken).toHaveBeenCalledTimes(1);
    expect(onAuthFailure).not.toHaveBeenCalled();
  });

  it('does not refresh on permanent 401 codes and prevents infinite retry loops on repeated TOKEN_EXPIRED', async () => {
    for (const code of [
      'INVALID_TOKEN',
      'MISSING_TOKEN',
      'INVALID_AUTH_HEADER',
      'INVALID_SUBJECT',
      'EMAIL_CLAIM_REQUIRED',
      'UNAUTHORIZED',
    ]) {
      const refreshAccessToken = vi.fn(async () => 'new-token');
      const onAuthFailure = vi.fn();
      const client = createApiClient({
        baseUrl: 'http://localhost:4000/api/v1',
        getAccessToken: async () => 'bad-token',
        refreshAccessToken,
        onAuthFailure,
        fetchFn: async () =>
          jsonResponse({ error: { code, message: 'Rejected', requestId: 'req-1' } }, 401),
      });

      await expect(client.getMe()).rejects.toMatchObject({ status: 401, code });
      expect(refreshAccessToken).not.toHaveBeenCalled();
      expect(onAuthFailure).toHaveBeenCalledTimes(1);
    }

    // Repeated TOKEN_EXPIRED after 1 refresh must stop without looping
    const refreshMock = vi.fn(async () => 'still-expired');
    const onAuthFailure = vi.fn();
    const loopClient = createApiClient({
      baseUrl: 'http://localhost:4000/api/v1',
      getAccessToken: async () => 'expired',
      refreshAccessToken: refreshMock,
      onAuthFailure,
      fetchFn: async () =>
        jsonResponse(
          { error: { code: 'TOKEN_EXPIRED', message: 'Expired', requestId: 'req-2' } },
          401,
        ),
    });

    await expect(loopClient.getMe()).rejects.toMatchObject({ status: 401, code: 'TOKEN_EXPIRED' });
    expect(refreshMock).toHaveBeenCalledTimes(1);
    expect(onAuthFailure).toHaveBeenCalledTimes(1);
  });

  it('parses 400/404/409/503 envelopes, sanitizes 500/non-JSON responses, and preserves AbortError', async () => {
    const client = createApiClient({
      baseUrl: 'http://localhost:4000/api/v1',
      getAccessToken: async () => 'token',
      fetchFn: async (input) => {
        const url = String(input);
        if (url.endsWith('/projects')) {
          return jsonResponse(
            {
              error: {
                code: 'VALIDATION_ERROR',
                message: 'Request validation failed.',
                details: [{ field: 'repoUrl', issue: 'Invalid URL' }],
                requestId: 'req-val',
              },
            },
            400,
          );
        }
        if (url.endsWith('/404')) {
          return jsonResponse(
            {
              error: { code: 'PROJECT_NOT_FOUND', message: 'Project not found.', requestId: 'r4' },
            },
            404,
          );
        }
        if (url.endsWith('/409')) {
          return jsonResponse(
            {
              error: {
                code: 'PROJECT_ALREADY_EXISTS',
                message: 'Already registered.',
                requestId: 'r9',
              },
            },
            409,
          );
        }
        if (url.endsWith('/503')) {
          return jsonResponse(
            {
              error: {
                code: 'DATABASE_UNAVAILABLE',
                message: 'Storage unavailable.',
                requestId: 'r53',
              },
            },
            503,
          );
        }
        if (url.endsWith('/500')) {
          return jsonResponse(
            {
              error: {
                code: 'INTERNAL_SERVER_ERROR',
                message: 'SELECT * FROM secret_internal_stack',
                requestId: 'r500',
              },
            },
            500,
          );
        }
        return new Response('<html>502 Bad Gateway</html>', {
          status: 502,
          headers: { 'Content-Type': 'text/html' },
        });
      },
    });

    await expect(client.createProject({ repoUrl: 'bad' })).rejects.toMatchObject({
      status: 400,
      code: 'VALIDATION_ERROR',
      details: [{ field: 'repoUrl', issue: 'Invalid URL' }],
    });
    await expect(client.getProject('404')).rejects.toMatchObject({
      status: 404,
      code: 'PROJECT_NOT_FOUND',
    });
    await expect(client.getProject('409')).rejects.toMatchObject({
      status: 409,
      code: 'PROJECT_ALREADY_EXISTS',
    });
    await expect(client.getProject('503')).rejects.toMatchObject({
      status: 503,
      code: 'DATABASE_UNAVAILABLE',
    });
    await expect(client.getProject('500')).rejects.toMatchObject({
      status: 500,
      code: 'INTERNAL_SERVER_ERROR',
      message: 'An unexpected server error occurred. Please try again.',
    });
    await expect(client.getProject('502')).rejects.toMatchObject({
      status: 502,
      code: 'INTERNAL_SERVER_ERROR',
      message: 'An unexpected server error occurred. Please try again.',
    });

    const abortClient = createApiClient({
      baseUrl: 'http://localhost:4000/api/v1',
      getAccessToken: async () => 'token',
      fetchFn: async () => {
        const abortErr = new Error('The user aborted a request.');
        abortErr.name = 'AbortError';
        throw abortErr;
      },
    });

    await expect(abortClient.getMe()).rejects.toMatchObject({ name: 'AbortError' });

    const networkClient = createApiClient({
      baseUrl: 'http://localhost:4000/api/v1',
      getAccessToken: async () => 'token',
      fetchFn: async () => {
        throw new TypeError('Failed to fetch');
      },
    });

    await expect(networkClient.getMe()).rejects.toBeInstanceOf(ApiClientError);
    await expect(networkClient.getMe()).rejects.toMatchObject({
      status: 0,
      code: 'NETWORK_ERROR',
    });
  });
});
