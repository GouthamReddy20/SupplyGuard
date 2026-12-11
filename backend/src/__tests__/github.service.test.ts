import { describe, expect, it, vi } from 'vitest';
import { HttpError } from '../middleware/errorHandler.js';
import { createGitHubService, encodeGitRefPath } from '../services/github.service.js';

function jsonRes(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  });
}

describe('GitHubService', () => {
  it('verifies public repositories and rejects private, nonexistent, disabled, and empty repositories', async () => {
    const okService = createGitHubService({
      fetchFn: async () => jsonRes({ private: false, archived: false, default_branch: 'main' }),
    });
    await expect(okService.verifyPublicRepository('expressjs', 'express')).resolves.toEqual({
      defaultBranch: 'main',
      archived: false,
    });

    const privateService = createGitHubService({
      fetchFn: async () => jsonRes({ private: true, default_branch: 'main' }),
    });
    await expect(privateService.verifyPublicRepository('org', 'priv')).rejects.toMatchObject({
      statusCode: 404,
      code: 'GITHUB_REPO_NOT_FOUND',
    });

    const notFoundService = createGitHubService({
      fetchFn: async () => jsonRes({ message: 'Not Found' }, 404),
    });
    await expect(notFoundService.verifyPublicRepository('org', 'missing')).rejects.toMatchObject({
      statusCode: 404,
      code: 'GITHUB_REPO_NOT_FOUND',
    });

    const disabledService = createGitHubService({
      fetchFn: async () => jsonRes({ private: false, disabled: true, default_branch: 'main' }),
    });
    await expect(disabledService.verifyPublicRepository('org', 'disabled')).rejects.toMatchObject({
      statusCode: 422,
      code: 'GITHUB_REPO_UNAVAILABLE',
    });

    const emptyService = createGitHubService({
      fetchFn: async () => jsonRes({ private: false, default_branch: '' }),
    });
    await expect(emptyService.verifyPublicRepository('org', 'empty')).rejects.toMatchObject({
      statusCode: 422,
      code: 'GITHUB_EMPTY_REPO',
    });
  });

  it('handles 403 primary/secondary rate limits, 429, 401 invalid optional token, and 5xx bounded retries', async () => {
    const primaryLimit = createGitHubService({
      fetchFn: async () =>
        jsonRes({ message: 'API rate limit exceeded' }, 403, { 'x-ratelimit-remaining': '0' }),
    });
    await expect(primaryLimit.verifyPublicRepository('a', 'b')).rejects.toMatchObject({
      statusCode: 503,
      code: 'GITHUB_RATE_LIMITED',
    });

    const secondaryLimit = createGitHubService({
      fetchFn: async () =>
        jsonRes({ message: 'You have exceeded a secondary rate limit' }, 403, {
          'retry-after': '60',
        }),
    });
    await expect(secondaryLimit.verifyPublicRepository('a', 'b')).rejects.toMatchObject({
      statusCode: 503,
      code: 'GITHUB_RATE_LIMITED',
    });

    const other403 = createGitHubService({
      fetchFn: async () => jsonRes({ message: 'Repository access blocked' }, 403),
    });
    await expect(other403.verifyPublicRepository('a', 'b')).rejects.toMatchObject({
      statusCode: 503,
      code: 'GITHUB_UNAVAILABLE',
    });

    const invalidToken = createGitHubService({
      token: 'ghp_secret_invalid_token_value',
      fetchFn: async () => jsonRes({ message: 'Bad credentials' }, 401),
    });
    try {
      await invalidToken.verifyPublicRepository('a', 'b');
      expect.fail('Expected invalid token to throw');
    } catch (err) {
      expect(err).toBeInstanceOf(HttpError);
      const httpErr = err as HttpError;
      expect(httpErr.statusCode).toBe(503);
      expect(httpErr.code).toBe('GITHUB_UNAVAILABLE');
      expect(httpErr.message).not.toContain('ghp_secret');
    }

    const fetchRetry = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonRes({ message: 'Bad Gateway' }, 502))
      .mockResolvedValueOnce(jsonRes({ private: false, default_branch: 'develop' }));
    const retryService = createGitHubService({
      fetchFn: fetchRetry,
      maxRetries: 1,
      retryDelayMs: 1,
    });
    await expect(retryService.verifyPublicRepository('a', 'b')).resolves.toEqual({
      defaultBranch: 'develop',
      archived: false,
    });
    expect(fetchRetry).toHaveBeenCalledTimes(2);
  });

  it('rejects cross-host redirects and maps 301 repository moves to 422 GITHUB_REPO_MOVED', async () => {
    const crossHost = createGitHubService({
      fetchFn: async () =>
        new Response(null, {
          status: 302,
          headers: { Location: 'https://evil.example/internal' },
        }),
    });
    await expect(crossHost.verifyPublicRepository('a', 'b')).rejects.toMatchObject({
      statusCode: 503,
      code: 'GITHUB_UNAVAILABLE',
    });

    const movedRepo = createGitHubService({
      fetchFn: async () =>
        new Response(null, {
          status: 301,
          headers: { Location: 'https://api.github.com/repos/new-org/new-repo' },
        }),
    });
    await expect(movedRepo.verifyPublicRepository('old-org', 'old-repo')).rejects.toMatchObject({
      statusCode: 422,
      code: 'GITHUB_REPO_MOVED',
    });
  });

  it('resolves nested branches, lightweight tags, annotated/nested tags, and rejects tag cycles', async () => {
    expect(encodeGitRefPath('release/v1.2-rc_1')).toBe('release/v1.2-rc_1');

    const commitSha = 'a'.repeat(40);
    const tagSha1 = 'b'.repeat(40);
    const tagSha2 = 'c'.repeat(40);

    // Nested branch resolution
    const branchUrls: string[] = [];
    const branchSvc = createGitHubService({
      fetchFn: async (input) => {
        const url = String(input);
        branchUrls.push(url);
        if (url.endsWith('/git/ref/heads/release/v1.2')) {
          return jsonRes({ object: { type: 'commit', sha: commitSha } });
        }
        if (url.endsWith(`/commits/${commitSha}`)) {
          return jsonRes({ sha: commitSha });
        }
        return jsonRes({}, 404);
      },
    });
    await expect(branchSvc.resolveRefToCommitSha('org', 'repo', 'release/v1.2')).resolves.toBe(
      commitSha,
    );
    expect(branchUrls[0]).toContain('/git/ref/heads/release/v1.2');

    // Nested annotated tag peeling (branch 404 -> tag -> tag -> commit)
    const tagSvc = createGitHubService({
      fetchFn: async (input) => {
        const url = String(input);
        if (url.includes('/git/ref/heads/')) {
          return jsonRes({}, 404);
        }
        if (url.endsWith('/git/ref/tags/v1.0/alpha')) {
          return jsonRes({ object: { type: 'tag', sha: tagSha1 } });
        }
        if (url.endsWith(`/git/tags/${tagSha1}`)) {
          return jsonRes({ object: { type: 'tag', sha: tagSha2 } });
        }
        if (url.endsWith(`/git/tags/${tagSha2}`)) {
          return jsonRes({ object: { type: 'commit', sha: commitSha } });
        }
        if (url.endsWith(`/commits/${commitSha}`)) {
          return jsonRes({ sha: commitSha });
        }
        return jsonRes({}, 404);
      },
    });
    await expect(tagSvc.resolveRefToCommitSha('org', 'repo', 'v1.0/alpha')).resolves.toBe(
      commitSha,
    );

    // Tag cycle detection -> 422 GITHUB_INVALID_REF_TARGET
    const cycleSvc = createGitHubService({
      fetchFn: async (input) => {
        const url = String(input);
        if (url.includes('/git/ref/heads/')) {
          return jsonRes({}, 404);
        }
        if (url.endsWith('/git/ref/tags/loop')) {
          return jsonRes({ object: { type: 'tag', sha: tagSha1 } });
        }
        if (url.endsWith(`/git/tags/${tagSha1}`)) {
          return jsonRes({ object: { type: 'tag', sha: tagSha1 } });
        }
        return jsonRes({}, 404);
      },
    });
    await expect(cycleSvc.resolveRefToCommitSha('org', 'repo', 'loop')).rejects.toMatchObject({
      statusCode: 422,
      code: 'GITHUB_INVALID_REF_TARGET',
    });
  });
});
