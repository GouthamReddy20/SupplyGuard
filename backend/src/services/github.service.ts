import { HttpError } from '../middleware/errorHandler.js';

export interface GitHubRepositoryMetadata {
  readonly defaultBranch: string;
  readonly archived: boolean;
}

export interface GitHubService {
  verifyPublicRepository(repoOwner: string, repoName: string): Promise<GitHubRepositoryMetadata>;
  resolveRefToCommitSha(repoOwner: string, repoName: string, ref: string): Promise<string>;
}

export interface GitHubServiceOptions {
  readonly fetchFn?: typeof fetch;
  readonly token?: string;
  readonly timeoutMs?: number;
  readonly maxRetries?: number;
  readonly retryDelayMs?: number;
}

const GITHUB_API_BASE = 'https://api.github.com';
const SHA_40_REGEX = /^[0-9a-f]{40}$/i;
const MAX_TAG_DEPTH = 5;
const RETRYABLE_STATUSES = new Set([502, 503, 504]);

export function encodeGitRefPath(ref: string): string {
  return ref
    .split('/')
    .map((segment) => encodeURIComponent(segment))
    .join('/');
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function isRateLimitResponse(status: number, headers: Headers, bodyText: string): boolean {
  if (status === 429) {
    return true;
  }
  if (status !== 403) {
    return false;
  }
  if (headers.get('x-ratelimit-remaining') === '0') {
    return true;
  }
  if (headers.get('retry-after') !== null) {
    return true;
  }
  const lower = bodyText.toLowerCase();
  return lower.includes('rate limit') || lower.includes('abuse');
}

function validateRedirectLocation(locationHeader: string | null, status: number): never {
  if (!locationHeader) {
    throw new HttpError(
      503,
      'GITHUB_UNAVAILABLE',
      'GitHub API returned an invalid redirect response.',
    );
  }

  let parsed: URL;
  try {
    parsed = new URL(locationHeader, GITHUB_API_BASE);
  } catch {
    throw new HttpError(
      503,
      'GITHUB_UNAVAILABLE',
      'GitHub API returned a malformed redirect location.',
    );
  }

  if (
    parsed.protocol !== 'https:' ||
    parsed.hostname.toLowerCase() !== 'api.github.com' ||
    parsed.port !== '' ||
    parsed.username !== '' ||
    parsed.password !== ''
  ) {
    throw new HttpError(
      503,
      'GITHUB_UNAVAILABLE',
      'GitHub API redirect pointed outside the trusted API host.',
    );
  }

  if (status === 301 && parsed.pathname.startsWith('/repos/')) {
    throw new HttpError(
      422,
      'GITHUB_REPO_MOVED',
      'This GitHub repository has been renamed or transferred. Register the new canonical URL explicitly.',
    );
  }

  throw new HttpError(
    503,
    'GITHUB_UNAVAILABLE',
    'GitHub API returned an unsupported redirect response.',
  );
}

export function createGitHubService(options: GitHubServiceOptions = {}): GitHubService {
  const fetchFn = options.fetchFn ?? fetch;
  const token = options.token?.trim() || process.env.GITHUB_TOKEN?.trim() || undefined;
  const timeoutMs = options.timeoutMs ?? 8000;
  const maxRetries = options.maxRetries ?? 1;
  const retryDelayMs = options.retryDelayMs ?? 150;

  async function requestGitHubJson<T>(
    path: string,
    notFoundError: { code: string; message: string },
  ): Promise<T> {
    const url = `${GITHUB_API_BASE}${path}`;
    const headers: Record<string, string> = {
      Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
      'User-Agent': 'SupplyGuard-Capstone/0.1',
    };
    if (token) {
      headers.Authorization = `Bearer ${token}`;
    }

    let lastError: HttpError | null = null;

    for (let attempt = 0; attempt <= maxRetries; attempt++) {
      let response: Response;
      try {
        response = await fetchFn(url, {
          method: 'GET',
          headers,
          redirect: 'manual',
          signal: AbortSignal.timeout(timeoutMs),
        });
      } catch {
        lastError = new HttpError(
          503,
          'GITHUB_UNAVAILABLE',
          'GitHub API is temporarily unreachable.',
        );
        if (attempt < maxRetries) {
          await sleep(retryDelayMs * (attempt + 1));
          continue;
        }
        throw lastError;
      }

      if (response.status >= 300 && response.status < 400) {
        validateRedirectLocation(response.headers.get('location'), response.status);
      }

      if (response.status === 404) {
        throw new HttpError(404, notFoundError.code, notFoundError.message);
      }

      if (response.status === 401) {
        throw new HttpError(
          503,
          'GITHUB_UNAVAILABLE',
          'GitHub integration authentication is temporarily unavailable.',
        );
      }

      if (response.status === 409) {
        throw new HttpError(
          422,
          'GITHUB_EMPTY_REPO',
          'The target GitHub repository is empty and has no commits.',
        );
      }

      if (response.status === 403 || response.status === 429) {
        const bodyText = await response.text().catch(() => '');
        if (isRateLimitResponse(response.status, response.headers, bodyText)) {
          throw new HttpError(
            503,
            'GITHUB_RATE_LIMITED',
            'GitHub API rate limit exceeded. Please try again later.',
          );
        }
        throw new HttpError(
          503,
          'GITHUB_UNAVAILABLE',
          'GitHub API access was restricted for this request.',
        );
      }

      if (RETRYABLE_STATUSES.has(response.status)) {
        lastError = new HttpError(
          503,
          'GITHUB_UNAVAILABLE',
          'GitHub API is temporarily unavailable.',
        );
        if (attempt < maxRetries) {
          await sleep(retryDelayMs * (attempt + 1));
          continue;
        }
        throw lastError;
      }

      if (!response.ok) {
        throw new HttpError(503, 'GITHUB_UNAVAILABLE', 'GitHub API returned an unexpected error.');
      }

      try {
        return (await response.json()) as T;
      } catch {
        throw new HttpError(
          503,
          'GITHUB_UNAVAILABLE',
          'GitHub API returned a malformed JSON response.',
        );
      }
    }

    throw (
      lastError ??
      new HttpError(503, 'GITHUB_UNAVAILABLE', 'GitHub API is temporarily unavailable.')
    );
  }

  return {
    async verifyPublicRepository(
      repoOwner: string,
      repoName: string,
    ): Promise<GitHubRepositoryMetadata> {
      const owner = encodeURIComponent(repoOwner);
      const repo = encodeURIComponent(repoName);

      const data = await requestGitHubJson<{
        private?: unknown;
        disabled?: unknown;
        archived?: unknown;
        size?: unknown;
        default_branch?: unknown;
      }>(`/repos/${owner}/${repo}`, {
        code: 'GITHUB_REPO_NOT_FOUND',
        message: 'Public GitHub repository was not found or is not publicly accessible.',
      });

      if (data.private === true) {
        throw new HttpError(
          404,
          'GITHUB_REPO_NOT_FOUND',
          'Public GitHub repository was not found or is not publicly accessible.',
        );
      }

      if (data.disabled === true) {
        throw new HttpError(
          422,
          'GITHUB_REPO_UNAVAILABLE',
          'This GitHub repository is currently disabled.',
        );
      }

      if (typeof data.default_branch !== 'string' || data.default_branch.trim().length === 0) {
        throw new HttpError(
          422,
          'GITHUB_EMPTY_REPO',
          'The target GitHub repository does not have a valid default branch.',
        );
      }

      return {
        defaultBranch: data.default_branch,
        archived: data.archived === true,
      };
    },

    async resolveRefToCommitSha(repoOwner: string, repoName: string, ref: string): Promise<string> {
      const owner = encodeURIComponent(repoOwner);
      const repo = encodeURIComponent(repoName);
      const encodedRef = encodeGitRefPath(ref);

      let refObject: { type?: unknown; sha?: unknown } | null;

      try {
        const headData = await requestGitHubJson<{ object?: { type?: unknown; sha?: unknown } }>(
          `/repos/${owner}/${repo}/git/ref/heads/${encodedRef}`,
          {
            code: 'GITHUB_REF_NOT_FOUND',
            message: `Ref "${ref}" was not found in ${repoOwner}/${repoName}.`,
          },
        );
        refObject = headData.object ?? null;
      } catch (err) {
        if (!(err instanceof HttpError) || err.code !== 'GITHUB_REF_NOT_FOUND') {
          throw err;
        }
        const tagData = await requestGitHubJson<{ object?: { type?: unknown; sha?: unknown } }>(
          `/repos/${owner}/${repo}/git/ref/tags/${encodedRef}`,
          {
            code: 'GITHUB_REF_NOT_FOUND',
            message: `Ref "${ref}" was not found as a branch or tag in ${repoOwner}/${repoName}.`,
          },
        );
        refObject = tagData.object ?? null;
      }

      if (
        !refObject ||
        typeof refObject.type !== 'string' ||
        typeof refObject.sha !== 'string' ||
        !SHA_40_REGEX.test(refObject.sha)
      ) {
        throw new HttpError(
          422,
          'GITHUB_INVALID_REF_TARGET',
          `Ref "${ref}" did not resolve to a valid Git object.`,
        );
      }

      let currentType = refObject.type;
      let currentSha = refObject.sha.toLowerCase();
      const visitedTagShas = new Set<string>();

      for (let depth = 0; currentType === 'tag'; depth++) {
        if (depth >= MAX_TAG_DEPTH || visitedTagShas.has(currentSha)) {
          throw new HttpError(
            422,
            'GITHUB_INVALID_REF_TARGET',
            `Annotated tag "${ref}" exceeded maximum peeling depth or contains a cycle.`,
          );
        }
        visitedTagShas.add(currentSha);

        const tagObj = await requestGitHubJson<{ object?: { type?: unknown; sha?: unknown } }>(
          `/repos/${owner}/${repo}/git/tags/${encodeURIComponent(currentSha)}`,
          {
            code: 'GITHUB_INVALID_REF_TARGET',
            message: `Annotated tag "${ref}" target object was not found.`,
          },
        );

        const nextObj = tagObj.object;
        if (
          !nextObj ||
          typeof nextObj.type !== 'string' ||
          typeof nextObj.sha !== 'string' ||
          !SHA_40_REGEX.test(nextObj.sha)
        ) {
          throw new HttpError(
            422,
            'GITHUB_INVALID_REF_TARGET',
            `Annotated tag "${ref}" did not point to a valid Git object.`,
          );
        }

        currentType = nextObj.type;
        currentSha = nextObj.sha.toLowerCase();
      }

      if (currentType !== 'commit' || !SHA_40_REGEX.test(currentSha)) {
        throw new HttpError(
          422,
          'GITHUB_INVALID_REF_TARGET',
          `Ref "${ref}" does not point to a commit.`,
        );
      }

      const commitData = await requestGitHubJson<{ sha?: unknown }>(
        `/repos/${owner}/${repo}/commits/${encodeURIComponent(currentSha)}`,
        {
          code: 'GITHUB_INVALID_REF_TARGET',
          message: `Resolved commit "${currentSha}" was not found in ${repoOwner}/${repoName}.`,
        },
      );

      if (typeof commitData.sha !== 'string' || commitData.sha.toLowerCase() !== currentSha) {
        throw new HttpError(
          422,
          'GITHUB_INVALID_REF_TARGET',
          'Resolved commit SHA could not be verified against the target repository.',
        );
      }

      return currentSha;
    },
  };
}

export const defaultGitHubService: GitHubService = createGitHubService();
