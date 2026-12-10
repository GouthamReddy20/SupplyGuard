export interface NormalizedGitHubRepo {
  readonly repoOwner: string;
  readonly repoName: string;
  readonly repoUrl: string;
}

export class GitHubUrlValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'GitHubUrlValidationError';
  }
}

const MAX_URL_LENGTH = 2048;
const OWNER_REGEX = /^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}$/;
const REPO_REGEX = /^[A-Za-z0-9._-]{1,100}$/;
// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_REGEX = /[\u0000-\u001f\u007f]/;
const RAW_GITHUB_PREFIX_REGEX = /^https:\/\/github\.com(\/.*)?$/i;

export function parseAndNormalizeGitHubRepoUrl(rawInput: string): NormalizedGitHubRepo {
  if (typeof rawInput !== 'string') {
    throw new GitHubUrlValidationError('Repository URL must be a string.');
  }

  const trimmed = rawInput.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_URL_LENGTH) {
    throw new GitHubUrlValidationError('Repository URL must be between 1 and 2048 characters.');
  }

  if (CONTROL_CHAR_REGEX.test(trimmed) || /\s/.test(trimmed)) {
    throw new GitHubUrlValidationError(
      'Repository URL must not contain whitespace or control characters.',
    );
  }

  if (trimmed.includes('\\') || trimmed.includes('%')) {
    throw new GitHubUrlValidationError(
      'Repository URL must not contain backslashes or percent-encoded characters.',
    );
  }

  if (trimmed.includes('?') || trimmed.includes('#')) {
    throw new GitHubUrlValidationError(
      'Repository URL must not contain query strings or hash fragments.',
    );
  }

  const prefixMatch = RAW_GITHUB_PREFIX_REGEX.exec(trimmed);
  if (!prefixMatch || !prefixMatch[1]) {
    throw new GitHubUrlValidationError(
      'Repository URL must be an HTTPS URL under https://github.com/<owner>/<repo>.',
    );
  }

  const rawPath = prefixMatch[1];
  if (rawPath.includes('//')) {
    throw new GitHubUrlValidationError('Repository URL path must not contain empty segments.');
  }

  const pathWithoutSingleTrailingSlash = rawPath.endsWith('/') ? rawPath.slice(0, -1) : rawPath;
  const rawSegments = pathWithoutSingleTrailingSlash.slice(1).split('/');
  if (rawSegments.length !== 2 || !rawSegments[0] || !rawSegments[1]) {
    throw new GitHubUrlValidationError(
      'Repository URL must match https://github.com/<owner>/<repo> with exactly two path segments.',
    );
  }

  const [rawOwner, rawRepoSegment] = rawSegments;
  if (rawOwner === '.' || rawOwner === '..' || rawRepoSegment === '.' || rawRepoSegment === '..') {
    throw new GitHubUrlValidationError('Repository URL must not contain dot traversal segments.');
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new GitHubUrlValidationError('Repository URL is malformed.');
  }

  if (
    parsed.protocol !== 'https:' ||
    parsed.hostname.toLowerCase() !== 'github.com' ||
    parsed.port !== '' ||
    parsed.username !== '' ||
    parsed.password !== '' ||
    parsed.search !== '' ||
    parsed.hash !== ''
  ) {
    throw new GitHubUrlValidationError(
      'Repository URL must be a bare HTTPS https://github.com/<owner>/<repo> URL.',
    );
  }

  const rawRepo = rawRepoSegment.toLowerCase().endsWith('.git')
    ? rawRepoSegment.slice(0, -4)
    : rawRepoSegment;

  if (!OWNER_REGEX.test(rawOwner)) {
    throw new GitHubUrlValidationError('GitHub repository owner identifier is invalid.');
  }

  if (
    rawRepo.length === 0 ||
    rawRepo === '.' ||
    rawRepo === '..' ||
    rawRepo.toLowerCase().endsWith('.git') ||
    !REPO_REGEX.test(rawRepo)
  ) {
    throw new GitHubUrlValidationError('GitHub repository name identifier is invalid.');
  }

  const repoOwner = rawOwner.toLowerCase();
  const repoName = rawRepo.toLowerCase();

  return {
    repoOwner,
    repoName,
    repoUrl: `https://github.com/${repoOwner}/${repoName}`,
  };
}
