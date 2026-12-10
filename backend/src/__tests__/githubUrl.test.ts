import { describe, expect, it } from 'vitest';
import {
  GitHubUrlValidationError,
  parseAndNormalizeGitHubRepoUrl,
} from '../validators/githubUrl.js';

describe('parseAndNormalizeGitHubRepoUrl', () => {
  it('accepts valid HTTPS GitHub repository URLs and normalizes owner, repo, and canonical URL', () => {
    expect(parseAndNormalizeGitHubRepoUrl('https://github.com/expressjs/express')).toEqual({
      repoOwner: 'expressjs',
      repoName: 'express',
      repoUrl: 'https://github.com/expressjs/express',
    });

    expect(parseAndNormalizeGitHubRepoUrl('  https://GitHub.com/ExpressJS/Express.git  ')).toEqual({
      repoOwner: 'expressjs',
      repoName: 'express',
      repoUrl: 'https://github.com/expressjs/express',
    });

    expect(parseAndNormalizeGitHubRepoUrl('https://github.com/my-org-1/my.repo_v2/')).toEqual({
      repoOwner: 'my-org-1',
      repoName: 'my.repo_v2',
      repoUrl: 'https://github.com/my-org-1/my.repo_v2',
    });
  });

  it('rejects literal dot segments and percent-encoded path characters before URL normalization', () => {
    const ambiguousUrls = [
      'https://github.com/./repo',
      'https://github.com/../repo',
      'https://github.com/owner/.',
      'https://github.com/owner/..',
      'https://github.com/owner/../repo',
      'https://github.com/owner/repo/..',
      'https://github.com/owner%2Fother/repo',
      'https://github.com/owner%2fother/repo',
      'https://github.com/owner/%2e%2e',
      'https://github.com/owner/repo%00',
      'https://github.com/owner%5Crepo/name',
      'https://github.com/owner\\repo/name',
    ];

    for (const url of ambiguousUrls) {
      expect(() => parseAndNormalizeGitHubRepoUrl(url)).toThrow(GitHubUrlValidationError);
    }
  });

  it('rejects non-HTTPS, non-GitHub hosts, ports, credentials, query/hash, and invalid segments', () => {
    const invalidUrls = [
      '',
      '   ',
      'http://github.com/expressjs/express',
      'git://github.com/expressjs/express.git',
      'https://gist.github.com/expressjs/express',
      'https://127.0.0.1/expressjs/express',
      'https://localhost/expressjs/express',
      'https://evil.example/expressjs/express',
      'https://github.com:443/expressjs/express',
      'https://github.com:8443/expressjs/express',
      'https://user:pass@github.com/expressjs/express',
      'https://user@github.com/expressjs/express',
      'https://github.com/expressjs/express?tab=readme',
      'https://github.com/expressjs/express#readme',
      'https://github.com/expressjs',
      'https://github.com/expressjs/express/tree/main',
      'https://github.com/expressjs//express',
      'https://github.com/expressjs/express//',
      'https://github.com/-badowner/repo',
      'https://github.com/bad_owner/repo',
      'https://github.com/bad--owner/repo',
      'https://github.com/badowner-/repo',
      `https://github.com/${'a'.repeat(40)}/repo`,
      'https://github.com/expressjs/repo.git.git',
      `https://github.com/expressjs/${'a'.repeat(2040)}`,
    ];

    for (const url of invalidUrls) {
      expect(() => parseAndNormalizeGitHubRepoUrl(url)).toThrow(GitHubUrlValidationError);
    }
  });
});
