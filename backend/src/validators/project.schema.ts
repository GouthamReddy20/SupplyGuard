import { z } from 'zod';
import { HttpError, type ValidationErrorDetail } from '../middleware/errorHandler.js';
import { GitHubUrlValidationError, parseAndNormalizeGitHubRepoUrl } from './githubUrl.js';

// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_REGEX = /[\u0000-\u001f\u007f]/;
const BRANCH_COMPONENT_REGEX = /^[A-Za-z0-9._-]+$/;
const FORBIDDEN_BRANCH_CHARS = /[~^:?*[\\]/;

export function validateGitBranchName(branch: string): string | null {
  if (branch.length === 0 || branch.length > 255) {
    return 'Branch name must be between 1 and 255 characters.';
  }
  if (CONTROL_CHAR_REGEX.test(branch) || /\s/.test(branch)) {
    return 'Branch name must not contain whitespace or control characters.';
  }
  if (branch.startsWith('/') || branch.endsWith('/') || branch.includes('//')) {
    return 'Branch name must not start/end with "/" or contain consecutive slashes.';
  }
  if (branch.includes('..') || branch.includes('@{') || FORBIDDEN_BRANCH_CHARS.test(branch)) {
    return 'Branch name contains forbidden Git reference characters or sequences.';
  }

  const components = branch.split('/');
  for (const component of components) {
    if (
      component.length === 0 ||
      component.startsWith('.') ||
      component.endsWith('.') ||
      component.toLowerCase().endsWith('.lock') ||
      !BRANCH_COMPONENT_REGEX.test(component)
    ) {
      return 'Each branch component must match [A-Za-z0-9._-]+ and cannot begin/end with "." or end with ".lock".';
    }
  }

  return null;
}

export const createProjectBodySchema = z.strictObject({
  repoUrl: z
    .string()
    .min(1, 'Repository URL is required.')
    .superRefine((val, ctx) => {
      try {
        parseAndNormalizeGitHubRepoUrl(val);
      } catch (err) {
        ctx.addIssue({
          code: 'custom',
          message:
            err instanceof GitHubUrlValidationError
              ? err.message
              : 'Invalid GitHub repository URL.',
        });
      }
    }),
  name: z.string().trim().min(1, 'Project name must not be empty.').max(120).optional(),
  defaultBranch: z
    .string()
    .superRefine((val, ctx) => {
      const issue = validateGitBranchName(val);
      if (issue) {
        ctx.addIssue({
          code: 'custom',
          message: issue,
        });
      }
    })
    .optional(),
  defaultPolicyId: z.string().uuid('defaultPolicyId must be a valid UUID.').optional(),
});

export const listProjectsQuerySchema = z.strictObject({
  page: z.coerce.number().int().min(1).max(10000).default(1),
  limit: z.coerce.number().int().min(1).max(100).default(20),
});

export const projectIdParamsSchema = z.strictObject({
  id: z.string().uuid('Project id must be a valid UUID.'),
});

export function formatZodValidationError(error: z.ZodError): HttpError {
  const details: ValidationErrorDetail[] = error.issues.map((issue) => {
    if (issue.code === 'unrecognized_keys' && 'keys' in issue && Array.isArray(issue.keys)) {
      return {
        field: issue.keys.join(', '),
        issue: `Unrecognized field(s): ${issue.keys.join(', ')}`,
      };
    }
    return {
      field: issue.path.length > 0 ? issue.path.join('.') : 'body',
      issue: issue.message,
    };
  });

  return new HttpError(400, 'VALIDATION_ERROR', 'Request validation failed.', details);
}
