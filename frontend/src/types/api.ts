export type AppUserRole = 'RESEARCHER' | 'ADMIN';

export interface AppUser {
  readonly id: string;
  readonly email: string;
  readonly displayName: string | null;
  readonly role: AppUserRole;
}

export interface AuthMeResponse {
  readonly user: AppUser;
}

export interface Project {
  readonly id: string;
  readonly name: string;
  readonly repoOwner: string;
  readonly repoName: string;
  readonly repoUrl: string;
  readonly defaultBranch: string;
  readonly defaultPolicyId: string | null;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface ProjectResponse {
  readonly project: Project;
}

export interface PaginationMeta {
  readonly page: number;
  readonly limit: number;
  readonly total: number;
  readonly totalPages: number;
}

export interface PaginatedProjectsResponse {
  readonly items: readonly Project[];
  readonly pagination: PaginationMeta;
}

export interface CreateProjectInput {
  readonly repoUrl: string;
  readonly name?: string;
  readonly defaultBranch?: string;
}

export interface ValidationErrorDetail {
  readonly field: string;
  readonly issue: string;
}

export interface BackendErrorBody {
  readonly error: {
    readonly code: string;
    readonly message: string;
    readonly details?: readonly ValidationErrorDetail[];
    readonly requestId: string | null;
  };
}
