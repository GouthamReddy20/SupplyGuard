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

export type ScanLifecycleStatus =
  | 'QUEUED'
  | 'DISPATCHED'
  | 'RUNNING'
  | 'COLLECTING_RESULTS'
  | 'PROCESSING'
  | 'COMPLETED'
  | 'FAILED'
  | 'TIMED_OUT'
  | 'CANCELLED';

export interface Scan {
  readonly id: string;
  readonly projectId: string;
  readonly requestedRef: string;
  readonly resolvedCommitSha: string;
  readonly lifecycleStatus: ScanLifecycleStatus;
  readonly idempotencyKey: string | null;
  readonly errorCode: string | null;
  readonly errorMessage: string | null;
  readonly startedAt: string | null;
  readonly completedAt: string | null;
  readonly createdAt: string;
}

export interface CreateScanResponse {
  readonly scan: Scan;
  readonly deduplicated: boolean;
  readonly reason?: 'IDEMPOTENCY_KEY_REPLAY' | 'ACTIVE_SCAN_EXISTS';
}

export interface ScanResponse {
  readonly scan: Scan;
}

export interface PaginatedScansResponse {
  readonly items: readonly Scan[];
  readonly pagination: PaginationMeta;
}

export type SbomOrigin = 'GENERATED' | 'IMPORTED';
export type SbomFormat = 'CYCLONEDX' | 'SPDX';
export type ImportedProvenanceStatus = 'VERIFIED_MATCH' | 'MISMATCH' | 'UNVERIFIED_EXTERNAL';

export interface SbomArtifactDto {
  readonly id: string;
  readonly scanId: string;
  readonly scanArtifactId: string | null;
  readonly origin: SbomOrigin;
  readonly format: SbomFormat;
  readonly specVersion: string;
  readonly sha256: string;
  readonly toolName: string | null;
  readonly toolVersion: string | null;
  readonly importedProvenanceStatus: ImportedProvenanceStatus | null;
  readonly componentCount: number;
  readonly edgeCount: number;
  readonly sizeBytes: number;
  readonly createdAt: string;
}

export interface ScanSbomsResponse {
  readonly sboms: readonly SbomArtifactDto[];
}

export interface ImportSbomResponse {
  readonly sbom: SbomArtifactDto;
}

export type QualityDimension =
  | 'D1_VALIDITY'
  | 'D2_COMPLETENESS'
  | 'D3_IDENTIFIERS'
  | 'D4_GRAPH'
  | 'D5_CONSISTENCY'
  | 'D6_PROVENANCE'
  | 'D7_FRESHNESS';

export type FindingSeverity = 'INFO' | 'WARN' | 'CRITICAL';

export interface QualityFindingDto {
  readonly id: string;
  readonly scanId: string;
  readonly sbomArtifactId: string | null;
  readonly componentId: string | null;
  readonly dimension: QualityDimension;
  readonly severity: FindingSeverity;
  readonly code: string;
  readonly message: string;
  readonly details: unknown;
  readonly createdAt: string;
}

export interface AnalyzeScanQualityResponse {
  readonly results: ReadonlyArray<{
    readonly sbomArtifactId: string;
    readonly status: 'SUCCEEDED' | 'FAILED';
    readonly summary?: {
      readonly directCount: number;
      readonly transitiveCount: number;
      readonly unknownCount: number;
    };
    readonly errorCode?: string;
    readonly errorMessage?: string;
  }>;
}

export interface ScanQualityFindingsResponse {
  readonly findings: readonly QualityFindingDto[];
  readonly pagination: {
    readonly page: number;
    readonly limit: number;
    readonly total: number;
    readonly totalPages: number;
  };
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
