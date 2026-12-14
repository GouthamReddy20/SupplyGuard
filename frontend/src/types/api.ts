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

export type VulnerabilitySeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';
export type DependencyContext = 'DIRECT' | 'TRANSITIVE' | 'UNKNOWN';
export type LicenseEvaluationStatus = 'CLEAN' | 'REVIEW_WARN' | 'RESTRICTED' | 'UNCERTAIN';
export type Phase8RunStatus =
  'RUNNING' | 'SUCCEEDED_WITH_FINDINGS' | 'SUCCEEDED_ZERO_FINDINGS' | 'PARTIAL' | 'FAILED';

export interface VulnerabilityFindingDto {
  readonly id: string;
  readonly primaryVulnId: string;
  readonly vulnNamespace: string | null;
  readonly cveId: string | null;
  readonly packageName: string;
  readonly installedVersion: string | null;
  readonly unmatchedIdentifier: string | null;
  readonly severity: VulnerabilitySeverity;
  readonly dependencyContext: DependencyContext;
  readonly fixState: string | null;
  readonly fixedVersions: readonly string[];
}

export interface LicenseFindingDto {
  readonly id: string;
  readonly licenseExpression: string | null;
  readonly declaredLicense: string | null;
  readonly concludedLicense: string | null;
  readonly evaluationStatus: LicenseEvaluationStatus;
  readonly policyVersion: string;
  readonly reason: string;
}

export interface MetadataFindingDto {
  readonly id: string;
  readonly code: string;
  readonly severity: 'INFO' | 'WARN';
  readonly message: string;
}

export interface VulnerabilityListResponse {
  readonly analysisRunId: string | null;
  readonly summary: {
    readonly distinctAdvisoryCount: number;
    readonly distinctVulnPkgVersionCount: number;
    readonly affectedComponentRecordCount: number;
    readonly vulnDbFreshness: 'KNOWN' | 'UNKNOWN';
  } | null;
  readonly findings: readonly VulnerabilityFindingDto[];
  readonly pagination: {
    readonly page: number;
    readonly limit: number;
    readonly total: number;
    readonly totalPages: number;
  };
}

export interface LicenseListResponse {
  readonly analysisRunId: string | null;
  readonly summary: {
    readonly total: number;
    readonly clean: number;
    readonly reviewWarn: number;
    readonly restricted: number;
    readonly uncertain: number;
    readonly policyVersion: string;
  } | null;
  readonly findings: readonly LicenseFindingDto[];
  readonly pagination: {
    readonly page: number;
    readonly limit: number;
    readonly total: number;
    readonly totalPages: number;
  };
}

export interface MetadataListResponse {
  readonly analysisRunId: string | null;
  readonly summary: {
    readonly total: number;
    readonly warnCount: number;
    readonly infoCount: number;
  } | null;
  readonly findings: readonly MetadataFindingDto[];
  readonly pagination: {
    readonly page: number;
    readonly limit: number;
    readonly total: number;
    readonly totalPages: number;
  };
}

export type AssuranceOutcome = 'PASS' | 'WARN' | 'BLOCK';
export type ReliabilityTier = 'HIGH' | 'MEDIUM' | 'LOW' | 'INVALID';
export type KnownRiskLevel = 'NONE_OBSERVED' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type SecurityRiskLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' | 'UNKNOWN';
export type DimensionApplicability = 'APPLICABLE' | 'NOT_APPLICABLE';
export type DimensionStatus = 'PASS' | 'WARN' | 'FAIL' | 'UNKNOWN';

export interface AssuranceDimensionDto {
  readonly dimension: string;
  readonly applicability: DimensionApplicability;
  readonly status: DimensionStatus;
  readonly mandatory: boolean;
  readonly reasonCodes: readonly string[];
  readonly explanation: string;
  readonly metrics: Record<string, unknown>;
}

export interface TriggeredInvariantDto {
  readonly name: string;
  readonly code: string;
  readonly outcome: AssuranceOutcome;
  readonly message: string;
}

export interface AssuranceDecisionDto {
  readonly id: string;
  readonly scanId: string;
  readonly policyId: string;
  readonly policyVersion: string;
  readonly dbPolicyHash: string;
  readonly adapterVersion: string | null;
  readonly effectivePolicyHash: string;
  readonly licensePolicyHash: string;
  readonly algorithmVersion: string;
  readonly evaluationReferenceAt: string;
  readonly evidenceFingerprint: string | null;
  readonly evaluationFingerprint: string | null;
  readonly status: 'RUNNING' | 'SUCCEEDED' | 'FAILED';
  readonly reliabilityTier: ReliabilityTier | null;
  readonly hasMinorOptionalMetadataGaps: boolean;
  readonly knownRiskLevel: KnownRiskLevel | null;
  readonly effectiveRiskLevel: SecurityRiskLevel | null;
  readonly coverageStatus: string | null;
  readonly decisionOutcome: AssuranceOutcome | null;
  readonly triggeredInvariants: readonly TriggeredInvariantDto[];
  readonly rationale: {
    readonly summary?: string;
    readonly reasons?: readonly string[];
  } | null;
  readonly dimensionResults: readonly AssuranceDimensionDto[];
  readonly errorCode: string | null;
  readonly errorMessage: string | null;
  readonly startedAt: string;
  readonly finishedAt: string | null;
}

export interface EvaluateAssuranceResponse {
  readonly decision: AssuranceDecisionDto;
  readonly deduplicated: boolean;
}

export interface LatestAssuranceResponse {
  readonly decision: AssuranceDecisionDto | null;
  readonly isCurrent: boolean;
  readonly staleReasons: readonly string[];
  readonly latestAttempt: {
    readonly id: string;
    readonly status: 'RUNNING' | 'SUCCEEDED' | 'FAILED';
    readonly errorCode: string | null;
    readonly errorMessage: string | null;
    readonly startedAt: string;
  } | null;
}

export interface AssuranceHistoryResponse {
  readonly decisions: readonly AssuranceDecisionDto[];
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
