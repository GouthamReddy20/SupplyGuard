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

export interface ScanEligibilityDto {
  readonly latestJobStatus: string | null;
  readonly canDispatch: boolean;
  readonly canReconcile: boolean;
  readonly hasVerifiedGeneratedSbomArtifacts: boolean;
  readonly hasVerifiedGrypeArtifact: boolean;
  readonly generatedSbomCount: number;
  readonly importedSbomCount: number;
}

export interface ScanResponse {
  readonly scan: Scan;
  readonly eligibility?: ScanEligibilityDto;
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
  readonly sbomFormat?: string | null;
  readonly sbomOrigin?: string | null;
  readonly componentId: string | null;
  readonly componentName?: string | null;
  readonly componentVersion?: string | null;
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
  readonly sbomArtifactId?: string | null;
  readonly sbomFormat?: string | null;
  readonly sbomOrigin?: string | null;
  readonly componentId?: string | null;
  readonly primaryVulnId: string;
  readonly vulnNamespace: string | null;
  readonly cveId: string | null;
  readonly aliases?: readonly string[];
  readonly packageName: string;
  readonly installedVersion: string | null;
  readonly unmatchedIdentifier: string | null;
  readonly matchGroupKey?: string;
  readonly severity: VulnerabilitySeverity;
  readonly maxCvssScore?: number | null;
  readonly dependencyContext: DependencyContext;
  readonly fixState: string | null;
  readonly fixedVersions: readonly string[];
}

export interface LicenseFindingDto {
  readonly id: string;
  readonly sbomArtifactId?: string | null;
  readonly sbomFormat?: string | null;
  readonly sbomOrigin?: string | null;
  readonly componentId?: string | null;
  readonly componentName?: string | null;
  readonly componentVersion?: string | null;
  readonly licenseExpression: string | null;
  readonly declaredLicense: string | null;
  readonly concludedLicense: string | null;
  readonly evaluationStatus: LicenseEvaluationStatus;
  readonly policyVersion: string;
  readonly reason: string;
}

export interface MetadataFindingDto {
  readonly id: string;
  readonly sbomArtifactId?: string | null;
  readonly sbomFormat?: string | null;
  readonly sbomOrigin?: string | null;
  readonly componentId?: string | null;
  readonly componentName?: string | null;
  readonly componentVersion?: string | null;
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

export interface DashboardRecentScanDto {
  readonly projectId: string;
  readonly projectName: string;
  readonly repoOwner: string;
  readonly repoName: string;
  readonly scanId: string;
  readonly resolvedCommitSha: string;
  readonly lifecycleStatus: ScanLifecycleStatus;
  readonly scanCreatedAt: string;
  readonly latestDecisionOutcome: AssuranceOutcome | null;
  readonly latestAttemptStatus: 'RUNNING' | 'SUCCEEDED' | 'FAILED' | null;
  readonly isCurrent: boolean;
  readonly currentnessStatus: 'CURRENT' | 'STALE' | 'UNAVAILABLE' | 'UNEVALUATED';
}

export interface DashboardOverviewDto {
  readonly coverage: {
    readonly totalOwnedProjects: number;
    readonly evaluatedProjectCount: number;
    readonly truncated: boolean;
    readonly maxProjects: number;
  };
  readonly assuranceBreakdown: {
    readonly currentPassCount: number;
    readonly currentWarnCount: number;
    readonly currentBlockCount: number;
    readonly staleCount: number;
    readonly currentnessUnavailableCount: number;
    readonly unevaluatedCount: number;
  };
  readonly vulnerabilitySummary: {
    readonly scope: 'LATEST_SCAN_PER_EVALUATED_PROJECT';
    readonly coverageStatus: 'COMPLETE' | 'PARTIAL_TRUNCATED';
    readonly truncated: boolean;
    readonly maxFindingRecords: number;
    readonly distinctAdvisoryCount: number;
    readonly distinctVulnPkgVersionCount: number;
    readonly affectedComponentRecordCount: number;
    readonly bySeverity: Readonly<
      Record<'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN', number>
    >;
    readonly staleOrIncompleteScanCount: number;
  };
  readonly currentnessEvaluation?: {
    readonly schedulingCutoffMs: number;
    readonly responseDeadlineMs: number;
    readonly maxConcurrency: number;
    readonly timedOut: boolean;
    readonly incompleteCount: number;
  };
  readonly recentScans: readonly DashboardRecentScanDto[];
}

export interface SbomComponentDto {
  readonly id: string;
  readonly bomRef: string | null;
  readonly name: string;
  readonly version: string | null;
  readonly purl: string | null;
  readonly cpe: string | null;
  readonly licenseDeclared: string | null;
  readonly licenseConcluded: string | null;
  readonly supplier: string | null;
  readonly hasHashes: boolean;
  readonly dependencyScope: string | null;
}

export interface SbomEdgeDto {
  readonly id: string;
  readonly parentComponentId: string;
  readonly childComponentId: string;
  readonly parentBomRef: string;
  readonly childBomRef: string;
}

export interface SbomDetailDto {
  readonly sbom: SbomArtifactDto;
  readonly components: readonly SbomComponentDto[];
  readonly componentsPagination: {
    readonly page: number;
    readonly limit: number;
    readonly total: number;
    readonly totalPages: number;
  };
  readonly edges: readonly SbomEdgeDto[];
  readonly edgesPagination: {
    readonly page: number;
    readonly limit: number;
    readonly total: number;
    readonly totalPages: number;
  };
}

export interface ComponentNeighborhoodDto {
  readonly sbomId: string;
  readonly component: {
    readonly id: string;
    readonly bomRef: string | null;
    readonly name: string;
    readonly version: string | null;
    readonly purl: string | null;
    readonly cpe: string | null;
    readonly dependencyScope: string | null;
  };
  readonly parents: ReadonlyArray<{
    readonly id: string;
    readonly bomRef: string | null;
    readonly name: string;
    readonly version: string | null;
  }>;
  readonly children: ReadonlyArray<{
    readonly id: string;
    readonly bomRef: string | null;
    readonly name: string;
    readonly version: string | null;
  }>;
  readonly totalParents: number;
  readonly totalChildren: number;
  readonly parentsTruncated: boolean;
  readonly childrenTruncated: boolean;
  readonly isRootReferenced: boolean;
  readonly hasSelfLoop: boolean;
  readonly cyclesDetectedInSbom: boolean | null;
  readonly graphComplete: boolean | null;
  readonly unresolvedRefCount: number;
}

export interface SbomComparisonDto {
  readonly comparisonKind:
    | 'SAME_TARGET_D5_CONSISTENCY'
    | 'SAME_TARGET_ORDINARY_COMPARISON'
    | 'CROSS_COMMIT_INVENTORY_DIFF';
  readonly d5Compatible: boolean;
  readonly sameScan: boolean;
  readonly sameCommit: boolean;
  readonly left: SbomArtifactDto & { readonly resolvedCommitSha: string };
  readonly right: SbomArtifactDto & { readonly resolvedCommitSha: string };
  readonly summary: {
    readonly sharedCount: number;
    readonly addedCount: number;
    readonly removedCount: number;
    readonly versionChangedCount: number;
    readonly ambiguousCount: number;
    readonly unionCount: number;
    readonly divergenceRatio: number;
  };
  readonly items: ReadonlyArray<{
    readonly status: 'ADDED' | 'REMOVED' | 'VERSION_CHANGED' | 'AMBIGUOUS';
    readonly identity: string;
    readonly leftVersion: string | null;
    readonly rightVersion: string | null;
  }>;
  readonly pagination: {
    readonly page: number;
    readonly limit: number;
    readonly total: number;
    readonly totalPages: number;
  };
  readonly limitations: readonly string[];
}

export interface RecommendationDto {
  readonly code: string;
  readonly severity: 'BLOCK' | 'WARN' | 'INFO';
  readonly title: string;
  readonly guidance: string;
  readonly evidenceRefs: readonly string[];
  readonly isAdvisoryGuidanceOnly: true;
}

export interface AssuranceReportDto {
  readonly reportVersion: string;
  readonly recommendationMapperVersion: string;
  readonly generatedAt: string;
  readonly project: {
    readonly id: string;
    readonly name: string;
    readonly repoOwner: string;
    readonly repoName: string;
  };
  readonly scan: {
    readonly id: string;
    readonly requestedRef: string;
    readonly resolvedCommitSha: string;
    readonly lifecycleStatus: ScanLifecycleStatus;
    readonly createdAt: string;
  };
  readonly decision: AssuranceDecisionDto;
  readonly currentness: {
    readonly isCurrent: boolean;
    readonly staleReasons: readonly string[];
    readonly checkedAt: string;
  };
  readonly snapshotSummary: {
    readonly sbomCount: number;
    readonly phase8: {
      readonly vulnerabilityCoverage: string;
      readonly licenseCoverage: string;
      readonly metadataCoverage: string;
      readonly vulnDbFreshness: 'KNOWN' | 'UNKNOWN';
      readonly vulnDbBuiltAt: string | null;
    };
    readonly vulnBySeverity: Readonly<
      Record<'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN', number>
    >;
    readonly unmatchedVulnCount: number;
    readonly directHighCritVulnCount: number;
    readonly licenseByStatus: Readonly<
      Record<'CLEAN' | 'REVIEW_WARN' | 'RESTRICTED' | 'UNCERTAIN', number>
    >;
    readonly metadataWarnCount: number;
  };
  readonly recommendations: readonly RecommendationDto[];
  readonly limitations: readonly string[];
}

export interface AssuranceComparisonDto {
  readonly leftDecisionId: string;
  readonly rightDecisionId: string;
  readonly sameScan: boolean;
  readonly policyOrAlgorithmChanged: boolean;
  readonly comparabilityNotes: readonly string[];
  readonly left: AssuranceDecisionDto;
  readonly right: AssuranceDecisionDto;
  readonly dimensionDeltas: ReadonlyArray<{
    readonly dimension: string;
    readonly leftStatus: DimensionStatus | null;
    readonly rightStatus: DimensionStatus | null;
    readonly changed: boolean;
  }>;
  readonly riskSummaryDelta: {
    readonly leftVulnBySeverity: Record<string, number> | null;
    readonly rightVulnBySeverity: Record<string, number> | null;
    readonly leftLicenseByStatus: Record<string, number> | null;
    readonly rightLicenseByStatus: Record<string, number> | null;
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
