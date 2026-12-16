import type {
  AssuranceOutcome,
  DimensionStatus,
  KnownRiskLevel,
  Phase8RunStatus,
  QualityDimension,
  ReliabilityTier,
  SecurityRiskLevel,
} from '@prisma/client';

export type ResearchQuestionId =
  | 'RQ1'
  | 'RQ2'
  | 'RQ3'
  | 'RQ4'
  | 'RQ5'
  | 'RQ6'
  | 'RQ7'
  | 'RQ8'
  | 'RQ9';

export type ScenarioCategory =
  | 'A_STRUCTURAL_VALIDITY'
  | 'B_SBOM_COMPLETENESS'
  | 'C_IDENTIFIER_QUALITY'
  | 'D_DEPENDENCY_GRAPH'
  | 'E_VULNERABILITY_ANALYSIS'
  | 'F_LICENSE_METADATA'
  | 'G_EVIDENCE_CONSISTENCY'
  | 'H_PROVENANCE'
  | 'I_FRESHNESS'
  | 'J_ASSURANCE_MATRIX';

export type ReleaseSafetyExpectation =
  | 'PERMIT'
  | 'REVIEW'
  | 'PREVENT'
  | 'INSUFFICIENT_EVIDENCE';

export type BaselineDecision = 'PASS' | 'WARN' | 'BLOCK';
export type BaselineRawStatus = BaselineDecision | 'ERROR';

export interface BaselineEvaluation {
  readonly decision: BaselineDecision;
  readonly rawStatus: BaselineRawStatus;
  readonly reason: string;
}

export interface VulnGroundTruthPair {
  readonly pairId: string;
  readonly purl: string;
  readonly packageName: string;
  readonly version: string;
  readonly ecosystem: string;
  readonly advisoryId: string;
  readonly aliases: readonly string[];
  readonly affectedRange: string;
  readonly label: 'POSITIVE' | 'NEGATIVE' | 'AMBIGUOUS';
  readonly justification: string;
}

export interface FixtureSbomInput {
  readonly id: string;
  readonly origin: 'GENERATED' | 'IMPORTED';
  readonly filename: string;
  readonly content: string;
  readonly sha256: string;
  readonly synthetic: true;
  readonly scanArtifactPresent?: boolean;
  readonly scanArtifactTypeMatches?: boolean;
  readonly scanArtifactSha256Matches?: boolean;
  readonly scanArtifactProvenanceVerified?: boolean;
  readonly claimedCommitSha?: string;
  readonly claimedRepo?: string;
}

export interface ExperimentCaseSpec {
  readonly caseId: string;
  readonly kind: 'CORE' | 'PARAMETERIZED';
  readonly baseGroupId: string;
  readonly category: ScenarioCategory;
  readonly title: string;
  readonly researchQuestions: readonly ResearchQuestionId[];
  readonly mandatoryResearchNotesRefs: readonly number[];
  readonly exercisedInvariants: readonly string[];
  readonly executionMode: 'LOCAL' | 'LIVE_PASS' | 'LIVE_CI';
  readonly referenceTimestamp: string;
  readonly targetRepo: string;
  readonly targetCommitSha: string;
  readonly scanCreatedAt: string;
  readonly scanCompletedAt: string | null;
  readonly scanJobStatus: string | null;
  readonly sboms: readonly FixtureSbomInput[];
  readonly grypeReportContent: string | null;
  readonly grypeRunStatus?: Phase8RunStatus;
  readonly licenseRunStatus?: Phase8RunStatus;
  readonly metadataRunStatus?: Phase8RunStatus;
  readonly repoEvidence?: {
    readonly present: boolean;
    readonly provenanceVerified: boolean;
    readonly sha256Verified: boolean;
    readonly lockfileKinds: readonly string[];
    readonly warningCount: number;
    readonly declaredOnlyDetected: boolean;
  };
  readonly priorDecisionEvaluateAt?: string;
  readonly isStaleReplayCheck?: boolean;
  readonly mutationDescription: string;
  readonly expectedLayerA: {
    readonly dimensionStatuses?: Partial<Record<QualityDimension, DimensionStatus>>;
    readonly reliabilityTier: ReliabilityTier;
    readonly hasOptionalMetadataGaps?: boolean;
    readonly knownRiskLevel: KnownRiskLevel;
    readonly effectiveRiskLevel: SecurityRiskLevel;
    readonly coverageStatus: string;
    readonly decisionOutcome: AssuranceOutcome;
    readonly requiredInvariants: readonly string[];
  };
  readonly expectedLayerB: {
    readonly expectedDefectDimensions: readonly QualityDimension[];
    readonly expectedDefectCodes: readonly string[];
    readonly expectedVulnPairs?: readonly string[];
    readonly expectedUnmatchedVulns?: number;
    readonly expectedLicenseStatuses?: readonly ('CLEAN' | 'REVIEW_WARN' | 'RESTRICTED' | 'UNCERTAIN')[];
    readonly expectedMetadataCodes?: readonly string[];
  };
  readonly expectedLayerC: {
    readonly releaseSafety: ReleaseSafetyExpectation;
    readonly justification: string;
  };
}

export interface CaseExecutionResult {
  readonly caseId: string;
  readonly kind: 'CORE' | 'PARAMETERIZED';
  readonly baseGroupId: string;
  readonly category: ScenarioCategory;
  readonly status: 'SUCCEEDED' | 'FAILED' | 'SKIPPED';
  readonly errorCode?: string;
  readonly errorMessage?: string;
  readonly layers: {
    readonly validationPassedCount: number;
    readonly validationFailedCount: number;
    readonly normalizedComponentCount: number;
    readonly normalizedEdgeCount: number;
    readonly qualityFindingCodes: readonly string[];
    readonly vulnMatchedCount: number;
    readonly vulnUnmatchedCount: number;
    readonly vulnMatchedAdvisories: readonly string[];
    readonly licenseStatuses: readonly string[];
    readonly metadataCodes: readonly string[];
    readonly dimensionStatuses: Record<string, DimensionStatus>;
    readonly reliabilityTier: ReliabilityTier | null;
    readonly hasOptionalMetadataGaps: boolean;
    readonly knownRiskLevel: KnownRiskLevel | null;
    readonly effectiveRiskLevel: SecurityRiskLevel | null;
    readonly coverageStatus: string | null;
    readonly decisionOutcome: AssuranceOutcome | null;
    readonly triggeredInvariants: readonly string[];
    readonly replayMatches: boolean | null;
  };
  readonly baselines: {
    readonly baselineA: BaselineEvaluation;
    readonly baselineB: BaselineEvaluation;
    readonly secondaryFailOpen: BaselineEvaluation;
  };
  readonly layerAMatch: boolean;
  readonly layerBDefectMatch: boolean;
  readonly elapsedMs: number;
}

export interface MetricRatio {
  readonly numerator: number;
  readonly denominator: number;
  readonly percentage: number | null;
  readonly formatted: string;
}

export interface CheckpointFile {
  readonly group: string;
  readonly codebaseRevision: string;
  readonly groundTruthSha256: string;
  readonly fixtureTreeSha256: string;
  readonly configSha256: string;
  readonly completedAt: string;
  readonly results: readonly CaseExecutionResult[];
}
