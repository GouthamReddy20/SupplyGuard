import { createHash, randomUUID } from 'node:crypto';
import type {
  AssuranceOutcome,
  AssuranceRunStatus,
  DimensionApplicability,
  DimensionStatus,
  KnownRiskLevel,
  Phase8AnalyzerType,
  Phase8RunStatus,
  Prisma,
  QualityDimension,
  QualityRunStatus,
  ReliabilityTier,
  SecurityRiskLevel,
} from '@prisma/client';
import { parseAndNormalizeCpe, parseAndNormalizePurl } from '../lib/identifierValidation.js';
import { canonicalizeJson, computePolicyRulesSha256, type JsonValue } from '../lib/policyHash.js';
import { prisma } from '../lib/prisma.js';
import { HttpError } from '../middleware/errorHandler.js';
import { QUALITY_ANALYZER_VERSION } from './qualityAnalysis.service.js';
import { defaultArtifactStorage, type ArtifactStorageService } from './storage.service.js';

export const ASSURANCE_ALGORITHM_VERSION = '1.0';
export const SNAPSHOT_SCHEMA_VERSION = '1.0';
export const MAX_SNAPSHOT_BYTES = 512 * 1024; // 512 KiB
export const MAX_REPO_EVIDENCE_BYTES = 5 * 1024 * 1024;
export const P1_ASSURANCE_ADAPTER_VERSION = 'p1_assurance_adapter_v1';
export const MAX_GLOBAL_CURRENTNESS_CONCURRENCY = 10;
export const MAX_GLOBAL_CURRENTNESS_QUEUE = 25;
export const CURRENTNESS_QUEUE_WAIT_MS = 10_000;
export const REPO_EVIDENCE_DOWNLOAD_TIMEOUT_MS = 5_000;

export const MAX_SNAPSHOT_RETRIES = 3;

interface QueuedPermitWaiter {
  readonly expiresAt: number;
  readonly signal?: AbortSignal;
  readonly resolve: () => void;
  readonly reject: (err: Error) => void;
  cleanup?: () => void;
}

export class CurrentnessSemaphore {
  private active = 0;
  private peakActive = 0;
  private peakQueue = 0;
  private readonly queue: QueuedPermitWaiter[] = [];

  constructor(
    private readonly maxConcurrency = MAX_GLOBAL_CURRENTNESS_CONCURRENCY,
    private readonly maxQueue = MAX_GLOBAL_CURRENTNESS_QUEUE,
    private readonly queueWaitMs = CURRENTNESS_QUEUE_WAIT_MS,
  ) {}

  getStats(): {
    readonly activeCount: number;
    readonly queuedCount: number;
    readonly peakActive: number;
    readonly peakQueue: number;
  } {
    return {
      activeCount: this.active,
      queuedCount: this.queue.length,
      peakActive: this.peakActive,
      peakQueue: this.peakQueue,
    };
  }

  async acquire(signal?: AbortSignal): Promise<void> {
    if (signal?.aborted) {
      throw new Error('CURRENTNESS_ABORTED');
    }
    this.pruneExpiredOrAborted();

    if (this.active < this.maxConcurrency) {
      this.active += 1;
      if (this.active > this.peakActive) this.peakActive = this.active;
      return;
    }

    if (this.queue.length >= this.maxQueue) {
      throw new Error('CURRENTNESS_QUEUE_FULL');
    }

    return new Promise<void>((resolve, reject) => {
      const waiter: QueuedPermitWaiter = {
        expiresAt: Date.now() + this.queueWaitMs,
        signal,
        resolve,
        reject,
      };
      const timer = setTimeout(() => {
        const idx = this.queue.indexOf(waiter);
        if (idx !== -1) {
          this.queue.splice(idx, 1);
          waiter.cleanup?.();
          reject(new Error('CURRENTNESS_QUEUE_TIMEOUT'));
        }
      }, this.queueWaitMs);
      timer.unref?.();

      const onAbort = () => {
        const idx = this.queue.indexOf(waiter);
        if (idx !== -1) {
          this.queue.splice(idx, 1);
          waiter.cleanup?.();
          reject(new Error('CURRENTNESS_ABORTED'));
        }
      };
      if (signal) {
        signal.addEventListener('abort', onAbort, { once: true });
      }
      waiter.cleanup = () => {
        clearTimeout(timer);
        if (signal) signal.removeEventListener('abort', onAbort);
      };

      this.queue.push(waiter);
      if (this.queue.length > this.peakQueue) this.peakQueue = this.queue.length;
    });
  }

  release(): void {
    if (this.active > 0) {
      this.active -= 1;
    }
    const now = Date.now();
    while (this.queue.length > 0 && this.active < this.maxConcurrency) {
      const next = this.queue.shift()!;
      next.cleanup?.();
      if (next.signal?.aborted || now > next.expiresAt) {
        next.reject(
          new Error(next.signal?.aborted ? 'CURRENTNESS_ABORTED' : 'CURRENTNESS_QUEUE_TIMEOUT'),
        );
        continue;
      }
      this.active += 1;
      if (this.active > this.peakActive) this.peakActive = this.active;
      next.resolve();
    }
  }

  private pruneExpiredOrAborted(): void {
    const now = Date.now();
    for (let i = this.queue.length - 1; i >= 0; i -= 1) {
      const w = this.queue[i]!;
      if (w.signal?.aborted || now > w.expiresAt) {
        this.queue.splice(i, 1);
        w.cleanup?.();
        w.reject(
          new Error(w.signal?.aborted ? 'CURRENTNESS_ABORTED' : 'CURRENTNESS_QUEUE_TIMEOUT'),
        );
      }
    }
  }
}

const sharedCurrentnessSemaphore = new CurrentnessSemaphore();

export function getSharedCurrentnessSemaphore(): CurrentnessSemaphore {
  return sharedCurrentnessSemaphore;
}

class SnapshotSbomSetChangedError extends Error {
  constructor() {
    super('SBOM set changed before assurance lock acquisition.');
    this.name = 'SnapshotSbomSetChangedError';
  }
}

export interface AssuranceServiceHooks {
  readonly onBeforeAssuranceLock?: () => Promise<void>;
}

const CASE_INSENSITIVE_ECOSYSTEMS = new Set(['npm', 'nuget', 'composer', 'pypi']);

export const P1_ASSURANCE_BASELINE_RULES = {
  d3: { warnMissingOrMalformedRatio: 0.2, blockMissingOrMalformedRatio: 0.5 },
  d5: { warnDivergenceRatio: 0.1, blockDivergenceRatio: 0.5 },
  freshness: {
    warnScanAgeHours: 168,
    blockScanAgeHours: 720,
    warnVulnDbAgeHours: 168,
    blockVulnDbAgeHours: 720,
  },
  licenseEscalation: {
    cleanAsRisk: 'LOW',
    reviewWarnAsRisk: 'MEDIUM',
    uncertainAsRisk: 'MEDIUM',
    restrictedAsRisk: 'HIGH',
  },
} as const;

export interface EffectivePolicySnapshot {
  readonly policyId: string;
  readonly policyVersion: string;
  readonly dbPolicyHash: string;
  readonly adapterVersion: string | null;
  readonly effectivePolicyHash: string;
  readonly licensePolicyHash: string;
  readonly rules: {
    readonly invariants: readonly string[];
    readonly licensePolicy: Record<string, unknown>;
    readonly assuranceRules: typeof P1_ASSURANCE_BASELINE_RULES;
  };
}

export interface SnapshotQualityFinding {
  readonly dimension: QualityDimension;
  readonly severity: 'INFO' | 'WARN' | 'CRITICAL';
  readonly code: string;
  readonly componentId: string | null;
}

export interface SnapshotSbom {
  readonly id: string;
  readonly origin: 'GENERATED' | 'IMPORTED';
  readonly format: 'CYCLONEDX' | 'SPDX';
  readonly specVersion: string;
  readonly sha256: string;
  readonly scanArtifactId: string | null;
  readonly scanArtifactPresent: boolean;
  readonly scanArtifactTypeMatches: boolean;
  readonly scanArtifactSha256Matches: boolean;
  readonly scanArtifactProvenanceVerified: boolean;
  readonly importedProvenanceStatus: 'VERIFIED_MATCH' | 'MISMATCH' | 'UNVERIFIED_EXTERNAL' | null;
  readonly componentCount: number;
  readonly edgeCount: number;
  readonly dependencyEvidenceStatus: string | null;
  readonly graphComplete: boolean | null;
  readonly qualityRun: {
    readonly id: string;
    readonly status: QualityRunStatus;
    readonly analyzerVersion: string;
    readonly inputFingerprint: string;
    readonly expectedInputFingerprint: string;
    readonly isCurrent: boolean;
    readonly finishedAt: string | null;
  } | null;
  readonly qualityFindings: readonly SnapshotQualityFinding[];
}

export interface SnapshotD5Pair {
  readonly leftSbomId: string;
  readonly rightSbomId: string;
  readonly comparable: boolean;
  readonly reason: string;
  readonly unionCount: number;
  readonly symmetricDiffCount: number;
  readonly divergenceRatio: number;
  readonly ambiguousCount: number;
  readonly sampleMissingFromRight: readonly string[];
  readonly sampleExtraInRight: readonly string[];
}

export interface SnapshotRepoEvidence {
  readonly artifactId: string;
  readonly sha256: string;
  readonly provenanceVerified: boolean;
  readonly sha256Verified: boolean;
  readonly parsed: boolean;
  readonly lockfileKinds: readonly string[];
  readonly warningCount: number;
  readonly declaredOnlyDetected: boolean;
}

export interface SnapshotPhase8Analyzer {
  readonly analyzerType: Phase8AnalyzerType;
  readonly latestRunId: string | null;
  readonly latestStatus: Phase8RunStatus | null;
  readonly latestSucceededRunId: string | null;
  readonly coverageStatus:
    | 'CURRENT'
    | 'STALE_COVERAGE'
    | 'FAILED_LATEST'
    | 'PARTIAL_LATEST'
    | 'RUNNING_LATEST'
    | 'NEVER_RUN'
    | 'NOT_APPLICABLE_NO_GENERATED_SBOM';
  readonly vulnDbBuiltAt: string | null;
  readonly vulnDbFreshness: 'KNOWN' | 'UNKNOWN';
}

export interface AssuranceInputSnapshot {
  readonly snapshotVersion: string;
  readonly algorithmVersion: string;
  readonly evaluationReferenceAt: string;
  readonly effectivePolicy: EffectivePolicySnapshot;
  readonly scan: {
    readonly id: string;
    readonly resolvedCommitSha: string;
    readonly createdAt: string;
    readonly startedAt: string | null;
    readonly scanJobStatus: string | null;
    readonly scanJobCompletedAt: string | null;
    readonly anyArtifactProvenanceFailed: boolean;
  };
  readonly sboms: readonly SnapshotSbom[];
  readonly d5Pairs: readonly SnapshotD5Pair[];
  readonly repoEvidence: SnapshotRepoEvidence | null;
  readonly phase8: {
    readonly vulnerability: SnapshotPhase8Analyzer;
    readonly license: SnapshotPhase8Analyzer;
    readonly metadata: SnapshotPhase8Analyzer;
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
}

export interface DimensionEvaluationResult {
  readonly dimension: QualityDimension;
  readonly applicability: DimensionApplicability;
  readonly status: DimensionStatus;
  readonly mandatory: boolean;
  readonly reasonCodes: readonly string[];
  readonly explanation: string;
  readonly metrics: Record<string, unknown>;
}

export interface TriggeredInvariant {
  readonly name: string;
  readonly code: string;
  readonly outcome: AssuranceOutcome;
  readonly message: string;
}

export interface PureAssuranceOutput {
  readonly algorithmVersion: string;
  readonly reliabilityTier: ReliabilityTier;
  readonly hasMinorOptionalMetadataGaps: boolean;
  readonly knownRiskLevel: KnownRiskLevel;
  readonly effectiveRiskLevel: SecurityRiskLevel;
  readonly coverageStatus: string;
  readonly decisionOutcome: AssuranceOutcome;
  readonly dimensionResults: readonly DimensionEvaluationResult[];
  readonly triggeredInvariants: readonly TriggeredInvariant[];
  readonly rationale: {
    readonly summary: string;
    readonly reasons: readonly string[];
    readonly scanAgeStatus: DimensionStatus;
    readonly vulnDbAgeStatus: DimensionStatus;
    readonly d7SubSignals: {
      readonly scanAgeHours: number | null;
      readonly scanAgeStatus: DimensionStatus;
      readonly vulnDbAgeHours: number | null;
      readonly vulnDbAgeStatus: DimensionStatus;
    };
  };
  readonly evidenceFingerprint: string;
  readonly evaluationFingerprint: string;
}

export interface AssuranceDimensionDto {
  readonly dimension: QualityDimension;
  readonly applicability: DimensionApplicability;
  readonly status: DimensionStatus;
  readonly mandatory: boolean;
  readonly reasonCodes: readonly string[];
  readonly explanation: string;
  readonly metrics: Record<string, unknown>;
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
  readonly status: AssuranceRunStatus;
  readonly reliabilityTier: ReliabilityTier | null;
  readonly hasMinorOptionalMetadataGaps: boolean;
  readonly knownRiskLevel: KnownRiskLevel | null;
  readonly effectiveRiskLevel: SecurityRiskLevel | null;
  readonly coverageStatus: string | null;
  readonly decisionOutcome: AssuranceOutcome | null;
  readonly triggeredInvariants: readonly TriggeredInvariant[];
  readonly rationale: Record<string, unknown> | null;
  readonly dimensionResults: readonly AssuranceDimensionDto[];
  readonly errorCode: string | null;
  readonly errorMessage: string | null;
  readonly startedAt: string;
  readonly finishedAt: string | null;
}

function sha256Canonical(value: unknown): string {
  return createHash('sha256')
    .update(canonicalizeJson(value as JsonValue), 'utf8')
    .digest('hex');
}

function canonicalPkgName(name: string, ecosystem: string | null): string {
  const eco = ecosystem?.toLowerCase() ?? '';
  if (eco === 'pypi') return name.toLowerCase().replace(/[-_.]+/g, '-');
  if (CASE_INSENSITIVE_ECOSYSTEMS.has(eco)) return name.toLowerCase();
  return name;
}

export function resolveEffectivePolicy(policy: {
  id: string;
  version: string;
  rulesConfig: unknown;
  rulesSha256: string;
}): EffectivePolicySnapshot {
  const computedDbHash = computePolicyRulesSha256(policy.rulesConfig as JsonValue);
  if (computedDbHash !== policy.rulesSha256) {
    throw new HttpError(
      422,
      'POLICY_INTEGRITY_MISMATCH',
      `Policy "${policy.version}" failed SHA-256 integrity verification.`,
    );
  }

  const raw =
    policy.rulesConfig && typeof policy.rulesConfig === 'object'
      ? (policy.rulesConfig as Record<string, unknown>)
      : {};
  const invariants = Array.isArray(raw.invariants)
    ? raw.invariants.filter((x): x is string => typeof x === 'string')
    : [];
  const licensePolicy =
    raw.licensePolicy && typeof raw.licensePolicy === 'object'
      ? (raw.licensePolicy as Record<string, unknown>)
      : {};

  const rawAssurance =
    raw.assuranceRules && typeof raw.assuranceRules === 'object'
      ? (raw.assuranceRules as Record<string, unknown>)
      : null;

  const adapterVersion = rawAssurance ? null : P1_ASSURANCE_ADAPTER_VERSION;
  const assuranceRules = rawAssurance
    ? ({
        d3: {
          ...P1_ASSURANCE_BASELINE_RULES.d3,
          ...((rawAssurance.d3 as Record<string, unknown>) ?? {}),
        },
        d5: {
          ...P1_ASSURANCE_BASELINE_RULES.d5,
          ...((rawAssurance.d5 as Record<string, unknown>) ?? {}),
        },
        freshness: {
          ...P1_ASSURANCE_BASELINE_RULES.freshness,
          ...((rawAssurance.freshness as Record<string, unknown>) ?? {}),
        },
        licenseEscalation: {
          ...P1_ASSURANCE_BASELINE_RULES.licenseEscalation,
          ...((rawAssurance.licenseEscalation as Record<string, unknown>) ?? {}),
        },
      } as typeof P1_ASSURANCE_BASELINE_RULES)
    : P1_ASSURANCE_BASELINE_RULES;

  const effectiveRules = {
    invariants,
    licensePolicy,
    assuranceRules,
  };

  return {
    policyId: policy.id,
    policyVersion: policy.version,
    dbPolicyHash: policy.rulesSha256,
    adapterVersion,
    effectivePolicyHash: sha256Canonical(effectiveRules),
    licensePolicyHash: sha256Canonical(licensePolicy),
    rules: effectiveRules,
  };
}

function evalD1(sboms: readonly SnapshotSbom[]): DimensionEvaluationResult {
  if (sboms.length === 0) {
    return {
      dimension: 'D1_VALIDITY',
      applicability: 'APPLICABLE',
      status: 'FAIL',
      mandatory: true,
      reasonCodes: ['D1_NO_SBOM_EVIDENCE'],
      explanation: 'No SBOM artifacts are available for structural validity verification.',
      metrics: { sbomCount: 0 },
    };
  }

  let hasCritical = false;
  let hasWarn = false;
  let hasMissingRun = false;
  for (const s of sboms) {
    const d1 = s.qualityFindings.filter((f) => f.dimension === 'D1_VALIDITY');
    if (d1.some((f) => f.severity === 'CRITICAL')) hasCritical = true;
    if (d1.some((f) => f.severity === 'WARN')) hasWarn = true;
    if (!s.qualityRun || !s.qualityRun.isCurrent) hasMissingRun = true;
  }

  if (hasCritical) {
    return {
      dimension: 'D1_VALIDITY',
      applicability: 'APPLICABLE',
      status: 'FAIL',
      mandatory: true,
      reasonCodes: ['D1_CRITICAL_VALIDITY_DEFECT'],
      explanation: 'One or more SBOMs contain critical structural validity defects.',
      metrics: { sbomCount: sboms.length },
    };
  }
  if (hasMissingRun) {
    return {
      dimension: 'D1_VALIDITY',
      applicability: 'APPLICABLE',
      status: 'UNKNOWN',
      mandatory: true,
      reasonCodes: ['D1_QUALITY_NOT_COMPLETED'],
      explanation: 'Current Phase 7 quality completion evidence is missing for one or more SBOMs.',
      metrics: { sbomCount: sboms.length },
    };
  }
  if (hasWarn) {
    return {
      dimension: 'D1_VALIDITY',
      applicability: 'APPLICABLE',
      status: 'WARN',
      mandatory: true,
      reasonCodes: ['D1_STRUCTURAL_WARNINGS'],
      explanation: 'SBOM structural validity warnings were observed.',
      metrics: { sbomCount: sboms.length },
    };
  }
  return {
    dimension: 'D1_VALIDITY',
    applicability: 'APPLICABLE',
    status: 'PASS',
    mandatory: true,
    reasonCodes: ['D1_VALID'],
    explanation: 'All SBOMs passed structural validity checks.',
    metrics: { sbomCount: sboms.length },
  };
}

function evalD2(sboms: readonly SnapshotSbom[]): {
  result: DimensionEvaluationResult;
  hasMinorOptionalGaps: boolean;
} {
  if (sboms.length === 0) {
    return {
      result: {
        dimension: 'D2_COMPLETENESS',
        applicability: 'APPLICABLE',
        status: 'FAIL',
        mandatory: true,
        reasonCodes: ['D2_NO_SBOM_EVIDENCE'],
        explanation: 'No SBOM artifacts are available to verify NTIA/CISA completeness.',
        metrics: { sbomCount: 0 },
      },
      hasMinorOptionalGaps: false,
    };
  }

  let hasCritical = false;
  let hasWarn = false;
  let hasInfo = false;
  let hasMissingRun = false;
  for (const s of sboms) {
    const d2 = s.qualityFindings.filter((f) => f.dimension === 'D2_COMPLETENESS');
    if (d2.some((f) => f.severity === 'CRITICAL')) hasCritical = true;
    if (d2.some((f) => f.severity === 'WARN')) hasWarn = true;
    if (d2.some((f) => f.severity === 'INFO')) hasInfo = true;
    if (!s.qualityRun || !s.qualityRun.isCurrent) hasMissingRun = true;
  }

  if (hasCritical) {
    return {
      result: {
        dimension: 'D2_COMPLETENESS',
        applicability: 'APPLICABLE',
        status: 'FAIL',
        mandatory: true,
        reasonCodes: ['D2_CRITICAL_COMPLETENESS_DEFECT'],
        explanation: 'Critical NTIA minimum-element omissions were detected.',
        metrics: { sbomCount: sboms.length },
      },
      hasMinorOptionalGaps: false,
    };
  }
  if (hasMissingRun) {
    return {
      result: {
        dimension: 'D2_COMPLETENESS',
        applicability: 'APPLICABLE',
        status: 'UNKNOWN',
        mandatory: true,
        reasonCodes: ['D2_QUALITY_NOT_COMPLETED'],
        explanation: 'Current Phase 7 completeness evaluation is missing for one or more SBOMs.',
        metrics: { sbomCount: sboms.length },
      },
      hasMinorOptionalGaps: false,
    };
  }
  if (hasWarn) {
    return {
      result: {
        dimension: 'D2_COMPLETENESS',
        applicability: 'APPLICABLE',
        status: 'WARN',
        mandatory: true,
        reasonCodes: ['D2_NTIA_COMPLETENESS_WARNINGS'],
        explanation: 'NTIA completeness warnings or legacy metadata gaps were detected.',
        metrics: { sbomCount: sboms.length },
      },
      hasMinorOptionalGaps: false,
    };
  }
  return {
    result: {
      dimension: 'D2_COMPLETENESS',
      applicability: 'APPLICABLE',
      status: 'PASS',
      mandatory: true,
      reasonCodes: hasInfo ? ['D2_PASS_WITH_OPTIONAL_GAPS'] : ['D2_COMPLETE'],
      explanation: hasInfo
        ? 'Required NTIA elements passed; minor optional CISA metadata gaps observed.'
        : 'All NTIA/CISA completeness checks passed.',
      metrics: { sbomCount: sboms.length, optionalInfoPresent: hasInfo },
    },
    hasMinorOptionalGaps: hasInfo,
  };
}

function evalD3(
  sboms: readonly SnapshotSbom[],
  rules: typeof P1_ASSURANCE_BASELINE_RULES.d3,
): DimensionEvaluationResult {
  if (sboms.length === 0) {
    return {
      dimension: 'D3_IDENTIFIERS',
      applicability: 'APPLICABLE',
      status: 'FAIL',
      mandatory: true,
      reasonCodes: ['D3_NO_SBOM_EVIDENCE'],
      explanation: 'No SBOM artifacts are available for identifier quality evaluation.',
      metrics: { sbomCount: 0 },
    };
  }

  let hasCritical = false;
  let hasWarnFinding = false;
  let hasMissingRun = false;
  let analyzedComponentCount = 0;
  const affectedKeys = new Set<string>();

  for (const s of sboms) {
    const d3 = s.qualityFindings.filter((f) => f.dimension === 'D3_IDENTIFIERS');
    if (d3.some((f) => f.severity === 'CRITICAL')) hasCritical = true;
    if (d3.some((f) => f.severity === 'WARN')) hasWarnFinding = true;

    if (!s.qualityRun || !s.qualityRun.isCurrent) {
      hasMissingRun = true;
      continue;
    }
    analyzedComponentCount += s.componentCount;
    for (const f of d3) {
      if ((f.severity === 'WARN' || f.severity === 'CRITICAL') && f.componentId) {
        affectedKeys.add(`${s.id}:${f.componentId}`);
      }
    }
  }

  const totalComponentsAll = sboms.reduce((acc, s) => acc + s.componentCount, 0);
  const ratio = analyzedComponentCount > 0 ? affectedKeys.size / analyzedComponentCount : 0;

  if (hasCritical || (analyzedComponentCount > 0 && ratio >= rules.blockMissingOrMalformedRatio)) {
    return {
      dimension: 'D3_IDENTIFIERS',
      applicability: 'APPLICABLE',
      status: 'FAIL',
      mandatory: true,
      reasonCodes: hasCritical ? ['D3_CRITICAL_IDENTIFIER_DEFECT'] : ['D3_RATIO_EXCEEDS_BLOCK'],
      explanation: `Identifier defect ratio (${(ratio * 100).toFixed(1)}%) or critical identifier defect failed D3.`,
      metrics: {
        affectedComponents: affectedKeys.size,
        analyzedComponentCount,
        ratio,
      },
    };
  }
  if (hasMissingRun) {
    return {
      dimension: 'D3_IDENTIFIERS',
      applicability: 'APPLICABLE',
      status: 'UNKNOWN',
      mandatory: true,
      reasonCodes: ['D3_QUALITY_NOT_COMPLETED'],
      explanation: 'Current Phase 7 identifier evaluation is missing for one or more SBOMs.',
      metrics: { affectedComponents: affectedKeys.size, analyzedComponentCount, ratio },
    };
  }
  if (totalComponentsAll === 0) {
    return {
      dimension: 'D3_IDENTIFIERS',
      applicability: 'NOT_APPLICABLE',
      status: 'PASS',
      mandatory: true,
      reasonCodes: ['D3_EMPTY_COMPONENT_INVENTORY'],
      explanation: 'Analyzed SBOMs contain zero components; identifier ratio is not applicable.',
      metrics: { affectedComponents: 0, analyzedComponentCount: 0, ratio: 0 },
    };
  }
  if (ratio >= rules.warnMissingOrMalformedRatio || hasWarnFinding) {
    return {
      dimension: 'D3_IDENTIFIERS',
      applicability: 'APPLICABLE',
      status: 'WARN',
      mandatory: true,
      reasonCodes:
        ratio >= rules.warnMissingOrMalformedRatio
          ? ['D3_RATIO_EXCEEDS_WARN']
          : ['D3_IDENTIFIER_WARNINGS'],
      explanation: `Identifier warnings observed (${affectedKeys.size}/${analyzedComponentCount} affected, ${(ratio * 100).toFixed(1)}%).`,
      metrics: { affectedComponents: affectedKeys.size, analyzedComponentCount, ratio },
    };
  }
  return {
    dimension: 'D3_IDENTIFIERS',
    applicability: 'APPLICABLE',
    status: 'PASS',
    mandatory: true,
    reasonCodes: ['D3_VALID_IDENTIFIERS'],
    explanation: 'Component PURL/CPE identifiers passed quality thresholds.',
    metrics: { affectedComponents: affectedKeys.size, analyzedComponentCount, ratio },
  };
}

function evalD4(sboms: readonly SnapshotSbom[]): DimensionEvaluationResult {
  if (sboms.length === 0) {
    return {
      dimension: 'D4_GRAPH',
      applicability: 'APPLICABLE',
      status: 'FAIL',
      mandatory: true,
      reasonCodes: ['D4_NO_SBOM_EVIDENCE'],
      explanation: 'No SBOM artifacts are available for dependency graph evaluation.',
      metrics: { sbomCount: 0 },
    };
  }

  let hasCritical = false;
  let hasWarn = false;
  let hasUnknown = false;

  for (const s of sboms) {
    const d4 = s.qualityFindings.filter((f) => f.dimension === 'D4_GRAPH');
    const missingRelWarn = d4.some((f) => f.code === 'D4_MISSING_DEPENDENCY_RELATIONSHIPS');
    if (
      d4.some((f) => f.severity === 'CRITICAL') ||
      (missingRelWarn && s.componentCount > 1 && s.dependencyEvidenceStatus === 'ABSENT')
    ) {
      hasCritical = true;
    }
    if (d4.some((f) => f.severity === 'WARN')) {
      hasWarn = true;
    }
    if (
      !s.qualityRun ||
      !s.qualityRun.isCurrent ||
      s.dependencyEvidenceStatus === 'UNSUPPORTED_OR_AMBIGUOUS' ||
      s.graphComplete === false
    ) {
      hasUnknown = true;
    }
  }

  if (hasCritical) {
    return {
      dimension: 'D4_GRAPH',
      applicability: 'APPLICABLE',
      status: 'FAIL',
      mandatory: true,
      reasonCodes: ['D4_CRITICAL_OR_ABSENT_GRAPH'],
      explanation:
        'Critical dependency graph defect or absent relationships on multi-component SBOM.',
      metrics: { sbomCount: sboms.length },
    };
  }
  if (hasUnknown) {
    return {
      dimension: 'D4_GRAPH',
      applicability: 'APPLICABLE',
      status: 'UNKNOWN',
      mandatory: true,
      reasonCodes: ['D4_GRAPH_INCOMPLETE_OR_UNANALYZED'],
      explanation: 'Dependency graph completeness is unverified, unsupported, or not yet analyzed.',
      metrics: { sbomCount: sboms.length },
    };
  }
  if (hasWarn) {
    return {
      dimension: 'D4_GRAPH',
      applicability: 'APPLICABLE',
      status: 'WARN',
      mandatory: true,
      reasonCodes: ['D4_GRAPH_WARNINGS'],
      explanation: 'Dependency graph warnings (e.g. cycles or partial scopes) were observed.',
      metrics: { sbomCount: sboms.length },
    };
  }
  return {
    dimension: 'D4_GRAPH',
    applicability: 'APPLICABLE',
    status: 'PASS',
    mandatory: true,
    reasonCodes: ['D4_GRAPH_COMPLETE'],
    explanation: 'Dependency graph evidence is complete and verified.',
    metrics: { sbomCount: sboms.length },
  };
}

function evalD5(
  pairs: readonly SnapshotD5Pair[],
  repoEvidence: SnapshotRepoEvidence | null,
  rules: typeof P1_ASSURANCE_BASELINE_RULES.d5,
): DimensionEvaluationResult {
  const comparablePairs = pairs.filter((p) => p.comparable);
  const repoApplicable = repoEvidence !== null;

  if (comparablePairs.length === 0 && !repoApplicable) {
    return {
      dimension: 'D5_CONSISTENCY',
      applicability: 'NOT_APPLICABLE',
      status: 'PASS',
      mandatory: false,
      reasonCodes: ['D5_NO_COMPARABLE_SOURCES'],
      explanation:
        'Only one SBOM or non-comparable sources present without repository evidence; D5 not applicable.',
      metrics: { pairCount: pairs.length, comparablePairCount: 0 },
    };
  }

  let hasFail = false;
  let hasWarn = false;
  let hasUnknown = false;
  let maxRatio = 0;

  for (const p of comparablePairs) {
    maxRatio = Math.max(maxRatio, p.divergenceRatio);
    if (p.divergenceRatio >= rules.blockDivergenceRatio) hasFail = true;
    else if (p.divergenceRatio >= rules.warnDivergenceRatio || p.ambiguousCount > 0) hasWarn = true;
  }

  if (pairs.some((p) => !p.comparable && p.reason === 'GRAPH_LIMIT_EXCEEDED')) {
    hasUnknown = true;
  }

  if (repoEvidence) {
    if (!repoEvidence.sha256Verified || !repoEvidence.parsed) {
      hasUnknown = true;
    } else if (repoEvidence.warningCount > 0 || repoEvidence.declaredOnlyDetected) {
      hasWarn = true;
    }
  }

  const reasonCodes: string[] = [];
  if (repoApplicable) reasonCodes.push('D5_REPO_PACKAGE_COMPARISON_UNSUPPORTED');
  if (hasFail) reasonCodes.push('D5_DIVERGENCE_EXCEEDS_BLOCK');
  else if (hasUnknown) reasonCodes.push('D5_COMPARISON_INCOMPLETE');
  else if (hasWarn) reasonCodes.push('D5_MODERATE_DIVERGENCE_OR_WARNINGS');
  else reasonCodes.push('D5_CONSISTENT');

  const status: DimensionStatus = hasFail
    ? 'FAIL'
    : hasUnknown
      ? 'UNKNOWN'
      : hasWarn
        ? 'WARN'
        : 'PASS';

  return {
    dimension: 'D5_CONSISTENCY',
    applicability: 'APPLICABLE',
    status,
    mandatory: false,
    reasonCodes,
    explanation:
      status === 'FAIL'
        ? `Cross-source SBOM divergence (${(maxRatio * 100).toFixed(1)}%) exceeds block threshold.`
        : status === 'UNKNOWN'
          ? 'Cross-source consistency check could not be completed reliably.'
          : status === 'WARN'
            ? 'Moderate cross-source divergence, ambiguous identifiers, or repository collector warnings observed.'
            : 'Comparable SBOM inventories are consistent (repository package-level comparison unsupported by current collector).',
    metrics: {
      comparablePairCount: comparablePairs.length,
      maxDivergenceRatio: maxRatio,
      repoEvidencePresent: repoApplicable,
    },
  };
}

function evalD6(
  scan: AssuranceInputSnapshot['scan'],
  sboms: readonly SnapshotSbom[],
): DimensionEvaluationResult {
  const generated = sboms.filter((s) => s.origin === 'GENERATED');
  const imported = sboms.filter((s) => s.origin === 'IMPORTED');

  const invalidGenerated = generated.some(
    (s) =>
      !s.scanArtifactPresent ||
      !s.scanArtifactTypeMatches ||
      !s.scanArtifactSha256Matches ||
      !s.scanArtifactProvenanceVerified,
  );
  const hasMismatchImported = imported.some((s) => s.importedProvenanceStatus === 'MISMATCH');
  const hasUnverifiedImported = imported.some(
    (s) => s.importedProvenanceStatus !== 'VERIFIED_MATCH',
  );

  if (
    scan.anyArtifactProvenanceFailed ||
    invalidGenerated ||
    hasMismatchImported ||
    (generated.length === 0 && imported.length > 0 && hasUnverifiedImported) ||
    (sboms.length === 0 && scan.scanJobStatus !== 'SUCCEEDED')
  ) {
    return {
      dimension: 'D6_PROVENANCE',
      applicability: 'APPLICABLE',
      status: 'FAIL',
      mandatory: true,
      reasonCodes: ['D6_PROVENANCE_VERIFICATION_FAILED'],
      explanation:
        'Required runner provenance, artifact SHA-256 linkage, or imported SBOM provenance claim failed.',
      metrics: { generatedCount: generated.length, importedCount: imported.length },
    };
  }

  if (
    (generated.length === 0 && imported.length > 0) ||
    hasUnverifiedImported ||
    scan.scanJobStatus !== 'SUCCEEDED'
  ) {
    return {
      dimension: 'D6_PROVENANCE',
      applicability: 'APPLICABLE',
      status: 'WARN',
      mandatory: true,
      reasonCodes: [
        generated.length === 0 ? 'D6_IMPORTED_ONLY_CLAIMED_MATCH' : 'D6_MIXED_UNVERIFIED_IMPORTED',
      ],
      explanation:
        generated.length === 0
          ? 'Imported-only SBOMs rely on metadata claim matching rather than runner-authenticated provenance.'
          : 'Generated evidence is runner-authenticated, but unverified external imported SBOMs are also present.',
      metrics: { generatedCount: generated.length, importedCount: imported.length },
    };
  }

  return {
    dimension: 'D6_PROVENANCE',
    applicability: 'APPLICABLE',
    status: 'PASS',
    mandatory: true,
    reasonCodes: ['D6_RUNNER_AUTHENTICATED'],
    explanation: 'All generated SBOMs match verified Phase 5 runner provenance and SHA-256 hashes.',
    metrics: { generatedCount: generated.length, importedCount: imported.length },
  };
}

function evalD7(
  scan: AssuranceInputSnapshot['scan'],
  vuln: SnapshotPhase8Analyzer,
  evalRefAtIso: string,
  rules: typeof P1_ASSURANCE_BASELINE_RULES.freshness,
): {
  result: DimensionEvaluationResult;
  scanAgeHours: number | null;
  scanAgeStatus: DimensionStatus;
  vulnDbAgeHours: number | null;
  vulnDbAgeStatus: DimensionStatus;
} {
  const refMs = Date.parse(evalRefAtIso);
  const scanTimeRaw = scan.scanJobCompletedAt ?? scan.startedAt ?? scan.createdAt;
  const scanMs = Date.parse(scanTimeRaw);

  let scanAgeHours: number | null = null;
  let scanAgeStatus: DimensionStatus = 'UNKNOWN';
  if (Number.isFinite(refMs) && Number.isFinite(scanMs) && refMs >= scanMs) {
    scanAgeHours = (refMs - scanMs) / 3_600_000;
    if (scanAgeHours >= rules.blockScanAgeHours) scanAgeStatus = 'FAIL';
    else if (scanAgeHours >= rules.warnScanAgeHours) scanAgeStatus = 'WARN';
    else scanAgeStatus = 'PASS';
  }

  let vulnDbAgeHours: number | null = null;
  let vulnDbAgeStatus: DimensionStatus = 'UNKNOWN';
  if (
    vuln.latestSucceededRunId &&
    vuln.vulnDbFreshness === 'KNOWN' &&
    vuln.vulnDbBuiltAt &&
    Number.isFinite(scanMs)
  ) {
    const dbMs = Date.parse(vuln.vulnDbBuiltAt);
    if (Number.isFinite(dbMs) && scanMs >= dbMs) {
      vulnDbAgeHours = (scanMs - dbMs) / 3_600_000;
      if (vulnDbAgeHours >= rules.blockVulnDbAgeHours) vulnDbAgeStatus = 'FAIL';
      else if (vulnDbAgeHours >= rules.warnVulnDbAgeHours) vulnDbAgeStatus = 'WARN';
      else vulnDbAgeStatus = 'PASS';
    }
  }

  // Known FAIL in either signal must never be masked by UNKNOWN in the other;
  // likewise known WARN is preserved alongside UNKNOWN.
  let status: DimensionStatus = 'PASS';
  if (scanAgeStatus === 'FAIL' || vulnDbAgeStatus === 'FAIL') status = 'FAIL';
  else if (scanAgeStatus === 'UNKNOWN' || vulnDbAgeStatus === 'UNKNOWN') status = 'UNKNOWN';
  else if (scanAgeStatus === 'WARN' || vulnDbAgeStatus === 'WARN') status = 'WARN';

  const reasonCodes: string[] = [];
  if (scanAgeStatus !== 'PASS') reasonCodes.push(`D7_SCAN_AGE_${scanAgeStatus}`);
  if (vulnDbAgeStatus !== 'PASS') reasonCodes.push(`D7_VULN_DB_AGE_${vulnDbAgeStatus}`);
  if (reasonCodes.length === 0) reasonCodes.push('D7_FRESH');

  return {
    result: {
      dimension: 'D7_FRESHNESS',
      applicability: 'APPLICABLE',
      status,
      mandatory: true,
      reasonCodes,
      explanation: `Scan age: ${scanAgeHours !== null ? `${scanAgeHours.toFixed(1)}h` : 'UNKNOWN'} (${scanAgeStatus}); Vuln DB age: ${vulnDbAgeHours !== null ? `${vulnDbAgeHours.toFixed(1)}h` : 'UNKNOWN'} (${vulnDbAgeStatus}).`,
      metrics: {
        scanAgeHours,
        scanAgeStatus,
        vulnDbAgeHours,
        vulnDbAgeStatus,
      },
    },
    scanAgeHours,
    scanAgeStatus,
    vulnDbAgeHours,
    vulnDbAgeStatus,
  };
}

export function evaluateAssuranceFromSnapshot(
  snapshot: AssuranceInputSnapshot,
): PureAssuranceOutput {
  const d1 = evalD1(snapshot.sboms);
  const d2Out = evalD2(snapshot.sboms);
  const d3 = evalD3(snapshot.sboms, snapshot.effectivePolicy.rules.assuranceRules.d3);
  const d4 = evalD4(snapshot.sboms);
  const d5 = evalD5(
    snapshot.d5Pairs,
    snapshot.repoEvidence,
    snapshot.effectivePolicy.rules.assuranceRules.d5,
  );
  const d6 = evalD6(snapshot.scan, snapshot.sboms);
  const d7Out = evalD7(
    snapshot.scan,
    snapshot.phase8.vulnerability,
    snapshot.evaluationReferenceAt,
    snapshot.effectivePolicy.rules.assuranceRules.freshness,
  );

  const dimensionResults: DimensionEvaluationResult[] = [
    d1,
    d2Out.result,
    d3,
    d4,
    d5,
    d6,
    d7Out.result,
  ];

  // Reliability tier classification with strict precedence
  const mandatoryDims = dimensionResults.filter(
    (d) => d.mandatory && d.applicability === 'APPLICABLE',
  );
  const mandatoryUnknownCount = mandatoryDims.filter((d) => d.status === 'UNKNOWN').length;
  const anyApplicable = dimensionResults.some((d) => d.applicability === 'APPLICABLE');

  let reliabilityTier: ReliabilityTier;
  if (d1.status === 'FAIL' || d6.status === 'FAIL') {
    reliabilityTier = 'INVALID';
  } else if (
    !anyApplicable ||
    d1.status === 'UNKNOWN' ||
    d6.status === 'UNKNOWN' ||
    mandatoryDims.some((d) => d.status === 'FAIL') ||
    d5.status === 'FAIL' ||
    mandatoryUnknownCount >= 2 ||
    (d4.status === 'UNKNOWN' &&
      (d1.status !== 'PASS' || d2Out.result.status !== 'PASS' || d3.status !== 'PASS'))
  ) {
    reliabilityTier = 'LOW';
  } else if (
    dimensionResults.some((d) => d.applicability === 'APPLICABLE' && d.status === 'WARN') ||
    mandatoryUnknownCount === 1 ||
    (d5.applicability === 'APPLICABLE' && d5.status === 'UNKNOWN')
  ) {
    reliabilityTier = 'MEDIUM';
  } else {
    reliabilityTier = 'HIGH';
  }

  const hasMinorOptionalMetadataGaps = reliabilityTier === 'HIGH' && d2Out.hasMinorOptionalGaps;

  // Independent Security Risk & Coverage evaluation
  const p8 = snapshot.phase8;
  const vulnCounts = p8.vulnBySeverity;
  const licCounts = p8.licenseByStatus;

  let knownRiskLevel = 'NONE_OBSERVED' as KnownRiskLevel;
  const raiseKnown = (lvl: KnownRiskLevel) => {
    const rank: Record<KnownRiskLevel, number> = {
      NONE_OBSERVED: 0,
      LOW: 1,
      MEDIUM: 2,
      HIGH: 3,
      CRITICAL: 4,
    };
    if (rank[lvl] > rank[knownRiskLevel]) knownRiskLevel = lvl;
  };

  if (p8.vulnerability.latestSucceededRunId) {
    if (vulnCounts.CRITICAL > 0) raiseKnown('CRITICAL');
    else if (vulnCounts.HIGH > 0) raiseKnown('HIGH');
    else if (vulnCounts.MEDIUM > 0) raiseKnown('MEDIUM');
    else if (vulnCounts.LOW > 0 || vulnCounts.UNKNOWN > 0) raiseKnown('LOW');
    else raiseKnown('LOW');
  }
  if (p8.license.latestSucceededRunId) {
    if (licCounts.RESTRICTED > 0) raiseKnown('HIGH');
    else if (licCounts.REVIEW_WARN > 0 || licCounts.UNCERTAIN > 0) raiseKnown('MEDIUM');
    else raiseKnown('LOW');
  }
  if (p8.metadata.latestSucceededRunId && p8.metadataWarnCount > 0) {
    raiseKnown('MEDIUM');
  }

  const hasImportedSbom = snapshot.sboms.some((s) => s.origin === 'IMPORTED');
  const hasGeneratedSbom = snapshot.sboms.some((s) => s.origin === 'GENERATED');
  const allAnalyzersCurrent =
    p8.vulnerability.coverageStatus === 'CURRENT' &&
    p8.license.coverageStatus === 'CURRENT' &&
    p8.metadata.coverageStatus === 'CURRENT' &&
    !hasImportedSbom;

  const anyFailedRetry =
    p8.vulnerability.coverageStatus === 'FAILED_LATEST' ||
    p8.license.coverageStatus === 'FAILED_LATEST' ||
    p8.metadata.coverageStatus === 'FAILED_LATEST';

  let coverageStatus: string;
  if (anyFailedRetry) coverageStatus = 'FAILED_RETRY';
  else if (allAnalyzersCurrent) coverageStatus = 'COMPLETE_CURRENT';
  else if (
    p8.vulnerability.coverageStatus === 'NEVER_RUN' &&
    p8.license.coverageStatus === 'NEVER_RUN' &&
    p8.metadata.coverageStatus === 'NEVER_RUN'
  ) {
    coverageStatus = 'NEVER_RUN';
  } else if (hasImportedSbom && !hasGeneratedSbom) {
    coverageStatus = 'IMPORTED_ONLY_NO_VULN_COVERAGE';
  } else {
    coverageStatus = 'STALE_OR_INCOMPLETE';
  }

  let effectiveRiskLevel: SecurityRiskLevel;
  if (knownRiskLevel === 'CRITICAL') {
    effectiveRiskLevel = 'CRITICAL';
  } else if (knownRiskLevel === 'HIGH') {
    effectiveRiskLevel = 'HIGH';
  } else if (coverageStatus !== 'COMPLETE_CURRENT') {
    effectiveRiskLevel = 'UNKNOWN';
  } else if (knownRiskLevel === 'MEDIUM') {
    effectiveRiskLevel = 'MEDIUM';
  } else {
    effectiveRiskLevel = 'LOW';
  }

  // Evaluate all 10 approved invariants
  const configuredInvariants = new Set(snapshot.effectivePolicy.rules.invariants);
  const triggeredInvariants: TriggeredInvariant[] = [];
  const pushInv = (name: string, code: string, outcome: AssuranceOutcome, message: string) => {
    if (configuredInvariants.size === 0 || configuredInvariants.has(name)) {
      triggeredInvariants.push({ name, code, outcome, message });
    }
  };

  if ((reliabilityTier === 'LOW' || reliabilityTier === 'INVALID') && knownRiskLevel === 'LOW') {
    pushInv(
      'CLEAN_SCAN_CANNOT_COMPENSATE_INCOMPLETE_SBOM',
      'INV_INCOMPLETE_SBOM_COMPENSATION',
      'BLOCK',
      'Clean scan results cannot compensate for incomplete or invalid SBOM evidence.',
    );
  }
  if (effectiveRiskLevel === 'HIGH' || effectiveRiskLevel === 'CRITICAL') {
    pushInv(
      'HIGH_RELIABILITY_CANNOT_CANCEL_SERIOUS_VULN',
      'INV_SERIOUS_RISK_NOT_CANCELLED',
      'BLOCK',
      'High evidence reliability cannot cancel HIGH or CRITICAL security risk.',
    );
  }
  if (mandatoryUnknownCount > 0 || coverageStatus === 'STALE_OR_INCOMPLETE') {
    pushInv(
      'MISSING_REQUIRED_EVIDENCE_NOT_CLEAN',
      'INV_MISSING_REQUIRED_EVIDENCE',
      effectiveRiskLevel === 'UNKNOWN' || mandatoryUnknownCount >= 2 ? 'BLOCK' : 'WARN',
      'Missing or stale required evidence prevents a clean PASS outcome.',
    );
  }
  if (
    p8.vulnerability.coverageStatus !== 'CURRENT' ||
    p8.license.coverageStatus !== 'CURRENT' ||
    p8.metadata.coverageStatus !== 'CURRENT'
  ) {
    pushInv(
      'SCANNER_FAILURE_NOT_ZERO_VULNS',
      'INV_ANALYZER_NOT_SUCCEEDED',
      'BLOCK',
      'Incomplete, failed, running, or missing analyzer coverage cannot be treated as zero findings.',
    );
  }
  if (d1.status === 'FAIL' || d6.status === 'FAIL') {
    pushInv(
      'INVALID_OR_UNSUPPORTED_SBOM_BLOCKED',
      'INV_INVALID_OR_UNTRUSTED_SBOM',
      'BLOCK',
      'Invalid SBOM structure or untrusted provenance blocks assurance.',
    );
  }
  if (hasImportedSbom) {
    pushInv(
      'GENERATED_AND_IMPORTED_SBOMS_DISTINGUISHABLE',
      'INV_IMPORTED_PROVENANCE_DISTINCTION',
      d6.status === 'FAIL' ? 'BLOCK' : 'WARN',
      'Imported SBOMs are tracked separately and do not carry runner-authenticated vulnerability coverage.',
    );
  }
  pushInv(
    'EXPLAINABLE_FINDINGS_AND_POLICY_VERSION',
    'INV_EXPLAINABLE_POLICY_PROVENANCE',
    'PASS',
    `Evaluated deterministically under ${snapshot.effectivePolicy.policyVersion} (${snapshot.effectivePolicy.effectivePolicyHash.slice(0, 12)}).`,
  );
  if (snapshot.scan.scanJobStatus !== 'SUCCEEDED') {
    pushInv(
      'FAILED_SCAN_NOT_PASS',
      'INV_NON_SUCCEEDED_SCAN_JOB',
      'BLOCK',
      'Scan runner job has not reached SUCCEEDED.',
    );
  }
  if (
    d4.status === 'UNKNOWN' ||
    d7Out.result.status === 'UNKNOWN' ||
    p8.unmatchedVulnCount > 0 ||
    licCounts.UNCERTAIN > 0
  ) {
    pushInv(
      'NO_FABRICATED_EVIDENCE_OR_EDGES',
      'INV_NO_FABRICATED_EVIDENCE',
      'WARN',
      'Unresolved graph edges, unmatched scanner findings, or license/freshness uncertainty preserved.',
    );
  }

  // 4x5 Decision Matrix
  let matrixOutcome: AssuranceOutcome;
  if (
    reliabilityTier === 'LOW' ||
    reliabilityTier === 'INVALID' ||
    effectiveRiskLevel === 'HIGH' ||
    effectiveRiskLevel === 'CRITICAL' ||
    effectiveRiskLevel === 'UNKNOWN'
  ) {
    matrixOutcome = 'BLOCK';
  } else if (
    reliabilityTier === 'HIGH' &&
    !hasMinorOptionalMetadataGaps &&
    effectiveRiskLevel === 'LOW'
  ) {
    matrixOutcome = 'PASS';
  } else {
    matrixOutcome = 'WARN';
  }

  const rankOutcome: Record<AssuranceOutcome, number> = { PASS: 0, WARN: 1, BLOCK: 2 };
  let decisionOutcome: AssuranceOutcome = matrixOutcome;
  for (const inv of triggeredInvariants) {
    if (rankOutcome[inv.outcome] > rankOutcome[decisionOutcome]) {
      decisionOutcome = inv.outcome;
    }
  }

  if (snapshot.scan.scanJobStatus === 'SUCCEEDED' && decisionOutcome === 'BLOCK') {
    pushInv(
      'COMPLETED_SCAN_MAY_BLOCK',
      'INV_COMPLETED_SCAN_BLOCKED',
      'BLOCK',
      'A completed runner scan is blocked due to security risk or evidence reliability defects.',
    );
  }

  const reasons = dimensionResults
    .filter((d) => d.status !== 'PASS' || d.applicability === 'NOT_APPLICABLE')
    .map((d) => `${d.dimension} (${d.applicability}/${d.status}): ${d.explanation}`);

  const evidenceFingerprint = sha256Canonical({
    snapshotVersion: snapshot.snapshotVersion,
    algorithmVersion: snapshot.algorithmVersion,
    effectivePolicy: snapshot.effectivePolicy,
    scan: snapshot.scan,
    sboms: snapshot.sboms,
    d5Pairs: snapshot.d5Pairs,
    repoEvidence: snapshot.repoEvidence,
    phase8: snapshot.phase8,
  });

  const evaluationFingerprint = sha256Canonical({
    evidenceFingerprint,
    evaluationReferenceAt: snapshot.evaluationReferenceAt,
    scanAgeStatus: d7Out.scanAgeStatus,
    vulnDbAgeStatus: d7Out.vulnDbAgeStatus,
  });

  return {
    algorithmVersion: snapshot.algorithmVersion,
    reliabilityTier,
    hasMinorOptionalMetadataGaps,
    knownRiskLevel,
    effectiveRiskLevel,
    coverageStatus,
    decisionOutcome,
    dimensionResults,
    triggeredInvariants,
    rationale: {
      summary: `Assurance ${decisionOutcome}: reliability=${reliabilityTier}${hasMinorOptionalMetadataGaps ? ' (minor optional gaps)' : ''}, knownRisk=${knownRiskLevel}, effectiveRisk=${effectiveRiskLevel}, coverage=${coverageStatus}.`,
      reasons,
      scanAgeStatus: d7Out.scanAgeStatus,
      vulnDbAgeStatus: d7Out.vulnDbAgeStatus,
      d7SubSignals: {
        scanAgeHours: d7Out.scanAgeHours,
        scanAgeStatus: d7Out.scanAgeStatus,
        vulnDbAgeHours: d7Out.vulnDbAgeHours,
        vulnDbAgeStatus: d7Out.vulnDbAgeStatus,
      },
    },
    evidenceFingerprint,
    evaluationFingerprint,
  };
}

export function replayAssuranceDecision(snapshot: AssuranceInputSnapshot): PureAssuranceOutput {
  return evaluateAssuranceFromSnapshot(snapshot);
}

export interface ReconciledComponent {
  readonly canonicalKeys: readonly string[];
  readonly primaryLabel: string;
  readonly ambiguous: boolean;
}

export function buildReconciledInventory(
  components: ReadonlyArray<{
    name: string;
    version: string | null;
    purl: string | null;
    cpe: string | null;
    bomRef: string | null;
  }>,
  rootBomRef: string | null,
): ReconciledComponent[] {
  const out: ReconciledComponent[] = [];
  for (const c of components) {
    if (rootBomRef && c.bomRef === rootBomRef) continue;
    const keys: string[] = [];
    let eco: string | null = null;
    if (c.purl) {
      const p = parseAndNormalizePurl(c.purl);
      if (p.valid && p.canonical) {
        keys.push(`purl:${p.canonical}`);
        eco = p.type;
      }
    }
    if (c.cpe) {
      const cp = parseAndNormalizeCpe(c.cpe);
      if (cp.valid && cp.canonical) {
        keys.push(`cpe:${cp.canonical}`);
      }
    }
    const nvKey = `nv:${eco ?? ''}:${canonicalPkgName(c.name, eco)}@${c.version ?? ''}`;
    keys.push(nvKey);
    out.push({
      canonicalKeys: keys,
      primaryLabel: keys[0] ?? nvKey,
      ambiguous: false,
    });
  }
  return out;
}

export function isD5CompatiblePair(
  a: {
    readonly scanId?: string;
    readonly origin: 'GENERATED' | 'IMPORTED';
    readonly importedProvenanceStatus: string | null;
  },
  b: {
    readonly scanId?: string;
    readonly origin: 'GENERATED' | 'IMPORTED';
    readonly importedProvenanceStatus: string | null;
  },
): boolean {
  if (a.scanId && b.scanId && a.scanId !== b.scanId) {
    return false;
  }
  const bothGenerated = a.origin === 'GENERATED' && b.origin === 'GENERATED';
  const oneGenOneMatchedImp =
    (a.origin === 'GENERATED' &&
      b.origin === 'IMPORTED' &&
      b.importedProvenanceStatus === 'VERIFIED_MATCH') ||
    (b.origin === 'GENERATED' &&
      a.origin === 'IMPORTED' &&
      a.importedProvenanceStatus === 'VERIFIED_MATCH');
  return bothGenerated || oneGenOneMatchedImp;
}

export function compareSbomInventories(
  leftId: string,
  rightId: string,
  leftComps: ReconciledComponent[],
  rightComps: ReconciledComponent[],
): SnapshotD5Pair {
  const rightIndex = new Map<string, number[]>();
  rightComps.forEach((rc, idx) => {
    for (const k of rc.canonicalKeys) {
      const arr = rightIndex.get(k) ?? [];
      arr.push(idx);
      rightIndex.set(k, arr);
    }
  });

  const matchedRight = new Set<number>();
  const missingFromRight: string[] = [];
  let matchedCount = 0;
  let ambiguousCount = 0;

  for (const lc of leftComps) {
    const candidateIdxs = new Set<number>();
    for (const k of lc.canonicalKeys) {
      for (const idx of rightIndex.get(k) ?? []) {
        candidateIdxs.add(idx);
      }
    }
    const unmatchedCandidates = Array.from(candidateIdxs).filter((i) => !matchedRight.has(i));
    if (unmatchedCandidates.length === 1) {
      matchedRight.add(unmatchedCandidates[0]!);
      matchedCount += 1;
    } else if (unmatchedCandidates.length > 1) {
      ambiguousCount += 1;
    } else {
      missingFromRight.push(lc.primaryLabel);
    }
  }

  const extraInRight: string[] = [];
  rightComps.forEach((rc, idx) => {
    if (!matchedRight.has(idx)) extraInRight.push(rc.primaryLabel);
  });

  const unionCount = matchedCount + missingFromRight.length + extraInRight.length;
  const symmetricDiffCount = missingFromRight.length + extraInRight.length;
  const divergenceRatio = unionCount === 0 ? 0 : symmetricDiffCount / unionCount;

  return {
    leftSbomId: leftId,
    rightSbomId: rightId,
    comparable: true,
    reason: 'COMPARABLE',
    unionCount,
    symmetricDiffCount,
    divergenceRatio,
    ambiguousCount,
    sampleMissingFromRight: missingFromRight.slice(0, 10),
    sampleExtraInRight: extraInRight.slice(0, 10),
  };
}

export interface AssuranceService {
  evaluateScanAssurance(
    ownerId: string,
    scanId: string,
    options?: { forceReevaluate?: boolean; evaluationReferenceAt?: Date },
  ): Promise<{ decision: AssuranceDecisionDto; deduplicated: boolean }>;
  getLatestAssuranceDecision(
    ownerId: string,
    scanId: string,
  ): Promise<{
    decision: AssuranceDecisionDto | null;
    isCurrent: boolean;
    staleReasons: string[];
    latestAttempt: {
      id: string;
      status: AssuranceRunStatus;
      errorCode: string | null;
      errorMessage: string | null;
      startedAt: string;
    } | null;
  }>;
  listAssuranceHistory(
    ownerId: string,
    scanId: string,
    query: { page?: number; limit?: number },
  ): Promise<{
    decisions: AssuranceDecisionDto[];
    pagination: { page: number; limit: number; total: number; totalPages: number };
  }>;
  getAssuranceDecision(
    ownerId: string,
    scanId: string,
    decisionId: string,
  ): Promise<{ decision: AssuranceDecisionDto }>;
  checkDecisionCurrentness?(
    ownerId: string,
    scanId: string,
    decision: { evidenceFingerprint: string | null; rationale: unknown },
    signal?: AbortSignal,
  ): Promise<{ isCurrent: boolean; staleReasons: string[] }>;
}

function toDto(row: {
  id: string;
  scanId: string;
  policyId: string;
  policyVersion: string;
  dbPolicyHash: string;
  adapterVersion: string | null;
  effectivePolicyHash: string;
  licensePolicyHash: string;
  algorithmVersion: string;
  evaluationReferenceAt: Date;
  evidenceFingerprint: string | null;
  evaluationFingerprint: string | null;
  status: AssuranceRunStatus;
  reliabilityTier: ReliabilityTier | null;
  hasMinorOptionalMetadataGaps: boolean;
  knownRiskLevel: KnownRiskLevel | null;
  effectiveRiskLevel: SecurityRiskLevel | null;
  coverageStatus: string | null;
  decisionOutcome: AssuranceOutcome | null;
  triggeredInvariants: unknown;
  rationale: unknown;
  errorCode: string | null;
  errorMessage: string | null;
  startedAt: Date;
  finishedAt: Date | null;
  dimensionResults: Array<{
    dimension: QualityDimension;
    applicability: DimensionApplicability;
    status: DimensionStatus;
    mandatory: boolean;
    reasonCodes: unknown;
    explanation: string;
    metrics: unknown;
  }>;
}): AssuranceDecisionDto {
  return {
    id: row.id,
    scanId: row.scanId,
    policyId: row.policyId,
    policyVersion: row.policyVersion,
    dbPolicyHash: row.dbPolicyHash,
    adapterVersion: row.adapterVersion,
    effectivePolicyHash: row.effectivePolicyHash,
    licensePolicyHash: row.licensePolicyHash,
    algorithmVersion: row.algorithmVersion,
    evaluationReferenceAt: row.evaluationReferenceAt.toISOString(),
    evidenceFingerprint: row.evidenceFingerprint,
    evaluationFingerprint: row.evaluationFingerprint,
    status: row.status,
    reliabilityTier: row.reliabilityTier,
    hasMinorOptionalMetadataGaps: row.hasMinorOptionalMetadataGaps,
    knownRiskLevel: row.knownRiskLevel,
    effectiveRiskLevel: row.effectiveRiskLevel,
    coverageStatus: row.coverageStatus,
    decisionOutcome: row.decisionOutcome,
    triggeredInvariants: (row.triggeredInvariants as TriggeredInvariant[] | null) ?? [],
    rationale: (row.rationale as Record<string, unknown> | null) ?? null,
    dimensionResults: [...row.dimensionResults]
      .sort((a, b) => a.dimension.localeCompare(b.dimension))
      .map((d) => ({
        dimension: d.dimension,
        applicability: d.applicability,
        status: d.status,
        mandatory: d.mandatory,
        reasonCodes: (d.reasonCodes as string[]) ?? [],
        explanation: d.explanation,
        metrics: (d.metrics as Record<string, unknown>) ?? {},
      })),
    errorCode: row.errorCode,
    errorMessage: row.errorMessage,
    startedAt: row.startedAt.toISOString(),
    finishedAt: row.finishedAt?.toISOString() ?? null,
  };
}

export function createAssuranceService(
  storage: ArtifactStorageService = defaultArtifactStorage,
  hooks: AssuranceServiceHooks = {},
  currentnessSemaphore: CurrentnessSemaphore = sharedCurrentnessSemaphore,
): AssuranceService {
  async function collectSnapshotInTx(
    tx: Prisma.TransactionClient,
    ownerId: string,
    scanId: string,
    evalRefAt: Date,
    preDownloadedRepoEvidence: {
      artifactId: string;
      sha256: string;
      bytes: Buffer;
    } | null,
  ): Promise<{ snapshot: AssuranceInputSnapshot; effectivePolicy: EffectivePolicySnapshot }> {
    const scanHeader = await tx.scan.findFirst({
      where: { id: scanId, project: { ownerId } },
      include: {
        project: { include: { defaultPolicy: true } },
        scanJob: true,
        artifacts: true,
        sboms: {
          orderBy: { id: 'asc' },
          include: {
            components: {
              orderBy: { id: 'asc' },
              select: { id: true, name: true, version: true, purl: true, cpe: true, bomRef: true },
            },
            qualityFindings: {
              orderBy: { id: 'asc' },
              select: { dimension: true, severity: true, code: true, componentId: true },
            },
            qualityAnalysisRuns: {
              orderBy: [{ startedAt: 'desc' }, { id: 'desc' }],
              take: 5,
            },
          },
        },
        phase8Runs: {
          orderBy: [{ startedAt: 'desc' }, { id: 'desc' }],
        },
      },
    });
    if (!scanHeader) {
      throw new HttpError(404, 'SCAN_NOT_FOUND', 'Scan not found.');
    }

    // Acquire ordered advisory locks to ensure a consistent evidence snapshot
    const sortedSbomIds = scanHeader.sboms.map((s) => s.id).sort();
    for (const sid of sortedSbomIds) {
      await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${'sbom-quality:' + sid}))`;
    }
    await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${'phase8:LICENSE:' + scanId}))`;
    await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${'phase8:METADATA:' + scanId}))`;
    await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${'phase8:VULNERABILITY:' + scanId}))`;
    if (hooks.onBeforeAssuranceLock) {
      await hooks.onBeforeAssuranceLock();
    }
    await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${'phase9:ASSURANCE:' + scanId}))`;

    // Re-read authoritative scan state under locks
    const scan = await tx.scan.findFirst({
      where: { id: scanId, project: { ownerId } },
      include: {
        project: { include: { defaultPolicy: true } },
        scanJob: true,
        artifacts: true,
        sboms: {
          orderBy: { id: 'asc' },
          include: {
            components: {
              orderBy: { id: 'asc' },
              select: { id: true, name: true, version: true, purl: true, cpe: true, bomRef: true },
            },
            qualityFindings: {
              orderBy: { id: 'asc' },
              select: { dimension: true, severity: true, code: true, componentId: true },
            },
            qualityAnalysisRuns: {
              orderBy: [{ startedAt: 'desc' }, { id: 'desc' }],
              take: 5,
            },
          },
        },
        phase8Runs: {
          orderBy: [{ startedAt: 'desc' }, { id: 'desc' }],
        },
      },
    });
    if (!scan) {
      throw new HttpError(404, 'SCAN_NOT_FOUND', 'Scan not found.');
    }

    const lockedSbomIds = scan.sboms.map((s) => s.id).sort();
    if (
      lockedSbomIds.length !== sortedSbomIds.length ||
      lockedSbomIds.some((id, idx) => id !== sortedSbomIds[idx])
    ) {
      throw new SnapshotSbomSetChangedError();
    }

    const dbPolicy =
      scan.project.defaultPolicy ??
      (await tx.policy.findUnique({ where: { version: 'policy_v2' } })) ??
      (await tx.policy.findUnique({ where: { version: 'policy_v1' } }));
    if (!dbPolicy) {
      throw new HttpError(422, 'POLICY_NOT_CONFIGURED', 'No assurance policy configured.');
    }
    const effectivePolicy = resolveEffectivePolicy(dbPolicy);

    const artifactById = new Map(scan.artifacts.map((a) => [a.id, a]));

    const snapshotSboms: SnapshotSbom[] = scan.sboms.map((s) => {
      const linkedArt = s.scanArtifactId ? artifactById.get(s.scanArtifactId) : undefined;
      const expectedType = s.format === 'CYCLONEDX' ? 'SYFT_CDX' : 'SYFT_SPDX';
      const meta = (s.rawMetadata ?? {}) as Record<string, unknown>;
      const depEv =
        meta.dependencyEvidence && typeof meta.dependencyEvidence === 'object'
          ? (meta.dependencyEvidence as Record<string, unknown>)
          : null;
      const depStatus = typeof depEv?.status === 'string' ? depEv.status : null;
      const rootEdgesCount = Array.isArray(meta.rootDependencies)
        ? meta.rootDependencies.reduce(
            (acc: number, r: unknown) =>
              acc +
              (r && typeof r === 'object' && Array.isArray((r as Record<string, unknown>).dependsOn)
                ? ((r as Record<string, unknown>).dependsOn as unknown[]).length
                : 0),
            0,
          )
        : 0;
      const expectedQualityFp = sha256Canonical({
        analyzerVersion: QUALITY_ANALYZER_VERSION,
        sbomId: s.id,
        sbomSha256: s.sha256,
        format: s.format,
        componentCount: s.componentCount,
        edgeCount: s.edgeCount,
        rootEdgeCount: rootEdgesCount,
      });

      const latestSuccQuality = s.qualityAnalysisRuns.find(
        (r) => r.status === 'SUCCEEDED_WITH_FINDINGS' || r.status === 'SUCCEEDED_ZERO_FINDINGS',
      );
      const latestOverallQuality = s.qualityAnalysisRuns[0] ?? null;
      const chosenQuality = latestSuccQuality ?? latestOverallQuality;

      const isQualityCurrent = Boolean(
        latestSuccQuality &&
        latestOverallQuality &&
        latestOverallQuality.id === latestSuccQuality.id &&
        latestSuccQuality.analyzerVersion === QUALITY_ANALYZER_VERSION &&
        latestSuccQuality.inputFingerprint === expectedQualityFp,
      );

      return {
        id: s.id,
        origin: s.origin,
        format: s.format,
        specVersion: s.specVersion,
        sha256: s.sha256,
        scanArtifactId: s.scanArtifactId,
        scanArtifactPresent: Boolean(linkedArt && linkedArt.scanId === scan.id),
        scanArtifactTypeMatches: Boolean(linkedArt && linkedArt.artifactType === expectedType),
        scanArtifactSha256Matches: Boolean(linkedArt && linkedArt.sha256 === s.sha256),
        scanArtifactProvenanceVerified: Boolean(linkedArt && linkedArt.provenanceVerified),
        importedProvenanceStatus: s.importedProvenanceStatus,
        componentCount: s.componentCount,
        edgeCount: s.edgeCount,
        dependencyEvidenceStatus: depStatus,
        graphComplete:
          depStatus === 'ABSENT'
            ? false
            : s.qualityFindings.some((f) => f.dimension === 'D4_GRAPH' && f.severity === 'WARN')
              ? true
              : chosenQuality
                ? true
                : null,
        qualityRun: chosenQuality
          ? {
              id: chosenQuality.id,
              status: chosenQuality.status,
              analyzerVersion: chosenQuality.analyzerVersion,
              inputFingerprint: chosenQuality.inputFingerprint,
              expectedInputFingerprint: expectedQualityFp,
              isCurrent: isQualityCurrent,
              finishedAt: chosenQuality.finishedAt?.toISOString() ?? null,
            }
          : null,
        qualityFindings: s.qualityFindings.map((f) => ({
          dimension: f.dimension,
          severity: f.severity,
          code: f.code,
          componentId: f.componentId,
        })),
      };
    });

    // D5 pairs
    const d5Pairs: SnapshotD5Pair[] = [];
    const reconciledById = new Map<string, ReconciledComponent[]>();
    for (const s of scan.sboms) {
      const meta = (s.rawMetadata ?? {}) as Record<string, unknown>;
      const rc =
        meta.rootComponent && typeof meta.rootComponent === 'object'
          ? (((meta.rootComponent as Record<string, unknown>)['bom-ref'] as string | undefined) ??
            null)
          : null;
      reconciledById.set(s.id, buildReconciledInventory(s.components, rc));
    }

    for (let i = 0; i < scan.sboms.length; i++) {
      for (let j = i + 1; j < scan.sboms.length; j++) {
        const a = scan.sboms[i]!;
        const b = scan.sboms[j]!;
        const bothGenerated = a.origin === 'GENERATED' && b.origin === 'GENERATED';
        const oneGenOneMatchedImp =
          (a.origin === 'GENERATED' &&
            b.origin === 'IMPORTED' &&
            b.importedProvenanceStatus === 'VERIFIED_MATCH') ||
          (b.origin === 'GENERATED' &&
            a.origin === 'IMPORTED' &&
            a.importedProvenanceStatus === 'VERIFIED_MATCH');

        if (!bothGenerated && !oneGenOneMatchedImp) {
          d5Pairs.push({
            leftSbomId: a.id,
            rightSbomId: b.id,
            comparable: false,
            reason: 'PROVENANCE_OR_SCOPE_INCOMPATIBLE',
            unionCount: 0,
            symmetricDiffCount: 0,
            divergenceRatio: 0,
            ambiguousCount: 0,
            sampleMissingFromRight: [],
            sampleExtraInRight: [],
          });
          continue;
        }
        if (a.componentCount > 25_000 || b.componentCount > 25_000) {
          d5Pairs.push({
            leftSbomId: a.id,
            rightSbomId: b.id,
            comparable: false,
            reason: 'GRAPH_LIMIT_EXCEEDED',
            unionCount: 0,
            symmetricDiffCount: 0,
            divergenceRatio: 0,
            ambiguousCount: 0,
            sampleMissingFromRight: [],
            sampleExtraInRight: [],
          });
          continue;
        }
        d5Pairs.push(
          compareSbomInventories(
            a.id,
            b.id,
            reconciledById.get(a.id) ?? [],
            reconciledById.get(b.id) ?? [],
          ),
        );
      }
    }

    // Re-verify repo-evidence inside locked tx
    const repoArt = scan.artifacts.find((a) => a.artifactType === 'REPO_EVIDENCE');
    let repoEvidence: SnapshotRepoEvidence | null = null;
    if (repoArt) {
      let sha256Verified = false;
      let parsed = false;
      let lockfileKinds: string[] = [];
      let warningCount = 0;
      let declaredOnlyDetected = false;

      if (
        preDownloadedRepoEvidence &&
        preDownloadedRepoEvidence.artifactId === repoArt.id &&
        repoArt.scanId === scan.id &&
        repoArt.provenanceVerified
      ) {
        const actualSha = createHash('sha256')
          .update(preDownloadedRepoEvidence.bytes)
          .digest('hex');
        if (actualSha === repoArt.sha256) {
          sha256Verified = true;
          try {
            const parsedJson = JSON.parse(
              preDownloadedRepoEvidence.bytes.toString('utf8'),
            ) as Record<string, unknown>;
            parsed = true;
            const locks = Array.isArray(parsedJson.lockfiles) ? parsedJson.lockfiles : [];
            lockfileKinds = locks
              .map((l) =>
                l && typeof l === 'object' ? String((l as Record<string, unknown>).kind ?? '') : '',
              )
              .filter(Boolean)
              .sort();
            warningCount = Array.isArray(parsedJson.warnings) ? parsedJson.warnings.length : 0;
            const hasDeclared = lockfileKinds.some(
              (k) => k === 'pom.xml' || k === 'requirements.txt',
            );
            const hasResolvedLock = lockfileKinds.some(
              (k) => k !== 'pom.xml' && k !== 'requirements.txt',
            );
            declaredOnlyDetected = hasDeclared && !hasResolvedLock;
          } catch {
            parsed = false;
          }
        }
      }

      repoEvidence = {
        artifactId: repoArt.id,
        sha256: repoArt.sha256,
        provenanceVerified: repoArt.provenanceVerified,
        sha256Verified,
        parsed,
        lockfileKinds,
        warningCount,
        declaredOnlyDetected,
      };
    }

    // Phase 8 coverage & normalized risk inputs
    const grypeArt = scan.artifacts.find(
      (a) => a.artifactType === 'GRYPE_JSON' && a.provenanceVerified,
    );
    const genSboms = scan.sboms.filter((s) => s.origin === 'GENERATED');
    const allSboms = scan.sboms;

    const vulnFingerprintPayload = grypeArt
      ? {
          analyzerType: 'VULNERABILITY',
          analyzerVersion: '1.0',
          sourceArtifacts: [{ id: grypeArt.id, sha256: grypeArt.sha256 }],
          eligibleSboms: genSboms.map((s) => ({ id: s.id, sha256: s.sha256 })),
          policyRulesSha256: null,
        }
      : null;

    const expectedVulnFps: readonly string[] = vulnFingerprintPayload
      ? [
          sha256Canonical(vulnFingerprintPayload),
          createHash('sha256').update(JSON.stringify(vulnFingerprintPayload)).digest('hex'),
        ]
      : [];

    const metaFingerprintPayload = {
      analyzerType: 'METADATA',
      analyzerVersion: '1.0',
      sourceArtifacts: [],
      eligibleSboms: allSboms.map((s) => ({ id: s.id, sha256: s.sha256 })),
      policyRulesSha256: null,
    };

    const expectedMetaFps: readonly string[] = [
      sha256Canonical(metaFingerprintPayload),
      createHash('sha256').update(JSON.stringify(metaFingerprintPayload)).digest('hex'),
    ];

    const evalPhase8Analyzer = (
      type: Phase8AnalyzerType,
      expectedFps: readonly string[],
      requireGenSbom: boolean,
    ): SnapshotPhase8Analyzer => {
      const runs = scan.phase8Runs.filter((r) => r.analyzerType === type);
      const latest = runs[0] ?? null;
      const latestSucc =
        runs.find(
          (r) => r.status === 'SUCCEEDED_WITH_FINDINGS' || r.status === 'SUCCEEDED_ZERO_FINDINGS',
        ) ?? null;

      let coverageStatus: SnapshotPhase8Analyzer['coverageStatus'];
      if (requireGenSbom && genSboms.length === 0 && !latest) {
        coverageStatus = 'NOT_APPLICABLE_NO_GENERATED_SBOM';
      } else if (!latest) {
        coverageStatus = 'NEVER_RUN';
      } else if (latest.status === 'RUNNING') {
        coverageStatus = 'RUNNING_LATEST';
      } else if (latest.status === 'FAILED') {
        coverageStatus = 'FAILED_LATEST';
      } else if (latest.status === 'PARTIAL') {
        coverageStatus = 'PARTIAL_LATEST';
      } else if (type === 'LICENSE') {
        const snap =
          latest.policySnapshot && typeof latest.policySnapshot === 'object'
            ? (latest.policySnapshot as Record<string, unknown>)
            : null;
        const snapRules =
          snap?.rulesConfig && typeof snap.rulesConfig === 'object'
            ? (snap.rulesConfig as Record<string, unknown>)
            : null;
        const snapLicHash = snapRules?.licensePolicy
          ? sha256Canonical(snapRules.licensePolicy)
          : null;
        const idsMatch =
          JSON.stringify(latest.eligibleSbomIds) === JSON.stringify(allSboms.map((s) => s.id));
        coverageStatus =
          idsMatch && snapLicHash === effectivePolicy.licensePolicyHash
            ? 'CURRENT'
            : 'STALE_COVERAGE';
      } else {
        coverageStatus = expectedFps.includes(latest.inputFingerprint)
          ? 'CURRENT'
          : 'STALE_COVERAGE';
      }

      const meta =
        latestSucc?.reportMetadata && typeof latestSucc.reportMetadata === 'object'
          ? (latestSucc.reportMetadata as Record<string, unknown>)
          : null;
      return {
        analyzerType: type,
        latestRunId: latest?.id ?? null,
        latestStatus: latest?.status ?? null,
        latestSucceededRunId: latestSucc?.id ?? null,
        coverageStatus,
        vulnDbBuiltAt: typeof meta?.vulnDbBuiltAt === 'string' ? meta.vulnDbBuiltAt : null,
        vulnDbFreshness: meta?.vulnDbFreshness === 'KNOWN' ? 'KNOWN' : 'UNKNOWN',
      };
    };

    const vulnState = evalPhase8Analyzer('VULNERABILITY', expectedVulnFps, true);
    const licState = evalPhase8Analyzer('LICENSE', [], false);
    const metaState = evalPhase8Analyzer('METADATA', expectedMetaFps, false);

    const vulnBySeverity = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 };
    let unmatchedVulnCount = 0;
    let directHighCritVulnCount = 0;
    if (vulnState.latestSucceededRunId) {
      const vulns = await tx.vulnerabilityFinding.findMany({
        where: { scanId: scan.id, analysisRunId: vulnState.latestSucceededRunId },
        select: { severity: true, componentId: true, dependencyContext: true },
      });
      for (const v of vulns) {
        vulnBySeverity[v.severity] += 1;
        if (!v.componentId) unmatchedVulnCount += 1;
        if (
          v.dependencyContext === 'DIRECT' &&
          (v.severity === 'HIGH' || v.severity === 'CRITICAL')
        ) {
          directHighCritVulnCount += 1;
        }
      }
    }

    const licenseByStatus = { CLEAN: 0, REVIEW_WARN: 0, RESTRICTED: 0, UNCERTAIN: 0 };
    if (licState.latestSucceededRunId) {
      const lics = await tx.licenseFinding.findMany({
        where: { scanId: scan.id, analysisRunId: licState.latestSucceededRunId },
        select: { evaluationStatus: true },
      });
      for (const l of lics) licenseByStatus[l.evaluationStatus] += 1;
    }

    let metadataWarnCount = 0;
    if (metaState.latestSucceededRunId) {
      metadataWarnCount = await tx.metadataFinding.count({
        where: { scanId: scan.id, analysisRunId: metaState.latestSucceededRunId, severity: 'WARN' },
      });
    }

    const snapshot: AssuranceInputSnapshot = {
      snapshotVersion: SNAPSHOT_SCHEMA_VERSION,
      algorithmVersion: ASSURANCE_ALGORITHM_VERSION,
      evaluationReferenceAt: evalRefAt.toISOString(),
      effectivePolicy,
      scan: {
        id: scan.id,
        resolvedCommitSha: scan.resolvedCommitSha,
        createdAt: scan.createdAt.toISOString(),
        startedAt: scan.startedAt?.toISOString() ?? null,
        scanJobStatus: scan.scanJob?.jobStatus ?? null,
        scanJobCompletedAt:
          scan.completedAt?.toISOString() ?? scan.scanJob?.createdAt?.toISOString() ?? null,
        anyArtifactProvenanceFailed: scan.artifacts.some((a) => !a.provenanceVerified),
      },
      sboms: snapshotSboms,
      d5Pairs,
      repoEvidence,
      phase8: {
        vulnerability: vulnState,
        license: licState,
        metadata: metaState,
        vulnBySeverity,
        unmatchedVulnCount,
        directHighCritVulnCount,
        licenseByStatus,
        metadataWarnCount,
      },
    };

    return { snapshot, effectivePolicy };
  }

  async function downloadVerifiedRepoEvidence(
    repoArtPre: { id: string; sha256: string; storageKey: string } | undefined,
  ): Promise<{ artifactId: string; sha256: string; bytes: Buffer } | null> {
    if (!repoArtPre || !storage.downloadPrivateArtifact) {
      return null;
    }
    try {
      const bytes = await storage.downloadPrivateArtifact(repoArtPre.storageKey);
      if (bytes.length <= MAX_REPO_EVIDENCE_BYTES) {
        return {
          artifactId: repoArtPre.id,
          sha256: repoArtPre.sha256,
          bytes,
        };
      }
    } catch {
      return null;
    }
    return null;
  }

  async function downloadVerifiedRepoEvidenceStrict(
    repoArtPre: { id: string; sha256: string; storageKey: string } | undefined,
    signal?: AbortSignal,
  ): Promise<{ artifactId: string; sha256: string; bytes: Buffer } | null> {
    if (!repoArtPre || !storage.downloadPrivateArtifact) {
      return null;
    }
    if (signal?.aborted) {
      throw new Error('CURRENTNESS_ABORTED');
    }

    let timer: ReturnType<typeof setTimeout> | undefined;
    let onAbort: (() => void) | undefined;
    try {
      const bytes = await Promise.race([
        storage.downloadPrivateArtifact(repoArtPre.storageKey),
        new Promise<never>((_, reject) => {
          timer = setTimeout(
            () => reject(new Error('REPO_EVIDENCE_DOWNLOAD_TIMEOUT')),
            REPO_EVIDENCE_DOWNLOAD_TIMEOUT_MS,
          );
          timer.unref?.();
          if (signal) {
            onAbort = () => reject(new Error('CURRENTNESS_ABORTED'));
            signal.addEventListener('abort', onAbort, { once: true });
          }
        }),
      ]);
      if (bytes.length <= MAX_REPO_EVIDENCE_BYTES) {
        return {
          artifactId: repoArtPre.id,
          sha256: repoArtPre.sha256,
          bytes,
        };
      }
      return null;
    } finally {
      if (timer !== undefined) clearTimeout(timer);
      if (signal && onAbort) signal.removeEventListener('abort', onAbort);
    }
  }

  async function loadPreDownloadedRepoEvidenceForCurrentness(
    ownerId: string,
    scanId: string,
    signal?: AbortSignal,
  ): Promise<{ artifactId: string; sha256: string; bytes: Buffer } | null> {
    if (!storage.downloadPrivateArtifact || !prisma.scanArtifact?.findFirst) {
      return null;
    }
    if (signal?.aborted) {
      throw new Error('CURRENTNESS_ABORTED');
    }
    const repoArt = await prisma.scanArtifact.findFirst({
      where: {
        scanId,
        artifactType: 'REPO_EVIDENCE',
        provenanceVerified: true,
        scan: { project: { ownerId } },
      },
      select: { id: true, sha256: true, storageKey: true },
    });
    return await downloadVerifiedRepoEvidenceStrict(repoArt ?? undefined, signal);
  }

  async function evaluateCurrentnessWithSemaphore(
    ownerId: string,
    scanId: string,
    decision: { evidenceFingerprint: string | null; rationale: unknown },
    signal?: AbortSignal,
  ): Promise<{ isCurrent: boolean; staleReasons: string[] }> {
    const now = new Date();
    const staleReasons: string[] = [];
    let isCurrent = true;
    try {
      await currentnessSemaphore.acquire(signal);
      try {
        if (signal?.aborted) {
          throw new Error('CURRENTNESS_ABORTED');
        }
        const preDownloadedRepoEvidence = await loadPreDownloadedRepoEvidenceForCurrentness(
          ownerId,
          scanId,
          signal,
        );
        if (signal?.aborted) {
          throw new Error('CURRENTNESS_ABORTED');
        }
        const currentEval = await prisma.$transaction(
          async (tx) => {
            const { snapshot } = await collectSnapshotInTx(
              tx,
              ownerId,
              scanId,
              now,
              preDownloadedRepoEvidence,
            );
            return evaluateAssuranceFromSnapshot(snapshot);
          },
          { isolationLevel: 'ReadCommitted', maxWait: 15_000, timeout: 20_000 },
        );
        if (currentEval.evidenceFingerprint !== decision.evidenceFingerprint) {
          isCurrent = false;
          staleReasons.push('EVIDENCE_OR_POLICY_CHANGED');
        }
        const prevRat =
          decision.rationale && typeof decision.rationale === 'object'
            ? (decision.rationale as Record<string, unknown>)
            : {};
        if (
          prevRat.scanAgeStatus !== currentEval.rationale.scanAgeStatus ||
          prevRat.vulnDbAgeStatus !== currentEval.rationale.vulnDbAgeStatus
        ) {
          isCurrent = false;
          staleReasons.push('FRESHNESS_BOUNDARY_CROSSED');
        }
      } finally {
        // Release only after storage/DB work settles (never prematurely on caller timeout)
        currentnessSemaphore.release();
      }
    } catch {
      isCurrent = false;
      staleReasons.push('CURRENTNESS_CHECK_UNAVAILABLE');
    }
    return { isCurrent, staleReasons };
  }

  return {
    async evaluateScanAssurance(ownerId, scanId, options = {}) {
      const evalRefAt = options.evaluationReferenceAt ?? new Date();
      const forceReevaluate = options.forceReevaluate === true;

      // Pre-check ownership & download optional REPO_EVIDENCE outside DB transaction
      const preScan = await prisma.scan.findFirst({
        where: { id: scanId, project: { ownerId } },
        include: {
          project: { include: { defaultPolicy: true } },
          artifacts: { where: { artifactType: 'REPO_EVIDENCE', provenanceVerified: true } },
        },
      });
      if (!preScan) {
        throw new HttpError(404, 'SCAN_NOT_FOUND', 'Scan not found.');
      }

      const preDownloadedRepoEvidence = await downloadVerifiedRepoEvidence(preScan.artifacts[0]);

      try {
        for (let attempt = 0; attempt < MAX_SNAPSHOT_RETRIES; attempt += 1) {
          try {
            return await prisma.$transaction(
              async (tx) => {
                const { snapshot, effectivePolicy } = await collectSnapshotInTx(
                  tx,
                  ownerId,
                  scanId,
                  evalRefAt,
                  preDownloadedRepoEvidence,
                );

                const canonicalBytes = Buffer.byteLength(
                  canonicalizeJson(snapshot as unknown as JsonValue),
                  'utf8',
                );
                if (canonicalBytes > MAX_SNAPSHOT_BYTES) {
                  throw new HttpError(
                    422,
                    'SNAPSHOT_TOO_LARGE',
                    `Assurance input snapshot (${canonicalBytes} bytes) exceeds maximum limit of ${MAX_SNAPSHOT_BYTES} bytes.`,
                  );
                }

                const evaluated = evaluateAssuranceFromSnapshot(snapshot);

                if (!forceReevaluate) {
                  const latestSucc = await tx.assuranceDecision.findFirst({
                    where: { scanId, status: 'SUCCEEDED' },
                    orderBy: [{ finishedAt: 'desc' }, { id: 'desc' }],
                    include: { dimensionResults: true },
                  });
                  if (
                    latestSucc &&
                    latestSucc.evidenceFingerprint === evaluated.evidenceFingerprint &&
                    latestSucc.effectivePolicyHash === effectivePolicy.effectivePolicyHash &&
                    latestSucc.algorithmVersion === ASSURANCE_ALGORITHM_VERSION
                  ) {
                    const prevRationale =
                      latestSucc.rationale && typeof latestSucc.rationale === 'object'
                        ? (latestSucc.rationale as Record<string, unknown>)
                        : {};
                    if (
                      prevRationale.scanAgeStatus === evaluated.rationale.scanAgeStatus &&
                      prevRationale.vulnDbAgeStatus === evaluated.rationale.vulnDbAgeStatus
                    ) {
                      return { decision: toDto(latestSucc), deduplicated: true };
                    }
                  }
                }

                const decisionId = randomUUID();
                await tx.assuranceDecision.create({
                  data: {
                    id: decisionId,
                    scanId,
                    policyId: effectivePolicy.policyId,
                    policyVersion: effectivePolicy.policyVersion,
                    dbPolicyHash: effectivePolicy.dbPolicyHash,
                    adapterVersion: effectivePolicy.adapterVersion,
                    effectivePolicyHash: effectivePolicy.effectivePolicyHash,
                    effectivePolicySnapshot:
                      effectivePolicy.rules as unknown as Prisma.InputJsonValue,
                    licensePolicyHash: effectivePolicy.licensePolicyHash,
                    algorithmVersion: ASSURANCE_ALGORITHM_VERSION,
                    evaluationReferenceAt: evalRefAt,
                    status: 'RUNNING',
                  },
                });

                await tx.assuranceDimensionResult.createMany({
                  data: evaluated.dimensionResults.map((d) => ({
                    id: randomUUID(),
                    scanId,
                    assuranceDecisionId: decisionId,
                    dimension: d.dimension,
                    applicability: d.applicability,
                    status: d.status,
                    mandatory: d.mandatory,
                    reasonCodes: d.reasonCodes as unknown as Prisma.InputJsonValue,
                    explanation: d.explanation,
                    metrics: d.metrics as unknown as Prisma.InputJsonValue,
                  })),
                });

                const finalized = await tx.assuranceDecision.update({
                  where: { id: decisionId },
                  data: {
                    status: 'SUCCEEDED',
                    evidenceFingerprint: evaluated.evidenceFingerprint,
                    evaluationFingerprint: evaluated.evaluationFingerprint,
                    inputSnapshot: snapshot as unknown as Prisma.InputJsonValue,
                    reliabilityTier: evaluated.reliabilityTier,
                    hasMinorOptionalMetadataGaps: evaluated.hasMinorOptionalMetadataGaps,
                    knownRiskLevel: evaluated.knownRiskLevel,
                    effectiveRiskLevel: evaluated.effectiveRiskLevel,
                    coverageStatus: evaluated.coverageStatus,
                    decisionOutcome: evaluated.decisionOutcome,
                    triggeredInvariants:
                      evaluated.triggeredInvariants as unknown as Prisma.InputJsonValue,
                    rationale: evaluated.rationale as unknown as Prisma.InputJsonValue,
                    finishedAt: new Date(),
                  },
                  include: { dimensionResults: true },
                });

                return { decision: toDto(finalized), deduplicated: false };
              },
              { isolationLevel: 'ReadCommitted', maxWait: 15_000, timeout: 20_000 },
            );
          } catch (innerErr) {
            if (
              innerErr instanceof SnapshotSbomSetChangedError &&
              attempt + 1 < MAX_SNAPSHOT_RETRIES
            ) {
              continue;
            }
            if (innerErr instanceof SnapshotSbomSetChangedError) {
              throw new HttpError(
                409,
                'SNAPSHOT_CONFLICT',
                'Scan evidence changed concurrently during assurance evaluation; please retry.',
              );
            }
            throw innerErr;
          }
        }
        throw new HttpError(409, 'SNAPSHOT_CONFLICT', 'Assurance evaluation retry limit exceeded.');
      } catch (err) {
        const errorCode = err instanceof HttpError ? err.code : 'ASSURANCE_EVALUATION_FAILED';
        const errorMessage =
          err instanceof HttpError ? err.message : 'Assurance evaluation failed.';
        const fallbackPolicy =
          preScan.project.defaultPolicy ??
          (await prisma.policy.findUnique({ where: { version: 'policy_v2' } })) ??
          (await prisma.policy.findUnique({ where: { version: 'policy_v1' } }));
        if (fallbackPolicy) {
          const eff = (() => {
            try {
              return resolveEffectivePolicy(fallbackPolicy);
            } catch {
              return null;
            }
          })();
          await prisma.assuranceDecision
            .create({
              data: {
                id: randomUUID(),
                scanId,
                policyId: fallbackPolicy.id,
                policyVersion: fallbackPolicy.version,
                dbPolicyHash: fallbackPolicy.rulesSha256,
                adapterVersion: eff?.adapterVersion ?? null,
                effectivePolicyHash: eff?.effectivePolicyHash ?? fallbackPolicy.rulesSha256,
                effectivePolicySnapshot: (eff?.rules ??
                  fallbackPolicy.rulesConfig) as Prisma.InputJsonValue,
                licensePolicyHash: eff?.licensePolicyHash ?? fallbackPolicy.rulesSha256,
                algorithmVersion: ASSURANCE_ALGORITHM_VERSION,
                evaluationReferenceAt: evalRefAt,
                status: 'FAILED',
                errorCode,
                errorMessage,
                finishedAt: new Date(),
              },
            })
            .catch(() => {});
        }
        throw err;
      }
    },

    async getLatestAssuranceDecision(ownerId, scanId) {
      const scan = await prisma.scan.findFirst({
        where: { id: scanId, project: { ownerId } },
        select: { id: true },
      });
      if (!scan) {
        throw new HttpError(404, 'SCAN_NOT_FOUND', 'Scan not found.');
      }

      const [latestSucc, latestOverall] = await Promise.all([
        prisma.assuranceDecision.findFirst({
          where: { scanId: scan.id, status: 'SUCCEEDED' },
          orderBy: [{ finishedAt: 'desc' }, { id: 'desc' }],
          include: { dimensionResults: true },
        }),
        prisma.assuranceDecision.findFirst({
          where: { scanId: scan.id },
          orderBy: [{ startedAt: 'desc' }, { id: 'desc' }],
          select: { id: true, status: true, errorCode: true, errorMessage: true, startedAt: true },
        }),
      ]);

      if (!latestSucc) {
        return {
          decision: null,
          isCurrent: false,
          staleReasons: ['NO_ASSURANCE_DECISION'],
          latestAttempt: latestOverall
            ? {
                id: latestOverall.id,
                status: latestOverall.status,
                errorCode: latestOverall.errorCode,
                errorMessage: latestOverall.errorMessage,
                startedAt: latestOverall.startedAt.toISOString(),
              }
            : null,
        };
      }

      // Compute currentness without mutating state using process-wide semaphore
      const { isCurrent, staleReasons } = await evaluateCurrentnessWithSemaphore(
        ownerId,
        scanId,
        latestSucc,
      );

      if (
        latestOverall &&
        latestOverall.id !== latestSucc.id &&
        latestOverall.status === 'FAILED'
      ) {
        staleReasons.push('LATEST_EVALUATION_ATTEMPT_FAILED');
      }

      return {
        decision: toDto(latestSucc),
        isCurrent,
        staleReasons,
        latestAttempt:
          latestOverall && latestOverall.id !== latestSucc.id
            ? {
                id: latestOverall.id,
                status: latestOverall.status,
                errorCode: latestOverall.errorCode,
                errorMessage: latestOverall.errorMessage,
                startedAt: latestOverall.startedAt.toISOString(),
              }
            : null,
      };
    },

    async listAssuranceHistory(ownerId, scanId, query) {
      const scan = await prisma.scan.findFirst({
        where: { id: scanId, project: { ownerId } },
        select: { id: true },
      });
      if (!scan) {
        throw new HttpError(404, 'SCAN_NOT_FOUND', 'Scan not found.');
      }

      const page = Math.max(1, Math.floor(query.page ?? 1));
      const limit = Math.min(100, Math.max(1, Math.floor(query.limit ?? 20)));
      const where: Prisma.AssuranceDecisionWhereInput = { scanId: scan.id };

      const [rows, total] = await Promise.all([
        prisma.assuranceDecision.findMany({
          where,
          include: { dimensionResults: true },
          orderBy: [{ startedAt: 'desc' }, { id: 'desc' }],
          skip: (page - 1) * limit,
          take: limit,
        }),
        prisma.assuranceDecision.count({ where }),
      ]);

      return {
        decisions: rows.map(toDto),
        pagination: { page, limit, total, totalPages: Math.max(1, Math.ceil(total / limit)) },
      };
    },

    async getAssuranceDecision(ownerId, scanId, decisionId) {
      const row = await prisma.assuranceDecision.findFirst({
        where: { id: decisionId, scanId, scan: { project: { ownerId } } },
        include: { dimensionResults: true },
      });
      if (!row) {
        throw new HttpError(404, 'ASSURANCE_DECISION_NOT_FOUND', 'Assurance decision not found.');
      }
      return { decision: toDto(row) };
    },

    async checkDecisionCurrentness(ownerId, scanId, decision, signal) {
      return evaluateCurrentnessWithSemaphore(ownerId, scanId, decision, signal);
    },
  };
}

export const defaultAssuranceService: AssuranceService = createAssuranceService();
