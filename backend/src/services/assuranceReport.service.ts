import type {
  AssuranceOutcome,
  DimensionApplicability,
  DimensionStatus,
  KnownRiskLevel,
  QualityDimension,
  ReliabilityTier,
  ScanLifecycleStatus,
  SecurityRiskLevel,
} from '@prisma/client';
import { prisma } from '../lib/prisma.js';
import { HttpError } from '../middleware/errorHandler.js';
import {
  defaultAssuranceService,
  type AssuranceDecisionDto,
  type AssuranceInputSnapshot,
  type AssuranceService,
  type TriggeredInvariant,
} from './assurance.service.js';

export const REPORT_VERSION = '1.0';
export const RECOMMENDATION_MAPPER_VERSION = '1.0';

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
    readonly dimension: QualityDimension;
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

export function buildDeterministicRecommendations(params: {
  readonly dimensionResults: ReadonlyArray<{
    dimension: QualityDimension;
    applicability: DimensionApplicability;
    status: DimensionStatus;
    reasonCodes: readonly string[];
  }>;
  readonly triggeredInvariants: readonly TriggeredInvariant[];
  readonly snapshot: AssuranceInputSnapshot;
}): RecommendationDto[] {
  const map = new Map<string, RecommendationDto>();
  const add = (rec: RecommendationDto) => {
    if (!map.has(rec.code)) map.set(rec.code, rec);
  };

  for (const dim of params.dimensionResults) {
    if (dim.applicability === 'NOT_APPLICABLE' || dim.status === 'PASS') continue;

    if (dim.dimension === 'D1_VALIDITY') {
      add({
        code: 'REC_D1_ENSURE_VALID_SBOM',
        severity: dim.status === 'FAIL' ? 'BLOCK' : 'WARN',
        title: 'Provide and validate a compliant CycloneDX or SPDX SBOM',
        guidance:
          'Generate SBOMs from the trusted runner or import a schema-valid CycloneDX 1.4–1.6 / SPDX 2.2–2.3 JSON document and run Quality Analysis.',
        evidenceRefs: ['D1_VALIDITY', ...dim.reasonCodes],
        isAdvisoryGuidanceOnly: true,
      });
    } else if (dim.dimension === 'D2_COMPLETENESS') {
      add({
        code: 'REC_D2_COMPLETE_NTIA_ELEMENTS',
        severity: dim.status === 'FAIL' ? 'BLOCK' : 'WARN',
        title: 'Address missing NTIA/CISA SBOM completeness elements',
        guidance:
          'Ensure SBOM authors, timestamps, suppliers, and component versions are populated and re-run Quality Analysis.',
        evidenceRefs: ['D2_COMPLETENESS', ...dim.reasonCodes],
        isAdvisoryGuidanceOnly: true,
      });
    } else if (dim.dimension === 'D3_IDENTIFIERS') {
      add({
        code: 'REC_D3_IMPROVE_COMPONENT_IDENTIFIERS',
        severity: dim.status === 'FAIL' ? 'BLOCK' : 'WARN',
        title: 'Resolve missing or malformed component PURL/CPE identifiers',
        guidance:
          'Enrich components with valid Package URLs (PURL) or CPEs so vulnerability matching coverage is reliable.',
        evidenceRefs: ['D3_IDENTIFIERS', ...dim.reasonCodes],
        isAdvisoryGuidanceOnly: true,
      });
    } else if (dim.dimension === 'D4_GRAPH') {
      add({
        code: 'REC_D4_RESOLVE_DEPENDENCY_GRAPH',
        severity: dim.status === 'FAIL' ? 'BLOCK' : 'WARN',
        title: 'Resolve incomplete or ambiguous dependency relationships',
        guidance:
          'Inspect SBOM dependency relationships, unresolved references, and build or lockfile evidence so direct and transitive dependency edges are complete and verifiable.',
        evidenceRefs: ['D4_GRAPH', ...dim.reasonCodes],
        isAdvisoryGuidanceOnly: true,
      });
    } else if (dim.dimension === 'D5_CONSISTENCY') {
      add({
        code: 'REC_D5_INVESTIGATE_SBOM_DIVERGENCE',
        severity: dim.status === 'FAIL' ? 'BLOCK' : 'WARN',
        title: 'Investigate cross-source SBOM inventory divergence',
        guidance:
          'Review differences between generated CycloneDX/SPDX or verified imported SBOM inventories for the target commit.',
        evidenceRefs: ['D5_CONSISTENCY', ...dim.reasonCodes],
        isAdvisoryGuidanceOnly: true,
      });
    } else if (dim.dimension === 'D6_PROVENANCE') {
      add({
        code: 'REC_D6_ESTABLISH_TRUSTED_PROVENANCE',
        severity: dim.status === 'FAIL' ? 'BLOCK' : 'WARN',
        title: 'Verify SBOM and runner artifact provenance',
        guidance:
          'Prefer runner-generated SBOMs with verified GitHub Actions provenance; verify or replace unverified/mismatched imported SBOMs.',
        evidenceRefs: ['D6_PROVENANCE', ...dim.reasonCodes],
        isAdvisoryGuidanceOnly: true,
      });
    } else if (dim.dimension === 'D7_FRESHNESS') {
      add({
        code: 'REC_D7_REFRESH_STALE_EVIDENCE',
        severity: dim.status === 'FAIL' ? 'BLOCK' : 'WARN',
        title: 'Re-run scan and vulnerability analysis to refresh stale evidence',
        guidance:
          'Scan or vulnerability database age exceeded policy thresholds or is unknown; queue a fresh scan and run Grype analysis.',
        evidenceRefs: ['D7_FRESHNESS', ...dim.reasonCodes],
        isAdvisoryGuidanceOnly: true,
      });
    }
  }

  const p8 = params.snapshot.phase8;
  if (p8.vulnBySeverity.CRITICAL > 0 || p8.vulnBySeverity.HIGH > 0) {
    add({
      code: 'REC_VULN_TRIAGE_SEVERE',
      severity: 'BLOCK',
      title: 'Triage and remediate CRITICAL/HIGH vulnerability findings',
      guidance: `Snapshot recorded ${p8.vulnBySeverity.CRITICAL} CRITICAL and ${p8.vulnBySeverity.HIGH} HIGH vulnerability records (${p8.directHighCritVulnCount} direct, ${p8.unmatchedVulnCount} unmatched). Inspect current vulnerability findings for fix availability.`,
      evidenceRefs: ['PHASE8_VULNERABILITY'],
      isAdvisoryGuidanceOnly: true,
    });
  } else if (p8.vulnBySeverity.MEDIUM > 0) {
    add({
      code: 'REC_VULN_REVIEW_MEDIUM',
      severity: 'WARN',
      title: 'Review MEDIUM severity vulnerability findings',
      guidance: `Snapshot recorded ${p8.vulnBySeverity.MEDIUM} MEDIUM vulnerability records. Evaluate applicable fixes in the Vulnerability dashboard.`,
      evidenceRefs: ['PHASE8_VULNERABILITY'],
      isAdvisoryGuidanceOnly: true,
    });
  }

  if (
    p8.vulnerability.coverageStatus !== 'CURRENT' ||
    p8.license.coverageStatus !== 'CURRENT' ||
    p8.metadata.coverageStatus !== 'CURRENT'
  ) {
    add({
      code: 'REC_PHASE8_COMPLETE_ANALYZER_COVERAGE',
      severity: 'BLOCK',
      title: 'Execute or re-run incomplete Phase 8 analyzers',
      guidance:
        'One or more Phase 8 analyzers (Vulnerability, License, Metadata) are never-run, failed, partial, or stale relative to current SBOMs.',
      evidenceRefs: ['PHASE8_COVERAGE'],
      isAdvisoryGuidanceOnly: true,
    });
  }

  if (p8.licenseByStatus.RESTRICTED > 0) {
    add({
      code: 'REC_LIC_REVIEW_RESTRICTED',
      severity: 'BLOCK',
      title: 'Review RESTRICTED license findings under active policy',
      guidance: `Snapshot recorded ${p8.licenseByStatus.RESTRICTED} RESTRICTED license component(s). Review obligations under OSS_REVIEW policy.`,
      evidenceRefs: ['PHASE8_LICENSE'],
      isAdvisoryGuidanceOnly: true,
    });
  }
  if (p8.licenseByStatus.UNCERTAIN > 0 || p8.licenseByStatus.REVIEW_WARN > 0) {
    add({
      code: 'REC_LIC_CLARIFY_UNCERTAIN_OR_WARN',
      severity: 'WARN',
      title: 'Clarify UNCERTAIN or REVIEW_WARN license expressions',
      guidance: `Snapshot recorded ${p8.licenseByStatus.UNCERTAIN} UNCERTAIN and ${p8.licenseByStatus.REVIEW_WARN} REVIEW_WARN license findings.`,
      evidenceRefs: ['PHASE8_LICENSE'],
      isAdvisoryGuidanceOnly: true,
    });
  }

  const sevRank: Record<'BLOCK' | 'WARN' | 'INFO', number> = { BLOCK: 0, WARN: 1, INFO: 2 };
  return Array.from(map.values()).sort((a, b) => {
    const sr = sevRank[a.severity] - sevRank[b.severity];
    return sr !== 0 ? sr : a.code.localeCompare(b.code);
  });
}

export interface AssuranceReportService {
  getAssuranceReport(
    ownerId: string,
    scanId: string,
    decisionId: string,
  ): Promise<AssuranceReportDto>;
  compareAssuranceDecisions(
    ownerId: string,
    leftDecisionId: string,
    rightDecisionId: string,
  ): Promise<AssuranceComparisonDto>;
}

export function createAssuranceReportService(
  assuranceService: AssuranceService = defaultAssuranceService,
): AssuranceReportService {
  return {
    async getAssuranceReport(ownerId, scanId, decisionId) {
      const row = await prisma.assuranceDecision.findFirst({
        where: { id: decisionId, scanId, scan: { project: { ownerId } } },
        include: {
          dimensionResults: true,
          scan: { include: { project: true } },
        },
      });
      if (!row) {
        throw new HttpError(404, 'ASSURANCE_DECISION_NOT_FOUND', 'Assurance decision not found.');
      }
      if (row.status !== 'SUCCEEDED' || !row.inputSnapshot) {
        throw new HttpError(
          409,
          'ASSURANCE_DECISION_NOT_FINALIZED',
          `Assurance decision is ${row.status}; only SUCCEEDED decisions can generate reports.`,
        );
      }

      const snap = row.inputSnapshot as unknown as AssuranceInputSnapshot;
      const currentnessCheck = assuranceService.checkDecisionCurrentness
        ? await assuranceService.checkDecisionCurrentness(ownerId, scanId, row)
        : { isCurrent: false, staleReasons: ['CURRENTNESS_CHECK_UNAVAILABLE'] };

      const decisionDto: AssuranceDecisionDto = {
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

      const recommendations = buildDeterministicRecommendations({
        dimensionResults: decisionDto.dimensionResults,
        triggeredInvariants: decisionDto.triggeredInvariants,
        snapshot: snap,
      });

      const limitations = [
        'Provisional numerical thresholds (D3, D5, D7) are engineering baselines awaiting Phase 12 calibration.',
        'Trusted collector repo-evidence.json does not provide package-level declared dependency lists; D5 repo package comparison is unsupported.',
        'Historical report contents derive exclusively from the immutable AssuranceDecision snapshot at evaluation time.',
      ];

      return {
        reportVersion: REPORT_VERSION,
        recommendationMapperVersion: RECOMMENDATION_MAPPER_VERSION,
        generatedAt: new Date().toISOString(),
        project: {
          id: row.scan.project.id,
          name: row.scan.project.name,
          repoOwner: row.scan.project.repoOwner,
          repoName: row.scan.project.repoName,
        },
        scan: {
          id: row.scan.id,
          requestedRef: row.scan.requestedRef,
          resolvedCommitSha: row.scan.resolvedCommitSha,
          lifecycleStatus: row.scan.lifecycleStatus,
          createdAt: row.scan.createdAt.toISOString(),
        },
        decision: decisionDto,
        currentness: {
          isCurrent: currentnessCheck.isCurrent,
          staleReasons: currentnessCheck.staleReasons,
          checkedAt: new Date().toISOString(),
        },
        snapshotSummary: {
          sbomCount: snap.sboms.length,
          phase8: {
            vulnerabilityCoverage: snap.phase8.vulnerability.coverageStatus,
            licenseCoverage: snap.phase8.license.coverageStatus,
            metadataCoverage: snap.phase8.metadata.coverageStatus,
            vulnDbFreshness: snap.phase8.vulnerability.vulnDbFreshness,
            vulnDbBuiltAt: snap.phase8.vulnerability.vulnDbBuiltAt,
          },
          vulnBySeverity: snap.phase8.vulnBySeverity,
          unmatchedVulnCount: snap.phase8.unmatchedVulnCount,
          directHighCritVulnCount: snap.phase8.directHighCritVulnCount,
          licenseByStatus: snap.phase8.licenseByStatus,
          metadataWarnCount: snap.phase8.metadataWarnCount,
        },
        recommendations,
        limitations,
      };
    },

    async compareAssuranceDecisions(ownerId, leftDecisionId, rightDecisionId) {
      if (leftDecisionId === rightDecisionId) {
        throw new HttpError(400, 'INVALID_COMPARISON', 'Cannot compare a decision with itself.');
      }

      const [left, right] = await Promise.all([
        prisma.assuranceDecision.findFirst({
          where: { id: leftDecisionId, scan: { project: { ownerId } } },
          include: { dimensionResults: true, scan: { select: { projectId: true } } },
        }),
        prisma.assuranceDecision.findFirst({
          where: { id: rightDecisionId, scan: { project: { ownerId } } },
          include: { dimensionResults: true, scan: { select: { projectId: true } } },
        }),
      ]);

      if (!left || !right) {
        throw new HttpError(404, 'ASSURANCE_DECISION_NOT_FOUND', 'Assurance decision not found.');
      }
      if (left.scan.projectId !== right.scan.projectId) {
        throw new HttpError(
          404,
          'CROSS_PROJECT_COMPARISON_FORBIDDEN',
          'Decisions must belong to the same owned project.',
        );
      }
      if (left.status !== 'SUCCEEDED' || right.status !== 'SUCCEEDED') {
        throw new HttpError(
          409,
          'ASSURANCE_DECISION_NOT_FINALIZED',
          'Only SUCCEEDED assurance decisions can be compared.',
        );
      }

      const mapDto = (r: typeof left): AssuranceDecisionDto => ({
        id: r.id,
        scanId: r.scanId,
        policyId: r.policyId,
        policyVersion: r.policyVersion,
        dbPolicyHash: r.dbPolicyHash,
        adapterVersion: r.adapterVersion,
        effectivePolicyHash: r.effectivePolicyHash,
        licensePolicyHash: r.licensePolicyHash,
        algorithmVersion: r.algorithmVersion,
        evaluationReferenceAt: r.evaluationReferenceAt.toISOString(),
        evidenceFingerprint: r.evidenceFingerprint,
        evaluationFingerprint: r.evaluationFingerprint,
        status: r.status,
        reliabilityTier: r.reliabilityTier as ReliabilityTier | null,
        hasMinorOptionalMetadataGaps: r.hasMinorOptionalMetadataGaps,
        knownRiskLevel: r.knownRiskLevel as KnownRiskLevel | null,
        effectiveRiskLevel: r.effectiveRiskLevel as SecurityRiskLevel | null,
        coverageStatus: r.coverageStatus,
        decisionOutcome: r.decisionOutcome as AssuranceOutcome | null,
        triggeredInvariants: (r.triggeredInvariants as TriggeredInvariant[] | null) ?? [],
        rationale: (r.rationale as Record<string, unknown> | null) ?? null,
        dimensionResults: [...r.dimensionResults]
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
        errorCode: r.errorCode,
        errorMessage: r.errorMessage,
        startedAt: r.startedAt.toISOString(),
        finishedAt: r.finishedAt?.toISOString() ?? null,
      });

      const leftMap = new Map(left.dimensionResults.map((d) => [d.dimension, d.status]));
      const rightMap = new Map(right.dimensionResults.map((d) => [d.dimension, d.status]));
      const dims: QualityDimension[] = [
        'D1_VALIDITY',
        'D2_COMPLETENESS',
        'D3_IDENTIFIERS',
        'D4_GRAPH',
        'D5_CONSISTENCY',
        'D6_PROVENANCE',
        'D7_FRESHNESS',
      ];
      const dimensionDeltas = dims.map((dim) => {
        const ls = leftMap.get(dim) ?? null;
        const rs = rightMap.get(dim) ?? null;
        return { dimension: dim, leftStatus: ls, rightStatus: rs, changed: ls !== rs };
      });

      const policyOrAlgorithmChanged =
        left.effectivePolicyHash !== right.effectivePolicyHash ||
        left.algorithmVersion !== right.algorithmVersion;
      const comparabilityNotes: string[] = [];
      if (policyOrAlgorithmChanged) {
        comparabilityNotes.push(
          'Effective policy hash or assurance algorithm version differs between decisions; direct outcome comparison may reflect policy changes.',
        );
      }
      comparabilityNotes.push(
        'Aggregate vulnerability count differences do not prove specific CVEs were remediated without component-level inspection.',
      );

      const leftSnap = left.inputSnapshot as unknown as AssuranceInputSnapshot | null;
      const rightSnap = right.inputSnapshot as unknown as AssuranceInputSnapshot | null;

      return {
        leftDecisionId: left.id,
        rightDecisionId: right.id,
        sameScan: left.scanId === right.scanId,
        policyOrAlgorithmChanged,
        comparabilityNotes,
        left: mapDto(left),
        right: mapDto(right),
        dimensionDeltas,
        riskSummaryDelta: {
          leftVulnBySeverity: leftSnap?.phase8?.vulnBySeverity ?? null,
          rightVulnBySeverity: rightSnap?.phase8?.vulnBySeverity ?? null,
          leftLicenseByStatus: leftSnap?.phase8?.licenseByStatus ?? null,
          rightLicenseByStatus: rightSnap?.phase8?.licenseByStatus ?? null,
        },
      };
    },
  };
}

export const defaultAssuranceReportService: AssuranceReportService = createAssuranceReportService();
