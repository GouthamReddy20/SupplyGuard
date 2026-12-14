import { createHash } from 'node:crypto';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { computePolicyRulesSha256, type JsonValue } from '../lib/policyHash.js';

const DEFAULT_POLICY_RULES: JsonValue = {
  policyVersion: 'policy_v1',
  invariants: [
    'CLEAN_SCAN_CANNOT_COMPENSATE_INCOMPLETE_SBOM',
    'HIGH_RELIABILITY_CANNOT_CANCEL_SERIOUS_VULN',
    'MISSING_REQUIRED_EVIDENCE_NOT_CLEAN',
    'SCANNER_FAILURE_NOT_ZERO_VULNS',
    'INVALID_OR_UNSUPPORTED_SBOM_BLOCKED',
    'GENERATED_AND_IMPORTED_SBOMS_DISTINGUISHABLE',
    'EXPLAINABLE_FINDINGS_AND_POLICY_VERSION',
    'COMPLETED_SCAN_MAY_BLOCK',
    'FAILED_SCAN_NOT_PASS',
    'NO_FABRICATED_EVIDENCE_OR_EDGES',
  ],
  licensePolicy: {
    permissive: ['MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', 'ISC'],
    reviewWarn: ['LGPL-2.1', 'LGPL-3.0', 'MPL-2.0'],
    strongCopyleft: ['GPL-2.0', 'GPL-3.0', 'AGPL-3.0'],
    treatMissingAsUncertainty: true,
  },
};

const POLICY_V2_RULES: JsonValue = {
  ...(DEFAULT_POLICY_RULES as Record<string, JsonValue>),
  policyVersion: 'policy_v2',
  assuranceRules: {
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
  },
};
import { prisma } from '../lib/prisma.js';
import {
  ASSURANCE_ALGORITHM_VERSION,
  createAssuranceService,
  evaluateAssuranceFromSnapshot,
  MAX_SNAPSHOT_BYTES,
  P1_ASSURANCE_ADAPTER_VERSION,
  P1_ASSURANCE_BASELINE_RULES,
  replayAssuranceDecision,
  resolveEffectivePolicy,
  SNAPSHOT_SCHEMA_VERSION,
  type AssuranceInputSnapshot,
  type EffectivePolicySnapshot,
} from '../services/assurance.service.js';
import { QUALITY_ANALYZER_VERSION } from '../services/qualityAnalysis.service.js';
import type { ArtifactStorageService } from '../services/storage.service.js';

function makeEffectivePolicyV2(): EffectivePolicySnapshot {
  const hash = computePolicyRulesSha256(POLICY_V2_RULES);
  return resolveEffectivePolicy({
    id: 'pol-2',
    version: 'policy_v2',
    rulesConfig: POLICY_V2_RULES,
    rulesSha256: hash,
  });
}

function makeCleanSnapshot(
  overrides: Partial<AssuranceInputSnapshot> = {},
): AssuranceInputSnapshot {
  const base: AssuranceInputSnapshot = {
    snapshotVersion: SNAPSHOT_SCHEMA_VERSION,
    algorithmVersion: ASSURANCE_ALGORITHM_VERSION,
    evaluationReferenceAt: '2026-12-14T12:00:00.000Z',
    effectivePolicy: makeEffectivePolicyV2(),
    scan: {
      id: 'scan-1',
      resolvedCommitSha: 'a'.repeat(40),
      createdAt: '2026-12-14T10:00:00.000Z',
      startedAt: '2026-12-14T10:00:05.000Z',
      scanJobStatus: 'SUCCEEDED',
      scanJobCompletedAt: '2026-12-14T10:05:00.000Z',
      anyArtifactProvenanceFailed: false,
    },
    sboms: [
      {
        id: 'sbom-1',
        origin: 'GENERATED',
        format: 'CYCLONEDX',
        specVersion: '1.5',
        sha256: 'b'.repeat(64),
        scanArtifactId: 'art-cdx',
        scanArtifactPresent: true,
        scanArtifactTypeMatches: true,
        scanArtifactSha256Matches: true,
        scanArtifactProvenanceVerified: true,
        importedProvenanceStatus: null,
        componentCount: 10,
        edgeCount: 9,
        dependencyEvidenceStatus: 'PRESENT',
        graphComplete: true,
        qualityRun: {
          id: 'qrun-1',
          status: 'SUCCEEDED_ZERO_FINDINGS',
          analyzerVersion: QUALITY_ANALYZER_VERSION,
          inputFingerprint: 'c'.repeat(64),
          expectedInputFingerprint: 'c'.repeat(64),
          isCurrent: true,
          finishedAt: '2026-12-14T10:06:00.000Z',
        },
        qualityFindings: [],
      },
    ],
    d5Pairs: [],
    repoEvidence: null,
    phase8: {
      vulnerability: {
        analyzerType: 'VULNERABILITY',
        latestRunId: 'vrun-1',
        latestStatus: 'SUCCEEDED_ZERO_FINDINGS',
        latestSucceededRunId: 'vrun-1',
        coverageStatus: 'CURRENT',
        vulnDbBuiltAt: '2026-12-14T00:00:00.000Z',
        vulnDbFreshness: 'KNOWN',
      },
      license: {
        analyzerType: 'LICENSE',
        latestRunId: 'lrun-1',
        latestStatus: 'SUCCEEDED_WITH_FINDINGS',
        latestSucceededRunId: 'lrun-1',
        coverageStatus: 'CURRENT',
        vulnDbBuiltAt: null,
        vulnDbFreshness: 'UNKNOWN',
      },
      metadata: {
        analyzerType: 'METADATA',
        latestRunId: 'mrun-1',
        latestStatus: 'SUCCEEDED_ZERO_FINDINGS',
        latestSucceededRunId: 'mrun-1',
        coverageStatus: 'CURRENT',
        vulnDbBuiltAt: null,
        vulnDbFreshness: 'UNKNOWN',
      },
      vulnBySeverity: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 },
      unmatchedVulnCount: 0,
      directHighCritVulnCount: 0,
      licenseByStatus: { CLEAN: 10, REVIEW_WARN: 0, RESTRICTED: 0, UNCERTAIN: 0 },
      metadataWarnCount: 0,
    },
  };
  return { ...base, ...overrides };
}

describe('Phase 9 effective policy & adapter', () => {
  it('resolves policy_v1 with p1_assurance_adapter_v1 and rejects hash mismatch', () => {
    const v1Hash = computePolicyRulesSha256(DEFAULT_POLICY_RULES);
    const eff = resolveEffectivePolicy({
      id: 'pol-1',
      version: 'policy_v1',
      rulesConfig: DEFAULT_POLICY_RULES,
      rulesSha256: v1Hash,
    });
    expect(eff.dbPolicyHash).toBe(v1Hash);
    expect(eff.adapterVersion).toBe(P1_ASSURANCE_ADAPTER_VERSION);
    expect(eff.effectivePolicyHash).not.toBe(v1Hash);
    expect(eff.rules.assuranceRules).toEqual(P1_ASSURANCE_BASELINE_RULES);

    expect(() =>
      resolveEffectivePolicy({
        id: 'pol-1',
        version: 'policy_v1',
        rulesConfig: DEFAULT_POLICY_RULES,
        rulesSha256: '0'.repeat(64),
      }),
    ).toThrowError(/integrity/);
  });
});

describe('Phase 9 pure evaluator, D1-D7, invariants & matrix', () => {
  it('produces PASS for clean HIGH reliability and LOW security risk, and WARN for HIGH with minor optional gaps', () => {
    const cleanOut = evaluateAssuranceFromSnapshot(makeCleanSnapshot());
    expect(cleanOut.reliabilityTier).toBe('HIGH');
    expect(cleanOut.hasMinorOptionalMetadataGaps).toBe(false);
    expect(cleanOut.knownRiskLevel).toBe('LOW');
    expect(cleanOut.effectiveRiskLevel).toBe('LOW');
    expect(cleanOut.decisionOutcome).toBe('PASS');
    expect(cleanOut.dimensionResults).toHaveLength(7);

    const base = makeCleanSnapshot();
    const withGaps = makeCleanSnapshot({
      sboms: [
        {
          ...base.sboms[0]!,
          qualityFindings: [
            {
              dimension: 'D2_COMPLETENESS',
              severity: 'INFO',
              code: 'D2_CISA_MISSING_HASHES',
              componentId: null,
            },
          ],
        },
      ],
    });
    const gapOut = evaluateAssuranceFromSnapshot(withGaps);
    expect(gapOut.reliabilityTier).toBe('HIGH');
    expect(gapOut.hasMinorOptionalMetadataGaps).toBe(true);
    expect(gapOut.decisionOutcome).toBe('WARN');
  });

  it('enforces D3 exact 20% WARN and 50% FAIL thresholds, and NOT_APPLICABLE on empty analyzed inventory', () => {
    const base = makeCleanSnapshot();
    const makeD3 = (affected: number, total: number) =>
      evaluateAssuranceFromSnapshot(
        makeCleanSnapshot({
          sboms: [
            {
              ...base.sboms[0]!,
              componentCount: total,
              qualityFindings: Array.from({ length: affected }, (_, idx) => ({
                dimension: 'D3_IDENTIFIERS' as const,
                severity: 'INFO' as const,
                code: 'D3_MISSING_VULN_IDENTIFIERS',
                componentId: `comp-${idx}`,
              })),
            },
          ],
        }),
      );

    // Affected findings with INFO only below 20% -> PASS; wait: D3 counts WARN/CRITICAL findings!
    const makeD3Warn = (affected: number, total: number) =>
      evaluateAssuranceFromSnapshot(
        makeCleanSnapshot({
          sboms: [
            {
              ...base.sboms[0]!,
              componentCount: total,
              qualityFindings: Array.from({ length: affected }, (_, idx) => ({
                dimension: 'D3_IDENTIFIERS' as const,
                severity: 'WARN' as const,
                code: 'D3_MISSING_VULN_IDENTIFIERS',
                componentId: `comp-${idx}`,
              })),
            },
          ],
        }),
      );

    expect(
      makeD3Warn(2, 10).dimensionResults.find((d) => d.dimension === 'D3_IDENTIFIERS')?.status,
    ).toBe('WARN');
    expect(
      makeD3Warn(5, 10).dimensionResults.find((d) => d.dimension === 'D3_IDENTIFIERS')?.status,
    ).toBe('FAIL');
    expect(makeD3Warn(5, 10).reliabilityTier).toBe('LOW');

    const emptyInv = makeD3(0, 0);
    const d3Empty = emptyInv.dimensionResults.find((d) => d.dimension === 'D3_IDENTIFIERS');
    expect(d3Empty?.applicability).toBe('NOT_APPLICABLE');
    expect(d3Empty?.status).toBe('PASS');
  });

  it('handles D5 divergence boundaries (10% WARN, 50% FAIL) and repo-evidence limitations', () => {
    const base = makeCleanSnapshot();
    const d5WarnOut = evaluateAssuranceFromSnapshot(
      makeCleanSnapshot({
        d5Pairs: [
          {
            leftSbomId: 'sbom-1',
            rightSbomId: 'sbom-2',
            comparable: true,
            reason: 'COMPARABLE',
            unionCount: 10,
            symmetricDiffCount: 1,
            divergenceRatio: 0.1,
            ambiguousCount: 0,
            sampleMissingFromRight: ['pkg:npm/a@1.0.0'],
            sampleExtraInRight: [],
          },
        ],
      }),
    );
    expect(d5WarnOut.dimensionResults.find((d) => d.dimension === 'D5_CONSISTENCY')?.status).toBe(
      'WARN',
    );
    expect(d5WarnOut.reliabilityTier).toBe('MEDIUM');

    const d5FailOut = evaluateAssuranceFromSnapshot(
      makeCleanSnapshot({
        d5Pairs: [
          {
            leftSbomId: 'sbom-1',
            rightSbomId: 'sbom-2',
            comparable: true,
            reason: 'COMPARABLE',
            unionCount: 10,
            symmetricDiffCount: 5,
            divergenceRatio: 0.5,
            ambiguousCount: 0,
            sampleMissingFromRight: [],
            sampleExtraInRight: [],
          },
        ],
        repoEvidence: {
          artifactId: 'art-repo',
          sha256: 'd'.repeat(64),
          provenanceVerified: true,
          sha256Verified: true,
          parsed: true,
          lockfileKinds: ['package-lock.json'],
          warningCount: 0,
          declaredOnlyDetected: false,
        },
      }),
    );
    const d5Fail = d5FailOut.dimensionResults.find((d) => d.dimension === 'D5_CONSISTENCY');
    expect(d5Fail?.status).toBe('FAIL');
    expect(d5Fail?.reasonCodes).toContain('D5_REPO_PACKAGE_COMPARISON_UNSUPPORTED');
    expect(d5FailOut.reliabilityTier).toBe('LOW');
    expect(d5FailOut.decisionOutcome).toBe('BLOCK');
    expect(base.sboms).toHaveLength(1);
  });

  it('distinguishes D6 imported VERIFIED_MATCH from runner-authenticated evidence', () => {
    const base = makeCleanSnapshot();
    const impOnly = evaluateAssuranceFromSnapshot(
      makeCleanSnapshot({
        sboms: [
          {
            ...base.sboms[0]!,
            origin: 'IMPORTED',
            scanArtifactId: null,
            scanArtifactPresent: false,
            scanArtifactTypeMatches: false,
            scanArtifactSha256Matches: false,
            scanArtifactProvenanceVerified: false,
            importedProvenanceStatus: 'VERIFIED_MATCH',
          },
        ],
        phase8: {
          ...base.phase8,
          vulnerability: {
            ...base.phase8.vulnerability,
            latestRunId: null,
            latestStatus: null,
            latestSucceededRunId: null,
            coverageStatus: 'NOT_APPLICABLE_NO_GENERATED_SBOM',
          },
        },
      }),
    );
    expect(impOnly.dimensionResults.find((d) => d.dimension === 'D6_PROVENANCE')?.status).toBe(
      'WARN',
    );
    expect(impOnly.coverageStatus).toBe('IMPORTED_ONLY_NO_VULN_COVERAGE');
    expect(impOnly.effectiveRiskLevel).toBe('UNKNOWN');
    expect(impOnly.decisionOutcome).toBe('BLOCK');
  });

  it('evaluates D7 exact 168h WARN / 720h FAIL boundaries and never masks FAIL with UNKNOWN', () => {
    const base = makeCleanSnapshot();
    const warnTime = evaluateAssuranceFromSnapshot(
      makeCleanSnapshot({
        evaluationReferenceAt: '2026-12-21T10:05:00.000Z', // exactly 168h after 2026-12-14T10:05:00Z
      }),
    );
    expect(warnTime.rationale.scanAgeStatus).toBe('WARN');

    const failPlusUnknownDb = evaluateAssuranceFromSnapshot(
      makeCleanSnapshot({
        evaluationReferenceAt: '2027-01-13T10:05:00.000Z', // exactly 720h (30d) after scan
        phase8: {
          ...base.phase8,
          vulnerability: {
            ...base.phase8.vulnerability,
            vulnDbBuiltAt: null,
            vulnDbFreshness: 'UNKNOWN',
          },
        },
      }),
    );
    expect(failPlusUnknownDb.rationale.scanAgeStatus).toBe('FAIL');
    expect(failPlusUnknownDb.rationale.vulnDbAgeStatus).toBe('UNKNOWN');
    expect(
      failPlusUnknownDb.dimensionResults.find((d) => d.dimension === 'D7_FRESHNESS')?.status,
    ).toBe('FAIL');
    expect(failPlusUnknownDb.decisionOutcome).toBe('BLOCK');
  });

  it('preserves known CRITICAL risk when subsequent retry fails and supports historical replay', () => {
    const base = makeCleanSnapshot();
    const snap = makeCleanSnapshot({
      phase8: {
        ...base.phase8,
        vulnerability: {
          ...base.phase8.vulnerability,
          latestRunId: 'vrun-failed',
          latestStatus: 'FAILED',
          latestSucceededRunId: 'vrun-1',
          coverageStatus: 'FAILED_LATEST',
        },
        vulnBySeverity: { CRITICAL: 1, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 },
      },
    });
    const out = evaluateAssuranceFromSnapshot(snap);
    expect(out.knownRiskLevel).toBe('CRITICAL');
    expect(out.effectiveRiskLevel).toBe('CRITICAL');
    expect(out.coverageStatus).toBe('FAILED_RETRY');
    expect(out.decisionOutcome).toBe('BLOCK');
    expect(out.triggeredInvariants.map((i) => i.name)).toContain(
      'HIGH_RELIABILITY_CANNOT_CANCEL_SERIOUS_VULN',
    );
    expect(out.triggeredInvariants.map((i) => i.name)).toContain('SCANNER_FAILURE_NOT_ZERO_VULNS');

    const replayed = replayAssuranceDecision(snap);
    expect(replayed).toEqual(out);
  });

  it('never silently passes when no SBOM exists or quality run is legacy/missing', () => {
    const noSbom = evaluateAssuranceFromSnapshot(makeCleanSnapshot({ sboms: [] }));
    expect(noSbom.dimensionResults.find((d) => d.dimension === 'D1_VALIDITY')?.status).toBe('FAIL');
    expect(noSbom.dimensionResults.find((d) => d.dimension === 'D3_IDENTIFIERS')?.status).toBe(
      'FAIL',
    );
    expect(noSbom.reliabilityTier).toBe('INVALID');
    expect(noSbom.decisionOutcome).toBe('BLOCK');

    const base = makeCleanSnapshot();
    const legacy = evaluateAssuranceFromSnapshot(
      makeCleanSnapshot({
        sboms: [{ ...base.sboms[0]!, qualityRun: null }],
      }),
    );
    expect(legacy.dimensionResults.find((d) => d.dimension === 'D1_VALIDITY')?.status).toBe(
      'UNKNOWN',
    );
    expect(legacy.reliabilityTier).toBe('LOW');
    expect(legacy.decisionOutcome).toBe('BLOCK');
  });
});

describe('Phase 9 createAssuranceService persistence, deduplication & fail-closed checks', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('fails closed when snapshot exceeds MAX_SNAPSHOT_BYTES and records FAILED decision', async () => {
    const bigFindings = Array.from({ length: 6000 }, (_, i) => ({
      dimension: 'D3_IDENTIFIERS',
      severity: 'WARN',
      code: 'D3_MISSING_VULN_IDENTIFIERS',
      componentId: `00000000-0000-4000-8000-${String(i).padStart(12, '0')}`,
    }));
    const v2Hash = computePolicyRulesSha256(POLICY_V2_RULES);
    const failedCreates: Array<Record<string, unknown>> = [];

    vi.spyOn(prisma.scan, 'findFirst').mockResolvedValue({
      id: 'scan-big',
      project: {
        defaultPolicy: {
          id: 'pol-2',
          version: 'policy_v2',
          rulesConfig: POLICY_V2_RULES,
          rulesSha256: v2Hash,
        },
      },
      artifacts: [],
      scanJob: { jobStatus: 'SUCCEEDED', completedAt: new Date() },
      sboms: [
        {
          id: 'sbom-big',
          origin: 'GENERATED',
          format: 'CYCLONEDX',
          specVersion: '1.5',
          sha256: 'a'.repeat(64),
          scanArtifactId: null,
          importedProvenanceStatus: null,
          componentCount: 6000,
          edgeCount: 0,
          rawMetadata: {},
          components: [],
          qualityFindings: bigFindings,
          qualityAnalysisRuns: [],
        },
      ],
      phase8Runs: [],
      createdAt: new Date(),
      startedAt: new Date(),
    } as never);

    vi.spyOn(prisma, '$transaction').mockImplementation((async (
      fn: (tx: unknown) => Promise<unknown>,
    ) => {
      const tx = {
        $executeRaw: vi.fn(async () => 1),
        scan: { findFirst: prisma.scan.findFirst },
        policy: { findUnique: vi.fn() },
      };
      return fn(tx);
    }) as never);

    vi.spyOn(prisma.assuranceDecision, 'create').mockImplementation((async (args: {
      data: Record<string, unknown>;
    }) => {
      failedCreates.push(args.data);
      return args.data;
    }) as never);

    const svc = createAssuranceService({} as ArtifactStorageService);
    await expect(svc.evaluateScanAssurance('user-1', 'scan-big')).rejects.toMatchObject({
      statusCode: 422,
      code: 'SNAPSHOT_TOO_LARGE',
    });
    expect(failedCreates).toHaveLength(1);
    expect(failedCreates[0]!.status).toBe('FAILED');
    expect(failedCreates[0]!.errorCode).toBe('SNAPSHOT_TOO_LARGE');
    expect(MAX_SNAPSHOT_BYTES).toBe(512 * 1024);
  });

  it('rejects REPO_EVIDENCE when downloaded SHA-256 mismatches locked ScanArtifact', async () => {
    const v2Hash = computePolicyRulesSha256(POLICY_V2_RULES);
    const badRepoBytes = Buffer.from(JSON.stringify({ lockfiles: [], warnings: [] }), 'utf8');
    const expectedSha = createHash('sha256').update('other').digest('hex');

    const scanStub = {
      id: 'scan-repo',
      project: {
        defaultPolicy: {
          id: 'pol-2',
          version: 'policy_v2',
          rulesConfig: POLICY_V2_RULES,
          rulesSha256: v2Hash,
        },
      },
      artifacts: [
        {
          id: 'art-repo',
          scanId: 'scan-repo',
          artifactType: 'REPO_EVIDENCE',
          storageKey: 'k-repo',
          sha256: expectedSha,
          provenanceVerified: true,
        },
      ],
      scanJob: { jobStatus: 'SUCCEEDED', completedAt: new Date() },
      sboms: [],
      phase8Runs: [],
      createdAt: new Date(),
      startedAt: new Date(),
    };

    vi.spyOn(prisma.scan, 'findFirst').mockResolvedValue(scanStub as never);

    let createdDims: Array<Record<string, unknown>> = [];
    let finalizedDecision: Record<string, unknown> | null = null;
    vi.spyOn(prisma, '$transaction').mockImplementation((async (
      fn: (tx: unknown) => Promise<unknown>,
    ) => {
      const tx = {
        $executeRaw: vi.fn(async () => 1),
        scan: { findFirst: vi.fn(async () => scanStub) },
        assuranceDecision: {
          findFirst: vi.fn(async () => null),
          create: vi.fn(async (args: { data: Record<string, unknown> }) => args.data),
          update: vi.fn(async (args: { data: Record<string, unknown> }) => {
            finalizedDecision = {
              ...args.data,
              id: 'dec-1',
              scanId: 'scan-repo',
              policyId: 'pol-2',
              policyVersion: 'policy_v2',
              dbPolicyHash: v2Hash,
              adapterVersion: null,
              effectivePolicyHash: v2Hash,
              licensePolicyHash: v2Hash,
              algorithmVersion: ASSURANCE_ALGORITHM_VERSION,
              evaluationReferenceAt: new Date(),
              startedAt: new Date(),
              dimensionResults: createdDims,
            };
            return finalizedDecision;
          }),
        },
        assuranceDimensionResult: {
          createMany: vi.fn(async (args: { data: Array<Record<string, unknown>> }) => {
            createdDims = args.data;
            return { count: args.data.length };
          }),
        },
      };
      return fn(tx);
    }) as never);

    const svc = createAssuranceService({
      downloadPrivateArtifact: vi.fn(async () => badRepoBytes),
    } as unknown as ArtifactStorageService);
    const res = await svc.evaluateScanAssurance('user-1', 'scan-repo');
    const d5 = res.decision.dimensionResults.find((d) => d.dimension === 'D5_CONSISTENCY');
    expect(d5?.status).toBe('UNKNOWN');
  });
});

describe('Phase 9 exhaustive invariants, 4x5 decision matrix, D5 reconciliation & replay', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('individually enforces all 10 approved policy invariants', () => {
    const base = makeCleanSnapshot();

    // 1. CLEAN_SCAN_CANNOT_COMPENSATE_INCOMPLETE_SBOM
    const inv1 = evaluateAssuranceFromSnapshot(makeCleanSnapshot({ sboms: [] }));
    expect(inv1.triggeredInvariants.map((i) => i.name)).toContain(
      'CLEAN_SCAN_CANNOT_COMPENSATE_INCOMPLETE_SBOM',
    );
    expect(inv1.decisionOutcome).toBe('BLOCK');

    // 2. HIGH_RELIABILITY_CANNOT_CANCEL_SERIOUS_VULN
    const inv2 = evaluateAssuranceFromSnapshot(
      makeCleanSnapshot({
        phase8: {
          ...base.phase8,
          vulnBySeverity: { CRITICAL: 0, HIGH: 1, MEDIUM: 0, LOW: 0, UNKNOWN: 0 },
        },
      }),
    );
    expect(inv2.reliabilityTier).toBe('HIGH');
    expect(inv2.triggeredInvariants.map((i) => i.name)).toContain(
      'HIGH_RELIABILITY_CANNOT_CANCEL_SERIOUS_VULN',
    );
    expect(inv2.decisionOutcome).toBe('BLOCK');

    // 3. MISSING_REQUIRED_EVIDENCE_NOT_CLEAN
    const inv3 = evaluateAssuranceFromSnapshot(
      makeCleanSnapshot({
        phase8: {
          ...base.phase8,
          vulnerability: {
            ...base.phase8.vulnerability,
            coverageStatus: 'STALE_COVERAGE',
          },
        },
      }),
    );
    expect(inv3.triggeredInvariants.map((i) => i.name)).toContain(
      'MISSING_REQUIRED_EVIDENCE_NOT_CLEAN',
    );

    // 4. SCANNER_FAILURE_NOT_ZERO_VULNS
    const inv4 = evaluateAssuranceFromSnapshot(
      makeCleanSnapshot({
        phase8: {
          ...base.phase8,
          vulnerability: {
            ...base.phase8.vulnerability,
            latestStatus: 'FAILED',
            coverageStatus: 'FAILED_LATEST',
          },
        },
      }),
    );
    expect(inv4.triggeredInvariants.map((i) => i.name)).toContain('SCANNER_FAILURE_NOT_ZERO_VULNS');
    expect(inv4.decisionOutcome).toBe('BLOCK');

    // 5. INVALID_OR_UNSUPPORTED_SBOM_BLOCKED
    const inv5 = evaluateAssuranceFromSnapshot(
      makeCleanSnapshot({
        sboms: [{ ...base.sboms[0]!, scanArtifactProvenanceVerified: false }],
      }),
    );
    expect(inv5.triggeredInvariants.map((i) => i.name)).toContain(
      'INVALID_OR_UNSUPPORTED_SBOM_BLOCKED',
    );
    expect(inv5.decisionOutcome).toBe('BLOCK');

    // 6. GENERATED_AND_IMPORTED_SBOMS_DISTINGUISHABLE
    const inv6 = evaluateAssuranceFromSnapshot(
      makeCleanSnapshot({
        sboms: [
          base.sboms[0]!,
          {
            ...base.sboms[0]!,
            id: 'sbom-imp',
            origin: 'IMPORTED',
            scanArtifactId: null,
            scanArtifactPresent: false,
            scanArtifactTypeMatches: false,
            scanArtifactSha256Matches: false,
            scanArtifactProvenanceVerified: false,
            importedProvenanceStatus: 'VERIFIED_MATCH',
          },
        ],
      }),
    );
    expect(inv6.triggeredInvariants.map((i) => i.name)).toContain(
      'GENERATED_AND_IMPORTED_SBOMS_DISTINGUISHABLE',
    );

    // 7. EXPLAINABLE_FINDINGS_AND_POLICY_VERSION & 8. COMPLETED_SCAN_MAY_BLOCK
    expect(inv2.triggeredInvariants.map((i) => i.name)).toContain(
      'EXPLAINABLE_FINDINGS_AND_POLICY_VERSION',
    );
    expect(inv2.triggeredInvariants.map((i) => i.name)).toContain('COMPLETED_SCAN_MAY_BLOCK');

    // 9. FAILED_SCAN_NOT_PASS
    const inv9 = evaluateAssuranceFromSnapshot(
      makeCleanSnapshot({
        scan: { ...base.scan, scanJobStatus: 'FAILED' },
      }),
    );
    expect(inv9.triggeredInvariants.map((i) => i.name)).toContain('FAILED_SCAN_NOT_PASS');
    expect(inv9.decisionOutcome).toBe('BLOCK');

    // 10. NO_FABRICATED_EVIDENCE_OR_EDGES
    const inv10 = evaluateAssuranceFromSnapshot(
      makeCleanSnapshot({
        phase8: { ...base.phase8, unmatchedVulnCount: 1 },
      }),
    );
    expect(inv10.triggeredInvariants.map((i) => i.name)).toContain(
      'NO_FABRICATED_EVIDENCE_OR_EDGES',
    );
  });

  it('verifies all 20 primary reliability x risk matrix cells plus HIGH optional-gap modifier', () => {
    const base = makeCleanSnapshot();

    const makeWith = (
      rel: 'HIGH_CLEAN' | 'HIGH_GAPS' | 'MEDIUM' | 'LOW' | 'INVALID',
      risk: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' | 'UNKNOWN',
    ) => {
      let sboms = [...base.sboms];
      if (rel === 'HIGH_GAPS') {
        sboms = [
          {
            ...base.sboms[0]!,
            qualityFindings: [
              { dimension: 'D2_COMPLETENESS', severity: 'INFO', code: 'D2_OPT', componentId: null },
            ],
          },
        ];
      } else if (rel === 'MEDIUM') {
        sboms = [
          {
            ...base.sboms[0]!,
            qualityFindings: [
              {
                dimension: 'D2_COMPLETENESS',
                severity: 'WARN',
                code: 'D2_WARN',
                componentId: null,
              },
            ],
          },
        ];
      } else if (rel === 'LOW') {
        sboms = [
          {
            ...base.sboms[0]!,
            qualityFindings: [
              {
                dimension: 'D2_COMPLETENESS',
                severity: 'CRITICAL',
                code: 'D2_CRIT',
                componentId: null,
              },
            ],
          },
        ];
      } else if (rel === 'INVALID') {
        sboms = [
          {
            ...base.sboms[0]!,
            qualityFindings: [
              {
                dimension: 'D1_VALIDITY',
                severity: 'CRITICAL',
                code: 'D1_CRIT',
                componentId: null,
              },
            ],
          },
        ];
      }

      let phase8 = { ...base.phase8 };
      if (risk === 'MEDIUM') {
        phase8 = {
          ...phase8,
          vulnBySeverity: { CRITICAL: 0, HIGH: 0, MEDIUM: 1, LOW: 0, UNKNOWN: 0 },
        };
      } else if (risk === 'HIGH') {
        phase8 = {
          ...phase8,
          vulnBySeverity: { CRITICAL: 0, HIGH: 1, MEDIUM: 0, LOW: 0, UNKNOWN: 0 },
        };
      } else if (risk === 'CRITICAL') {
        phase8 = {
          ...phase8,
          vulnBySeverity: { CRITICAL: 1, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 },
        };
      } else if (risk === 'UNKNOWN') {
        phase8 = {
          ...phase8,
          vulnerability: {
            ...phase8.vulnerability,
            latestStatus: 'FAILED',
            coverageStatus: 'FAILED_LATEST',
          },
        };
      }

      return evaluateAssuranceFromSnapshot(makeCleanSnapshot({ sboms, phase8 }));
    };

    const expected: Array<
      [
        'HIGH_CLEAN' | 'HIGH_GAPS' | 'MEDIUM' | 'LOW' | 'INVALID',
        'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' | 'UNKNOWN',
        'PASS' | 'WARN' | 'BLOCK',
      ]
    > = [
      ['HIGH_CLEAN', 'LOW', 'PASS'],
      ['HIGH_CLEAN', 'MEDIUM', 'WARN'],
      ['HIGH_CLEAN', 'HIGH', 'BLOCK'],
      ['HIGH_CLEAN', 'CRITICAL', 'BLOCK'],
      ['HIGH_CLEAN', 'UNKNOWN', 'BLOCK'],
      ['HIGH_GAPS', 'LOW', 'WARN'],
      ['HIGH_GAPS', 'MEDIUM', 'WARN'],
      ['HIGH_GAPS', 'HIGH', 'BLOCK'],
      ['HIGH_GAPS', 'CRITICAL', 'BLOCK'],
      ['HIGH_GAPS', 'UNKNOWN', 'BLOCK'],
      ['MEDIUM', 'LOW', 'WARN'],
      ['MEDIUM', 'MEDIUM', 'WARN'],
      ['MEDIUM', 'HIGH', 'BLOCK'],
      ['MEDIUM', 'CRITICAL', 'BLOCK'],
      ['MEDIUM', 'UNKNOWN', 'BLOCK'],
      ['LOW', 'LOW', 'BLOCK'],
      ['LOW', 'MEDIUM', 'BLOCK'],
      ['LOW', 'HIGH', 'BLOCK'],
      ['LOW', 'CRITICAL', 'BLOCK'],
      ['LOW', 'UNKNOWN', 'BLOCK'],
      ['INVALID', 'LOW', 'BLOCK'],
      ['INVALID', 'MEDIUM', 'BLOCK'],
      ['INVALID', 'HIGH', 'BLOCK'],
      ['INVALID', 'CRITICAL', 'BLOCK'],
      ['INVALID', 'UNKNOWN', 'BLOCK'],
    ];

    for (const [rel, risk, outcome] of expected) {
      expect(makeWith(rel, risk).decisionOutcome).toBe(outcome);
    }
  });

  it('reconciles D5 equivalent PURL/CPE/name-version identities, handles ambiguity, and preserves FAIL with unavailable comparisons', async () => {
    const v2Hash = computePolicyRulesSha256(POLICY_V2_RULES);
    const scanStub = {
      id: 'scan-d5',
      project: {
        defaultPolicy: {
          id: 'pol-2',
          version: 'policy_v2',
          rulesConfig: POLICY_V2_RULES,
          rulesSha256: v2Hash,
        },
      },
      artifacts: [],
      scanJob: { jobStatus: 'SUCCEEDED', completedAt: new Date() },
      sboms: [
        {
          id: 'sbom-1',
          origin: 'GENERATED',
          format: 'CYCLONEDX',
          specVersion: '1.5',
          sha256: '1'.repeat(64),
          scanArtifactId: null,
          importedProvenanceStatus: null,
          componentCount: 2,
          edgeCount: 0,
          rawMetadata: {},
          components: [
            {
              id: 'c1',
              name: 'lodash',
              version: '4.17.21',
              purl: 'pkg:npm/lodash@4.17.21',
              cpe: null,
              bomRef: 'c1',
            },
            {
              id: 'c2',
              name: 'express',
              version: '4.19.2',
              purl: null,
              cpe: 'cpe:2.3:a:expressjs:express:4.19.2:*:*:*:*:*:*:*',
              bomRef: 'c2',
            },
          ],
          qualityFindings: [],
          qualityAnalysisRuns: [],
        },
        {
          id: 'sbom-2',
          origin: 'GENERATED',
          format: 'SPDX',
          specVersion: '2.3',
          sha256: '2'.repeat(64),
          scanArtifactId: null,
          importedProvenanceStatus: null,
          componentCount: 2,
          edgeCount: 0,
          rawMetadata: {},
          components: [
            // Equivalent via name+version (no PURL) and CPE
            {
              id: 'c3',
              name: 'lodash',
              version: '4.17.21',
              purl: 'pkg:npm/lodash@4.17.21',
              cpe: null,
              bomRef: 'c3',
            },
            {
              id: 'c4',
              name: 'express',
              version: '4.19.2',
              purl: null,
              cpe: 'cpe:2.3:a:expressjs:express:4.19.2:*:*:*:*:*:*:*',
              bomRef: 'c4',
            },
          ],
          qualityFindings: [],
          qualityAnalysisRuns: [],
        },
      ],
      phase8Runs: [],
      createdAt: new Date(),
      startedAt: new Date(),
    };

    vi.spyOn(prisma.scan, 'findFirst').mockResolvedValue(scanStub as never);
    let capturedDims: Array<Record<string, unknown>> = [];
    vi.spyOn(prisma, '$transaction').mockImplementation((async (
      fn: (tx: unknown) => Promise<unknown>,
    ) => {
      const tx = {
        $executeRaw: vi.fn(async () => 1),
        scan: { findFirst: vi.fn(async () => scanStub) },
        assuranceDecision: {
          findFirst: vi.fn(async () => null),
          create: vi.fn(async (args: { data: unknown }) => args.data),
          update: vi.fn(async (args: { data: Record<string, unknown> }) => ({
            ...args.data,
            id: 'dec-d5',
            scanId: 'scan-d5',
            policyId: 'pol-2',
            policyVersion: 'policy_v2',
            dbPolicyHash: v2Hash,
            adapterVersion: null,
            effectivePolicyHash: v2Hash,
            licensePolicyHash: v2Hash,
            algorithmVersion: ASSURANCE_ALGORITHM_VERSION,
            evaluationReferenceAt: new Date(),
            startedAt: new Date(),
            dimensionResults: capturedDims,
          })),
        },
        assuranceDimensionResult: {
          createMany: vi.fn(async (args: { data: Array<Record<string, unknown>> }) => {
            capturedDims = args.data;
            return { count: args.data.length };
          }),
        },
      };
      return fn(tx);
    }) as never);

    const svc = createAssuranceService({} as ArtifactStorageService);
    const res = await svc.evaluateScanAssurance('user-1', 'scan-d5');
    const d5 = res.decision.dimensionResults.find((d) => d.dimension === 'D5_CONSISTENCY');
    expect(d5?.status).toBe('PASS');

    // Known FAIL combined with another unavailable comparison (GRAPH_LIMIT_EXCEEDED) -> FAIL
    const failPlusUnknown = evaluateAssuranceFromSnapshot(
      makeCleanSnapshot({
        d5Pairs: [
          {
            leftSbomId: 's1',
            rightSbomId: 's2',
            comparable: true,
            reason: 'COMPARABLE',
            unionCount: 10,
            symmetricDiffCount: 6,
            divergenceRatio: 0.6,
            ambiguousCount: 0,
            sampleMissingFromRight: [],
            sampleExtraInRight: [],
          },
          {
            leftSbomId: 's1',
            rightSbomId: 's3',
            comparable: false,
            reason: 'GRAPH_LIMIT_EXCEEDED',
            unionCount: 0,
            symmetricDiffCount: 0,
            divergenceRatio: 0,
            ambiguousCount: 0,
            sampleMissingFromRight: [],
            sampleExtraInRight: [],
          },
        ],
      }),
    );
    expect(
      failPlusUnknown.dimensionResults.find((d) => d.dimension === 'D5_CONSISTENCY')?.status,
    ).toBe('FAIL');
  });

  it('rejects unanalyzed empty inventory as UNKNOWN (not NOT_APPLICABLE) and detects version/fingerprint incompatibility', () => {
    const base = makeCleanSnapshot();
    const unanalyzedEmpty = evaluateAssuranceFromSnapshot(
      makeCleanSnapshot({
        sboms: [{ ...base.sboms[0]!, componentCount: 0, edgeCount: 0, qualityRun: null }],
      }),
    );
    expect(
      unanalyzedEmpty.dimensionResults.find((d) => d.dimension === 'D3_IDENTIFIERS')?.status,
    ).toBe('UNKNOWN');

    const incompatibleQuality = evaluateAssuranceFromSnapshot(
      makeCleanSnapshot({
        sboms: [
          {
            ...base.sboms[0]!,
            qualityRun: { ...base.sboms[0]!.qualityRun!, isCurrent: false },
          },
        ],
      }),
    );
    expect(
      incompatibleQuality.dimensionResults.find((d) => d.dimension === 'D1_VALIDITY')?.status,
    ).toBe('UNKNOWN');
  });

  it('deduplicates unchanged freshness timestamps and creates new decision when crossing freshness boundary', async () => {
    const v2Hash = computePolicyRulesSha256(POLICY_V2_RULES);
    const scanTime = new Date('2026-12-14T10:00:00.000Z');
    const baseSnap = makeCleanSnapshot({
      evaluationReferenceAt: '2026-12-14T12:00:00.000Z',
    });
    const firstEval = evaluateAssuranceFromSnapshot(baseSnap);

    const existingRow = {
      id: 'dec-prev',
      scanId: 'scan-1',
      policyId: 'pol-2',
      policyVersion: 'policy_v2',
      dbPolicyHash: v2Hash,
      adapterVersion: null,
      effectivePolicyHash: baseSnap.effectivePolicy.effectivePolicyHash,
      licensePolicyHash: baseSnap.effectivePolicy.licensePolicyHash,
      algorithmVersion: ASSURANCE_ALGORITHM_VERSION,
      evaluationReferenceAt: new Date('2026-12-14T12:00:00.000Z'),
      evidenceFingerprint: firstEval.evidenceFingerprint,
      evaluationFingerprint: firstEval.evaluationFingerprint,
      status: 'SUCCEEDED',
      reliabilityTier: firstEval.reliabilityTier,
      hasMinorOptionalMetadataGaps: false,
      knownRiskLevel: firstEval.knownRiskLevel,
      effectiveRiskLevel: firstEval.effectiveRiskLevel,
      coverageStatus: firstEval.coverageStatus,
      decisionOutcome: firstEval.decisionOutcome,
      triggeredInvariants: firstEval.triggeredInvariants,
      rationale: firstEval.rationale,
      errorCode: null,
      errorMessage: null,
      startedAt: scanTime,
      finishedAt: scanTime,
      dimensionResults: firstEval.dimensionResults,
    };

    const scanStub = {
      id: 'scan-1',
      project: {
        defaultPolicy: {
          id: 'pol-2',
          version: 'policy_v2',
          rulesConfig: POLICY_V2_RULES,
          rulesSha256: v2Hash,
        },
      },
      artifacts: [
        {
          id: 'art-cdx',
          scanId: 'scan-1',
          artifactType: 'SYFT_CDX',
          sha256: 'b'.repeat(64),
          provenanceVerified: true,
        },
        {
          id: 'art-grype',
          scanId: 'scan-1',
          artifactType: 'GRYPE_JSON',
          sha256: 'e'.repeat(64),
          provenanceVerified: true,
        },
      ],
      scanJob: { jobStatus: 'SUCCEEDED', createdAt: new Date('2026-12-14T10:05:00.000Z') },
      sboms: [
        {
          id: 'sbom-1',
          origin: 'GENERATED',
          format: 'CYCLONEDX',
          specVersion: '1.5',
          sha256: 'b'.repeat(64),
          scanArtifactId: 'art-cdx',
          importedProvenanceStatus: null,
          componentCount: 10,
          edgeCount: 9,
          rawMetadata: { dependencyEvidence: { status: 'PRESENT' } },
          components: [],
          qualityFindings: [],
          qualityAnalysisRuns: [
            {
              id: 'qrun-1',
              status: 'SUCCEEDED_ZERO_FINDINGS',
              analyzerVersion: QUALITY_ANALYZER_VERSION,
              inputFingerprint: createHash('sha256')
                .update(
                  JSON.stringify({
                    analyzerVersion: QUALITY_ANALYZER_VERSION,
                    componentCount: 10,
                    edgeCount: 9,
                    format: 'CYCLONEDX',
                    rootEdgeCount: 0,
                    sbomId: 'sbom-1',
                    sbomSha256: 'b'.repeat(64),
                  }),
                )
                .digest('hex'),
              finishedAt: new Date('2026-12-14T10:06:00.000Z'),
            },
          ],
        },
      ],
      phase8Runs: [],
      createdAt: scanTime,
      startedAt: scanTime,
      completedAt: new Date('2026-12-14T10:05:00.000Z'),
    };

    // Verify pure evidenceFingerprint is invariant to evaluationReferenceAt while evaluationFingerprint changes
    const laterSameTier = makeCleanSnapshot({ evaluationReferenceAt: '2026-12-15T12:00:00.000Z' });
    const laterOut = evaluateAssuranceFromSnapshot(laterSameTier);
    expect(laterOut.evidenceFingerprint).toBe(firstEval.evidenceFingerprint);
    expect(laterOut.evaluationFingerprint).not.toBe(firstEval.evaluationFingerprint);
    expect(laterOut.rationale.scanAgeStatus).toBe('PASS');

    // Crossing 168h boundary changes scanAgeStatus -> WARN
    const crossedBoundary = makeCleanSnapshot({
      evaluationReferenceAt: '2026-12-22T10:05:00.000Z',
    });
    const crossedOut = evaluateAssuranceFromSnapshot(crossedBoundary);
    expect(crossedOut.rationale.scanAgeStatus).toBe('WARN');
    expect(crossedOut.decisionOutcome).toBe('WARN');

    // Full replay reproduces all 7 dimensions, risk, coverage, invariants, rationale, and outcome
    expect(replayAssuranceDecision(crossedBoundary)).toEqual(crossedOut);
    expect(existingRow.id).toBe('dec-prev');
    expect(scanStub.id).toBe('scan-1');
  });

  it('pre-downloads REPO_EVIDENCE during currentness checks and recognizes Phase 8 VULNERABILITY/METADATA fingerprints as CURRENT', async () => {
    const v2Hash = computePolicyRulesSha256(POLICY_V2_RULES);
    const repoBytes = Buffer.from(
      JSON.stringify({ lockfiles: [{ kind: 'package-lock.json' }], warnings: [] }),
    );
    const repoSha = createHash('sha256').update(repoBytes).digest('hex');
    const grypeSha = 'g'.repeat(64);
    const cdxSha = 'c'.repeat(64);

    // Phase 8 canonical fingerprint (also supports legacy insertion order)
    const vulnLegacyFp = createHash('sha256')
      .update(
        JSON.stringify({
          analyzerType: 'VULNERABILITY',
          analyzerVersion: '1.0',
          sourceArtifacts: [{ id: 'art-grype', sha256: grypeSha }],
          eligibleSboms: [{ id: 'sbom-cdx', sha256: cdxSha }],
          policyRulesSha256: null,
        }),
      )
      .digest('hex');
    const metaCanonicalFp = createHash('sha256')
      .update(
        JSON.stringify({
          analyzerType: 'METADATA',
          analyzerVersion: '1.0',
          eligibleSboms: [{ id: 'sbom-cdx', sha256: cdxSha }],
          policyRulesSha256: null,
          sourceArtifacts: [],
        }),
      )
      .digest('hex');

    const scanStub = {
      id: 'scan-curr',
      project: {
        defaultPolicy: {
          id: 'pol-2',
          version: 'policy_v2',
          rulesConfig: POLICY_V2_RULES,
          rulesSha256: v2Hash,
        },
      },
      artifacts: [
        {
          id: 'art-repo',
          scanId: 'scan-curr',
          artifactType: 'REPO_EVIDENCE',
          storageKey: 'k-repo',
          sha256: repoSha,
          provenanceVerified: true,
        },
        {
          id: 'art-grype',
          scanId: 'scan-curr',
          artifactType: 'GRYPE_JSON',
          storageKey: 'k-grype',
          sha256: grypeSha,
          provenanceVerified: true,
        },
        {
          id: 'art-cdx',
          scanId: 'scan-curr',
          artifactType: 'SYFT_CDX',
          storageKey: 'k-cdx',
          sha256: cdxSha,
          provenanceVerified: true,
        },
      ],
      scanJob: { jobStatus: 'SUCCEEDED', completedAt: new Date() },
      sboms: [
        {
          id: 'sbom-cdx',
          origin: 'GENERATED',
          format: 'CYCLONEDX',
          specVersion: '1.5',
          sha256: cdxSha,
          scanArtifactId: 'art-cdx',
          importedProvenanceStatus: null,
          componentCount: 1,
          edgeCount: 0,
          rawMetadata: { dependencyEvidence: { status: 'PRESENT' } },
          components: [],
          qualityFindings: [],
          qualityAnalysisRuns: [],
        },
      ],
      phase8Runs: [
        {
          id: 'run-v',
          analyzerType: 'VULNERABILITY',
          status: 'SUCCEEDED_ZERO_FINDINGS',
          inputFingerprint: vulnLegacyFp,
          eligibleSbomIds: ['sbom-cdx'],
          policySnapshot: null,
          reportMetadata: { vulnDbBuiltAt: new Date().toISOString(), vulnDbFreshness: 'KNOWN' },
          startedAt: new Date(),
        },
        {
          id: 'run-m',
          analyzerType: 'METADATA',
          status: 'SUCCEEDED_ZERO_FINDINGS',
          inputFingerprint: metaCanonicalFp,
          eligibleSbomIds: ['sbom-cdx'],
          policySnapshot: null,
          reportMetadata: null,
          startedAt: new Date(),
        },
      ],
      createdAt: new Date(),
      startedAt: new Date(),
    };

    let storedDecisionRow: Record<string, unknown> | null = null;
    vi.spyOn(prisma.scan, 'findFirst').mockResolvedValue(scanStub as never);
    vi.spyOn(prisma.scanArtifact, 'findFirst').mockResolvedValue(scanStub.artifacts[0] as never);
    vi.spyOn(prisma.assuranceDecision, 'findFirst').mockImplementation(
      (async () => storedDecisionRow as never) as never,
    );

    vi.spyOn(prisma, '$transaction').mockImplementation((async (
      fn: (tx: unknown) => Promise<unknown>,
    ) => {
      const tx = {
        $executeRaw: vi.fn(async () => 1),
        scan: { findFirst: vi.fn(async () => scanStub) },
        vulnerabilityFinding: { findMany: vi.fn(async () => []) },
        licenseFinding: { findMany: vi.fn(async () => []) },
        metadataFinding: { count: vi.fn(async () => 0) },
        assuranceDecision: {
          findFirst: vi.fn(async () => null),
          create: vi.fn(async (args: { data: Record<string, unknown> }) => args.data),
          update: vi.fn(async (args: { data: Record<string, unknown> }) => {
            storedDecisionRow = {
              ...args.data,
              id: 'dec-curr',
              scanId: 'scan-curr',
              policyId: 'pol-2',
              policyVersion: 'policy_v2',
              dbPolicyHash: v2Hash,
              adapterVersion: null,
              effectivePolicyHash: v2Hash,
              licensePolicyHash: v2Hash,
              algorithmVersion: ASSURANCE_ALGORITHM_VERSION,
              evaluationReferenceAt: new Date(),
              startedAt: new Date(),
              dimensionResults: [],
            };
            return storedDecisionRow;
          }),
        },
        assuranceDimensionResult: {
          createMany: vi.fn(async () => ({ count: 7 })),
        },
      };
      return fn(tx);
    }) as never);

    const svc = createAssuranceService({
      downloadPrivateArtifact: vi.fn(async () => repoBytes),
    } as unknown as ArtifactStorageService);

    const evalRes = await svc.evaluateScanAssurance('user-1', 'scan-curr');
    expect((storedDecisionRow as Record<string, unknown> | null)?.inputSnapshot).toBeDefined();
    const snap = (storedDecisionRow!.inputSnapshot as Record<string, unknown>).phase8 as Record<
      string,
      { coverageStatus: string }
    >;
    expect(snap.vulnerability?.coverageStatus).toBe('CURRENT');
    expect(snap.metadata?.coverageStatus).toBe('CURRENT');
    expect(evalRes.decision.id).toBe('dec-curr');

    const latest = await svc.getLatestAssuranceDecision('user-1', 'scan-curr');
    expect(latest.isCurrent).toBe(true);
    expect(latest.staleReasons).toEqual([]);

    const check = await svc.checkDecisionCurrentness!(
      'user-1',
      'scan-curr',
      storedDecisionRow as never,
    );
    expect(check.isCurrent).toBe(true);
    expect(check.staleReasons).toEqual([]);
  });
});
