import os from 'node:os';
import { performance } from 'node:perf_hooks';
import { PHASE12_POLICY_V2_RULES } from './policyV2.js';
import { computePolicyRulesSha256 } from '../../../backend/src/lib/policyHash.js';
import { resolveEffectivePolicy } from '../../../backend/src/services/assurance.service.js';
import { evaluateBaselineA, evaluateBaselineB } from './baselines.js';
import { EXPRESS_COMMIT_SHA, EXPRESS_REPO, FIXED_REF_TIME, FRESH_TIME, buildPerfSbomContent, makeSbomInput } from './fixtures.js';
import { computeDistributionStats } from './metrics.js';
import { executeSupplyGuardPipelineLocally } from './snapshotAdapter.js';
import type { ExperimentCaseSpec } from './types.js';

export interface LocalPerfTierResult {
  readonly tier: 'SMALL' | 'MEDIUM' | 'LARGE';
  readonly componentCount: number;
  readonly edgeCount: number;
  readonly warmupExcluded: true;
  readonly repetitions: number;
  readonly supplyguardTotalMs: ReturnType<typeof computeDistributionStats>;
  readonly baselineAMs: ReturnType<typeof computeDistributionStats>;
  readonly baselineBMs: ReturnType<typeof computeDistributionStats>;
  readonly overheadOverBaselineAMs: number | null;
  readonly overheadOverBaselineBMs: number | null;
}

export function runLocalPerfSuite() {
  const policy = resolveEffectivePolicy({
    id: '00000000-0000-4000-8000-000000000002',
    version: 'policy_v2',
    rulesConfig: PHASE12_POLICY_V2_RULES,
    rulesSha256: computePolicyRulesSha256(PHASE12_POLICY_V2_RULES),
  });

  const tiers: Array<{ tier: 'SMALL' | 'MEDIUM' | 'LARGE'; count: number }> = [
    { tier: 'SMALL', count: 6 },
    { tier: 'MEDIUM', count: 100 },
    { tier: 'LARGE', count: 500 },
  ];

  const results: LocalPerfTierResult[] = [];
  for (const t of tiers) {
    const { sbomContent, grypeContent, edgeCount } = buildPerfSbomContent(t.count);
    const sbomInput = makeSbomInput(`perf-${t.tier}`, 'GENERATED', `perf-${t.tier}.json`, sbomContent);
    const spec: ExperimentCaseSpec = {
      caseId: `PERF-${t.tier}`,
      kind: 'CORE',
      baseGroupId: `PERF-${t.tier}`,
      category: 'J_ASSURANCE_MATRIX',
      title: `Local perf ${t.tier}`,
      researchQuestions: ['RQ8'],
      mandatoryResearchNotesRefs: [],
      exercisedInvariants: [],
      executionMode: 'LOCAL',
      referenceTimestamp: FIXED_REF_TIME,
      targetRepo: EXPRESS_REPO,
      targetCommitSha: EXPRESS_COMMIT_SHA,
      scanCreatedAt: FRESH_TIME,
      scanCompletedAt: FRESH_TIME,
      scanJobStatus: 'SUCCEEDED',
      sboms: [sbomInput],
      grypeReportContent: grypeContent,
      mutationDescription: 'Perf benchmark',
      expectedLayerA: {
        reliabilityTier: 'HIGH',
        knownRiskLevel: 'NONE_OBSERVED',
        effectiveRiskLevel: 'LOW',
        coverageStatus: 'COMPLETE_CURRENT',
        decisionOutcome: 'PASS',
        requiredInvariants: [],
      },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [] },
      expectedLayerC: { releaseSafety: 'PERMIT', justification: 'Perf fixture.' },
    };

    // 1 excluded warm-up
    executeSupplyGuardPipelineLocally(spec, policy);
    evaluateBaselineA(grypeContent);
    evaluateBaselineB([sbomInput], grypeContent);

    const sgTimes: number[] = [];
    const baTimes: number[] = [];
    const bbTimes: number[] = [];

    for (let rep = 0; rep < 10; rep++) {
      const t0 = performance.now();
      executeSupplyGuardPipelineLocally(spec, policy);
      sgTimes.push(performance.now() - t0);

      const t1 = performance.now();
      evaluateBaselineA(grypeContent);
      baTimes.push(performance.now() - t1);

      const t2 = performance.now();
      evaluateBaselineB([sbomInput], grypeContent);
      bbTimes.push(performance.now() - t2);
    }

    const sgStats = computeDistributionStats(sgTimes);
    const baStats = computeDistributionStats(baTimes);
    const bbStats = computeDistributionStats(bbTimes);

    results.push({
      tier: t.tier,
      componentCount: t.count,
      edgeCount,
      warmupExcluded: true,
      repetitions: 10,
      supplyguardTotalMs: sgStats,
      baselineAMs: baStats,
      baselineBMs: bbStats,
      overheadOverBaselineAMs:
        sgStats.median !== null && baStats.median !== null
          ? Number((sgStats.median - baStats.median).toFixed(3))
          : null,
      overheadOverBaselineBMs:
        sgStats.median !== null && bbStats.median !== null
          ? Number((sgStats.median - bbStats.median).toFixed(3))
          : null,
    });
  }

  return {
    environment: {
      nodeVersion: process.version,
      platform: os.platform(),
      arch: os.arch(),
      cpuModel: os.cpus()[0]?.model ?? 'unknown',
      cpuCount: os.cpus().length,
      totalMemoryGb: Number((os.totalmem() / 1024 ** 3).toFixed(2)),
    },
    tiers: results,
  };
}
