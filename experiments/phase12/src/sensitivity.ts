import { PHASE12_POLICY_V2_RULES } from './policyV2.js';
import { computePolicyRulesSha256 } from '../../../backend/src/lib/policyHash.js';
import {
  P1_ASSURANCE_BASELINE_RULES,
  resolveEffectivePolicy,
} from '../../../backend/src/services/assurance.service.js';
import { computeMulticlassMetrics, makeRatio } from './metrics.js';
import { executeSupplyGuardPipelineLocally } from './snapshotAdapter.js';
import type { BaselineDecision, ExperimentCaseSpec } from './types.js';

export const SENSITIVITY_SPLIT_SEED = 20261216;

function mulberry32(seed: number): () => number {
  let t = seed >>> 0;
  return () => {
    t += 0x6d2b79f5;
    let r = Math.imul(t ^ (t >>> 15), 1 | t);
    r ^= r + Math.imul(r ^ (r >>> 7), 61 | r);
    return ((r ^ (r >>> 14)) >>> 0) / 4294967296;
  };
}

export function splitCasesByBaseGroup(
  cases: readonly ExperimentCaseSpec[],
  seed = SENSITIVITY_SPLIT_SEED,
): {
  readonly seed: number;
  readonly algorithm: string;
  readonly calibrationGroupIds: readonly string[];
  readonly heldOutGroupIds: readonly string[];
  readonly calibrationCases: readonly ExperimentCaseSpec[];
  readonly heldOutCases: readonly ExperimentCaseSpec[];
} {
  const groupIds = Array.from(new Set(cases.map((c) => c.baseGroupId))).sort();
  const rng = mulberry32(seed);
  const shuffled = [...groupIds];
  for (let i = shuffled.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    [shuffled[i], shuffled[j]] = [shuffled[j]!, shuffled[i]!];
  }
  const mid = Math.ceil(shuffled.length / 2);
  const calSet = new Set(shuffled.slice(0, mid));
  const heldSet = new Set(shuffled.slice(mid));

  return {
    seed,
    algorithm: 'GROUPED_BASE_FIXTURE_MULBERRY32_50_50',
    calibrationGroupIds: Array.from(calSet).sort(),
    heldOutGroupIds: Array.from(heldSet).sort(),
    calibrationCases: cases.filter((c) => calSet.has(c.baseGroupId)),
    heldOutCases: cases.filter((c) => heldSet.has(c.baseGroupId)),
  };
}

export interface SensitivityGridPoint {
  readonly parameter: string;
  readonly candidateValue: number;
  readonly isProductionDefault: boolean;
  readonly subset: 'CALIBRATION' | 'HELD_OUT';
  readonly caseCount: number;
  readonly decisionAgreement: string;
  readonly unsafeAcceptanceRate: string;
  readonly overBlockingRate: string;
  readonly thresholdStability: string;
  readonly flippedCaseIds: readonly string[];
}

function mapSafetyToDecision(s: ExperimentCaseSpec['expectedLayerC']['releaseSafety']): BaselineDecision | null {
  if (s === 'PERMIT') return 'PASS';
  if (s === 'REVIEW') return 'WARN';
  if (s === 'PREVENT') return 'BLOCK';
  return null;
}

function buildExperimentalPolicy(overrides: {
  d3Warn?: number;
  d3Block?: number;
  d5Warn?: number;
  d5Block?: number;
  d7WarnHours?: number;
  d7BlockHours?: number;
}) {
  const baseRules = PHASE12_POLICY_V2_RULES as Record<string, unknown>;
  const rules = {
    ...baseRules,
    assuranceRules: {
      ...P1_ASSURANCE_BASELINE_RULES,
      d3: {
        warnMissingOrMalformedRatio:
          overrides.d3Warn ?? P1_ASSURANCE_BASELINE_RULES.d3.warnMissingOrMalformedRatio,
        blockMissingOrMalformedRatio:
          overrides.d3Block ?? P1_ASSURANCE_BASELINE_RULES.d3.blockMissingOrMalformedRatio,
      },
      d5: {
        warnDivergenceRatio:
          overrides.d5Warn ?? P1_ASSURANCE_BASELINE_RULES.d5.warnDivergenceRatio,
        blockDivergenceRatio:
          overrides.d5Block ?? P1_ASSURANCE_BASELINE_RULES.d5.blockDivergenceRatio,
      },
      freshness: {
        warnScanAgeHours:
          overrides.d7WarnHours ?? P1_ASSURANCE_BASELINE_RULES.freshness.warnScanAgeHours,
        blockScanAgeHours:
          overrides.d7BlockHours ?? P1_ASSURANCE_BASELINE_RULES.freshness.blockScanAgeHours,
        warnVulnDbAgeHours:
          overrides.d7WarnHours ?? P1_ASSURANCE_BASELINE_RULES.freshness.warnVulnDbAgeHours,
        blockVulnDbAgeHours:
          overrides.d7BlockHours ?? P1_ASSURANCE_BASELINE_RULES.freshness.blockVulnDbAgeHours,
      },
    },
  };
  return resolveEffectivePolicy({
    id: '00000000-0000-4000-8000-000000000002',
    version: 'policy_v2',
    rulesConfig: rules as never,
    rulesSha256: computePolicyRulesSha256(rules as never),
  });
}

export function runThresholdSensitivitySuite(cases: readonly ExperimentCaseSpec[]) {
  const split = splitCasesByBaseGroup(cases);
  const baselineByCaseId = new Map<string, BaselineDecision>();
  for (const c of cases) {
    const out = executeSupplyGuardPipelineLocally(c).assurance.decisionOutcome;
    if (out) baselineByCaseId.set(c.caseId, out);
  }

  const candidates: Array<{
    parameter: string;
    candidateValue: number;
    isProductionDefault: boolean;
    overrides: Parameters<typeof buildExperimentalPolicy>[0];
  }> = [
    { parameter: 'd3.warnMissingOrMalformedRatio', candidateValue: 0.1, isProductionDefault: false, overrides: { d3Warn: 0.1 } },
    { parameter: 'd3.warnMissingOrMalformedRatio', candidateValue: 0.2, isProductionDefault: true, overrides: { d3Warn: 0.2 } },
    { parameter: 'd3.warnMissingOrMalformedRatio', candidateValue: 0.3, isProductionDefault: false, overrides: { d3Warn: 0.3 } },
    { parameter: 'd3.blockMissingOrMalformedRatio', candidateValue: 0.4, isProductionDefault: false, overrides: { d3Block: 0.4 } },
    { parameter: 'd3.blockMissingOrMalformedRatio', candidateValue: 0.5, isProductionDefault: true, overrides: { d3Block: 0.5 } },
    { parameter: 'd3.blockMissingOrMalformedRatio', candidateValue: 0.6, isProductionDefault: false, overrides: { d3Block: 0.6 } },
    { parameter: 'd5.warnDivergenceRatio', candidateValue: 0.05, isProductionDefault: false, overrides: { d5Warn: 0.05 } },
    { parameter: 'd5.warnDivergenceRatio', candidateValue: 0.1, isProductionDefault: true, overrides: { d5Warn: 0.1 } },
    { parameter: 'd5.warnDivergenceRatio', candidateValue: 0.2, isProductionDefault: false, overrides: { d5Warn: 0.2 } },
    { parameter: 'd5.blockDivergenceRatio', candidateValue: 0.4, isProductionDefault: false, overrides: { d5Block: 0.4 } },
    { parameter: 'd5.blockDivergenceRatio', candidateValue: 0.5, isProductionDefault: true, overrides: { d5Block: 0.5 } },
    { parameter: 'd5.blockDivergenceRatio', candidateValue: 0.6, isProductionDefault: false, overrides: { d5Block: 0.6 } },
    { parameter: 'freshness.warnHours', candidateValue: 72, isProductionDefault: false, overrides: { d7WarnHours: 72 } },
    { parameter: 'freshness.warnHours', candidateValue: 168, isProductionDefault: true, overrides: { d7WarnHours: 168 } },
    { parameter: 'freshness.warnHours', candidateValue: 336, isProductionDefault: false, overrides: { d7WarnHours: 336 } },
    { parameter: 'freshness.blockHours', candidateValue: 360, isProductionDefault: false, overrides: { d7BlockHours: 360 } },
    { parameter: 'freshness.blockHours', candidateValue: 720, isProductionDefault: true, overrides: { d7BlockHours: 720 } },
    { parameter: 'freshness.blockHours', candidateValue: 1440, isProductionDefault: false, overrides: { d7BlockHours: 1440 } },
  ];

  const points: SensitivityGridPoint[] = [];
  for (const cand of candidates) {
    const pol = buildExperimentalPolicy(cand.overrides);
    for (const [subsetName, subsetCases] of [
      ['CALIBRATION', split.calibrationCases],
      ['HELD_OUT', split.heldOutCases],
    ] as const) {
      const pairs: Array<{ expected: BaselineDecision; actual: BaselineDecision }> = [];
      const flipped: string[] = [];
      let unchanged = 0;

      for (const c of subsetCases) {
        const res = executeSupplyGuardPipelineLocally(c, pol).assurance.decisionOutcome;
        const expSafety = mapSafetyToDecision(c.expectedLayerC.releaseSafety);
        if (res && expSafety) {
          pairs.push({ expected: expSafety, actual: res });
        }
        if (res === baselineByCaseId.get(c.caseId)) {
          unchanged += 1;
        } else {
          flipped.push(c.caseId);
        }
      }

      const mc = computeMulticlassMetrics(pairs);
      points.push({
        parameter: cand.parameter,
        candidateValue: cand.candidateValue,
        isProductionDefault: cand.isProductionDefault,
        subset: subsetName,
        caseCount: subsetCases.length,
        decisionAgreement: mc.accuracy.formatted,
        unsafeAcceptanceRate: mc.unsafeAcceptanceRate.formatted,
        overBlockingRate: mc.overBlockingRate.formatted,
        thresholdStability: makeRatio(unchanged, subsetCases.length).formatted,
        flippedCaseIds: flipped,
      });
    }
  }

  return {
    splitMeta: {
      seed: split.seed,
      algorithm: split.algorithm,
      calibrationGroupCount: split.calibrationGroupIds.length,
      heldOutGroupCount: split.heldOutGroupIds.length,
      calibrationCaseCount: split.calibrationCases.length,
      heldOutCaseCount: split.heldOutCases.length,
      calibrationGroupIds: split.calibrationGroupIds,
      heldOutGroupIds: split.heldOutGroupIds,
    },
    points,
  };
}
