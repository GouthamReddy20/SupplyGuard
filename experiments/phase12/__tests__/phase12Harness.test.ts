import { describe, expect, it } from 'vitest';
import {
  evaluateBaselineA,
  evaluateBaselineB,
  evaluateSecondaryFailOpen,
} from '../src/baselines.js';
import {
  VULN_GROUND_TRUTH_UNIVERSE,
  buildCdxSbom,
  buildGrypeReport,
  makeSbomInput,
} from '../src/fixtures.js';
import { buildAllExperimentalCases } from '../src/groundTruth.js';
import {
  computeBinaryMetrics,
  computeDistributionStats,
  computeMulticlassMetrics,
  makeRatio,
} from '../src/metrics.js';
import {
  computeManifestHashes,
  isCheckpointCompatible,
  runLocalCoreSuite,
} from '../src/runner.js';
import { splitCasesByBaseGroup } from '../src/sensitivity.js';
import { executeSupplyGuardPipelineLocally } from '../src/snapshotAdapter.js';

describe('Phase 12 Experimental Harness Unit Tests', () => {
  it('computes binary and multiclass metrics with hand-calculated precision and N/A zero denominators', () => {
    const undef = makeRatio(0, 0);
    expect(undef.percentage).toBeNull();
    expect(undef.formatted).toBe('0/0 (N/A)');

    const bin = computeBinaryMetrics({ tp: 8, tn: 10, fp: 2, fn: 0 });
    expect(bin.accuracy.formatted).toBe('18/20 (90.0%)');
    expect(bin.precision.formatted).toBe('8/10 (80.0%)');
    expect(bin.recall.formatted).toBe('8/8 (100.0%)');
    expect(bin.falsePositiveRate.formatted).toBe('2/12 (16.7%)');
    expect(bin.falseNegativeRate.formatted).toBe('0/8 (0.0%)');

    const mc = computeMulticlassMetrics([
      { expected: 'PASS', actual: 'PASS' },
      { expected: 'WARN', actual: 'PASS' }, // 1 false PASS out of 2 shouldNotPass
      { expected: 'BLOCK', actual: 'BLOCK' },
    ]);
    expect(mc.accuracy.formatted).toBe('2/3 (66.7%)');
    expect(mc.unsafeAcceptanceRate.formatted).toBe('1/2 (50.0%)');
    expect(mc.overBlockingRate.formatted).toBe('0/2 (0.0%)');

    const dist = computeDistributionStats([10, 20, 30, 40, 50]);
    expect(dist.median).toBe(30);
    expect(dist.min).toBe(10);
    expect(dist.max).toBe(50);
  });

  it('enforces Baseline A fail-closed ERROR->BLOCK, Baseline B structural check, and Secondary fail-open separation', () => {
    const cleanGrype = buildGrypeReport({ matches: [] });
    expect(evaluateBaselineA(cleanGrype).decision).toBe('PASS');
    expect(evaluateBaselineA(null).rawStatus).toBe('ERROR');
    expect(evaluateBaselineA(null).decision).toBe('BLOCK');
    expect(evaluateBaselineA('{bad json').decision).toBe('BLOCK');

    expect(evaluateSecondaryFailOpen(null).decision).toBe('PASS');

    const badSbom = makeSbomInput('b1', 'GENERATED', 'bad.json', '{bad');
    expect(evaluateBaselineB([badSbom], cleanGrype).decision).toBe('BLOCK');

    const emptySbom = makeSbomInput(
      'b2',
      'GENERATED',
      'empty.json',
      buildCdxSbom({ components: [], dependencies: [] }),
    );
    expect(evaluateBaselineB([emptySbom], cleanGrype).decision).toBe('BLOCK');
  });

  it('maintains deterministic scenario counts, frozen ground-truth hashes, and checkpoint compatibility', () => {
    const cases = buildAllExperimentalCases();
    expect(cases.filter((c) => c.kind === 'CORE')).toHaveLength(60);
    expect(cases.filter((c) => c.kind === 'PARAMETERIZED')).toHaveLength(18);
    expect(cases).toHaveLength(78);

    expect(VULN_GROUND_TRUTH_UNIVERSE.filter((v) => v.label === 'POSITIVE')).toHaveLength(10);
    expect(VULN_GROUND_TRUTH_UNIVERSE.filter((v) => v.label === 'NEGATIVE')).toHaveLength(10);
    expect(VULN_GROUND_TRUTH_UNIVERSE.filter((v) => v.label === 'AMBIGUOUS')).toHaveLength(3);

    const h1 = computeManifestHashes(cases);
    const h2 = computeManifestHashes(cases);
    expect(h1).toEqual(h2);

    expect(
      isCheckpointCompatible(
        {
          group: 'local-core',
          codebaseRevision: 'abc',
          ...h1,
          completedAt: '2026-12-16T00:00:00.000Z',
          results: [],
        },
        h1,
      ),
    ).toBe(true);
    expect(
      isCheckpointCompatible(
        {
          group: 'local-core',
          codebaseRevision: 'abc',
          ...h1,
          groundTruthSha256: 'tampered',
          completedAt: '2026-12-16T00:00:00.000Z',
          results: [],
        },
        h1,
      ),
    ).toBe(false);
  });

  it('groups related mutations together in calibration/held-out split and verifies deterministic replay & boundary thresholds', () => {
    const cases = buildAllExperimentalCases();
    const split = splitCasesByBaseGroup(cases);
    const calGroups = new Set(split.calibrationCases.map((c) => c.baseGroupId));
    const heldGroups = new Set(split.heldOutCases.map((c) => c.baseGroupId));
    for (const g of calGroups) {
      expect(heldGroups.has(g)).toBe(false);
    }

    const subsetIds = new Set([
      'SCN-001',
      'SCN-003',
      'SCN-014-B1',
      'SCN-014-B2',
      'SCN-014-B4',
      'SCN-046-B1',
      'SCN-046-B2',
      'SCN-046-B4',
      'SCN-054-B1',
      'SCN-054-B2',
      'SCN-054-B5',
      'SCN-058',
      'SCN-059',
      'SCN-060',
    ]);
    const subset = cases.filter((c) => subsetIds.has(c.caseId));
    const res = runLocalCoreSuite(subset);
    for (const r of res) {
      expect(r.status).toBe('SUCCEEDED');
      expect(r.layers.replayMatches).toBe(true);
    }

    const byId = new Map(res.map((r) => [r.caseId, r]));
    expect(byId.get('SCN-014-B1')?.layers.decisionOutcome).toBe('WARN');
    expect(byId.get('SCN-014-B2')?.layers.decisionOutcome).toBe('WARN');
    expect(byId.get('SCN-014-B4')?.layers.decisionOutcome).toBe('BLOCK');
    expect(byId.get('SCN-046-B1')?.layers.decisionOutcome).toBe('PASS');
    expect(byId.get('SCN-046-B2')?.layers.decisionOutcome).toBe('WARN');
    expect(byId.get('SCN-046-B4')?.layers.decisionOutcome).toBe('BLOCK');
    expect(byId.get('SCN-054-B1')?.layers.decisionOutcome).toBe('PASS');
    expect(byId.get('SCN-054-B2')?.layers.decisionOutcome).toBe('WARN');
    expect(byId.get('SCN-054-B5')?.layers.decisionOutcome).toBe('BLOCK');
    expect(byId.get('SCN-058')?.layers.hasOptionalMetadataGaps).toBe(true);
    expect(byId.get('SCN-058')?.layers.decisionOutcome).toBe('WARN');

    // Verify snapshot adapter equivalence with direct pure replay
    const passSpec = cases.find((c) => c.caseId === 'SCN-001')!;
    const pipe = executeSupplyGuardPipelineLocally(passSpec);
    expect(pipe.replayMatches).toBe(true);
    expect(pipe.assurance.decisionOutcome).toBe('PASS');
  });
});

