import { execSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { PHASE12_POLICY_V2_RULES } from './policyV2.js';
import { computePolicyRulesSha256 } from '../../../backend/src/lib/policyHash.js';
import { ASSURANCE_ALGORITHM_VERSION } from '../../../backend/src/services/assurance.service.js';
import { evaluateBaselineA, evaluateBaselineB, evaluateSecondaryFailOpen } from './baselines.js';
import { EXPRESS_COMMIT_SHA, FIXED_REF_TIME, VULN_GROUND_TRUTH_UNIVERSE } from './fixtures.js';
import { buildAllExperimentalCases } from './groundTruth.js';
import { runLiveExperimentGroup } from './liveExperiments.js';
import { runLocalPerfSuite } from './perfLocal.js';
import { generateAllPhase12Reports } from './reportGenerator.js';
import { SENSITIVITY_SPLIT_SEED, runThresholdSensitivitySuite } from './sensitivity.js';
import { executeSupplyGuardPipelineLocally } from './snapshotAdapter.js';
import type { CaseExecutionResult, CheckpointFile, ExperimentCaseSpec } from './types.js';

export type ExperimentGroup =
  | 'freeze'
  | 'local-core'
  | 'sensitivity'
  | 'perf-local'
  | 'live-pass'
  | 'live-ci-overhead'
  | 'report-generation'
  | 'all';

const ROOT_DIR = path.resolve(process.cwd());
const EXP_DIR = path.join(ROOT_DIR, 'experiments', 'phase12');
const GT_MANIFEST_PATH = path.join(EXP_DIR, 'ground-truth', 'scenarios.manifest.json');
const RESULTS_DIR = path.join(EXP_DIR, 'results');
const CHECKPOINTS_DIR = path.join(RESULTS_DIR, 'checkpoints');

function sha256FileOrContent(content: string): string {
  return createHash('sha256').update(content).digest('hex');
}

function getGitRevisionSafe(): string {
  try {
    return execSync('git rev-parse HEAD', { cwd: ROOT_DIR, encoding: 'utf8' }).trim();
  } catch {
    return 'unknown';
  }
}

export function computeManifestHashes(cases: readonly ExperimentCaseSpec[]) {
  const gtPayload = JSON.stringify({
    version: '1.0',
    cases: cases.map((c) => ({
      caseId: c.caseId,
      kind: c.kind,
      baseGroupId: c.baseGroupId,
      category: c.category,
      expectedLayerA: c.expectedLayerA,
      expectedLayerB: c.expectedLayerB,
      expectedLayerC: c.expectedLayerC,
    })),
    vulnUniverse: VULN_GROUND_TRUTH_UNIVERSE,
  });
  const fixturePayload = JSON.stringify(
    cases.map((c) => ({
      caseId: c.caseId,
      sboms: c.sboms.map((s) => ({ id: s.id, origin: s.origin, sha256: s.sha256 })),
      grypeSha256: c.grypeReportContent ? sha256FileOrContent(c.grypeReportContent) : null,
    })),
  );
  const configPayload = JSON.stringify({
    fixedReferenceTime: FIXED_REF_TIME,
    policyVersion: 'policy_v2',
    policyRulesSha256: computePolicyRulesSha256(PHASE12_POLICY_V2_RULES),
    algorithmVersion: ASSURANCE_ALGORITHM_VERSION,
    sensitivitySeed: SENSITIVITY_SPLIT_SEED,
  });
  return {
    groundTruthSha256: sha256FileOrContent(gtPayload),
    fixtureTreeSha256: sha256FileOrContent(fixturePayload),
    configSha256: sha256FileOrContent(configPayload),
  };
}

export function freezeGroundTruthManifest(): { path: string; hashes: ReturnType<typeof computeManifestHashes> } {
  const cases = buildAllExperimentalCases();
  const hashes = computeManifestHashes(cases);
  fs.mkdirSync(path.dirname(GT_MANIFEST_PATH), { recursive: true });
  fs.writeFileSync(
    GT_MANIFEST_PATH,
    JSON.stringify(
      {
        frozenAt: FIXED_REF_TIME,
        ...hashes,
        coreScenarioCount: cases.filter((c) => c.kind === 'CORE').length,
        parameterizedCaseCount: cases.filter((c) => c.kind === 'PARAMETERIZED').length,
        totalDistinctCases: cases.length,
        vulnUniverse: VULN_GROUND_TRUTH_UNIVERSE,
        cases: cases.map((c) => ({
          caseId: c.caseId,
          kind: c.kind,
          baseGroupId: c.baseGroupId,
          category: c.category,
          title: c.title,
          researchQuestions: c.researchQuestions,
          mandatoryResearchNotesRefs: c.mandatoryResearchNotesRefs,
          mutationDescription: c.mutationDescription,
          expectedLayerA: c.expectedLayerA,
          expectedLayerB: c.expectedLayerB,
          expectedLayerC: c.expectedLayerC,
        })),
      },
      null,
      2,
    ),
  );
  return { path: GT_MANIFEST_PATH, hashes };
}

function writeAtomicJson(targetPath: string, data: unknown): void {
  fs.mkdirSync(path.dirname(targetPath), { recursive: true });
  const tmpPath = `${targetPath}.${process.pid}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(data, null, 2));
  fs.renameSync(tmpPath, targetPath);
}

export function isCheckpointCompatible(
  cp: CheckpointFile,
  hashes: ReturnType<typeof computeManifestHashes>,
): boolean {
  return (
    cp.groundTruthSha256 === hashes.groundTruthSha256 &&
    cp.fixtureTreeSha256 === hashes.fixtureTreeSha256 &&
    cp.configSha256 === hashes.configSha256
  );
}

export function runLocalCoreSuite(cases: readonly ExperimentCaseSpec[]): CaseExecutionResult[] {
  const results: CaseExecutionResult[] = [];
  for (const spec of cases) {
    const t0 = performance.now();
    try {
      const exec = executeSupplyGuardPipelineLocally(spec);
      const baselineA = evaluateBaselineA(spec.grypeReportContent);
      const baselineB = evaluateBaselineB(spec.sboms, spec.grypeReportContent);
      const secondaryFailOpen = evaluateSecondaryFailOpen(spec.grypeReportContent);

      const layerAMatch =
        exec.assurance.decisionOutcome === spec.expectedLayerA.decisionOutcome &&
        exec.assurance.reliabilityTier === spec.expectedLayerA.reliabilityTier &&
        exec.assurance.effectiveRiskLevel === spec.expectedLayerA.effectiveRiskLevel;

      const expDefects = spec.expectedLayerB.expectedDefectCodes;
      const actCodes = new Set(exec.qualityFindingCodes);
      const layerBDefectMatch =
        expDefects.length === 0 ||
        expDefects.every((d) => actCodes.has(d) || exec.validationFailedCount > 0);

      const dimMap: Record<string, 'PASS' | 'WARN' | 'FAIL' | 'UNKNOWN'> = {};
      for (const d of exec.assurance.dimensionResults) {
        dimMap[d.dimension] = d.status;
      }

      results.push({
        caseId: spec.caseId,
        kind: spec.kind,
        baseGroupId: spec.baseGroupId,
        category: spec.category,
        status: 'SUCCEEDED',
        layers: {
          validationPassedCount: exec.validationPassedCount,
          validationFailedCount: exec.validationFailedCount,
          normalizedComponentCount: exec.normalizedComponentCount,
          normalizedEdgeCount: exec.normalizedEdgeCount,
          qualityFindingCodes: exec.qualityFindingCodes,
          vulnMatchedCount: exec.vulnMatchedCount,
          vulnUnmatchedCount: exec.vulnUnmatchedCount,
          vulnMatchedAdvisories: exec.vulnMatchedAdvisories,
          licenseStatuses: exec.licenseStatuses,
          metadataCodes: exec.metadataCodes,
          dimensionStatuses: dimMap,
          reliabilityTier: exec.assurance.reliabilityTier,
          hasOptionalMetadataGaps: exec.assurance.hasMinorOptionalMetadataGaps,
          knownRiskLevel: exec.assurance.knownRiskLevel,
          effectiveRiskLevel: exec.assurance.effectiveRiskLevel,
          coverageStatus: exec.assurance.coverageStatus,
          decisionOutcome: exec.assurance.decisionOutcome,
          triggeredInvariants: exec.assurance.triggeredInvariants.map((i) => i.name),
          replayMatches: exec.replayMatches,
        },
        baselines: { baselineA, baselineB, secondaryFailOpen },
        layerAMatch,
        layerBDefectMatch,
        elapsedMs: Number((performance.now() - t0).toFixed(3)),
      });
    } catch (err) {
      results.push({
        caseId: spec.caseId,
        kind: spec.kind,
        baseGroupId: spec.baseGroupId,
        category: spec.category,
        status: 'FAILED',
        errorCode: 'EXECUTION_ERROR',
        errorMessage: (err as Error).message,
        layers: {
          validationPassedCount: 0,
          validationFailedCount: 0,
          normalizedComponentCount: 0,
          normalizedEdgeCount: 0,
          qualityFindingCodes: [],
          vulnMatchedCount: 0,
          vulnUnmatchedCount: 0,
          vulnMatchedAdvisories: [],
          licenseStatuses: [],
          metadataCodes: [],
          dimensionStatuses: {},
          reliabilityTier: null,
          hasOptionalMetadataGaps: false,
          knownRiskLevel: null,
          effectiveRiskLevel: null,
          coverageStatus: null,
          decisionOutcome: null,
          triggeredInvariants: [],
          replayMatches: null,
        },
        baselines: {
          baselineA: evaluateBaselineA(spec.grypeReportContent),
          baselineB: evaluateBaselineB(spec.sboms, spec.grypeReportContent),
          secondaryFailOpen: evaluateSecondaryFailOpen(spec.grypeReportContent),
        },
        layerAMatch: false,
        layerBDefectMatch: false,
        elapsedMs: Number((performance.now() - t0).toFixed(3)),
      });
    }
  }
  return results;
}

async function main() {
  const arg = process.argv.find((a) => a.startsWith('--group='));
  const group = (arg ? arg.slice('--group='.length) : 'all') as ExperimentGroup;
  const cases = buildAllExperimentalCases();
  const hashes = computeManifestHashes(cases);
  const rev = getGitRevisionSafe();

  if (group === 'freeze') {
    const out = freezeGroundTruthManifest();
    console.log('PHASE12_FROZEN:', JSON.stringify(out));
    return;
  }

  const runIf = async (g: ExperimentGroup): Promise<boolean> => group === 'all' || group === g;

  if (await runIf('local-core')) {
    const res = runLocalCoreSuite(cases);
    const cp: CheckpointFile = {
      group: 'local-core',
      codebaseRevision: rev,
      ...hashes,
      completedAt: new Date().toISOString(),
      results: res,
    };
    writeAtomicJson(path.join(CHECKPOINTS_DIR, 'local-core.json'), cp);
    console.log('LOCAL_CORE_DONE:', JSON.stringify({ total: res.length, layerAMatches: res.filter((r) => r.layerAMatch).length }));
  }

  if (await runIf('sensitivity')) {
    const sens = runThresholdSensitivitySuite(cases);
    writeAtomicJson(path.join(CHECKPOINTS_DIR, 'sensitivity.json'), { ...hashes, codebaseRevision: rev, data: sens });
    console.log('SENSITIVITY_DONE:', JSON.stringify({ points: sens.points.length, split: sens.splitMeta }));
  }

  if (await runIf('perf-local')) {
    const perf = runLocalPerfSuite();
    writeAtomicJson(path.join(CHECKPOINTS_DIR, 'perf-local.json'), { ...hashes, codebaseRevision: rev, data: perf });
    console.log('PERF_LOCAL_DONE:', JSON.stringify(perf.tiers.map((t) => ({ tier: t.tier, medianMs: t.supplyguardTotalMs.median }))));
  }

  if (await runIf('live-pass')) {
    const livePass = await runLiveExperimentGroup('live-pass');
    writeAtomicJson(path.join(CHECKPOINTS_DIR, 'live-pass.json'), { ...hashes, codebaseRevision: rev, data: livePass });
    console.log('LIVE_PASS_DONE:', JSON.stringify(livePass));
  }

  if (await runIf('live-ci-overhead')) {
    const liveCi = await runLiveExperimentGroup('live-ci-overhead');
    writeAtomicJson(path.join(CHECKPOINTS_DIR, 'live-ci-overhead.json'), { ...hashes, codebaseRevision: rev, data: liveCi });
    console.log('LIVE_CI_DONE:', JSON.stringify(liveCi));
  }

  if (await runIf('report-generation')) {
    const readCp = <T>(name: string): T | null => {
      const p = path.join(CHECKPOINTS_DIR, `${name}.json`);
      if (!fs.existsSync(p)) return null;
      return JSON.parse(fs.readFileSync(p, 'utf8')) as T;
    };
    const localCp = readCp<CheckpointFile>('local-core');
    if (!localCp || !isCheckpointCompatible(localCp, hashes)) {
      throw new Error('local-core checkpoint missing or incompatible with current ground truth/fixtures.');
    }
    const sensCp = readCp<{ data: unknown }>('sensitivity');
    const perfCp = readCp<{ data: unknown }>('perf-local');
    const livePassCp = readCp<{ data: unknown }>('live-pass');
    const liveCiCp = readCp<{ data: unknown }>('live-ci-overhead');

    const runManifest = {
      codebaseBaseCommitSha: 'ab5981160089bc8e00a662407f995294b937b762',
      harnessSourceRevision: rev,
      trustedRunnerRepo: 'GouthamReddy20/supplyguard-runner',
      trustedRunnerCommitSha: '68c6b3e4384f0f1fb0c201e3c1fd60b9a0d4d2ec',
      targetRepoCommitSha: EXPRESS_COMMIT_SHA,
      policyVersion: 'policy_v2',
      policyV2Hash: computePolicyRulesSha256(PHASE12_POLICY_V2_RULES),
      algorithmVersion: ASSURANCE_ALGORITHM_VERSION,
      fixedReferenceTime: FIXED_REF_TIME,
      sensitivitySeed: SENSITIVITY_SPLIT_SEED,
      ...hashes,
      generatedAt: new Date().toISOString(),
    };

    const rep = generateAllPhase12Reports({
      resultsDir: RESULTS_DIR,
      cases,
      localResults: localCp.results,
      sensitivityData: sensCp?.data ?? null,
      perfLocalData: perfCp?.data ?? null,
      livePassData: livePassCp?.data ?? null,
      liveCiData: liveCiCp?.data ?? null,
      runManifest,
    });
    console.log('REPORT_GENERATION_DONE:', JSON.stringify(rep));
  }
}

if (process.argv[1] && process.argv[1].endsWith('runner.ts')) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
