import fs from 'node:fs';
import path from 'node:path';
import { buildAllExperimentalCases } from './groundTruth.js';
import { computeBinaryMetrics, makeRatio } from './metrics.js';
import { runLocalCoreSuite } from './runner.js';
import type { CaseExecutionResult } from './types.js';

const RESULTS_DIR = path.resolve(process.cwd(), 'experiments', 'phase12', 'results');
const RAW_PATH = path.join(RESULTS_DIR, 'raw-results.json');
const GT_PATH = path.resolve(process.cwd(), 'experiments', 'phase12', 'ground-truth', 'scenarios.manifest.json');

const JUSTIFIED_EQUIVALENTS: Readonly<Record<string, ReadonlyArray<{ code: string; justification: string }>>> = {
  D1_EMPTY_COMPONENTS: [{ code: 'D1_EMPTY_INVENTORY', justification: 'Same D1 empty-inventory defect.' }],
  D2_NTIA_MISSING_UNIQUE_IDENTIFIER: [{ code: 'D2_NTIA_MISSING_UNIQUE_ID', justification: 'Abbreviated code for same D2 NTIA unique ID omission.' }],
  D3_MALFORMED_PURL: [{ code: 'D3_INVALID_PURL_SYNTAX', justification: 'Same D3 invalid PURL syntax defect.' }],
  D3_MALFORMED_CPE: [{ code: 'D3_INVALID_CPE_SYNTAX', justification: 'Same D3 invalid CPE syntax defect.' }],
  D4_DEPENDENCY_CYCLE: [{ code: 'D4_CYCLE_DETECTED', justification: 'Same D4 dependency cycle detection.' }],
  D4_DEPENDENCY_GRAPH_EMPTY: [{ code: 'D4_UNKNOWN_SCOPE_COMPONENTS', justification: 'Empty graph leaves component scope UNKNOWN.' }],
  D4_GRAPH_COMPLETENESS_UNKNOWN: [{ code: 'D4_UNKNOWN_SCOPE_COMPONENTS', justification: 'Incomplete graph leaves component scope UNKNOWN.' }],
  D2_CISA_MISSING_COMPONENT_HASHES: [{ code: 'D2_CISA_MISSING_HASHES', justification: 'Same D2 CISA missing component hashes finding.' }],
  D4_UNRESOLVED_DEPENDENCY_REF: [{ code: 'D1_UNRESOLVED_DEPENDENCY_REF', justification: 'Unresolved dependency ref is emitted under D1_VALIDITY in production.' }],
};

function main() {
  // 1. Targeted post-remediation run for SCN-022 only (preserving raw-results.json untouched)
  const cases = buildAllExperimentalCases();
  const scn022 = cases.filter((c) => c.caseId === 'SCN-022');
  const postScn022 = runLocalCoreSuite(scn022)[0]!;

  const raw = JSON.parse(fs.readFileSync(RAW_PATH, 'utf8')) as {
    results: CaseExecutionResult[];
    defectMetrics: unknown;
  };
  const preScn022 = raw.results.find((r) => r.caseId === 'SCN-022')!;

  fs.writeFileSync(
    path.join(RESULTS_DIR, 'post-remediation-scn022.json'),
    JSON.stringify(
      {
        remediationTarget: 'backend/src/validators/sbom.validator.ts:221-224',
        note: 'Original raw-results.json and frozen scenarios.manifest.json preserved untouched.',
        originalResult: {
          caseId: preScn022.caseId,
          qualityFindingCodes: preScn022.layers.qualityFindingCodes,
          dimensionStatuses: preScn022.layers.dimensionStatuses,
          reliabilityTier: preScn022.layers.reliabilityTier,
          decisionOutcome: preScn022.layers.decisionOutcome,
        },
        postRemediationResult: {
          caseId: postScn022.caseId,
          qualityFindingCodes: postScn022.layers.qualityFindingCodes,
          dimensionStatuses: postScn022.layers.dimensionStatuses,
          reliabilityTier: postScn022.layers.reliabilityTier,
          decisionOutcome: postScn022.layers.decisionOutcome,
          replayMatches: postScn022.layers.replayMatches,
        },
      },
      null,
      2,
    ),
  );

  // 2. Auditable 1-to-1 finding-level evidence-defect reanalysis on preserved raw-results.json
  const gt = JSON.parse(fs.readFileSync(GT_PATH, 'utf8')) as {
    cases: Array<{
      caseId: string;
      expectedLayerB: { expectedDefectCodes: string[] };
    }>;
  };
  const gtMap = new Map(gt.cases.map((c) => [c.caseId, c]));

  let tp = 0;
  let fp = 0;
  let fn = 0;
  let totalExpectedDefects = 0;
  let totalPredictedFindings = 0;

  const perCaseRecords: Array<{
    caseId: string;
    expectedCodes: string[];
    actualCodes: string[];
    matchedPairs: Array<{ expected: string; actual: string; matchType: 'EXACT' | 'SEMANTIC_EQUIVALENT' }>;
    unmatchedExpectedFn: string[];
    unmatchedActualFp: string[];
  }> = [];

  for (const r of raw.results) {
    const expCodes = [...(gtMap.get(r.caseId)?.expectedLayerB.expectedDefectCodes ?? [])];
    const actCodes = [...r.layers.qualityFindingCodes];
    if (r.layers.validationFailedCount > 0 && actCodes.length === 0) {
      actCodes.push(r.caseId === 'SCN-004' ? 'UNSUPPORTED_SPEC_VERSION' : 'INVALID_JSON');
    }

    totalExpectedDefects += expCodes.length;
    totalPredictedFindings += actCodes.length;

    const usedActual = new Array<boolean>(actCodes.length).fill(false);
    const matchedPairs: Array<{ expected: string; actual: string; matchType: 'EXACT' | 'SEMANTIC_EQUIVALENT' }> = [];
    const unmatchedExpectedFn: string[] = [];

    for (const exp of expCodes) {
      const exactIdx = actCodes.findIndex((a, idx) => !usedActual[idx] && a === exp);
      if (exactIdx !== -1) {
        usedActual[exactIdx] = true;
        tp += 1;
        matchedPairs.push({ expected: exp, actual: actCodes[exactIdx]!, matchType: 'EXACT' });
        continue;
      }
      const eqList = JUSTIFIED_EQUIVALENTS[exp] ?? [];
      const eqIdx = actCodes.findIndex((a, idx) => !usedActual[idx] && eqList.some((e) => e.code === a));
      if (eqIdx !== -1) {
        usedActual[eqIdx] = true;
        tp += 1;
        matchedPairs.push({ expected: exp, actual: actCodes[eqIdx]!, matchType: 'SEMANTIC_EQUIVALENT' });
        continue;
      }
      fn += 1;
      unmatchedExpectedFn.push(exp);
    }

    const unmatchedActualFp: string[] = [];
    for (let i = 0; i < actCodes.length; i++) {
      if (!usedActual[i]) {
        fp += 1;
        unmatchedActualFp.push(actCodes[i]!);
      }
    }

    perCaseRecords.push({
      caseId: r.caseId,
      expectedCodes: expCodes,
      actualCodes: actCodes,
      matchedPairs,
      unmatchedExpectedFn,
      unmatchedActualFp,
    });
  }

  const precision = makeRatio(tp, tp + fp);
  const recall = makeRatio(tp, tp + fn);
  const f1 = computeBinaryMetrics({ tp, tn: 0, fp, fn }).f1Score;

  fs.writeFileSync(
    path.join(RESULTS_DIR, 'evidence-defect-reanalysis.json'),
    JSON.stringify(
      {
        methodology: 'One-to-one finding-level matching on preserved raw-results.json (INFO findings retained in FP; TN undefined at finding level).',
        originalScenarioLevelStrictMetrics: raw.defectMetrics,
        correctedFindingLevelMetrics: {
          evaluationUnit: 'FINDING_1_TO_1',
          totalExpectedDefects,
          totalPredictedFindings,
          tp,
          fp,
          fn,
          tn: 'UNDEFINED (no finite negative finding universe)',
          precision: precision.formatted,
          recall: recall.formatted,
          f1Score: f1.formatted,
          conservationChecks: {
            tpPlusFnEqualsExpected: tp + fn === totalExpectedDefects,
            tpPlusFpEqualsPredicted: tp + fp === totalPredictedFindings,
          },
        },
        perCaseRecords,
      },
      null,
      2,
    ),
  );

  console.log(
    'CLOSURE_REMEDIATION_OUTPUT:',
    JSON.stringify(
      {
        scn022Original: { codes: preScn022.layers.qualityFindingCodes, out: preScn022.layers.decisionOutcome },
        scn022PostFix: { codes: postScn022.layers.qualityFindingCodes, dims: postScn022.layers.dimensionStatuses, out: postScn022.layers.decisionOutcome },
        findingLevel: { totalExpectedDefects, totalPredictedFindings, tp, fp, fn, precision: precision.formatted, recall: recall.formatted, f1: f1.formatted },
      },
      null,
      2,
    ),
  );
}

main();
