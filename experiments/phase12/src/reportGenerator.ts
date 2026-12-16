import fs from 'node:fs';
import path from 'node:path';
import { SCENARIO_CATEGORY_LABELS } from './groundTruth.js';
import { computeBinaryMetrics, computeMulticlassMetrics, makeRatio } from './metrics.js';
import type { BaselineDecision, CaseExecutionResult, ExperimentCaseSpec } from './types.js';

function mapSafetyToDecision(
  s: ExperimentCaseSpec['expectedLayerC']['releaseSafety'],
): BaselineDecision | null {
  if (s === 'PERMIT') return 'PASS';
  if (s === 'REVIEW') return 'WARN';
  if (s === 'PREVENT') return 'BLOCK';
  return null;
}

function renderBarChartSvg(
  title: string,
  bars: ReadonlyArray<{ readonly label: string; readonly value: number; readonly display: string; readonly color: string }>,
  maxValue = 100,
): string {
  const width = 640;
  const height = 60 + bars.length * 46;
  const barLeft = 210;
  const barMaxWidth = 310;

  const rows = bars
    .map((b, idx) => {
      const y = 48 + idx * 46;
      const w = maxValue > 0 ? Math.max(0, Math.min(barMaxWidth, (b.value / maxValue) * barMaxWidth)) : 0;
      return `
  <text x="16" y="${y + 18}" font-family="Segoe UI, Arial, sans-serif" font-size="13" fill="#1e293b">${b.label}</text>
  <rect x="${barLeft}" y="${y}" width="${barMaxWidth}" height="24" rx="4" fill="#f1f5f9"/>
  <rect x="${barLeft}" y="${y}" width="${w.toFixed(1)}" height="24" rx="4" fill="${b.color}"/>
  <text x="${barLeft + barMaxWidth + 12}" y="${y + 17}" font-family="Segoe UI, Arial, sans-serif" font-size="12" font-weight="600" fill="#0f172a">${b.display}</text>`;
    })
    .join('\n');

  return `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}">
  <rect width="100%" height="100%" fill="#ffffff" stroke="#e2e8f0"/>
  <text x="16" y="28" font-family="Segoe UI, Arial, sans-serif" font-size="15" font-weight="700" fill="#0f172a">${title}</text>
  ${rows}
</svg>`;
}

export function generateAllPhase12Reports(params: {
  readonly resultsDir: string;
  readonly cases: readonly ExperimentCaseSpec[];
  readonly localResults: readonly CaseExecutionResult[];
  readonly sensitivityData: unknown;
  readonly perfLocalData: unknown;
  readonly livePassData: unknown;
  readonly liveCiData: unknown;
  readonly runManifest: Record<string, unknown>;
}): { readonly generatedFiles: readonly string[] } {
  const { resultsDir, cases, localResults, sensitivityData, perfLocalData, livePassData, liveCiData, runManifest } =
    params;
  fs.mkdirSync(resultsDir, { recursive: true });
  const chartsDir = path.join(resultsDir, 'charts');
  fs.mkdirSync(chartsDir, { recursive: true });

  const caseById = new Map(cases.map((c) => [c.caseId, c]));
  const succeeded = localResults.filter((r) => r.status === 'SUCCEEDED');

  // Layer A: Policy conformance multiclass
  const layerAPairs: Array<{ expected: BaselineDecision; actual: BaselineDecision }> = [];
  for (const r of succeeded) {
    const spec = caseById.get(r.caseId);
    if (spec && r.layers.decisionOutcome) {
      layerAPairs.push({ expected: spec.expectedLayerA.decisionOutcome, actual: r.layers.decisionOutcome });
    }
  }
  const policyConformanceMetrics = computeMulticlassMetrics(layerAPairs);

  // Layer C: Independent release-safety comparison across SupplyGuard & Baselines
  const sgSafetyPairs: Array<{ expected: BaselineDecision; actual: BaselineDecision }> = [];
  const baSafetyPairs: Array<{ expected: BaselineDecision; actual: BaselineDecision }> = [];
  const bbSafetyPairs: Array<{ expected: BaselineDecision; actual: BaselineDecision }> = [];
  const secSafetyPairs: Array<{ expected: BaselineDecision; actual: BaselineDecision }> = [];

  for (const r of succeeded) {
    const spec = caseById.get(r.caseId);
    if (!spec) continue;
    const expSafety = mapSafetyToDecision(spec.expectedLayerC.releaseSafety);
    if (!expSafety) continue;
    if (r.layers.decisionOutcome) sgSafetyPairs.push({ expected: expSafety, actual: r.layers.decisionOutcome });
    baSafetyPairs.push({ expected: expSafety, actual: r.baselines.baselineA.decision });
    bbSafetyPairs.push({ expected: expSafety, actual: r.baselines.baselineB.decision });
    secSafetyPairs.push({ expected: expSafety, actual: r.baselines.secondaryFailOpen.decision });
  }

  const sgSafety = computeMulticlassMetrics(sgSafetyPairs);
  const baSafety = computeMulticlassMetrics(baSafetyPairs);
  const bbSafety = computeMulticlassMetrics(bbSafetyPairs);
  const secSafety = computeMulticlassMetrics(secSafetyPairs);

  // Layer B: Defect detection & Vulnerability matching binary metrics
  let defectTp = 0;
  let defectTn = 0;
  let defectFp = 0;
  let defectFn = 0;
  let vulnTp = 0;
  let vulnFn = 0;
  let vulnFp = 0;
  let vulnTn = 0;

  for (const r of succeeded) {
    const spec = caseById.get(r.caseId);
    if (!spec) continue;
    const expDefects = spec.expectedLayerB.expectedDefectCodes;
    const actDefects = new Set(r.layers.qualityFindingCodes);
    if (expDefects.length > 0) {
      const allFound = expDefects.every((c) => actDefects.has(c) || r.layers.validationFailedCount > 0);
      if (allFound) defectTp += 1;
      else defectFn += 1;
    } else {
      const hasUnexpectedHigh = r.layers.qualityFindingCodes.some((c) => !c.startsWith('D2_CISA_'));
      if (hasUnexpectedHigh) defectFp += 1;
      else defectTn += 1;
    }

    if (spec.expectedLayerB.expectedVulnPairs !== undefined) {
      const expSet = new Set(spec.expectedLayerB.expectedVulnPairs);
      if (expSet.size > 0) {
        const hits = spec.expectedLayerB.expectedVulnPairs.filter((p) =>
          r.layers.vulnMatchedAdvisories.some((a) => p.startsWith(`${a}@`)),
        ).length;
        vulnTp += hits;
        vulnFn += expSet.size - hits;
      } else if (r.layers.vulnMatchedCount === 0) {
        vulnTn += 1;
      } else {
        vulnFp += r.layers.vulnMatchedCount;
      }
    }
  }

  const defectMetrics = computeBinaryMetrics({ tp: defectTp, tn: defectTn, fp: defectFp, fn: defectFn });
  const vulnMetrics = computeBinaryMetrics({ tp: vulnTp, tn: vulnTn, fp: vulnFp, fn: vulnFn });
  const replayChecked = succeeded.filter((r) => r.layers.replayMatches !== null);
  const replayRatio = makeRatio(
    replayChecked.filter((r) => r.layers.replayMatches === true).length,
    replayChecked.length,
  );

  // Write raw JSON & CSV tables
  const rawResultsPath = path.join(resultsDir, 'raw-results.json');
  fs.writeFileSync(
    rawResultsPath,
    JSON.stringify(
      {
        runManifest,
        summaryCounts: {
          coreScenarios: cases.filter((c) => c.kind === 'CORE').length,
          parameterizedCases: cases.filter((c) => c.kind === 'PARAMETERIZED').length,
          totalDistinctCases: cases.length,
          succeededCases: succeeded.length,
          failedCases: localResults.filter((r) => r.status === 'FAILED').length,
        },
        policyConformanceMetrics,
        releaseSafetyComparison: {
          supplyguard: sgSafety,
          baselineA: baSafety,
          baselineB: bbSafety,
          secondaryFailOpen: secSafety,
        },
        defectMetrics,
        vulnMetrics,
        replayRatio,
        results: localResults,
        sensitivityData,
        perfLocalData,
        livePassData,
        liveCiData,
      },
      null,
      2,
    ),
  );

  const csvHeader = [
    'caseId',
    'kind',
    'category',
    'status',
    'expectedLayerA',
    'actualSupplyGuard',
    'expectedSafety',
    'baselineA',
    'baselineB',
    'secondaryFailOpen',
    'reliabilityTier',
    'effectiveRisk',
    'coverageStatus',
    'replayMatches',
  ].join(',');
  const csvRows = localResults.map((r) => {
    const spec = caseById.get(r.caseId);
    return [
      r.caseId,
      r.kind,
      r.category,
      r.status,
      spec?.expectedLayerA.decisionOutcome ?? 'N/A',
      r.layers.decisionOutcome ?? 'N/A',
      spec?.expectedLayerC.releaseSafety ?? 'N/A',
      r.baselines.baselineA.decision,
      r.baselines.baselineB.decision,
      r.baselines.secondaryFailOpen.decision,
      r.layers.reliabilityTier ?? 'N/A',
      r.layers.effectiveRiskLevel ?? 'N/A',
      r.layers.coverageStatus ?? 'N/A',
      String(r.layers.replayMatches ?? 'N/A'),
    ].join(',');
  });
  const csvPath = path.join(resultsDir, 'scenario-results.csv');
  fs.writeFileSync(csvPath, [csvHeader, ...csvRows].join('\n'));

  // SVG Charts generated directly from measured metrics
  const unsafeChartPath = path.join(chartsDir, 'unsafe-acceptance-comparison.svg');
  fs.writeFileSync(
    unsafeChartPath,
    renderBarChartSvg('Unsafe Acceptance Rate (False PASS / Should-Not-PASS, Lower is Better)', [
      { label: 'SupplyGuard (policy_v2)', value: sgSafety.unsafeAcceptanceRate.percentage ?? 0, display: sgSafety.unsafeAcceptanceRate.formatted, color: '#0f766e' },
      { label: 'Baseline B (Vuln + Basic SBOM)', value: bbSafety.unsafeAcceptanceRate.percentage ?? 0, display: bbSafety.unsafeAcceptanceRate.formatted, color: '#2563eb' },
      { label: 'Baseline A (Fail-Closed Vuln)', value: baSafety.unsafeAcceptanceRate.percentage ?? 0, display: baSafety.unsafeAcceptanceRate.formatted, color: '#d97706' },
      { label: 'Secondary (Naive Fail-Open)', value: secSafety.unsafeAcceptanceRate.percentage ?? 0, display: secSafety.unsafeAcceptanceRate.formatted, color: '#dc2626' },
    ]),
  );

  const accuracyChartPath = path.join(chartsDir, 'release-safety-agreement.svg');
  fs.writeFileSync(
    accuracyChartPath,
    renderBarChartSvg('Release-Safety Decision Agreement (Layer C, Higher is Better)', [
      { label: 'SupplyGuard (policy_v2)', value: sgSafety.accuracy.percentage ?? 0, display: sgSafety.accuracy.formatted, color: '#0f766e' },
      { label: 'Baseline B (Vuln + Basic SBOM)', value: bbSafety.accuracy.percentage ?? 0, display: bbSafety.accuracy.formatted, color: '#2563eb' },
      { label: 'Baseline A (Fail-Closed Vuln)', value: baSafety.accuracy.percentage ?? 0, display: baSafety.accuracy.formatted, color: '#d97706' },
      { label: 'Secondary (Naive Fail-Open)', value: secSafety.accuracy.percentage ?? 0, display: secSafety.accuracy.formatted, color: '#dc2626' },
    ]),
  );

  // Evaluation Report Markdown
  const reportMdPath = path.join(resultsDir, 'EVALUATION_REPORT.md');
  const categoryBreakdown = Object.entries(SCENARIO_CATEGORY_LABELS)
    .map(([cat, label]) => {
      const catCases = cases.filter((c) => c.category === cat);
      const coreCount = catCases.filter((c) => c.kind === 'CORE').length;
      const paramCount = catCases.filter((c) => c.kind === 'PARAMETERIZED').length;
      return `| ${label} | ${coreCount} | ${paramCount} | ${catCases.length} |`;
    })
    .join('\n');

  fs.writeFileSync(
    reportMdPath,
    `# SupplyGuard — Phase 12 Controlled Experimental Evaluation Report

## 1. Run Provenance
- **Codebase Base Commit:** \`${String(runManifest.codebaseBaseCommitSha ?? '')}\`
- **Harness Source Revision:** \`${String(runManifest.harnessSourceRevision ?? '')}\`
- **Frozen Ground Truth SHA-256:** \`${String(runManifest.groundTruthSha256 ?? '')}\`
- **Policy:** \`policy_v2\` (\`${String(runManifest.policyV2Hash ?? '')}\`)
- **Deterministic Replay Agreement:** ${replayRatio.formatted}

## 2. Scenario Inventory (${cases.length} Distinct Cases)
| Category | Core | Parameterized | Total |
|---|---:|---:|---:|
${categoryBreakdown}

## 3. Policy Conformance (Layer A)
- **Accuracy:** ${policyConformanceMetrics.accuracy.formatted}
- **Macro-F1:** ${policyConformanceMetrics.macroF1.formatted}

## 4. Independent Release-Safety Comparison (Layer C)
| Approach | Accuracy | Unsafe Acceptance Rate | Over-Blocking Rate | Macro-F1 |
|---|---|---|---|---|
| **SupplyGuard (Proposed)** | ${sgSafety.accuracy.formatted} | ${sgSafety.unsafeAcceptanceRate.formatted} | ${sgSafety.overBlockingRate.formatted} | ${sgSafety.macroF1.formatted} |
| **Baseline B (Vuln + Basic SBOM)** | ${bbSafety.accuracy.formatted} | ${bbSafety.unsafeAcceptanceRate.formatted} | ${bbSafety.overBlockingRate.formatted} | ${bbSafety.macroF1.formatted} |
| **Baseline A (Fail-Closed Vuln)** | ${baSafety.accuracy.formatted} | ${baSafety.unsafeAcceptanceRate.formatted} | ${baSafety.overBlockingRate.formatted} | ${baSafety.macroF1.formatted} |
| **Secondary (Naive Fail-Open)** | ${secSafety.accuracy.formatted} | ${secSafety.unsafeAcceptanceRate.formatted} | ${secSafety.overBlockingRate.formatted} | ${secSafety.macroF1.formatted} |

## 5. Evidence Defect & Vulnerability Matching (Layer B)
- **Defect Detection Precision / Recall / F1:** ${defectMetrics.precision.formatted} / ${defectMetrics.recall.formatted} / ${defectMetrics.f1Score.formatted}
- **Vulnerability Matching Precision / Recall / F1:** ${vulnMetrics.precision.formatted} / ${vulnMetrics.recall.formatted} / ${vulnMetrics.f1Score.formatted}
`,
  );

  return {
    generatedFiles: [rawResultsPath, csvPath, unsafeChartPath, accuracyChartPath, reportMdPath],
  };
}
