import type { BaselineDecision, MetricRatio } from './types.js';

export const DECISION_CLASSES: readonly BaselineDecision[] = ['PASS', 'WARN', 'BLOCK'];

export function makeRatio(numerator: number, denominator: number): MetricRatio {
  if (denominator <= 0) {
    return {
      numerator,
      denominator,
      percentage: null,
      formatted: `${numerator}/${denominator} (N/A)`,
    };
  }
  const pct = (numerator / denominator) * 100;
  return {
    numerator,
    denominator,
    percentage: Number(pct.toFixed(2)),
    formatted: `${numerator}/${denominator} (${pct.toFixed(1)}%)`,
  };
}

export interface BinaryMetrics {
  readonly tp: number;
  readonly tn: number;
  readonly fp: number;
  readonly fn: number;
  readonly accuracy: MetricRatio;
  readonly precision: MetricRatio;
  readonly recall: MetricRatio;
  readonly f1Score: MetricRatio;
  readonly falsePositiveRate: MetricRatio;
  readonly falseNegativeRate: MetricRatio;
}

export function computeBinaryMetrics(counts: {
  readonly tp: number;
  readonly tn: number;
  readonly fp: number;
  readonly fn: number;
}): BinaryMetrics {
  const { tp, tn, fp, fn } = counts;
  const total = tp + tn + fp + fn;
  const prec = makeRatio(tp, tp + fp);
  const rec = makeRatio(tp, tp + fn);

  let f1Score: MetricRatio;
  if (prec.percentage === null || rec.percentage === null || tp === 0) {
    f1Score =
      prec.percentage !== null && rec.percentage !== null && tp === 0
        ? makeRatio(0, 1)
        : { numerator: 0, denominator: 0, percentage: null, formatted: 'N/A' };
  } else {
    const p = tp / (tp + fp);
    const r = tp / (tp + fn);
    const f1Pct = ((2 * p * r) / (p + r)) * 100;
    f1Score = {
      numerator: 2 * tp,
      denominator: 2 * tp + fp + fn,
      percentage: Number(f1Pct.toFixed(2)),
      formatted: `${2 * tp}/${2 * tp + fp + fn} (${f1Pct.toFixed(1)}%)`,
    };
  }

  return {
    tp,
    tn,
    fp,
    fn,
    accuracy: makeRatio(tp + tn, total),
    precision: prec,
    recall: rec,
    f1Score,
    falsePositiveRate: makeRatio(fp, fp + tn),
    falseNegativeRate: makeRatio(fn, fn + tp),
  };
}

export interface MulticlassClassMetrics {
  readonly label: BaselineDecision;
  readonly support: number;
  readonly tp: number;
  readonly fp: number;
  readonly fn: number;
  readonly precision: MetricRatio;
  readonly recall: MetricRatio;
  readonly f1Score: MetricRatio;
}

export interface MulticlassEvaluation {
  readonly matrix: Record<BaselineDecision, Record<BaselineDecision, number>>;
  readonly total: number;
  readonly accuracy: MetricRatio;
  readonly perClass: Record<BaselineDecision, MulticlassClassMetrics>;
  readonly macroF1: MetricRatio;
  readonly unsafeAcceptanceRate: MetricRatio;
  readonly overBlockingRate: MetricRatio;
}

/**
 * Evaluates a 3-class PASS/WARN/BLOCK confusion matrix against expected decisions.
 */
export function computeMulticlassMetrics(
  pairs: ReadonlyArray<{ readonly expected: BaselineDecision; readonly actual: BaselineDecision }>,
): MulticlassEvaluation {
  const matrix: Record<BaselineDecision, Record<BaselineDecision, number>> = {
    PASS: { PASS: 0, WARN: 0, BLOCK: 0 },
    WARN: { PASS: 0, WARN: 0, BLOCK: 0 },
    BLOCK: { PASS: 0, WARN: 0, BLOCK: 0 },
  };

  for (const p of pairs) {
    matrix[p.expected][p.actual] += 1;
  }

  const total = pairs.length;
  const correct = DECISION_CLASSES.reduce((sum, c) => sum + matrix[c][c], 0);

  const perClass = {} as Record<BaselineDecision, MulticlassClassMetrics>;
  const validF1s: number[] = [];

  for (const cls of DECISION_CLASSES) {
    const tp = matrix[cls][cls];
    const fp = DECISION_CLASSES.filter((e) => e !== cls).reduce((s, e) => s + matrix[e][cls], 0);
    const fn = DECISION_CLASSES.filter((a) => a !== cls).reduce((s, a) => s + matrix[cls][a], 0);
    const support = tp + fn;

    const precision = makeRatio(tp, tp + fp);
    const recall = makeRatio(tp, tp + fn);
    let f1Score: MetricRatio;
    if (tp + fp === 0 || tp + fn === 0) {
      f1Score = { numerator: 0, denominator: 0, percentage: null, formatted: 'N/A' };
    } else if (tp === 0) {
      f1Score = makeRatio(0, 2 * tp + fp + fn);
      validF1s.push(0);
    } else {
      const f1Pct = ((2 * tp) / (2 * tp + fp + fn)) * 100;
      f1Score = {
        numerator: 2 * tp,
        denominator: 2 * tp + fp + fn,
        percentage: Number(f1Pct.toFixed(2)),
        formatted: `${2 * tp}/${2 * tp + fp + fn} (${f1Pct.toFixed(1)}%)`,
      };
      validF1s.push(f1Pct);
    }

    perClass[cls] = { label: cls, support, tp, fp, fn, precision, recall, f1Score };
  }

  const macroF1: MetricRatio =
    validF1s.length === 0
      ? { numerator: 0, denominator: 0, percentage: null, formatted: 'N/A' }
      : {
          numerator: validF1s.length,
          denominator: DECISION_CLASSES.length,
          percentage: Number((validF1s.reduce((a, b) => a + b, 0) / validF1s.length).toFixed(2)),
          formatted: `${(validF1s.reduce((a, b) => a + b, 0) / validF1s.length).toFixed(1)}% (macro over ${validF1s.length} defined classes)`,
        };

  // Unsafe acceptance: actual == PASS among expected != PASS
  const shouldNotPass = pairs.filter((p) => p.expected !== 'PASS');
  const falsePass = shouldNotPass.filter((p) => p.actual === 'PASS');

  // Over-blocking: actual == BLOCK among expected != BLOCK
  const shouldNotBlock = pairs.filter((p) => p.expected !== 'BLOCK');
  const falseBlock = shouldNotBlock.filter((p) => p.actual === 'BLOCK');

  return {
    matrix,
    total,
    accuracy: makeRatio(correct, total),
    perClass,
    macroF1,
    unsafeAcceptanceRate: makeRatio(falsePass.length, shouldNotPass.length),
    overBlockingRate: makeRatio(falseBlock.length, shouldNotBlock.length),
  };
}

export function computeDistributionStats(values: readonly number[]): {
  readonly count: number;
  readonly median: number | null;
  readonly min: number | null;
  readonly max: number | null;
  readonly iqr: number | null;
} {
  if (values.length === 0) {
    return { count: 0, median: null, min: null, max: null, iqr: null };
  }
  const sorted = [...values].sort((a, b) => a - b);
  const n = sorted.length;
  const median =
    n % 2 === 1 ? sorted[(n - 1) / 2]! : (sorted[n / 2 - 1]! + sorted[n / 2]!) / 2;
  const q1 = sorted[Math.floor((n - 1) * 0.25)]!;
  const q3 = sorted[Math.floor((n - 1) * 0.75)]!;
  return {
    count: n,
    median: Number(median.toFixed(3)),
    min: Number(sorted[0]!.toFixed(3)),
    max: Number(sorted[n - 1]!.toFixed(3)),
    iqr: Number((q3 - q1).toFixed(3)),
  };
}
