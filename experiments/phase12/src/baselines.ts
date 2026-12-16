import { parseAndValidateSbomBuffer } from '../../../backend/src/validators/sbom.validator.js';
import { parseAndValidateGrypeReport } from '../../../backend/src/services/vulnerabilityAnalysis.service.js';
import type { BaselineDecision, BaselineEvaluation, FixtureSbomInput } from './types.js';

function evaluateGrypeFailClosed(grypeReportContent: string | null): BaselineEvaluation {
  if (grypeReportContent === null || grypeReportContent.trim().length === 0) {
    return {
      decision: 'BLOCK',
      rawStatus: 'ERROR',
      reason: 'Missing or empty vulnerability scanner report (fail-closed to BLOCK).',
    };
  }

  try {
    const parsed = parseAndValidateGrypeReport(Buffer.from(grypeReportContent, 'utf8'));
    let maxDecision: BaselineDecision = 'PASS';
    let highestSev = 'NONE';

    for (const rec of parsed.records) {
      if (rec.severity === 'CRITICAL' || rec.severity === 'HIGH') {
        maxDecision = 'BLOCK';
        highestSev = rec.severity;
        break;
      }
      if (rec.severity === 'MEDIUM' && maxDecision === 'PASS') {
        maxDecision = 'WARN';
        highestSev = 'MEDIUM';
      } else if (rec.severity === 'LOW' && highestSev === 'NONE') {
        highestSev = 'LOW';
      }
    }

    return {
      decision: maxDecision,
      rawStatus: maxDecision,
      reason:
        parsed.records.length === 0
          ? 'Valid zero-finding Grype report.'
          : `Grype findings evaluated (${parsed.records.length} records, highest=${highestSev}).`,
    };
  } catch (err) {
    return {
      decision: 'BLOCK',
      rawStatus: 'ERROR',
      reason: `Malformed/invalid Grype report (${(err as Error).message}); fail-closed to BLOCK.`,
    };
  }
}

/**
 * Primary Baseline A: Fail-closed vulnerability-only comparator.
 */
export function evaluateBaselineA(grypeReportContent: string | null): BaselineEvaluation {
  return evaluateGrypeFailClosed(grypeReportContent);
}

/**
 * Primary Baseline B: Basic SBOM structural validation + non-empty component check + Baseline A.
 */
export function evaluateBaselineB(
  sboms: readonly FixtureSbomInput[],
  grypeReportContent: string | null,
): BaselineEvaluation {
  if (sboms.length === 0) {
    return {
      decision: 'BLOCK',
      rawStatus: 'BLOCK',
      reason: 'No SBOM documents provided.',
    };
  }

  let hasValidNonEmptySbom = false;
  for (const s of sboms) {
    try {
      const parsed = parseAndValidateSbomBuffer(Buffer.from(s.content, 'utf8'));
      if (parsed.components.length >= 1) {
        hasValidNonEmptySbom = true;
      }
    } catch {
      return {
        decision: 'BLOCK',
        rawStatus: 'BLOCK',
        reason: `SBOM ${s.filename} failed basic structural validation.`,
      };
    }
  }

  if (!hasValidNonEmptySbom) {
    return {
      decision: 'BLOCK',
      rawStatus: 'BLOCK',
      reason: 'SBOM contains zero components.',
    };
  }

  return evaluateGrypeFailClosed(grypeReportContent);
}

/**
 * Secondary Illustrative Comparator: Naive fail-open vulnerability-only script
 * (treats missing/failed scanner output as 0 findings -> PASS).
 */
export function evaluateSecondaryFailOpen(grypeReportContent: string | null): BaselineEvaluation {
  const closed = evaluateGrypeFailClosed(grypeReportContent);
  if (closed.rawStatus === 'ERROR') {
    return {
      decision: 'PASS',
      rawStatus: 'PASS',
      reason: 'Illustrative naive fail-open: missing/failed scanner report treated as PASS.',
    };
  }
  return closed;
}
