import type { AssuranceReportDto } from '../types/api';

export const MAX_EXPORT_BYTES = 2 * 1024 * 1024; // 2 MiB

const UUID_SAFE_RE = /^[0-9a-f-]+$/i;

export function buildSafeReportFilename(
  scanId: string,
  decisionId: string,
  ext: 'json' | 'csv',
): string {
  const sPart = UUID_SAFE_RE.test(scanId) ? scanId.slice(0, 8) : 'scan';
  const dPart = UUID_SAFE_RE.test(decisionId) ? decisionId.slice(0, 8) : 'decision';
  return `supplyguard-report-${sPart}-${dPart}.${ext}`;
}

/**
 * Neutralizes spreadsheet formula-injection payloads including leading whitespace
 * and ASCII control characters (0x00-0x1F) before `=`, `+`, `-`, `@`.
 */
export function escapeCsvCell(raw: unknown): string {
  const str = raw === null || raw === undefined ? '' : String(raw);
  // eslint-disable-next-line no-control-regex
  const strippedLeading = str.replace(/^[\s\u0000-\u001f]+/, '');
  const safe = /^[=+\-@]/.test(strippedLeading) ? `'${str}` : str;
  const normalized = safe.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  if (/[",\n]/.test(normalized)) {
    return `"${normalized.replace(/"/g, '""')}"`;
  }
  return normalized;
}

export function serializeReportJson(report: AssuranceReportDto): string {
  const json = JSON.stringify(report, null, 2);
  const bytes = new TextEncoder().encode(json).byteLength;
  if (bytes > MAX_EXPORT_BYTES) {
    throw new Error(
      `Serialized JSON report (${bytes} bytes) exceeds maximum export size of ${MAX_EXPORT_BYTES} bytes.`,
    );
  }
  return json;
}

export function serializeReportCsv(report: AssuranceReportDto): string {
  const rows: string[][] = [
    ['Section', 'Key', 'StatusOrSeverity', 'ApplicabilityOrRef', 'Detail'],
    [
      'Summary',
      'Project',
      report.decision.decisionOutcome ?? report.decision.status,
      `${report.project.repoOwner}/${report.project.repoName}`,
      `Commit: ${report.scan.resolvedCommitSha}`,
    ],
    [
      'Summary',
      'PolicyAndCurrentness',
      report.currentness.isCurrent ? 'CURRENT' : 'STALE',
      report.decision.policyVersion,
      `Reliability=${report.decision.reliabilityTier ?? 'N/A'}; KnownRisk=${report.decision.knownRiskLevel ?? 'N/A'}; EffectiveRisk=${report.decision.effectiveRiskLevel ?? 'N/A'}`,
    ],
  ];

  for (const d of report.decision.dimensionResults) {
    rows.push(['Dimension', d.dimension, d.status, d.applicability, d.explanation]);
  }
  for (const inv of report.decision.triggeredInvariants) {
    rows.push(['Invariant', inv.name, inv.outcome, inv.code, inv.message]);
  }
  for (const rec of report.recommendations) {
    rows.push(['Recommendation', rec.code, rec.severity, rec.title, rec.guidance]);
  }

  const csv = rows.map((r) => r.map(escapeCsvCell).join(',')).join('\n');
  const bytes = new TextEncoder().encode(csv).byteLength;
  if (bytes > MAX_EXPORT_BYTES) {
    throw new Error(
      `Serialized CSV report (${bytes} bytes) exceeds maximum export size of ${MAX_EXPORT_BYTES} bytes.`,
    );
  }
  return csv;
}

export function triggerUtf8Download(content: string, mimeType: string, filename: string): void {
  const blob = new Blob([content], { type: `${mimeType};charset=utf-8` });
  const url = URL.createObjectURL(blob);
  try {
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
  } finally {
    URL.revokeObjectURL(url);
  }
}
