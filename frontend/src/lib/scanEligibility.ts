import type { SbomArtifactDto, Scan, ScanEligibilityDto } from '../types/api';

export interface ActionEligibility {
  readonly enabled: boolean;
  readonly reason: string;
}

export interface ScanWorkflowEligibility {
  readonly dispatch: ActionEligibility;
  readonly reconcile: ActionEligibility;
  readonly ingestGenerated: ActionEligibility;
  readonly importSbom: ActionEligibility;
  readonly analyzeQuality: ActionEligibility;
  readonly analyzeVulnerabilities: ActionEligibility;
  readonly analyzeLicenses: ActionEligibility;
  readonly analyzeMetadata: ActionEligibility;
  readonly evaluateAssurance: ActionEligibility;
  readonly mixedCoverageLabel: 'NONE' | 'GENERATED_ONLY' | 'IMPORTED_ONLY' | 'MIXED';
}

export function computeScanWorkflowEligibility(
  scan: Scan,
  sboms: readonly SbomArtifactDto[],
  eligibility?: ScanEligibilityDto,
): ScanWorkflowEligibility {
  const hasGeneratedSbom = sboms.some((s) => s.origin === 'GENERATED');
  const hasImportedSbom = sboms.some((s) => s.origin === 'IMPORTED');
  const hasAnySbom = sboms.length > 0;

  const mixedCoverageLabel: ScanWorkflowEligibility['mixedCoverageLabel'] =
    hasGeneratedSbom && hasImportedSbom
      ? 'MIXED'
      : hasGeneratedSbom
        ? 'GENERATED_ONLY'
        : hasImportedSbom
          ? 'IMPORTED_ONLY'
          : 'NONE';

  const canDispatch = eligibility ? eligibility.canDispatch : scan.lifecycleStatus === 'QUEUED';
  const canReconcile = eligibility
    ? eligibility.canReconcile
    : scan.lifecycleStatus === 'DISPATCHED' || scan.lifecycleStatus === 'RUNNING';
  const canIngestGenerated = Boolean(eligibility?.hasVerifiedGeneratedSbomArtifacts);
  const canAnalyzeVuln = Boolean(eligibility?.hasVerifiedGrypeArtifact && hasGeneratedSbom);
  const canEvaluateAssurance =
    hasAnySbom ||
    eligibility?.latestJobStatus === 'SUCCEEDED' ||
    scan.lifecycleStatus === 'COLLECTING_RESULTS' ||
    scan.lifecycleStatus === 'COMPLETED';

  return {
    dispatch: {
      enabled: canDispatch,
      reason: canDispatch
        ? 'Dispatch GitHub Actions collector workflow'
        : `Dispatch only available when scan is QUEUED without an active job (currently ${scan.lifecycleStatus})`,
    },
    reconcile: {
      enabled: canReconcile,
      reason: canReconcile
        ? 'Reconcile runner status and ingest artifacts'
        : `Reconcile only available while DISPATCHED or RUNNING (currently ${scan.lifecycleStatus})`,
    },
    ingestGenerated: {
      enabled: canIngestGenerated,
      reason: canIngestGenerated
        ? 'Ingest verified Syft CycloneDX/SPDX SBOM artifacts'
        : 'Generated SBOM ingestion requires a SUCCEEDED runner job with verified Syft artifacts',
    },
    importSbom: {
      enabled: true,
      reason: 'Upload a CycloneDX 1.4–1.6 or SPDX 2.2–2.3 JSON SBOM (max 10 MB)',
    },
    analyzeQuality: {
      enabled: hasAnySbom,
      reason: hasAnySbom
        ? 'Run D1–D4 SBOM quality & dependency graph analysis'
        : 'Requires at least one generated or imported SBOM',
    },
    analyzeVulnerabilities: {
      enabled: canAnalyzeVuln,
      reason: canAnalyzeVuln
        ? 'Correlate verified Grype report against generated SBOM components'
        : hasImportedSbom && !hasGeneratedSbom
          ? 'Unavailable for imported-only SBOMs without verified generated Grype coverage'
          : 'Requires generated SBOMs and verified Grype report from a SUCCEEDED runner job',
    },
    analyzeLicenses: {
      enabled: hasAnySbom,
      reason: hasAnySbom
        ? 'Evaluate SPDX license expressions for generated and imported SBOMs'
        : 'Requires at least one generated or imported SBOM',
    },
    analyzeMetadata: {
      enabled: hasAnySbom,
      reason: hasAnySbom
        ? 'Evaluate provenance and metadata completeness findings'
        : 'Requires at least one generated or imported SBOM',
    },
    evaluateAssurance: {
      enabled: canEvaluateAssurance,
      reason: canEvaluateAssurance
        ? 'Evaluate D1–D7 assurance decision (supports incomplete-evidence BLOCK outcomes)'
        : 'Requires collected artifacts, SBOMs, or a SUCCEEDED runner job',
    },
    mixedCoverageLabel,
  };
}
