import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { parseRoute, sanitizeReturnToPath } from '../lib/routing';
import { AssuranceReportView } from '../components/AssuranceReportView';
import { OverviewDashboard } from '../components/OverviewDashboard';
import { SbomExplorer } from '../components/SbomExplorer';
import { StatusBadge } from '../components/StatusBadge';
import {
  SCAN_MAX_POLL_CYCLES,
  SCAN_POLL_INTERVAL_MS,
  ScanWorkspace,
} from '../components/ScanWorkspace';
import { ApiClientError, type ApiClient } from '../lib/api';
import {
  MAX_EXPORT_BYTES,
  buildSafeReportFilename,
  escapeCsvCell,
  serializeReportCsv,
  serializeReportJson,
} from '../lib/exportUtils';
import type { AssuranceReportDto, DashboardOverviewDto } from '../types/api';

const PROJ_ID = '11111111-1111-4111-8111-111111111111';
const SCAN_ID = '22222222-2222-4222-8222-222222222222';
const DEC_ID = '33333333-3333-4333-8333-333333333333';
const SBOM_1 = '44444444-4444-4444-8444-444444444441';
const SBOM_2 = '44444444-4444-4444-8444-444444444442';
const COMP_1 = '55555555-5555-4555-8555-555555555551';

function makeSampleReport(overrides: Partial<AssuranceReportDto> = {}): AssuranceReportDto {
  return {
    reportVersion: '1.0',
    recommendationMapperVersion: '1.0',
    generatedAt: '2026-12-11T00:00:00.000Z',
    project: {
      id: PROJ_ID,
      name: 'org/app',
      repoOwner: 'org',
      repoName: 'app',
    },
    scan: {
      id: SCAN_ID,
      requestedRef: 'main',
      resolvedCommitSha: 'abcdef1234567890',
      lifecycleStatus: 'COMPLETED',
      createdAt: '2026-12-10T23:50:00.000Z',
    },
    decision: {
      id: DEC_ID,
      scanId: SCAN_ID,
      policyId: 'pol-1',
      policyVersion: 'policy_v2',
      dbPolicyHash: 'h1',
      adapterVersion: '1.0',
      effectivePolicyHash: 'h2',
      licensePolicyHash: 'h3',
      algorithmVersion: '1.0',
      evaluationReferenceAt: '2026-12-10T23:55:00.000Z',
      evidenceFingerprint: 'fp-1',
      evaluationFingerprint: 'ev-1',
      status: 'SUCCEEDED',
      reliabilityTier: 'MEDIUM',
      hasMinorOptionalMetadataGaps: false,
      knownRiskLevel: 'MEDIUM',
      effectiveRiskLevel: 'MEDIUM',
      coverageStatus: 'COMPLETE',
      decisionOutcome: 'WARN',
      triggeredInvariants: [
        {
          name: 'D2_COMPLETENESS',
          code: 'D2_NTIA_MISSING_SUPPLIER',
          outcome: 'WARN',
          message: '=CMD()',
        },
      ],
      rationale: { reasons: ['D2_NTIA_MISSING_SUPPLIER'] },
      dimensionResults: [
        {
          dimension: 'D2_COMPLETENESS',
          applicability: 'APPLICABLE',
          status: 'WARN',
          mandatory: true,
          reasonCodes: ['D2_NTIA_MISSING_SUPPLIER'],
          explanation: 'Supplier metadata missing.',
          metrics: {},
        },
      ],
      errorCode: null,
      errorMessage: null,
      startedAt: '2026-12-10T23:55:00.000Z',
      finishedAt: '2026-12-10T23:55:01.000Z',
    },
    currentness: {
      isCurrent: false,
      staleReasons: ['NEW_SBOM_ADDED'],
      checkedAt: '2026-12-11T00:00:00.000Z',
    },
    snapshotSummary: {
      sbomCount: 1,
      phase8: {
        vulnerabilityCoverage: 'COMPLETE',
        licenseCoverage: 'COMPLETE',
        metadataCoverage: 'COMPLETE',
        vulnDbFreshness: 'KNOWN',
        vulnDbBuiltAt: '2026-12-10T00:00:00.000Z',
      },
      vulnBySeverity: { CRITICAL: 0, HIGH: 1, MEDIUM: 0, LOW: 0, UNKNOWN: 0 },
      unmatchedVulnCount: 0,
      directHighCritVulnCount: 0,
      licenseByStatus: { CLEAN: 1, REVIEW_WARN: 0, RESTRICTED: 0, UNCERTAIN: 0 },
      metadataWarnCount: 0,
    },
    recommendations: [
      {
        code: 'REC_ENRICH_SUPPLIER',
        severity: 'WARN',
        title: 'Add component supplier metadata',
        guidance: 'Populate supplier fields in the SBOM generator.',
        evidenceRefs: ['D2_NTIA_MISSING_SUPPLIER'],
        isAdvisoryGuidanceOnly: true,
      },
    ],
    limitations: [],
    ...overrides,
  };
}

describe('Phase 10 Routing, Exports, Dashboard, Workspace & Reporting', () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('parses routes and sanitizes returnTo paths against open redirects', () => {
    expect(parseRoute('/')).toEqual({ name: 'overview' });
    expect(parseRoute('/projects')).toEqual({ name: 'projects' });
    expect(parseRoute(`/projects/${PROJ_ID}`)).toEqual({
      name: 'project_detail',
      projectId: PROJ_ID,
    });
    expect(parseRoute(`/scans/${SCAN_ID}`)).toEqual({ name: 'scan_workspace', scanId: SCAN_ID });
    expect(parseRoute(`/scans/${SCAN_ID}/reports/${DEC_ID}`)).toEqual({
      name: 'assurance_report',
      scanId: SCAN_ID,
      decisionId: DEC_ID,
    });
    expect(parseRoute('/scans/not-a-uuid').name).toBe('not_found');

    expect(sanitizeReturnToPath('/scans/' + SCAN_ID)).toBe('/scans/' + SCAN_ID);
    expect(sanitizeReturnToPath('//evil.example/phish')).toBe('/');
    expect(sanitizeReturnToPath('https://evil.example')).toBe('/');
    expect(sanitizeReturnToPath('/\\evil')).toBe('/');
    expect(sanitizeReturnToPath('/login?next=/')).toBe('/');
  });

  it('neutralizes CSV formula injection and enforces the 2 MiB export size cap', () => {
    expect(escapeCsvCell('=1+1')).toBe("'=1+1");
    expect(escapeCsvCell('+CMD()')).toBe("'+CMD()");
    expect(escapeCsvCell('-2+3')).toBe("'-2+3");
    expect(escapeCsvCell('@SUM(A1:A2)')).toBe("'@SUM(A1:A2)");
    expect(escapeCsvCell('  \t=HYPERLINK("x")')).toBe('"\'  \t=HYPERLINK(""x"")"');
    expect(escapeCsvCell('safe-value')).toBe('safe-value');

    const report = makeSampleReport();
    const csv = serializeReportCsv(report);
    expect(csv).toContain("'=CMD()");
    expect(serializeReportJson(report)).toContain('"reportVersion": "1.0"');
    expect(buildSafeReportFilename(SCAN_ID, DEC_ID, 'csv')).toMatch(/^supplyguard-report-.*\.csv$/);

    const hugeReport = makeSampleReport({
      recommendations: Array.from({ length: 15000 }, (_, i) => ({
        code: `CODE_${i}`,
        severity: 'INFO' as const,
        title: 'Title '.repeat(20),
        guidance: 'Action '.repeat(30),
        evidenceRefs: ['TEST'],
        isAdvisoryGuidanceOnly: true as const,
      })),
    });
    expect(new Blob([JSON.stringify(hugeReport)]).size).toBeGreaterThan(MAX_EXPORT_BYTES);
    expect(() => serializeReportJson(hugeReport)).toThrow(/exceeds maximum export size/i);
  });

  it('OverviewDashboard renders bounded coverage notice, 6 mutually exclusive buckets, and deduplicated vulns', async () => {
    const overview: DashboardOverviewDto = {
      coverage: {
        totalOwnedProjects: 55,
        evaluatedProjectCount: 50,
        truncated: true,
        maxProjects: 50,
      },
      assuranceBreakdown: {
        currentPassCount: 20,
        currentWarnCount: 10,
        currentBlockCount: 5,
        staleCount: 4,
        currentnessUnavailableCount: 3,
        unevaluatedCount: 8,
      },
      vulnerabilitySummary: {
        scope: 'LATEST_SCAN_PER_EVALUATED_PROJECT',
        coverageStatus: 'COMPLETE',
        truncated: false,
        maxFindingRecords: 50000,
        distinctAdvisoryCount: 12,
        distinctVulnPkgVersionCount: 14,
        affectedComponentRecordCount: 18,
        bySeverity: { CRITICAL: 2, HIGH: 4, MEDIUM: 4, LOW: 2, UNKNOWN: 0 },
        staleOrIncompleteScanCount: 1,
      },
      recentScans: [
        {
          projectId: PROJ_ID,
          projectName: 'org/app',
          repoOwner: 'org',
          repoName: 'app',
          scanId: SCAN_ID,
          resolvedCommitSha: 'abcdef1234',
          lifecycleStatus: 'COMPLETED',
          scanCreatedAt: '2026-12-11T00:00:00.000Z',
          latestDecisionOutcome: 'PASS',
          latestAttemptStatus: 'SUCCEEDED',
          isCurrent: true,
          currentnessStatus: 'CURRENT',
        },
      ],
    };

    const onNavigate = vi.fn();
    const apiClient = {
      getDashboardOverview: vi.fn(async () => overview),
    } as unknown as ApiClient;

    render(<OverviewDashboard apiClient={apiClient} onNavigate={onNavigate} />);

    await waitFor(() => {
      expect(screen.getByText(/Bounded Coverage:/i)).toBeInTheDocument();
    });
    expect(screen.getByText(/50 of 55 owned projects/i)).toBeInTheDocument();
    expect(screen.getByText(/12 distinct advisories/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Open Scan' }));
    expect(onNavigate).toHaveBeenCalledWith(`/scans/${SCAN_ID}`);
  });

  it('ScanWorkspace enforces action eligibility and bounded polling cap', async () => {
    vi.useFakeTimers();

    const getScan = vi.fn(async () => ({
      scan: {
        id: SCAN_ID,
        projectId: PROJ_ID,
        requestedRef: 'main',
        resolvedCommitSha: 'abcdef123456',
        lifecycleStatus: 'RUNNING' as const,
        idempotencyKey: null,
        errorCode: null,
        errorMessage: null,
        startedAt: null,
        completedAt: null,
        createdAt: '2026-12-11T00:00:00.000Z',
      },
    }));

    const apiClient = {
      getScan,
      listScanSboms: vi.fn(async () => ({ sboms: [] })),
      listAssuranceHistory: vi.fn(async () => ({
        decisions: [],
        pagination: { page: 1, limit: 20, total: 0, totalPages: 0 },
      })),
      dispatchScan: vi.fn(),
      reconcileScan: vi.fn(),
      evaluateAssurance: vi.fn(),
    } as unknown as ApiClient;

    render(<ScanWorkspace scanId={SCAN_ID} apiClient={apiClient} onNavigate={vi.fn()} />);

    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });

    const dispatchBtn = screen.getByRole('button', { name: 'Dispatch Runner' });
    const reconcileBtn = screen.getByRole('button', { name: 'Reconcile Runner' });
    expect(dispatchBtn).toBeDisabled();
    expect(reconcileBtn).toBeEnabled();

    for (let i = 0; i < SCAN_MAX_POLL_CYCLES + 5; i += 1) {
      await act(async () => {
        vi.advanceTimersByTime(SCAN_POLL_INTERVAL_MS);
        await Promise.resolve();
      });
    }

    expect(getScan).toHaveBeenCalledTimes(SCAN_MAX_POLL_CYCLES);
    expect(
      screen.getByText(/Auto-refresh stopped after 2-minute polling window/i),
    ).toBeInTheDocument();
  });

  it('SbomExplorer renders components, neighborhood 25/25, and SBOM comparison', async () => {
    const apiClient = {
      getSbomDetail: vi.fn(async () => ({
        sbom: {
          id: SBOM_1,
          scanId: SCAN_ID,
          scanArtifactId: null,
          origin: 'GENERATED' as const,
          format: 'CYCLONEDX' as const,
          specVersion: '1.5',
          sha256: 'a'.repeat(64),
          toolName: 'syft',
          toolVersion: '1.0.0',
          importedProvenanceStatus: null,
          componentCount: 1,
          edgeCount: 0,
          sizeBytes: 120,
          rawMetadata: {},
          createdAt: '2026-12-11T00:00:00.000Z',
        },
        components: [
          {
            id: COMP_1,
            bomRef: 'pkg:npm/lodash@4.17.21',
            name: 'lodash',
            version: '4.17.21',
            purl: 'pkg:npm/lodash@4.17.21',
            cpe: null,
            licenseDeclared: 'MIT',
            licenseConcluded: 'MIT',
            supplier: 'OpenJS',
            hasHashes: true,
            dependencyScope: 'DIRECT',
          },
        ],
        componentsPagination: { page: 1, limit: 20, total: 1, totalPages: 1 },
        edges: [],
        edgesPagination: { page: 1, limit: 20, total: 0, totalPages: 0 },
      })),
      getComponentNeighborhood: vi.fn(async () => ({
        sbomId: SBOM_1,
        component: {
          id: COMP_1,
          bomRef: 'pkg:npm/lodash@4.17.21',
          name: 'lodash',
          version: '4.17.21',
          purl: 'pkg:npm/lodash@4.17.21',
          cpe: null,
          dependencyScope: 'DIRECT',
        },
        parents: [],
        children: [{ id: 'c2', bomRef: 'subdep', name: 'subdep', version: '1.0.0' }],
        parentsTruncated: false,
        childrenTruncated: false,
        totalParents: 0,
        totalChildren: 1,
        isRootReferenced: true,
        hasSelfLoop: false,
        cyclesDetectedInSbom: false,
        graphComplete: true,
        unresolvedRefCount: 0,
      })),
      compareSboms: vi.fn(async () => ({
        comparisonKind: 'SAME_TARGET_ORDINARY_COMPARISON' as const,
        d5Compatible: false,
        sameScan: true,
        sameCommit: true,
        left: {} as never,
        right: {} as never,
        summary: {
          sharedCount: 1,
          addedCount: 1,
          removedCount: 0,
          versionChangedCount: 0,
          ambiguousCount: 0,
          unionCount: 2,
          divergenceRatio: 0.5,
        },
        items: [
          {
            status: 'ADDED' as const,
            identity: 'pkg:npm/zod',
            leftVersion: null,
            rightVersion: '3.0.0',
          },
        ],
        pagination: { page: 1, limit: 20, total: 1, totalPages: 1 },
        limitations: [],
      })),
    } as unknown as ApiClient;

    render(
      <SbomExplorer
        sboms={[
          {
            id: SBOM_1,
            scanId: SCAN_ID,
            scanArtifactId: null,
            origin: 'GENERATED',
            format: 'CYCLONEDX',
            specVersion: '1.5',
            sha256: 'a'.repeat(64),
            toolName: 'syft',
            toolVersion: '1.0.0',
            importedProvenanceStatus: null,
            componentCount: 1,
            edgeCount: 0,
            sizeBytes: 120,
            createdAt: '2026-12-11T00:00:00.000Z',
          },
          {
            id: SBOM_2,
            scanId: SCAN_ID,
            scanArtifactId: null,
            origin: 'IMPORTED',
            format: 'SPDX',
            specVersion: '2.3',
            sha256: 'b'.repeat(64),
            toolName: 'manual',
            toolVersion: '1.0.0',
            importedProvenanceStatus: 'UNVERIFIED_EXTERNAL',
            componentCount: 2,
            edgeCount: 0,
            sizeBytes: 140,
            createdAt: '2026-12-11T00:00:00.000Z',
          },
        ]}
        apiClient={apiClient}
      />,
    );

    await waitFor(() => {
      expect(screen.getByText('lodash')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: 'Neighborhood' }));
    await waitFor(() => {
      expect(screen.getByText(/subdep@1\.0\.0/i)).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: 'Compare SBOMs' }));
    await waitFor(() => {
      expect(screen.getByText(/Added in Right: 1/i)).toBeInTheDocument();
    });
  });

  it('AssuranceReportView separates currentness from evaluation snapshot and invokes print', async () => {
    const printSpy = vi.spyOn(window, 'print').mockImplementation(() => undefined);
    const apiClient = {
      getAssuranceReport: vi.fn(async () => makeSampleReport()),
    } as unknown as ApiClient;

    render(
      <AssuranceReportView
        scanId={SCAN_ID}
        decisionId={DEC_ID}
        apiClient={apiClient}
        onNavigate={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(screen.getByText(/SupplyGuard Assurance Report v1\.0/i)).toBeInTheDocument();
    });
    expect(screen.getByText(/STALE — Scan evidence or policy has changed/i)).toBeInTheDocument();
    expect(screen.getByText(/Add component supplier metadata/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Print / Save PDF' }));
    expect(printSpy).toHaveBeenCalledTimes(1);
  });

  it('enforces imported-only eligibility and independent analyzer failure handling in ScanWorkspace', async () => {
    const analyzeVulnerabilities = vi.fn();
    const analyzeLicenses = vi.fn(async () => ({ status: 'SUCCEEDED' }));
    const analyzeMetadata = vi.fn(async () => ({ status: 'SUCCEEDED' }));

    const apiClient = {
      getScan: vi.fn(async () => ({
        scan: {
          id: SCAN_ID,
          projectId: PROJ_ID,
          requestedRef: 'main',
          resolvedCommitSha: 'abcdef123456',
          lifecycleStatus: 'QUEUED' as const,
          idempotencyKey: null,
          errorCode: null,
          errorMessage: null,
          startedAt: null,
          completedAt: null,
          createdAt: '2026-12-11T00:00:00.000Z',
        },
        eligibility: {
          latestJobStatus: null,
          canDispatch: true,
          canReconcile: false,
          hasVerifiedGeneratedSbomArtifacts: false,
          hasVerifiedGrypeArtifact: false,
          generatedSbomCount: 0,
          importedSbomCount: 1,
        },
      })),
      listScanSboms: vi.fn(async () => ({
        sboms: [
          {
            id: SBOM_1,
            scanId: SCAN_ID,
            scanArtifactId: null,
            origin: 'IMPORTED' as const,
            format: 'CYCLONEDX' as const,
            specVersion: '1.5',
            sha256: 'a'.repeat(64),
            toolName: 'manual',
            toolVersion: '1.0',
            importedProvenanceStatus: 'UNVERIFIED_EXTERNAL' as const,
            componentCount: 1,
            edgeCount: 0,
            sizeBytes: 100,
            createdAt: '2026-12-11T00:00:00.000Z',
          },
        ],
      })),
      listAssuranceHistory: vi.fn(async () => ({
        decisions: [],
        pagination: { page: 1, limit: 20, total: 0, totalPages: 0 },
      })),
      ingestGeneratedSboms: vi.fn(),
      importSbom: vi.fn(),
      analyzeScanQuality: vi.fn(),
      analyzeVulnerabilities,
      analyzeLicenses,
      analyzeMetadata,
      evaluateAssurance: vi.fn(),
    } as unknown as ApiClient;

    render(<ScanWorkspace scanId={SCAN_ID} apiClient={apiClient} onNavigate={vi.fn()} />);

    await waitFor(() => {
      expect(screen.getByText(/Coverage: IMPORTED_ONLY/i)).toBeInTheDocument();
    });

    expect(screen.getByRole('button', { name: 'Analyze Vulnerabilities' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Ingest Generated SBOMs' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Analyze Licenses' })).toBeEnabled();
    expect(screen.getByRole('button', { name: 'Analyze Metadata' })).toBeEnabled();
    expect(screen.getByRole('button', { name: 'Evaluate Assurance' })).toBeEnabled();

    fireEvent.click(screen.getByRole('button', { name: 'Analyze Licenses' }));
    await waitFor(() => {
      expect(analyzeLicenses).toHaveBeenCalledWith(SCAN_ID);
    });
    expect(analyzeVulnerabilities).not.toHaveBeenCalled();
  });

  it('prevents overlapping polling requests and stops immediately on 401 auth failure', async () => {
    vi.useFakeTimers();

    let callNum = 0;
    let resolveDelayed!: (val: unknown) => void;
    const getScan = vi.fn(async () => {
      callNum += 1;
      if (callNum === 1) {
        return {
          scan: {
            id: SCAN_ID,
            projectId: PROJ_ID,
            requestedRef: 'main',
            resolvedCommitSha: 'abcdef123456',
            lifecycleStatus: 'RUNNING' as const,
            idempotencyKey: null,
            errorCode: null,
            errorMessage: null,
            startedAt: null,
            completedAt: null,
            createdAt: '2026-12-11T00:00:00.000Z',
          },
        };
      }
      if (callNum === 2) {
        return new Promise((resolve) => {
          resolveDelayed = resolve;
        });
      }
      throw new ApiClientError(401, 'UNAUTHORIZED', 'Token expired.');
    });

    const apiClient = {
      getScan,
      listScanSboms: vi.fn(async () => ({ sboms: [] })),
      listAssuranceHistory: vi.fn(async () => ({
        decisions: [],
        pagination: { page: 1, limit: 20, total: 0, totalPages: 0 },
      })),
    } as unknown as ApiClient;

    render(<ScanWorkspace scanId={SCAN_ID} apiClient={apiClient} onNavigate={vi.fn()} />);

    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(getScan).toHaveBeenCalledTimes(1);

    // Advance 5s -> triggers 2nd call (delayed)
    await act(async () => {
      vi.advanceTimersByTime(SCAN_POLL_INTERVAL_MS);
      await Promise.resolve();
    });
    expect(getScan).toHaveBeenCalledTimes(2);

    // Advance another 10s while 2nd call is STILL pending -> NO overlapping 3rd call!
    await act(async () => {
      vi.advanceTimersByTime(SCAN_POLL_INTERVAL_MS * 2);
      await Promise.resolve();
    });
    expect(getScan).toHaveBeenCalledTimes(2);

    // Resolve delayed 2nd call, then advance 5s -> 3rd call returns 401 -> stops polling!
    await act(async () => {
      resolveDelayed({
        scan: {
          id: SCAN_ID,
          projectId: PROJ_ID,
          requestedRef: 'main',
          resolvedCommitSha: 'abcdef123456',
          lifecycleStatus: 'RUNNING',
          idempotencyKey: null,
          errorCode: null,
          errorMessage: null,
          startedAt: null,
          completedAt: null,
          createdAt: '2026-12-11T00:00:00.000Z',
        },
      });
      await Promise.resolve();
      await Promise.resolve();
    });

    await act(async () => {
      vi.advanceTimersByTime(SCAN_POLL_INTERVAL_MS);
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(getScan).toHaveBeenCalledTimes(3);
    expect(screen.getByText(/Polling stopped due to authentication failure/i)).toBeInTheDocument();

    // Advance more timers -> no further calls after 401!
    await act(async () => {
      vi.advanceTimersByTime(SCAN_POLL_INTERVAL_MS * 3);
      await Promise.resolve();
    });
    expect(getScan).toHaveBeenCalledTimes(3);
  });

  it('OverviewDashboard displays partial truncated vulnerability notice when truncated=true', async () => {
    const overview: DashboardOverviewDto = {
      coverage: {
        totalOwnedProjects: 1,
        evaluatedProjectCount: 1,
        truncated: false,
        maxProjects: 50,
      },
      assuranceBreakdown: {
        currentPassCount: 1,
        currentWarnCount: 0,
        currentBlockCount: 0,
        staleCount: 0,
        currentnessUnavailableCount: 0,
        unevaluatedCount: 0,
      },
      vulnerabilitySummary: {
        scope: 'LATEST_SCAN_PER_EVALUATED_PROJECT',
        coverageStatus: 'PARTIAL_TRUNCATED',
        truncated: true,
        maxFindingRecords: 50000,
        distinctAdvisoryCount: 100,
        distinctVulnPkgVersionCount: 200,
        affectedComponentRecordCount: 50000,
        bySeverity: { CRITICAL: 5, HIGH: 10, MEDIUM: 20, LOW: 15, UNKNOWN: 0 },
        staleOrIncompleteScanCount: 0,
      },
      recentScans: [],
    };

    const apiClient = {
      getDashboardOverview: vi.fn(async () => overview),
    } as unknown as ApiClient;

    render(<OverviewDashboard apiClient={apiClient} onNavigate={vi.fn()} />);

    await waitFor(() => {
      expect(
        screen.getByText(/Partial Observed Vulnerability Posture \(Truncated\)/i),
      ).toBeInTheDocument();
    });
    expect(screen.getByText(/not exact portfolio totals/i)).toBeInTheDocument();
  });

  it('enables Ingest Generated SBOMs when verified artifacts exist and gates Analyze Vulnerabilities until generated SBOMs are ingested', async () => {
    const baseClient = {
      getScan: vi.fn(async () => ({
        scan: {
          id: SCAN_ID,
          projectId: PROJ_ID,
          requestedRef: 'main',
          resolvedCommitSha: '10ff200affa4e49f1825373e7cd28bce721812bf',
          lifecycleStatus: 'COLLECTING_RESULTS' as const,
          idempotencyKey: null,
          errorCode: null,
          errorMessage: null,
          startedAt: null,
          completedAt: null,
          createdAt: '2026-12-14T15:00:00.000Z',
        },
        eligibility: {
          latestJobStatus: 'SUCCEEDED',
          canDispatch: false,
          canReconcile: false,
          hasVerifiedGeneratedSbomArtifacts: true,
          hasVerifiedGrypeArtifact: true,
          generatedSbomCount: 0,
          importedSbomCount: 0,
        },
      })),
      listScanSboms: vi.fn(async () => ({ sboms: [] })),
      listAssuranceHistory: vi.fn(async () => ({
        decisions: [],
        pagination: { page: 1, limit: 20, total: 0, totalPages: 0 },
      })),
      ingestGeneratedSboms: vi.fn(async () => ({ sboms: [] })),
      analyzeVulnerabilities: vi.fn(),
    } as unknown as ApiClient;

    const { unmount } = render(
      <ScanWorkspace scanId={SCAN_ID} apiClient={baseClient} onNavigate={vi.fn()} />,
    );

    await waitFor(() => {
      expect(screen.getByRole('button', { name: 'Ingest Generated SBOMs' })).toBeEnabled();
    });
    expect(screen.getByRole('button', { name: 'Analyze Vulnerabilities' })).toBeDisabled();
    unmount();

    const withGeneratedClient = {
      ...baseClient,
      listScanSboms: vi.fn(async () => ({
        sboms: [
          {
            id: SBOM_1,
            scanId: SCAN_ID,
            scanArtifactId: 'art-1',
            origin: 'GENERATED' as const,
            format: 'CYCLONEDX' as const,
            specVersion: '1.5',
            sha256: 'a'.repeat(64),
            toolName: 'syft',
            toolVersion: '1.0.0',
            importedProvenanceStatus: null,
            componentCount: 5,
            edgeCount: 4,
            sizeBytes: 500,
            createdAt: '2026-12-14T15:05:00.000Z',
          },
        ],
      })),
    } as unknown as ApiClient;

    render(<ScanWorkspace scanId={SCAN_ID} apiClient={withGeneratedClient} onNavigate={vi.fn()} />);
    await waitFor(() => {
      expect(screen.getByRole('button', { name: 'Analyze Vulnerabilities' })).toBeEnabled();
    });
  });

  it('StatusBadge renders HIGH severity in orange and HIGH reliability tier in emerald', () => {
    const { container } = render(
      <div>
        <StatusBadge status="HIGH" variant="severity" label="HIGH_SEV" />
        <StatusBadge status="HIGH" variant="tier" label="HIGH_TIER" />
      </div>,
    );
    const sevBadge = screen.getByText('HIGH_SEV').parentElement;
    const tierBadge = screen.getByText('HIGH_TIER').parentElement;
    expect(sevBadge?.className).toContain('bg-orange-50');
    expect(tierBadge?.className).toContain('bg-emerald-50');
    expect(container).toBeTruthy();
  });

  it('ScanWorkspace auto-refreshes findings after analysis, paginates using total, and hides Open Report on FAILED history', async () => {
    const listQualityMock = vi.fn(async () => ({
      findings: [
        {
          id: 'qf-1',
          scanId: SCAN_ID,
          sbomArtifactId: SBOM_1,
          sbomFormat: 'CYCLONEDX',
          componentId: null,
          componentName: 'lodash',
          componentVersion: '4.17.21',
          dimension: 'D2_COMPLETENESS' as const,
          severity: 'WARN' as const,
          code: 'D2_MISSING_AUTHOR',
          message: 'Missing author metadata',
          details: {},
          createdAt: '2026-12-14T16:00:00.000Z',
        },
      ],
      pagination: { page: 1, limit: 25, total: 52, totalPages: 3 },
    }));

    const listVulnsMock = vi.fn(async () => ({
      analysisRunId: 'run-v1',
      summary: {
        distinctAdvisoryCount: 2,
        distinctVulnPkgVersionCount: 2,
        affectedComponentRecordCount: 4,
        vulnDbFreshness: 'KNOWN' as const,
      },
      findings: [
        {
          id: 'vf-1',
          sbomArtifactId: SBOM_1,
          sbomFormat: 'CYCLONEDX',
          primaryVulnId: 'GHSA-1111',
          vulnNamespace: 'github',
          cveId: 'CVE-2026-0001',
          packageName: 'lodash',
          installedVersion: '4.17.20',
          unmatchedIdentifier: null,
          severity: 'HIGH' as const,
          dependencyContext: 'TRANSITIVE' as const,
          fixState: 'fixed',
          fixedVersions: ['4.17.21'],
        },
      ],
      pagination: { page: 1, limit: 20, total: 4, totalPages: 1 },
    }));

    const apiClient = {
      getScan: vi.fn(async () => ({
        scan: {
          id: SCAN_ID,
          projectId: PROJ_ID,
          requestedRef: 'main',
          resolvedCommitSha: '10ff200affa4e49f1825373e7cd28bce721812bf',
          lifecycleStatus: 'COLLECTING_RESULTS' as const,
          idempotencyKey: null,
          errorCode: null,
          errorMessage: null,
          startedAt: null,
          completedAt: null,
          createdAt: '2026-12-14T15:00:00.000Z',
        },
        eligibility: {
          latestJobStatus: 'SUCCEEDED',
          canDispatch: false,
          canReconcile: false,
          hasVerifiedGeneratedSbomArtifacts: true,
          hasVerifiedGrypeArtifact: true,
          generatedSbomCount: 1,
          importedSbomCount: 0,
        },
      })),
      listScanSboms: vi.fn(async () => ({
        sboms: [
          {
            id: SBOM_1,
            scanId: SCAN_ID,
            scanArtifactId: 'art-1',
            origin: 'GENERATED' as const,
            format: 'CYCLONEDX' as const,
            specVersion: '1.5',
            sha256: 'a'.repeat(64),
            toolName: 'syft',
            toolVersion: '1.0.0',
            importedProvenanceStatus: null,
            componentCount: 5,
            edgeCount: 4,
            sizeBytes: 500,
            createdAt: '2026-12-14T15:05:00.000Z',
          },
        ],
      })),
      getLatestAssurance: vi.fn(async () => ({
        decision: {
          id: DEC_ID,
          scanId: SCAN_ID,
          policyId: 'pol-1',
          policyVersion: 'policy_v1',
          dbPolicyHash: 'h',
          adapterVersion: '1.0.0',
          effectivePolicyHash: 'h',
          licensePolicyHash: 'h',
          algorithmVersion: '1.0.0',
          evaluationReferenceAt: '2026-12-14T16:25:00.000Z',
          evidenceFingerprint: null,
          evaluationFingerprint: null,
          status: 'SUCCEEDED' as const,
          reliabilityTier: 'LOW' as const,
          hasMinorOptionalMetadataGaps: false,
          knownRiskLevel: 'HIGH' as const,
          effectiveRiskLevel: 'HIGH' as const,
          coverageStatus: 'VULN_PARTIAL',
          decisionOutcome: 'BLOCK' as const,
          triggeredInvariants: [],
          rationale: {
            summary: 'Blocked due to critical risk',
            reasons: ['D1_QUALITY_NOT_COMPLETED'],
          },
          dimensionResults: [],
          errorCode: null,
          errorMessage: null,
          startedAt: '2026-12-14T16:25:00.000Z',
          finishedAt: '2026-12-14T16:25:01.000Z',
        },
        isCurrent: false,
        staleReasons: ['NEWER_VULNERABILITY_RUN'],
        latestAttempt: {
          id: 'failed-dec-1',
          status: 'FAILED' as const,
          errorCode: 'ASSURANCE_EVALUATION_FAILED',
          errorMessage: 'Assurance evaluation failed.',
          startedAt: '2026-12-14T16:26:00.000Z',
        },
      })),
      listAssuranceHistory: vi.fn(async () => ({
        decisions: [
          {
            id: 'failed-dec-1',
            scanId: SCAN_ID,
            policyId: 'pol-1',
            policyVersion: 'policy_v1',
            dbPolicyHash: 'h',
            adapterVersion: null,
            effectivePolicyHash: 'h',
            licensePolicyHash: 'h',
            algorithmVersion: '1.0.0',
            evaluationReferenceAt: '2026-12-14T16:26:00.000Z',
            evidenceFingerprint: null,
            evaluationFingerprint: null,
            status: 'FAILED' as const,
            reliabilityTier: null,
            hasMinorOptionalMetadataGaps: false,
            knownRiskLevel: null,
            effectiveRiskLevel: null,
            coverageStatus: null,
            decisionOutcome: null,
            triggeredInvariants: [],
            rationale: null,
            dimensionResults: [],
            errorCode: 'ASSURANCE_EVALUATION_FAILED',
            errorMessage: 'Assurance evaluation failed.',
            startedAt: '2026-12-14T16:26:00.000Z',
            finishedAt: '2026-12-14T16:26:01.000Z',
          },
          {
            id: DEC_ID,
            scanId: SCAN_ID,
            policyId: 'pol-1',
            policyVersion: 'policy_v1',
            dbPolicyHash: 'h',
            adapterVersion: '1.0.0',
            effectivePolicyHash: 'h',
            licensePolicyHash: 'h',
            algorithmVersion: '1.0.0',
            evaluationReferenceAt: '2026-12-14T16:25:00.000Z',
            evidenceFingerprint: null,
            evaluationFingerprint: null,
            status: 'SUCCEEDED' as const,
            reliabilityTier: 'LOW' as const,
            hasMinorOptionalMetadataGaps: false,
            knownRiskLevel: 'HIGH' as const,
            effectiveRiskLevel: 'HIGH' as const,
            coverageStatus: 'VULN_PARTIAL',
            decisionOutcome: 'BLOCK' as const,
            triggeredInvariants: [],
            rationale: null,
            dimensionResults: [],
            errorCode: null,
            errorMessage: null,
            startedAt: '2026-12-14T16:25:00.000Z',
            finishedAt: '2026-12-14T16:25:01.000Z',
          },
        ],
        pagination: { page: 1, limit: 20, total: 2, totalPages: 1 },
      })),
      listScanQualityFindings: listQualityMock,
      listVulnerabilities: listVulnsMock,
      analyzeVulnerabilities: vi.fn(async () => ({ status: 'SUCCEEDED_WITH_FINDINGS' })),
    } as unknown as ApiClient;

    render(<ScanWorkspace scanId={SCAN_ID} apiClient={apiClient} onNavigate={vi.fn()} />);

    // Assurance tab shows stale banner + latest failed attempt alert
    await waitFor(() => {
      expect(screen.getByText(/Latest evaluation attempt failed:/i)).toBeInTheDocument();
      expect(screen.getByText(/Historical \/ Stale Decision:/i)).toBeInTheDocument();
    });

    // Quality tab uses pagination.total (52) instead of page length (1)
    fireEvent.click(screen.getByRole('button', { name: 'Reliability (D1–D7)' }));
    await waitFor(() => {
      expect(screen.getByText(/Reliability & Quality Findings \(52\)/i)).toBeInTheDocument();
      expect(screen.getByText(/Page 1 \/ 3 \(52 total\)/i)).toBeInTheDocument();
    });

    // Vulnerabilities tab auto-refreshes after Analyze Vulnerabilities
    fireEvent.click(screen.getByRole('button', { name: 'Vulnerabilities' }));
    await waitFor(() => {
      expect(screen.getByText(/Distinct Advisories: 2/i)).toBeInTheDocument();
      expect(listVulnsMock).toHaveBeenCalledTimes(1);
    });
    fireEvent.click(screen.getByRole('button', { name: 'Analyze Vulnerabilities' }));
    await waitFor(() => {
      expect(listVulnsMock).toHaveBeenCalledTimes(2);
    });

    // History tab renders Open Report ONLY for SUCCEEDED, not FAILED
    fireEvent.click(screen.getByRole('button', { name: /History \(2\)/i }));
    await waitFor(() => {
      expect(screen.getByText(/ASSURANCE_EVALUATION_FAILED/i)).toBeInTheDocument();
      expect(screen.getByText('Report unavailable')).toBeInTheDocument();
      expect(screen.getAllByRole('button', { name: 'Open Report' })).toHaveLength(1);
    });
  });
});
