import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { ProjectForm } from '../components/ProjectForm';
import { ProjectList } from '../components/ProjectList';
import { ScanWorkspace } from '../components/ScanWorkspace';
import type { ApiClient } from '../lib/api';
import { escapeCsvCell, serializeReportCsv } from '../lib/exportUtils';
import { sanitizeReturnToPath } from '../lib/routing';

describe('Phase 11 Frontend Security Tests', () => {
  it('neutralizes XSS payloads in project names, findings, and repository metadata', async () => {
    const xss = '<img src=x onerror=alert(1)><script>window.__xss=1</script>';
    const apiClient = {
      listProjects: vi.fn(async () => ({
        items: [
          {
            id: 'p1',
            name: xss,
            repoUrl: 'https://github.com/octocat/Hello-World',
            repoOwner: 'octocat',
            repoName: 'Hello-World',
            defaultBranch: 'main',
            defaultPolicyId: null,
            createdAt: '2026-12-14T00:00:00.000Z',
            updatedAt: '2026-12-14T00:00:00.000Z',
          },
        ],
        pagination: { page: 1, limit: 10, total: 1, totalPages: 1 },
      })),
    } as unknown as ApiClient;

    const { container } = render(
      <ProjectList
        apiClient={apiClient}
        page={1}
        refreshToken={0}
        onPageChange={vi.fn()}
        onSelectProject={vi.fn()}
        onRequestDelete={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(screen.getByText(xss)).toBeInTheDocument();
    });
    expect(container.querySelector('script')).toBeNull();
    expect(container.querySelector('img[onerror]')).toBeNull();
  });

  it('rejects javascript: and non-GitHub URLs in ProjectForm and blocks open redirects in routing', async () => {
    const createProject = vi.fn();
    render(
      <ProjectForm
        apiClient={{ createProject } as unknown as ApiClient}
        onProjectCreated={vi.fn()}
      />,
    );

    fireEvent.change(screen.getByLabelText(/Public GitHub Repository URL/i), {
      target: { value: 'javascript:alert(document.cookie)' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Register Project/i }));

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent(
        /Repository URL must start with https:\/\/github\.com\//i,
      );
    });
    expect(createProject).not.toHaveBeenCalled();

    expect(sanitizeReturnToPath('//evil.example/phish')).toBe('/');
    expect(sanitizeReturnToPath('https://evil.example/phish')).toBe('/');
    expect(sanitizeReturnToPath('/\\evil.example')).toBe('/');
    expect(sanitizeReturnToPath('javascript:alert(1)')).toBe('/');
    expect(sanitizeReturnToPath('/scans/123')).toBe('/scans/123');
  });

  it('neutralizes CSV formula injection and prevents duplicate ScanWorkspace action submissions', async () => {
    expect(escapeCsvCell('=cmd|"/C calc"!A0')).toMatch(/^"'=cmd/);
    expect(escapeCsvCell('+1+1')).toBe("'+1+1");
    expect(escapeCsvCell('-1+1')).toBe("'-1+1");
    expect(escapeCsvCell('@SUM(1,1)')).toMatch(/^"'@SUM/);
    expect(escapeCsvCell('\t=1+1')).toBe("'\t=1+1");

    const csv = serializeReportCsv({
      reportVersion: '1.0',
      recommendationMapperVersion: '1.0',
      generatedAt: '2026-12-14T00:00:00.000Z',
      project: { id: 'p1', name: '=EVIL()', repoOwner: 'o', repoName: 'r' },
      scan: {
        id: 's1',
        requestedRef: 'main',
        resolvedCommitSha: 'a'.repeat(40),
        lifecycleStatus: 'COLLECTING_RESULTS',
        createdAt: '2026-12-14T00:00:00.000Z',
      },
      decision: {
        id: 'd1',
        scanId: 's1',
        policyId: 'pol1',
        policyVersion: 'policy_v2',
        dbPolicyHash: 'h',
        adapterVersion: null,
        effectivePolicyHash: 'h',
        licensePolicyHash: 'h',
        algorithmVersion: '1.0',
        evaluationReferenceAt: '2026-12-14T00:00:00.000Z',
        evidenceFingerprint: 'e',
        evaluationFingerprint: 'ev',
        status: 'SUCCEEDED',
        reliabilityTier: 'HIGH',
        hasMinorOptionalMetadataGaps: false,
        knownRiskLevel: 'LOW',
        effectiveRiskLevel: 'LOW',
        coverageStatus: 'COMPLETE_CURRENT',
        decisionOutcome: 'PASS',
        triggeredInvariants: [],
        rationale: null,
        dimensionResults: [],
        errorCode: null,
        errorMessage: null,
        startedAt: '2026-12-14T00:00:00.000Z',
        finishedAt: '2026-12-14T00:00:01.000Z',
      },
      currentness: {
        isCurrent: true,
        staleReasons: [],
        checkedAt: '2026-12-14T00:00:02.000Z',
      },
      snapshotSummary: {
        sbomCount: 1,
        phase8: {
          vulnerabilityCoverage: 'CURRENT',
          licenseCoverage: 'CURRENT',
          metadataCoverage: 'CURRENT',
          vulnDbFreshness: 'KNOWN',
          vulnDbBuiltAt: '2026-12-14T00:00:00.000Z',
        },
        vulnBySeverity: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 },
        unmatchedVulnCount: 0,
        directHighCritVulnCount: 0,
        licenseByStatus: { CLEAN: 1, REVIEW_WARN: 0, RESTRICTED: 0, UNCERTAIN: 0 },
        metadataWarnCount: 0,
      },
      recommendations: [
        {
          code: 'R1',
          severity: 'BLOCK',
          title: '=EVIL()',
          guidance: '+cmd',
          evidenceRefs: [],
          isAdvisoryGuidanceOnly: true,
        },
      ],
      limitations: [],
    });
    expect(csv).toContain("'=EVIL()");

    let resolveEval!: () => void;
    const evalMock = vi.fn(
      () =>
        new Promise<{ decision: never; deduplicated: boolean }>((res) => {
          resolveEval = () => res({ decision: {} as never, deduplicated: false });
        }),
    );

    const apiClient = {
      getScan: vi.fn(async () => ({
        scan: {
          id: 's1',
          projectId: 'p1',
          requestedRef: 'main',
          resolvedCommitSha: 'a'.repeat(40),
          lifecycleStatus: 'COLLECTING_RESULTS' as const,
          idempotencyKey: null,
          errorCode: null,
          errorMessage: null,
          startedAt: null,
          completedAt: null,
          createdAt: '2026-12-14T00:00:00.000Z',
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
            id: 'sb1',
            scanId: 's1',
            scanArtifactId: null,
            origin: 'GENERATED' as const,
            format: 'CYCLONEDX' as const,
            specVersion: '1.5',
            sha256: 'a'.repeat(64),
            toolName: 'syft',
            toolVersion: '1.0',
            importedProvenanceStatus: null,
            componentCount: 1,
            edgeCount: 0,
            sizeBytes: 100,
            createdAt: '2026-12-14T00:00:00.000Z',
          },
        ],
      })),
      listAssuranceHistory: vi.fn(async () => ({
        decisions: [],
        pagination: { page: 1, limit: 20, total: 0, totalPages: 0 },
      })),
      evaluateAssurance: evalMock,
    } as unknown as ApiClient;

    render(<ScanWorkspace scanId="s1" apiClient={apiClient} onNavigate={vi.fn()} />);

    const evalBtn = await screen.findByRole('button', { name: 'Evaluate Assurance' });
    await waitFor(() => expect(evalBtn).toBeEnabled());

    fireEvent.click(evalBtn);
    fireEvent.click(evalBtn);
    expect(evalMock).toHaveBeenCalledTimes(1);
    resolveEval();
  });
});
