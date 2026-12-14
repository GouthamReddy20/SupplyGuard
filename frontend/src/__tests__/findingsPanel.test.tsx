import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { ScanFindingsPanel } from '../components/ScanFindingsPanel';
import type { ApiClient } from '../lib/api';

describe('ScanFindingsPanel', () => {
  it('runs vulnerability, license, and metadata analyses and paginates findings', async () => {
    const apiClient = {
      analyzeVulnerabilities: vi.fn(async () => ({
        analysisRunId: 'r1',
        status: 'SUCCEEDED_WITH_FINDINGS',
        summary: {},
      })),
      listVulnerabilities: vi.fn(async (_scanId: string, params?: { page?: number }) => ({
        findings: [
          {
            id: `v-${params?.page ?? 1}`,
            scanId: 'scan-1',
            analysisRunId: 'r1',
            scanArtifactId: 'art-1',
            sbomArtifactId: 'sbom-1',
            componentId: 'comp-1',
            primaryVulnId: `CVE-2024-000${params?.page ?? 1}`,
            vulnNamespace: 'nvd:cpe',
            cveId: `CVE-2024-000${params?.page ?? 1}`,
            aliases: [],
            packageName: 'express',
            installedVersion: '4.17.1',
            unmatchedIdentifier: null,
            matchGroupKey: 'mgk-1',
            severity: 'HIGH' as const,
            cvssMetrics: [],
            maxCvssScore: 7.5,
            dependencyContext: 'DIRECT' as const,
            fixState: 'fixed',
            fixedVersions: ['4.19.2'],
            dataSource: null,
            createdAt: '2026-12-14T00:00:00Z',
          },
        ],
        pagination: { page: params?.page ?? 1, limit: 25, total: 30, totalPages: 2 },
      })),
      analyzeLicenses: vi.fn(async () => ({
        analysisRunId: 'r2',
        status: 'SUCCEEDED_WITH_FINDINGS',
        summary: {},
      })),
      listLicenses: vi.fn(async () => ({
        findings: [
          {
            id: 'l-1',
            scanId: 'scan-1',
            analysisRunId: 'r2',
            sbomArtifactId: 'sbom-1',
            componentId: 'comp-1',
            licenseExpression: 'MIT',
            declaredLicense: 'MIT',
            concludedLicense: 'MIT',
            parsedTree: { license: 'MIT' },
            evaluationStatus: 'CLEAN' as const,
            policyVersion: 'policy_v1',
            reason: 'Configured permissive license (MIT).',
            createdAt: '2026-12-14T00:00:00Z',
          },
        ],
        pagination: { page: 1, limit: 25, total: 1, totalPages: 1 },
      })),
      analyzeMetadata: vi.fn(async () => ({
        analysisRunId: 'r3',
        status: 'SUCCEEDED_WITH_FINDINGS',
        summary: {},
      })),
      listMetadata: vi.fn(async () => ({
        findings: [
          {
            id: 'm-1',
            scanId: 'scan-1',
            analysisRunId: 'r3',
            sbomArtifactId: 'sbom-1',
            componentId: null,
            code: 'META_METADATA_UNCERTAINTY',
            severity: 'INFO' as const,
            message: 'Uncertain creator.',
            details: {},
            createdAt: '2026-12-14T00:00:00Z',
          },
        ],
        pagination: { page: 1, limit: 25, total: 1, totalPages: 1 },
      })),
    } as unknown as ApiClient;

    render(<ScanFindingsPanel scanId="scan-1" apiClient={apiClient} />);

    fireEvent.click(screen.getByRole('button', { name: 'Run Vuln Analysis' }));
    await waitFor(() => {
      expect(screen.getByText(/CVE-2024-0001/)).toBeInTheDocument();
      expect(screen.getByText(/Page 1 of 2/)).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    await waitFor(() => {
      expect(screen.getByText(/CVE-2024-0002/)).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: 'Licenses' }));
    fireEvent.click(screen.getByRole('button', { name: 'Run License Analysis' }));
    await waitFor(() => {
      expect(screen.getByText(/\[CLEAN\]/)).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: 'Metadata' }));
    fireEvent.click(screen.getByRole('button', { name: 'Run Metadata Analysis' }));
    await waitFor(() => {
      expect(screen.getByText(/META_METADATA_UNCERTAINTY/)).toBeInTheDocument();
    });
  });

  it('displays error alert when analyzer fails', async () => {
    const apiClient = {
      analyzeVulnerabilities: vi.fn(async () => {
        throw new Error('Grype report missing');
      }),
    } as unknown as ApiClient;

    render(<ScanFindingsPanel scanId="scan-1" apiClient={apiClient} />);
    fireEvent.click(screen.getByRole('button', { name: 'Run Vuln Analysis' }));

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent('Grype report missing');
    });
  });

  it('ignores stale out-of-order responses when switching tabs quickly', async () => {
    let resolveSlowVuln!: (val: unknown) => void;
    const slowVulnPromise = new Promise((resolve) => {
      resolveSlowVuln = resolve;
    });

    const apiClient = {
      listVulnerabilities: vi.fn(() => slowVulnPromise),
      listMetadata: vi.fn(async () => ({
        findings: [
          {
            id: 'm-fresh',
            scanId: 'scan-1',
            analysisRunId: 'r-fresh',
            sbomArtifactId: 'sbom-1',
            componentId: null,
            code: 'META_FRESH_RESULT',
            severity: 'INFO' as const,
            message: 'Fresh metadata result.',
            details: {},
            createdAt: '2026-12-14T00:00:00Z',
          },
        ],
        pagination: { page: 1, limit: 25, total: 1, totalPages: 1 },
      })),
    } as unknown as ApiClient;

    render(<ScanFindingsPanel scanId="scan-1" apiClient={apiClient} />);

    // Start slow Vulnerabilities request first, then immediately switch to Metadata
    fireEvent.click(screen.getByRole('button', { name: 'Vulnerabilities' }));
    fireEvent.click(screen.getByRole('button', { name: 'Metadata' }));

    await waitFor(() => {
      expect(screen.getByText(/META_FRESH_RESULT/)).toBeInTheDocument();
    });

    // Resolve the stale Vulnerabilities request after Metadata already rendered
    resolveSlowVuln({
      findings: [
        {
          id: 'v-stale',
          scanId: 'scan-1',
          analysisRunId: 'r-stale',
          scanArtifactId: 'art-1',
          sbomArtifactId: 'sbom-1',
          componentId: 'comp-1',
          primaryVulnId: 'CVE-2024-STALE',
          vulnNamespace: 'nvd:cpe',
          cveId: 'CVE-2024-STALE',
          aliases: [],
          packageName: 'stale-pkg',
          installedVersion: '1.0.0',
          unmatchedIdentifier: null,
          matchGroupKey: 'mgk-stale',
          severity: 'CRITICAL' as const,
          cvssMetrics: [],
          maxCvssScore: 9.8,
          dependencyContext: 'DIRECT' as const,
          fixState: 'fixed',
          fixedVersions: ['2.0.0'],
          dataSource: null,
          createdAt: '2026-12-14T00:00:00Z',
        },
      ],
      pagination: { page: 1, limit: 25, total: 1, totalPages: 1 },
    });

    await waitFor(() => {
      expect(screen.getByText(/META_FRESH_RESULT/)).toBeInTheDocument();
      expect(screen.queryByText(/CVE-2024-STALE/)).not.toBeInTheDocument();
    });
  });
});
