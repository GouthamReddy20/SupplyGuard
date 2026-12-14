import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { ScanQualityPanel } from '../components/ScanQualityPanel';
import type { ApiClient } from '../lib/api';

describe('ScanQualityPanel', () => {
  it('displays direct/transitive/unknown counts, findings, and pagination controls', async () => {
    const listMock = vi.fn(async (_scanId: string, params?: { page?: number }) => ({
      findings: [
        {
          id: `f-${params?.page ?? 1}`,
          scanId: 'scan-1',
          sbomArtifactId: 'sbom-1',
          componentId: null,
          dimension: 'D2_COMPLETENESS' as const,
          severity: 'WARN' as const,
          code: 'D2_NTIA_MISSING_AUTHOR',
          message: `Finding page ${params?.page ?? 1}`,
          details: {},
          createdAt: '2026-12-11T00:00:00Z',
        },
      ],
      pagination: { page: params?.page ?? 1, limit: 25, total: 30, totalPages: 2 },
    }));

    const apiClient = {
      analyzeScanQuality: vi.fn(async () => ({
        results: [
          {
            sbomArtifactId: 'sbom-1',
            status: 'SUCCEEDED' as const,
            summary: { directCount: 2, transitiveCount: 5, unknownCount: 1 },
          },
        ],
      })),
      listScanQualityFindings: listMock,
    } as unknown as ApiClient;

    render(<ScanQualityPanel scanId="scan-1" apiClient={apiClient} />);

    fireEvent.click(screen.getByRole('button', { name: 'Analyze Quality' }));

    await waitFor(() => {
      expect(screen.getByText(/Direct: 2 · Transitive: 5 · Unknown: 1/)).toBeInTheDocument();
      expect(screen.getByText(/Page 1 of 2/)).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    await waitFor(() => {
      expect(screen.getByText(/Page 2 of 2/)).toBeInTheDocument();
      expect(screen.getByText(/Finding page 2/)).toBeInTheDocument();
    });
  });

  it('displays error state when quality analysis fails', async () => {
    const apiClient = {
      analyzeScanQuality: vi.fn(async () => {
        throw new Error('Analysis unavailable');
      }),
      listScanQualityFindings: vi.fn(),
    } as unknown as ApiClient;

    render(<ScanQualityPanel scanId="scan-1" apiClient={apiClient} />);
    fireEvent.click(screen.getByRole('button', { name: 'Analyze Quality' }));

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent('Analysis unavailable');
    });
  });
});
