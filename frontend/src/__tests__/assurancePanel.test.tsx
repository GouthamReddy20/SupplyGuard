import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { ScanAssurancePanel } from '../components/ScanAssurancePanel';
import type { ApiClient } from '../lib/api';

const makeDecision = (outcome: 'PASS' | 'WARN' | 'BLOCK', id = 'dec-1') => ({
  id,
  scanId: 'scan-1',
  policyId: 'pol-2',
  policyVersion: 'policy_v2',
  dbPolicyHash: 'a'.repeat(64),
  adapterVersion: null,
  effectivePolicyHash: 'b'.repeat(64),
  licensePolicyHash: 'c'.repeat(64),
  algorithmVersion: '1.0',
  evaluationReferenceAt: '2026-12-14T12:00:00Z',
  evidenceFingerprint: 'd'.repeat(64),
  evaluationFingerprint: 'e'.repeat(64),
  status: 'SUCCEEDED' as const,
  reliabilityTier: 'HIGH' as const,
  hasMinorOptionalMetadataGaps: false,
  knownRiskLevel: 'LOW' as const,
  effectiveRiskLevel: 'LOW' as const,
  coverageStatus: 'COMPLETE_CURRENT',
  decisionOutcome: outcome,
  triggeredInvariants: [
    {
      name: 'EXPLAINABLE_FINDINGS_AND_POLICY_VERSION',
      code: 'INV_EXPLAINABLE_POLICY_PROVENANCE',
      outcome: 'PASS' as const,
      message: 'Evaluated under policy_v2.',
    },
  ],
  rationale: { summary: `Assurance ${outcome}` },
  dimensionResults: [
    {
      dimension: 'D1_VALIDITY',
      applicability: 'APPLICABLE' as const,
      status: 'PASS' as const,
      mandatory: true,
      reasonCodes: ['D1_VALID'],
      explanation: 'Valid SBOM.',
      metrics: {},
    },
    {
      dimension: 'D5_CONSISTENCY',
      applicability: 'NOT_APPLICABLE' as const,
      status: 'PASS' as const,
      mandatory: false,
      reasonCodes: ['D5_NO_COMPARABLE_SOURCES'],
      explanation: 'Not applicable.',
      metrics: {},
    },
  ],
  errorCode: null,
  errorMessage: null,
  startedAt: '2026-12-14T12:00:00Z',
  finishedAt: '2026-12-14T12:00:01Z',
});

describe('ScanAssurancePanel', () => {
  it('evaluates assurance, renders dimensions, and displays stale historical warning', async () => {
    const apiClient = {
      evaluateAssurance: vi.fn(async () => ({
        decision: makeDecision('PASS'),
        deduplicated: false,
      })),
      getLatestAssurance: vi.fn(async () => ({
        decision: makeDecision('PASS'),
        isCurrent: false,
        staleReasons: ['EVIDENCE_OR_POLICY_CHANGED'],
        latestAttempt: null,
      })),
      listAssuranceHistory: vi.fn(async () => ({
        decisions: [makeDecision('PASS')],
        pagination: { page: 1, limit: 10, total: 1, totalPages: 1 },
      })),
    } as unknown as ApiClient;

    render(<ScanAssurancePanel scanId="scan-1" apiClient={apiClient} />);

    fireEvent.click(screen.getByRole('button', { name: 'Evaluate Assurance' }));
    await waitFor(() => {
      expect(screen.getByText(/Outcome: PASS/)).toBeInTheDocument();
      expect(screen.getByText(/D1_VALIDITY/)).toBeInTheDocument();
      expect(screen.getByText(/D5_CONSISTENCY/)).toBeInTheDocument();
      expect(screen.getByText(/NOT_APPLICABLE/)).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: 'Refresh Assurance' }));
    await waitFor(() => {
      expect(screen.getByRole('status')).toHaveTextContent('Historical decision is stale');
    });
  });

  it('protects against stale out-of-order responses', async () => {
    let resolveSlow!: (val: unknown) => void;
    const slowPromise = new Promise((r) => {
      resolveSlow = r;
    });

    const apiClient = {
      getLatestAssurance: vi.fn(() => slowPromise),
      evaluateAssurance: vi.fn(async () => ({
        decision: makeDecision('BLOCK', 'dec-fresh'),
        deduplicated: false,
      })),
      listAssuranceHistory: vi.fn(async () => ({
        decisions: [makeDecision('BLOCK', 'dec-fresh')],
        pagination: { page: 1, limit: 10, total: 1, totalPages: 1 },
      })),
    } as unknown as ApiClient;

    const { rerender } = render(<ScanAssurancePanel scanId="scan-1" apiClient={apiClient} />);

    fireEvent.click(screen.getByRole('button', { name: 'Refresh Assurance' }));
    rerender(<ScanAssurancePanel scanId="scan-2" apiClient={apiClient} />);
    fireEvent.click(screen.getByRole('button', { name: 'Force Reevaluate' }));

    await waitFor(() => {
      expect(screen.getByText(/Outcome: BLOCK/)).toBeInTheDocument();
    });

    resolveSlow({
      decision: makeDecision('PASS', 'dec-stale'),
      isCurrent: true,
      staleReasons: [],
      latestAttempt: null,
    });

    await waitFor(() => {
      expect(screen.getByText(/Outcome: BLOCK/)).toBeInTheDocument();
      expect(screen.queryByText(/Outcome: PASS/)).not.toBeInTheDocument();
    });
  });
});
