import { createHash } from 'node:crypto';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { prisma } from '../lib/prisma.js';
import { HttpError } from '../middleware/errorHandler.js';
import {
  createLicenseAnalysisService,
  evaluateComponentLicenses,
  evaluateLicenseExpression,
  extractLicenseRules,
} from '../services/licenseAnalysis.service.js';
import {
  createMetadataAnalysisService,
  evaluateScanMetadataInMemory,
} from '../services/metadataAnalysis.service.js';
import type { ArtifactStorageService } from '../services/storage.service.js';
import {
  createVulnerabilityAnalysisService,
  parseAndValidateGrypeReport,
} from '../services/vulnerabilityAnalysis.service.js';

describe('Phase 8 parseAndValidateGrypeReport', () => {
  it('normalizes non-CVE primary IDs, aliases, CVSS metrics, fix versions, and NEGLIGIBLE severity', () => {
    const raw = {
      descriptor: {
        version: '0.84.0',
        db: { built: '2026-12-10T00:00:00Z' },
      },
      matches: [
        {
          vulnerability: {
            id: 'GHSA-1234-5678-abcd',
            namespace: 'github:language:javascript',
            severity: 'Negligible',
            dataSource: 'https://github.com/advisories/GHSA-1234-5678-abcd',
            cvss: [
              {
                version: '3.1',
                source: 'nvd@nist.gov',
                vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
                metrics: { baseScore: 7.5 },
              },
            ],
            fix: { state: 'fixed', versions: ['4.17.21'] },
          },
          relatedVulnerabilities: [
            {
              id: 'CVE-2021-23337',
              cvss: [{ version: '3.0', source: 'cna', metrics: { baseScore: 7.2 } }],
            },
          ],
          artifact: {
            name: 'Lodash',
            version: '4.17.20',
            type: 'npm',
            purl: 'pkg:npm/Lodash@4.17.20',
            cpes: ['cpe:2.3:a:lodash:lodash:4.17.20:*:*:*:*:*:*:*'],
          },
        },
      ],
    };

    const parsed = parseAndValidateGrypeReport(Buffer.from(JSON.stringify(raw), 'utf8'));
    expect(parsed.grypeVersion).toBe('0.84.0');
    expect(parsed.vulnDbBuiltAt).toBe('2026-12-10T00:00:00Z');
    expect(parsed.vulnDbFreshness).toBe('KNOWN');
    expect(parsed.records).toHaveLength(1);

    const r = parsed.records[0]!;
    expect(r.primaryVulnId).toBe('GHSA-1234-5678-abcd');
    expect(r.vulnNamespace).toBe('github:language:javascript');
    expect(r.cveId).toBe('CVE-2021-23337');
    expect(r.aliases).toEqual(['CVE-2021-23337']);
    expect(r.canonicalPackageName).toBe('lodash');
    expect(r.severity).toBe('LOW');
    expect(r.maxCvssScore).toBe(7.5);
    expect(r.cvssMetrics).toHaveLength(2);
    expect(r.fixState).toBe('fixed');
    expect(r.fixedVersions).toEqual(['4.17.21']);
  });

  it('rejects empty, invalid JSON, missing descriptor/matches, and excessive nesting', () => {
    expect(() => parseAndValidateGrypeReport(Buffer.alloc(0))).toThrowError(HttpError);
    expect(() => parseAndValidateGrypeReport(Buffer.from('not-json', 'utf8'))).toThrowError(
      HttpError,
    );
    expect(() => parseAndValidateGrypeReport(Buffer.from('{"matches":[]}', 'utf8'))).toThrowError(
      HttpError,
    );

    let deep: Record<string, unknown> = { a: 1 };
    for (let i = 0; i < 70; i++) deep = { nested: deep };
    expect(() =>
      parseAndValidateGrypeReport(
        Buffer.from(JSON.stringify({ descriptor: {}, matches: [deep] }), 'utf8'),
      ),
    ).toThrowError(HttpError);
  });
});

describe('Phase 8 createVulnerabilityAnalysisService', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('matches one Grype finding across multiple SBOMs, tracks unmatched findings, and computes distinct summary counts', async () => {
    const grypeJson = JSON.stringify({
      descriptor: { version: '0.84.0', db: { built: '2026-12-10T00:00:00Z' } },
      matches: [
        {
          vulnerability: {
            id: 'CVE-2024-0001',
            namespace: 'nvd:cpe',
            severity: 'HIGH',
            cvss: [{ version: '3.1', metrics: { baseScore: 8.1 } }],
            fix: { state: 'fixed', versions: ['1.2.4'] },
          },
          artifact: {
            name: 'express',
            version: '1.2.3',
            type: 'npm',
            purl: 'pkg:npm/express@1.2.3',
          },
        },
        {
          vulnerability: {
            id: 'GHSA-xxxx-yyyy-zzzz',
            namespace: 'github:language:npm',
            severity: 'CRITICAL',
          },
          artifact: {
            name: 'unmatched-pkg',
            version: '0.1.0',
            type: 'npm',
            purl: 'pkg:npm/unmatched-pkg@0.1.0',
          },
        },
      ],
    });
    const grypeBuf = Buffer.from(grypeJson, 'utf8');
    const grypeSha = createHash('sha256').update(grypeBuf).digest('hex');

    const storage = {
      downloadPrivateArtifact: vi.fn(async () => grypeBuf),
    } as unknown as ArtifactStorageService;

    const createdFindings: Array<Record<string, unknown>> = [];
    const createdRuns: Array<Record<string, unknown>> = [];

    vi.spyOn(prisma.scan, 'findFirst').mockResolvedValue({
      id: 'scan-1',
      policyVersion: 'policy_v1',
      scanJob: { jobStatus: 'SUCCEEDED' },
      artifacts: [
        {
          id: 'art-grype',
          scanId: 'scan-1',
          filename: 'grype-report.json',
          storageKey: 'scans/scan-1/grype-report.json',
          sha256: grypeSha,
          provenanceVerified: true,
        },
      ],
      sboms: [
        {
          id: 'sbom-1',
          sha256: 'sha-sbom-1',
          format: 'CYCLONEDX',
          components: [
            {
              id: 'comp-1',
              name: 'express',
              version: '1.2.3',
              purl: 'pkg:npm/express@1.2.3',
              cpe: null,
              dependencyScope: 'DIRECT',
            },
          ],
        },
        {
          id: 'sbom-2',
          sha256: 'sha-sbom-2',
          format: 'SPDX',
          components: [
            {
              id: 'comp-2',
              name: 'express',
              version: '1.2.3',
              purl: 'pkg:npm/express@1.2.3',
              cpe: null,
              dependencyScope: 'TRANSITIVE',
            },
          ],
        },
      ],
    } as never);

    vi.spyOn(prisma.phase8AnalysisRun, 'create').mockImplementation((async (args: {
      data: Record<string, unknown>;
    }) => {
      createdRuns.push(args.data);
      return args.data;
    }) as never);

    vi.spyOn(prisma, '$transaction').mockImplementation((async (
      fn: (t: unknown) => Promise<unknown>,
    ) => {
      const tx = {
        $executeRaw: vi.fn(async () => 1),
        phase8AnalysisRun: {
          create: vi.fn(async (args: { data: Record<string, unknown> }) => {
            createdRuns.push(args.data);
            return args.data;
          }),
          update: vi.fn(async (args: { data: Record<string, unknown> }) => args.data),
        },
        vulnerabilityFinding: {
          deleteMany: vi.fn(async () => ({ count: 0 })),
          createMany: vi.fn(async (args: { data: Array<Record<string, unknown>> }) => {
            createdFindings.push(...args.data);
            return { count: args.data.length };
          }),
        },
      };
      return fn(tx);
    }) as never);

    const svc = createVulnerabilityAnalysisService(storage);
    const result = await svc.analyzeScanVulnerabilities('user-1', 'scan-1');

    expect(result.status).toBe('SUCCEEDED_WITH_FINDINGS');
    expect(result.summary.distinctAdvisoryCount).toBe(2);
    expect(result.summary.distinctVulnPkgVersionCount).toBe(2);
    expect(result.summary.affectedComponentRecordCount).toBe(3);
    expect(result.summary.totalRecords).toBe(3);
    expect(result.summary.bySeverity.HIGH).toBe(1);
    expect(result.summary.bySeverity.CRITICAL).toBe(1);
    expect(createdFindings).toHaveLength(3);
    expect(createdFindings.filter((f) => f.sbomArtifactId === null)).toHaveLength(1);
    expect(createdFindings.map((f) => f.dependencyContext).sort()).toEqual([
      'DIRECT',
      'TRANSITIVE',
      'UNKNOWN',
    ]);
  });

  it('throws 422 when verified grype-report.json is missing', async () => {
    vi.spyOn(prisma.scan, 'findFirst').mockResolvedValue({
      id: 'scan-1',
      policyVersion: 'policy_v1',
      scanJob: { jobStatus: 'SUCCEEDED' },
      artifacts: [],
      sboms: [],
    } as never);
    const svc = createVulnerabilityAnalysisService({
      downloadPrivateArtifact: vi.fn(),
    } as unknown as ArtifactStorageService);
    await expect(svc.analyzeScanVulnerabilities('user-1', 'scan-1')).rejects.toMatchObject({
      statusCode: 422,
      code: 'SCANNER_ARTIFACT_UNAVAILABLE',
    });
  });

  it('succeeds cleanly with zero findings on empty matches', async () => {
    const grypeBuf = Buffer.from(JSON.stringify({ descriptor: {}, matches: [] }), 'utf8');
    const grypeSha = createHash('sha256').update(grypeBuf).digest('hex');

    vi.spyOn(prisma.scan, 'findFirst').mockResolvedValue({
      id: 'scan-1',
      policyVersion: 'policy_v1',
      scanJob: { jobStatus: 'SUCCEEDED' },
      artifacts: [
        {
          id: 'art-1',
          scanId: 'scan-1',
          filename: 'grype-report.json',
          storageKey: 'k',
          sha256: grypeSha,
          provenanceVerified: true,
        },
      ],
      sboms: [],
    } as never);
    vi.spyOn(prisma.phase8AnalysisRun, 'create').mockImplementation(
      (async (args: { data: unknown }) => args.data) as never,
    );
    vi.spyOn(prisma, '$transaction').mockImplementation((async (
      fn: (t: unknown) => Promise<unknown>,
    ) => {
      const tx = {
        $executeRaw: vi.fn(async () => 1),
        phase8AnalysisRun: {
          create: vi.fn(async (args: { data: unknown }) => args.data),
          update: vi.fn(async (args: { data: unknown }) => args.data),
        },
        vulnerabilityFinding: {
          deleteMany: vi.fn(async () => ({ count: 0 })),
          createMany: vi.fn(),
        },
      };
      return fn(tx);
    }) as never);

    const svc = createVulnerabilityAnalysisService({
      downloadPrivateArtifact: vi.fn(async () => grypeBuf),
    } as unknown as ArtifactStorageService);
    const res = await svc.analyzeScanVulnerabilities('user-1', 'scan-1');
    expect(res.status).toBe('SUCCEEDED_ZERO_FINDINGS');
    expect(res.summary.totalRecords).toBe(0);
  });
});

describe('Phase 8 licenseAnalysis', () => {
  const rules = extractLicenseRules({
    licensePolicy: {
      permissive: ['MIT', 'Apache-2.0'],
      reviewWarn: ['LGPL-2.1-only'],
      strongCopyleft: ['GPL-3.0-only'],
    },
  });

  it('evaluates single, AND, OR, WITH, LicenseRef, and missing expressions using policy rules only', () => {
    expect(evaluateLicenseExpression('MIT', rules).status).toBe('CLEAN');
    expect(evaluateLicenseExpression('LGPL-2.1-only', rules).status).toBe('REVIEW_WARN');
    expect(evaluateLicenseExpression('GPL-3.0-only', rules).status).toBe('RESTRICTED');
    expect(evaluateLicenseExpression('MIT OR Apache-2.0', rules).status).toBe('CLEAN');
    expect(evaluateLicenseExpression('MIT AND GPL-3.0-only', rules).status).toBe('UNCERTAIN');
    expect(evaluateLicenseExpression('MIT OR GPL-3.0-only', rules).status).toBe('UNCERTAIN');
    expect(
      evaluateLicenseExpression('GPL-3.0-only WITH Classpath-exception-2.0', rules).status,
    ).toBe('UNCERTAIN');
    expect(evaluateLicenseExpression('LicenseRef-Custom', rules).status).toBe('UNCERTAIN');
    expect(evaluateLicenseExpression('NOASSERTION', rules).status).toBe('UNCERTAIN');
    expect(evaluateLicenseExpression(null, rules).status).toBe('UNCERTAIN');
  });

  it('flags declared vs concluded conflicts without silently picking one side', () => {
    const cleanVsClean = evaluateComponentLicenses('MIT', 'Apache-2.0', rules);
    expect(cleanVsClean.status).toBe('REVIEW_WARN');
    expect(cleanVsClean.reason).toContain('differ');

    const cleanVsUnknown = evaluateComponentLicenses('MIT', 'LicenseRef-Proprietary', rules);
    expect(cleanVsUnknown.status).toBe('UNCERTAIN');
  });

  it('persists policySnapshot and parsedTree in createLicenseAnalysisService', async () => {
    vi.restoreAllMocks();
    const persistedFindings: Array<Record<string, unknown>> = [];
    const persistedRuns: Array<Record<string, unknown>> = [];

    vi.spyOn(prisma.scan, 'findFirst').mockResolvedValue({
      id: 'scan-1',
      project: { defaultPolicy: null },
      sboms: [
        {
          id: 'sbom-1',
          sha256: 'sha-1',
          components: [
            {
              id: 'comp-1',
              licenseExpression: 'MIT',
              licenseDeclared: 'MIT',
              rawComponent: { spdx: { licenseConcluded: 'MIT' } },
            },
          ],
        },
      ],
    } as never);
    vi.spyOn(prisma.policy, 'findUnique').mockResolvedValue({
      version: 'policy_v1',
      licenseProfile: 'OSS_REVIEW',
      rulesSha256: 'sha-pol-1',
      rulesConfig: { licensePolicy: { permissive: ['MIT'], reviewWarn: [], strongCopyleft: [] } },
    } as never);
    vi.spyOn(prisma.phase8AnalysisRun, 'create').mockImplementation((async (args: {
      data: Record<string, unknown>;
    }) => {
      persistedRuns.push(args.data);
      return args.data;
    }) as never);
    vi.spyOn(prisma, '$transaction').mockImplementation((async (
      fn: (t: unknown) => Promise<unknown>,
    ) => {
      const tx = {
        $executeRaw: vi.fn(async () => 1),
        phase8AnalysisRun: {
          create: vi.fn(async (args: { data: Record<string, unknown> }) => {
            persistedRuns.push(args.data);
            return args.data;
          }),
          update: vi.fn(async (args: { data: Record<string, unknown> }) => args.data),
        },
        licenseFinding: {
          deleteMany: vi.fn(async () => ({ count: 0 })),
          createMany: vi.fn(async (args: { data: Array<Record<string, unknown>> }) => {
            persistedFindings.push(...args.data);
            return { count: args.data.length };
          }),
        },
      };
      return fn(tx);
    }) as never);

    const svc = createLicenseAnalysisService();
    const res = await svc.analyzeScanLicenses('user-1', 'scan-1');
    expect(res.status).toBe('SUCCEEDED_WITH_FINDINGS');
    expect(res.summary.clean).toBe(1);
    expect(persistedRuns[0]!.policySnapshot).toBeDefined();
    expect(persistedFindings[0]!.parsedTree).toEqual({ license: 'MIT' });
  });
});

describe('Phase 8 metadataAnalysis', () => {
  it('detects unsupported external refs, author uncertainty, missing npm supplier, and conflicting suppliers without emitting D1-D4', () => {
    const findings = evaluateScanMetadataInMemory({
      scanId: 'scan-1',
      analysisRunId: 'run-1',
      sboms: [
        {
          id: 'sbom-1',
          rawMetadata: { authors: null, unsupportedExternalRefs: ['urn:custom:1'] },
          components: [
            {
              id: 'c-1',
              bomRef: 'ref-1',
              name: 'pkg-a',
              version: '1.0.0',
              purl: 'pkg:npm/pkg-a@1.0.0',
              supplier: null,
            },
            {
              id: 'c-2',
              bomRef: 'ref-2',
              name: 'pkg-b',
              version: '1.0.0',
              purl: 'pkg:npm/pkg-b@1.0.0',
              supplier: 'Acme Corp',
            },
          ],
        },
        {
          id: 'sbom-2',
          rawMetadata: { authors: ['Alice'] },
          components: [
            {
              id: 'c-3',
              bomRef: 'ref-3',
              name: 'pkg-b',
              version: '1.0.0',
              purl: 'pkg:npm/pkg-b@1.0.0',
              supplier: 'Other Org',
            },
          ],
        },
      ],
    });

    const codes = findings.map((f) => f.code);
    expect(codes).toContain('META_UNSUPPORTED_EXTERNAL_REF');
    expect(codes).toContain('META_METADATA_UNCERTAINTY');
    expect(codes).toContain('META_MISSING_ORIGINATOR_OR_MANUFACTURER');
    expect(codes).toContain('META_CONFLICTING_COMPONENT_METADATA');
    expect(
      codes.some(
        (c) =>
          c.startsWith('D1_') || c.startsWith('D2_') || c.startsWith('D3_') || c.startsWith('D4_'),
      ),
    ).toBe(false);
  });

  it('executes createMetadataAnalysisService cleanly', async () => {
    vi.restoreAllMocks();
    vi.spyOn(prisma.scan, 'findFirst').mockResolvedValue({
      id: 'scan-1',
      sboms: [],
    } as never);
    vi.spyOn(prisma.phase8AnalysisRun, 'create').mockImplementation(
      (async (args: { data: unknown }) => args.data) as never,
    );
    vi.spyOn(prisma, '$transaction').mockImplementation((async (
      fn: (t: unknown) => Promise<unknown>,
    ) => {
      const tx = {
        $executeRaw: vi.fn(async () => 1),
        phase8AnalysisRun: {
          create: vi.fn(async (args: { data: unknown }) => args.data),
          update: vi.fn(async (args: { data: unknown }) => args.data),
        },
        metadataFinding: {
          deleteMany: vi.fn(async () => ({ count: 0 })),
          createMany: vi.fn(),
        },
      };
      return fn(tx);
    }) as never);

    const svc = createMetadataAnalysisService();
    const res = await svc.analyzeScanMetadata('user-1', 'scan-1');
    expect(res.status).toBe('SUCCEEDED_ZERO_FINDINGS');
    expect(res.summary.total).toBe(0);
  });
});
