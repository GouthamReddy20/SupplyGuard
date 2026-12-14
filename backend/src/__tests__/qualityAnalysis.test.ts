import { beforeEach, describe, expect, it, vi } from 'vitest';
import { prisma } from '../lib/prisma.js';
import { parseAndNormalizeCpe, parseAndNormalizePurl } from '../lib/identifierValidation.js';
import {
  createQualityAnalysisService,
  evaluateSbomQualityInMemory,
  MAX_GRAPH_EDGES,
} from '../services/qualityAnalysis.service.js';
import { parseAndValidateSbomBuffer } from '../validators/sbom.validator.js';

describe('Phase 7 identifierValidation', () => {
  it('applies type-specific PURL normalization without lowercasing Go/Maven names', () => {
    const pypi = parseAndNormalizePurl('pkg:PyPI/Django_Rest.Framework@3.14.0?b=2&A=1#sub/path');
    expect(pypi).toEqual({
      valid: true,
      type: 'pypi',
      canonical: 'pkg:pypi/django-rest-framework@3.14.0?a=1&b=2#sub/path',
    });

    const go = parseAndNormalizePurl('pkg:golang/github.com/Gin-Gonic/Gin@v1.9.1');
    expect(go).toEqual({
      valid: true,
      type: 'golang',
      canonical: 'pkg:golang/github.com/Gin-Gonic/Gin@v1.9.1',
    });

    const unsupported = parseAndNormalizePurl('pkg:custom-eco/Foo/Bar@1.0');
    expect(unsupported).toEqual({ valid: true, type: 'custom-eco', canonical: null });

    expect(parseAndNormalizePurl('pkg:npm/bad%ZZname@1.0').valid).toBe(false);
  });

  it('parses CPE 2.3 with escaped colons and rejects invalid field counts', () => {
    const valid = parseAndNormalizeCpe('cpe:2.3:a:vendor\\:name:prod:1.0:*:*:*:*:*:*:*');
    expect(valid.valid).toBe(true);
    expect(parseAndNormalizeCpe('cpe:2.3:a:vendor:prod:1.0').valid).toBe(false);
  });
});

describe('Phase 7 evaluateSbomQualityInMemory', () => {
  it('evaluates NTIA 7 elements, SWID unique ID, legacy metadata, and CycloneDX root/cycle/orphan rules', () => {
    const res = evaluateSbomQualityInMemory({
      scanId: 'scan-1',
      sbomArtifactId: 'sbom-1',
      format: 'CYCLONEDX',
      toolName: null,
      rawMetadata: {
        timestamp: '2026-12-11T00:00:00Z',
        authors: [],
        rootComponent: { 'bom-ref': 'root', name: 'app' },
        rootDependencies: [{ ref: 'root', dependsOn: ['c1'] }],
        externalIdentifiers: { c1: { swid: 'swid-123' } },
        dependencyEvidence: { status: 'PRESENT', packageEdgeCount: 2, hasRootRelationships: true },
        unresolvedDependencies: [],
        warnings: [],
      },
      components: [
        {
          id: 'id-1',
          bomRef: 'c1',
          name: 'direct-pkg',
          version: '1.0.0',
          purl: null,
          cpe: null,
          supplier: 'Acme',
          hasHashes: true,
        },
        {
          id: 'id-2',
          bomRef: 'c2',
          name: 'trans-pkg',
          version: null,
          purl: 'pkg:npm/trans-pkg@1.0.0',
          cpe: null,
          supplier: null,
          hasHashes: false,
        },
        {
          id: 'id-3',
          bomRef: 'c3',
          name: 'orphan-pkg',
          version: '1.0.0',
          purl: 'pkg:npm/orphan@1.0.0',
          cpe: null,
          supplier: 'Acme',
          hasHashes: true,
        },
      ],
      edges: [
        { parentComponentId: 'id-1', childComponentId: 'id-2' },
        { parentComponentId: 'id-2', childComponentId: 'id-1' },
      ],
    });

    expect(res.summary.directCount).toBe(1);
    expect(res.summary.transitiveCount).toBe(1);
    expect(res.summary.unknownCount).toBe(1);
    expect(res.summary.cycleDetected).toBe(true);
    expect(res.summary.graphComplete).toBe(true);

    const codes = res.findings.map((f) => f.code);
    expect(codes).toContain('D2_NTIA_MISSING_AUTHOR');
    expect(codes).toContain('D2_CISA_MISSING_TOOL');
    expect(codes).toContain('D3_MISSING_VULN_IDENTIFIERS'); // c1 has SWID, not PURL/CPE
    expect(codes).not.toContain('D2_NTIA_MISSING_UNIQUE_ID'); // c1 has SWID
    expect(codes).toContain('D4_CYCLE_DETECTED');
    expect(codes).toContain('D4_ORPHANED_COMPONENTS');
  });

  it('normalizes SPDX DEPENDENCY_OF and suppresses orphans when SPDX package coverage is incomplete', () => {
    const parsed = parseAndValidateSbomBuffer(
      Buffer.from(
        JSON.stringify({
          spdxVersion: 'SPDX-2.3',
          SPDXID: 'SPDXRef-DOCUMENT',
          name: 'app',
          creationInfo: { created: '2026-12-11T00:00:00Z', creators: ['Person: Alice'] },
          packages: [
            { SPDXID: 'SPDXRef-Root', name: 'app', versionInfo: '1.0.0' },
            { SPDXID: 'SPDXRef-A', name: 'pkg-a', versionInfo: '1.0.0' },
            { SPDXID: 'SPDXRef-Unconnected', name: 'pkg-u', versionInfo: '1.0.0' },
          ],
          relationships: [
            {
              spdxElementId: 'SPDXRef-DOCUMENT',
              relationshipType: 'DESCRIBES',
              relatedSpdxElement: 'SPDXRef-Root',
            },
            {
              spdxElementId: 'SPDXRef-A',
              relationshipType: 'DEPENDENCY_OF',
              relatedSpdxElement: 'SPDXRef-Root',
            },
          ],
        }),
      ),
    );

    expect(parsed.edges).toEqual([{ parentBomRef: 'SPDXRef-Root', childBomRef: 'SPDXRef-A' }]);
    const res = evaluateSbomQualityInMemory({
      scanId: 'scan-2',
      sbomArtifactId: 'sbom-2',
      format: 'SPDX',
      toolName: null,
      rawMetadata: parsed.rawMetadata,
      components: [
        {
          id: 'r',
          bomRef: 'SPDXRef-Root',
          name: 'app',
          version: '1.0.0',
          purl: null,
          cpe: null,
          supplier: null,
          hasHashes: false,
        },
        {
          id: 'a',
          bomRef: 'SPDXRef-A',
          name: 'pkg-a',
          version: '1.0.0',
          purl: null,
          cpe: null,
          supplier: null,
          hasHashes: false,
        },
        {
          id: 'u',
          bomRef: 'SPDXRef-Unconnected',
          name: 'pkg-u',
          version: '1.0.0',
          purl: null,
          cpe: null,
          supplier: null,
          hasHashes: false,
        },
      ],
      edges: [{ parentComponentId: 'r', childComponentId: 'a' }],
    });

    expect(res.summary.directCount).toBe(1);
    expect(res.summary.graphComplete).toBe(false);
    expect(res.findings.map((f) => f.code)).not.toContain('D4_ORPHANED_COMPONENTS');
    expect(res.findings.map((f) => f.code)).toContain('D4_UNKNOWN_SCOPE_COMPONENTS');
  });
});

describe('Phase 7 analyzeScanQuality transaction orchestration', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('counts summed dependsOn targets in preflight and rejects with 422 before any writes', async () => {
    const txSpy = vi.spyOn(prisma, '$transaction');
    vi.spyOn(prisma.scan, 'findFirst').mockResolvedValue({
      id: 'scan-1',
      sboms: [
        {
          id: 'sbom-1',
          format: 'CYCLONEDX',
          toolName: null,
          componentCount: 1,
          edgeCount: 0,
          rawMetadata: {
            rootDependencies: [
              { ref: 'root', dependsOn: new Array(MAX_GRAPH_EDGES + 1).fill('c1') },
            ],
          },
        },
      ],
    } as never);

    const svc = createQualityAnalysisService();
    await expect(svc.analyzeScanQuality('owner-1', 'scan-1')).rejects.toMatchObject({
      statusCode: 422,
      code: 'GRAPH_LIMIT_EXCEEDED',
    });
    expect(txSpy).not.toHaveBeenCalled();
  });

  it('acquires advisory lock before reads, preserves D5-D7, and sanitizes later SBOM failures', async () => {
    const callOrder: string[] = [];
    const deleteWhereCalls: unknown[] = [];

    vi.spyOn(prisma.scan, 'findFirst').mockResolvedValue({
      id: 'scan-1',
      sboms: [
        {
          id: 'sbom-1',
          format: 'CYCLONEDX',
          toolName: 'syft',
          componentCount: 1,
          edgeCount: 0,
          rawMetadata: {
            timestamp: '2026-12-11T00:00:00Z',
            authors: ['Alice'],
            rootDependencies: [],
            dependencyEvidence: {
              status: 'EMPTY',
              packageEdgeCount: 0,
              hasRootRelationships: false,
            },
          },
        },
        {
          id: 'sbom-2',
          format: 'CYCLONEDX',
          toolName: 'syft',
          componentCount: 1,
          edgeCount: 0,
          rawMetadata: { rootDependencies: [] },
        },
      ],
    } as never);

    vi.spyOn(prisma.qualityAnalysisRun, 'create').mockImplementation(
      (async (args: { data: unknown }) => args.data) as never,
    );
    vi.spyOn(prisma.qualityAnalysisRun, 'update').mockImplementation(
      (async (args: { data: unknown }) => args.data) as never,
    );

    let txCount = 0;
    vi.spyOn(prisma, '$transaction').mockImplementation(async (cb: unknown) => {
      txCount += 1;
      const fn = cb as (tx: unknown) => Promise<unknown>;
      if (txCount === 2) {
        throw new Error('SELECT * FROM secret_table failed: relation missing');
      }
      const mockTx = {
        $executeRaw: vi.fn(async () => {
          callOrder.push('lock');
          return 1;
        }),
        component: {
          findMany: vi.fn(async () => {
            callOrder.push('readComponents');
            return [
              {
                id: 'comp-1',
                bomRef: 'c1',
                name: 'pkg',
                version: '1.0.0',
                purl: 'pkg:npm/pkg@1.0.0',
                cpe: null,
                supplier: 'Acme',
                hasHashes: true,
              },
            ];
          }),
          updateMany: vi.fn(async () => {
            callOrder.push('updateScope');
            return { count: 1 };
          }),
        },
        dependencyEdge: {
          findMany: vi.fn(async () => {
            callOrder.push('readEdges');
            return [];
          }),
        },
        qualityFinding: {
          deleteMany: vi.fn(async (arg: { where: unknown }) => {
            callOrder.push('deleteD1D4');
            deleteWhereCalls.push(arg.where);
            return { count: 0 };
          }),
          createMany: vi.fn(async () => {
            callOrder.push('insertFindings');
            return { count: 1 };
          }),
        },
        qualityAnalysisRun: {
          update: vi.fn(async (args: { data: unknown }) => args.data),
        },
      };
      return fn(mockTx);
    });

    const svc = createQualityAnalysisService();
    const res = await svc.analyzeScanQuality('owner-1', 'scan-1');

    expect(callOrder[0]).toBe('lock');
    expect(callOrder.indexOf('lock')).toBeLessThan(callOrder.indexOf('readComponents'));
    expect(callOrder.indexOf('lock')).toBeLessThan(callOrder.indexOf('readEdges'));
    expect(deleteWhereCalls[0]).toMatchObject({
      scanId: 'scan-1',
      sbomArtifactId: 'sbom-1',
      dimension: { in: ['D1_VALIDITY', 'D2_COMPLETENESS', 'D3_IDENTIFIERS', 'D4_GRAPH'] },
    });

    expect(res.results).toHaveLength(2);
    expect(res.results[0]).toMatchObject({ sbomArtifactId: 'sbom-1', status: 'SUCCEEDED' });
    expect(res.results[1]).toEqual({
      sbomArtifactId: 'sbom-2',
      status: 'FAILED',
      errorCode: 'QUALITY_ANALYSIS_FAILED',
      errorMessage: 'Quality analysis failed.',
    });
  });

  it('rechecks graph limits inside the locked transaction and fails without writing', async () => {
    vi.spyOn(prisma.scan, 'findFirst').mockResolvedValue({
      id: 'scan-1',
      sboms: [
        {
          id: 'sbom-1',
          format: 'CYCLONEDX',
          toolName: null,
          componentCount: 1,
          edgeCount: 0,
          rawMetadata: { rootDependencies: [] },
        },
      ],
    } as never);

    vi.spyOn(prisma.qualityAnalysisRun, 'create').mockImplementation(
      (async (args: { data: unknown }) => args.data) as never,
    );
    const runFailSpy = vi
      .spyOn(prisma.qualityAnalysisRun, 'update')
      .mockImplementation((async (args: { data: unknown }) => args.data) as never);

    const deleteSpy = vi.fn();
    vi.spyOn(prisma, '$transaction').mockImplementation(async (cb: unknown) => {
      const fn = cb as (tx: unknown) => Promise<unknown>;
      const mockTx = {
        $executeRaw: vi.fn(async () => 1),
        component: {
          findMany: vi.fn(async () => []),
          updateMany: vi.fn(),
        },
        dependencyEdge: {
          findMany: vi.fn(async () =>
            new Array(MAX_GRAPH_EDGES + 1).fill({ parentComponentId: 'a', childComponentId: 'b' }),
          ),
        },
        qualityFinding: { deleteMany: deleteSpy, createMany: vi.fn() },
      };
      return fn(mockTx);
    });

    const svc = createQualityAnalysisService();
    const res = await svc.analyzeScanQuality('owner-1', 'scan-1');
    expect(res.results[0]).toMatchObject({
      sbomArtifactId: 'sbom-1',
      status: 'FAILED',
      errorCode: 'GRAPH_LIMIT_EXCEEDED',
    });
    expect(deleteSpy).not.toHaveBeenCalled();
    expect(runFailSpy).toHaveBeenCalled();
  });
});
