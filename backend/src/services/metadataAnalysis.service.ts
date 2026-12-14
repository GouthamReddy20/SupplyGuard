import { createHash, randomUUID } from 'node:crypto';
import type { MetadataFindingSeverity, Phase8RunStatus, Prisma } from '@prisma/client';
import { canonicalizeJson, type JsonValue } from '../lib/policyHash.js';
import { prisma } from '../lib/prisma.js';
import { HttpError } from '../middleware/errorHandler.js';

const PHASE8_ANALYZER_VERSION = '1.0';

export interface MetadataSummaryDto {
  readonly total: number;
  readonly warnCount: number;
  readonly infoCount: number;
}

export interface MetadataFindingDto {
  readonly id: string;
  readonly scanId: string;
  readonly analysisRunId: string;
  readonly sbomArtifactId: string | null;
  readonly sbomFormat?: string | null;
  readonly sbomOrigin?: string | null;
  readonly componentId: string | null;
  readonly componentName?: string | null;
  readonly componentVersion?: string | null;
  readonly code: string;
  readonly severity: MetadataFindingSeverity;
  readonly message: string;
  readonly details: unknown;
  readonly createdAt: string;
}

function sha256Json(value: unknown): string {
  return createHash('sha256').update(JSON.stringify(value)).digest('hex');
}

export function evaluateScanMetadataInMemory(params: {
  scanId: string;
  analysisRunId: string;
  sboms: ReadonlyArray<{
    id: string;
    rawMetadata: unknown;
    components: ReadonlyArray<{
      id: string;
      bomRef: string | null;
      name: string;
      version: string | null;
      purl: string | null;
      supplier: string | null;
    }>;
  }>;
}): Prisma.MetadataFindingCreateManyInput[] {
  const findings: Prisma.MetadataFindingCreateManyInput[] = [];
  const purlSuppliers = new Map<string, Set<string>>();

  for (const sbom of params.sboms) {
    const meta =
      sbom.rawMetadata && typeof sbom.rawMetadata === 'object'
        ? (sbom.rawMetadata as Record<string, unknown>)
        : {};

    if (Array.isArray(meta.unsupportedExternalRefs) && meta.unsupportedExternalRefs.length > 0) {
      findings.push({
        id: randomUUID(),
        scanId: params.scanId,
        analysisRunId: params.analysisRunId,
        sbomArtifactId: sbom.id,
        componentId: null,
        code: 'META_UNSUPPORTED_EXTERNAL_REF',
        severity: 'INFO',
        message: `${meta.unsupportedExternalRefs.length} unrecognized external reference(s) preserved in SBOM metadata.`,
        details: { sample: meta.unsupportedExternalRefs.slice(0, 10) } as Prisma.InputJsonValue,
        findingKey: sha256Json([params.scanId, sbom.id, null, 'META_UNSUPPORTED_EXTERNAL_REF']),
      });
    }

    if (meta.authors === null) {
      findings.push({
        id: randomUUID(),
        scanId: params.scanId,
        analysisRunId: params.analysisRunId,
        sbomArtifactId: sbom.id,
        componentId: null,
        code: 'META_METADATA_UNCERTAINTY',
        severity: 'INFO',
        message: 'SBOM source metadata contains malformed or uncertain creator/originator entries.',
        details: { field: 'authors' } as Prisma.InputJsonValue,
        findingKey: sha256Json([params.scanId, sbom.id, null, 'META_METADATA_UNCERTAINTY']),
      });
    }

    for (const c of sbom.components) {
      if (c.purl && c.supplier) {
        const set = purlSuppliers.get(c.purl) ?? new Set<string>();
        set.add(c.supplier);
        purlSuppliers.set(c.purl, set);
      }
      if (!c.supplier && c.purl?.startsWith('pkg:npm/')) {
        findings.push({
          id: randomUUID(),
          scanId: params.scanId,
          analysisRunId: params.analysisRunId,
          sbomArtifactId: sbom.id,
          componentId: c.id,
          code: 'META_MISSING_ORIGINATOR_OR_MANUFACTURER',
          severity: 'INFO',
          message: `Component "${c.name}" lacks originator/publisher metadata.`,
          details: { purl: c.purl } as Prisma.InputJsonValue,
          findingKey: sha256Json([
            params.scanId,
            sbom.id,
            c.id,
            'META_MISSING_ORIGINATOR_OR_MANUFACTURER',
          ]),
        });
      }
    }
  }

  for (const [purl, suppliers] of purlSuppliers.entries()) {
    if (suppliers.size > 1) {
      findings.push({
        id: randomUUID(),
        scanId: params.scanId,
        analysisRunId: params.analysisRunId,
        sbomArtifactId: null,
        componentId: null,
        code: 'META_CONFLICTING_COMPONENT_METADATA',
        severity: 'WARN',
        message: `Conflicting supplier metadata observed across SBOMs for "${purl}".`,
        details: { purl, suppliers: Array.from(suppliers).sort() } as Prisma.InputJsonValue,
        findingKey: sha256Json([
          params.scanId,
          null,
          null,
          'META_CONFLICTING_COMPONENT_METADATA',
          purl,
        ]),
      });
    }
  }

  return findings;
}

export interface MetadataAnalysisService {
  analyzeScanMetadata(
    ownerId: string,
    scanId: string,
  ): Promise<{
    analysisRunId: string;
    status: Phase8RunStatus;
    summary: MetadataSummaryDto;
  }>;
  listScanMetadata(
    ownerId: string,
    scanId: string,
    query: {
      severity?: MetadataFindingSeverity;
      code?: string;
      page?: number;
      limit?: number;
    },
  ): Promise<{
    analysisRunId: string | null;
    summary: MetadataSummaryDto | null;
    findings: MetadataFindingDto[];
    pagination: { page: number; limit: number; total: number; totalPages: number };
  }>;
}

export function createMetadataAnalysisService(): MetadataAnalysisService {
  return {
    async analyzeScanMetadata(ownerId, scanId) {
      const scan = await prisma.scan.findFirst({
        where: { id: scanId, project: { ownerId } },
        include: { sboms: { include: { components: true } } },
      });
      if (!scan) {
        throw new HttpError(404, 'SCAN_NOT_FOUND', 'Scan not found.');
      }

      const eligibleSboms = [...scan.sboms].sort((a, b) => a.id.localeCompare(b.id));
      const inputFingerprint = createHash('sha256')
        .update(
          canonicalizeJson({
            analyzerType: 'METADATA',
            analyzerVersion: PHASE8_ANALYZER_VERSION,
            sourceArtifacts: [],
            eligibleSboms: eligibleSboms.map((s) => ({ id: s.id, sha256: s.sha256 })),
            policyRulesSha256: null,
          } as unknown as JsonValue),
          'utf8',
        )
        .digest('hex');

      const runId = randomUUID();
      await prisma.phase8AnalysisRun.create({
        data: {
          id: runId,
          scanId: scan.id,
          analyzerType: 'METADATA',
          status: 'RUNNING',
          sourceArtifactIds: [] as Prisma.InputJsonValue,
          eligibleSbomIds: eligibleSboms.map((s) => s.id) as Prisma.InputJsonValue,
          inputFingerprint,
        },
      });

      try {
        const pending = evaluateScanMetadataInMemory({
          scanId: scan.id,
          analysisRunId: runId,
          sboms: eligibleSboms,
        });
        const warnCount = pending.filter((f) => f.severity === 'WARN').length;
        const infoCount = pending.filter((f) => f.severity === 'INFO').length;
        const summary: MetadataSummaryDto = { total: pending.length, warnCount, infoCount };
        const finalStatus: Phase8RunStatus =
          pending.length > 0 ? 'SUCCEEDED_WITH_FINDINGS' : 'SUCCEEDED_ZERO_FINDINGS';

        await prisma.$transaction(
          async (tx) => {
            await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${'phase8:METADATA:' + scan.id}))`;
            await tx.metadataFinding.deleteMany({
              where: { scanId: scan.id, analysisRunId: { not: runId } },
            });
            await tx.phase8AnalysisRun.update({
              where: { id: runId },
              data: {
                status: finalStatus,
                summary: summary as unknown as Prisma.InputJsonValue,
                finishedAt: new Date(),
              },
            });
            if (pending.length > 0) {
              await tx.metadataFinding.createMany({ data: pending });
            }
          },
          { isolationLevel: 'ReadCommitted', maxWait: 15_000, timeout: 20_000 },
        );

        return { analysisRunId: runId, status: finalStatus, summary };
      } catch (err) {
        const errorCode = err instanceof HttpError ? err.code : 'METADATA_ANALYSIS_FAILED';
        const errorMessage = err instanceof HttpError ? err.message : 'Metadata analysis failed.';
        await prisma.phase8AnalysisRun
          .update({
            where: { id: runId },
            data: { status: 'FAILED', errorCode, errorMessage, finishedAt: new Date() },
          })
          .catch(() => {});
        throw err;
      }
    },

    async listScanMetadata(ownerId, scanId, query) {
      const scan = await prisma.scan.findFirst({
        where: { id: scanId, project: { ownerId } },
        select: { id: true },
      });
      if (!scan) {
        throw new HttpError(404, 'SCAN_NOT_FOUND', 'Scan not found.');
      }

      const latestSuccess = await prisma.phase8AnalysisRun.findFirst({
        where: {
          scanId: scan.id,
          analyzerType: 'METADATA',
          status: { in: ['SUCCEEDED_WITH_FINDINGS', 'SUCCEEDED_ZERO_FINDINGS'] },
        },
        orderBy: [{ finishedAt: 'desc' }, { id: 'desc' }],
      });

      const page = Math.max(1, Math.floor(query.page ?? 1));
      const limit = Math.min(100, Math.max(1, Math.floor(query.limit ?? 50)));
      if (!latestSuccess) {
        return {
          analysisRunId: null,
          summary: null,
          findings: [],
          pagination: { page, limit, total: 0, totalPages: 1 },
        };
      }

      const where: Prisma.MetadataFindingWhereInput = {
        scanId: scan.id,
        analysisRunId: latestSuccess.id,
        ...(query.severity ? { severity: query.severity } : {}),
        ...(query.code ? { code: query.code } : {}),
      };
      const [rows, total] = await Promise.all([
        prisma.metadataFinding.findMany({
          where,
          include: {
            sbomArtifact: { select: { format: true, origin: true } },
            component: { select: { name: true, version: true } },
          },
          orderBy: [{ severity: 'desc' }, { code: 'asc' }, { id: 'asc' }],
          skip: (page - 1) * limit,
          take: limit,
        }),
        prisma.metadataFinding.count({ where }),
      ]);

      return {
        analysisRunId: latestSuccess.id,
        summary: (latestSuccess.summary as MetadataSummaryDto | null) ?? null,
        findings: rows.map((r) => ({
          id: r.id,
          scanId: r.scanId,
          analysisRunId: r.analysisRunId,
          sbomArtifactId: r.sbomArtifactId,
          sbomFormat: r.sbomArtifact?.format ?? null,
          sbomOrigin: r.sbomArtifact?.origin ?? null,
          componentId: r.componentId,
          componentName: r.component?.name ?? null,
          componentVersion: r.component?.version ?? null,
          code: r.code,
          severity: r.severity,
          message: r.message,
          details: r.details,
          createdAt: r.createdAt.toISOString(),
        })),
        pagination: { page, limit, total, totalPages: Math.max(1, Math.ceil(total / limit)) },
      };
    },
  };
}

export const defaultMetadataAnalysisService: MetadataAnalysisService =
  createMetadataAnalysisService();
