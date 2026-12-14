import { createHash, randomUUID } from 'node:crypto';
import type { LicenseEvaluationStatus, Phase8RunStatus, Prisma } from '@prisma/client';
import parseSpdxExpression, { type SpdxAstNode } from 'spdx-expression-parse';
import { prisma } from '../lib/prisma.js';
import { HttpError } from '../middleware/errorHandler.js';

const PHASE8_ANALYZER_VERSION = '1.0';

export interface PolicyLicenseRules {
  readonly permissive: ReadonlySet<string>;
  readonly reviewWarn: ReadonlySet<string>;
  readonly strongCopyleft: ReadonlySet<string>;
}

export interface LicenseSummaryDto {
  readonly total: number;
  readonly clean: number;
  readonly reviewWarn: number;
  readonly restricted: number;
  readonly uncertain: number;
  readonly policyVersion: string;
}

export interface LicenseFindingDto {
  readonly id: string;
  readonly scanId: string;
  readonly analysisRunId: string;
  readonly sbomArtifactId: string | null;
  readonly sbomFormat?: string | null;
  readonly sbomOrigin?: string | null;
  readonly componentId: string | null;
  readonly componentName?: string | null;
  readonly componentVersion?: string | null;
  readonly licenseExpression: string | null;
  readonly declaredLicense: string | null;
  readonly concludedLicense: string | null;
  readonly parsedTree: unknown;
  readonly evaluationStatus: LicenseEvaluationStatus;
  readonly policyVersion: string;
  readonly reason: string;
  readonly createdAt: string;
}

function sha256Json(value: unknown): string {
  return createHash('sha256').update(JSON.stringify(value)).digest('hex');
}

export function extractLicenseRules(rulesConfig: unknown): PolicyLicenseRules {
  const rec =
    rulesConfig && typeof rulesConfig === 'object' ? (rulesConfig as Record<string, unknown>) : {};
  const lp =
    rec.licensePolicy && typeof rec.licensePolicy === 'object'
      ? (rec.licensePolicy as Record<string, unknown>)
      : {};
  const toSet = (arr: unknown) =>
    new Set(
      Array.isArray(arr)
        ? arr.filter((x): x is string => typeof x === 'string' && x.length > 0)
        : [],
    );
  return {
    permissive: toSet(lp.permissive),
    reviewWarn: toSet(lp.reviewWarn),
    strongCopyleft: toSet(lp.strongCopyleft),
  };
}

function evalAstNode(
  node: SpdxAstNode,
  rules: PolicyLicenseRules,
): { status: LicenseEvaluationStatus; reason: string } {
  if ('conjunction' in node) {
    const left = evalAstNode(node.left, rules);
    const right = evalAstNode(node.right, rules);
    if (left.status === right.status) {
      return {
        status: left.status,
        reason: `All ${node.conjunction.toUpperCase()} operands evaluated to ${left.status}.`,
      };
    }
    return {
      status: 'UNCERTAIN',
      reason: `Mixed ${node.conjunction.toUpperCase()} operand statuses (${left.status} vs ${right.status}); no configured precedence.`,
    };
  }

  if (node.exception) {
    return {
      status: 'UNCERTAIN',
      reason: `Unconfigured SPDX exception WITH ${node.exception}.`,
    };
  }

  const id = node.license;
  if (id.startsWith('LicenseRef-')) {
    return { status: 'UNCERTAIN', reason: `Custom license reference (${id}) requires review.` };
  }
  if (rules.permissive.has(id)) {
    return { status: 'CLEAN', reason: `Configured permissive license (${id}).` };
  }
  if (rules.reviewWarn.has(id)) {
    return { status: 'REVIEW_WARN', reason: `Configured review-warning license (${id}).` };
  }
  if (rules.strongCopyleft.has(id)) {
    return { status: 'RESTRICTED', reason: `Configured strong-copyleft license (${id}).` };
  }
  return { status: 'UNCERTAIN', reason: `Unlisted license identifier (${id}).` };
}

export function evaluateLicenseExpression(
  expression: string | null,
  rules: PolicyLicenseRules,
): { status: LicenseEvaluationStatus; parsedTree: SpdxAstNode | null; reason: string } {
  const trimmed = expression?.trim() ?? '';
  if (!trimmed || trimmed === 'NOASSERTION' || trimmed === 'NONE') {
    return {
      status: 'UNCERTAIN',
      parsedTree: null,
      reason: trimmed ? `License value is ${trimmed}.` : 'License expression is missing.',
    };
  }

  let ast: SpdxAstNode;
  try {
    ast = parseSpdxExpression(trimmed);
  } catch {
    return {
      status: 'UNCERTAIN',
      parsedTree: null,
      reason: `Malformed or unparseable SPDX expression ("${trimmed}").`,
    };
  }

  const res = evalAstNode(ast, rules);
  return { status: res.status, parsedTree: ast, reason: res.reason };
}

export function evaluateComponentLicenses(
  declaredLicense: string | null,
  concludedLicense: string | null,
  rules: PolicyLicenseRules,
): {
  licenseExpression: string | null;
  parsedTree: SpdxAstNode | null;
  status: LicenseEvaluationStatus;
  reason: string;
} {
  const dec = declaredLicense?.trim() || null;
  const con = concludedLicense?.trim() || null;

  if (dec && con && dec !== con) {
    const decEval = evaluateLicenseExpression(dec, rules);
    const conEval = evaluateLicenseExpression(con, rules);
    const conflictStatus: LicenseEvaluationStatus =
      decEval.status === 'UNCERTAIN' || conEval.status === 'UNCERTAIN'
        ? 'UNCERTAIN'
        : 'REVIEW_WARN';
    return {
      licenseExpression: dec,
      parsedTree: decEval.parsedTree ?? conEval.parsedTree,
      status: conflictStatus,
      reason: `Declared (${dec} -> ${decEval.status}) and concluded (${con} -> ${conEval.status}) licenses differ.`,
    };
  }

  const expr = dec ?? con;
  const evaluated = evaluateLicenseExpression(expr, rules);
  return {
    licenseExpression: expr,
    parsedTree: evaluated.parsedTree,
    status: evaluated.status,
    reason: evaluated.reason,
  };
}

export interface LicenseAnalysisService {
  analyzeScanLicenses(
    ownerId: string,
    scanId: string,
  ): Promise<{
    analysisRunId: string;
    status: Phase8RunStatus;
    summary: LicenseSummaryDto;
  }>;
  listScanLicenses(
    ownerId: string,
    scanId: string,
    query: {
      status?: LicenseEvaluationStatus;
      sbomArtifactId?: string;
      page?: number;
      limit?: number;
    },
  ): Promise<{
    analysisRunId: string | null;
    summary: LicenseSummaryDto | null;
    findings: LicenseFindingDto[];
    pagination: { page: number; limit: number; total: number; totalPages: number };
  }>;
}

export function createLicenseAnalysisService(): LicenseAnalysisService {
  return {
    async analyzeScanLicenses(ownerId, scanId) {
      const scan = await prisma.scan.findFirst({
        where: { id: scanId, project: { ownerId } },
        include: {
          project: { include: { defaultPolicy: true } },
          sboms: { include: { components: true } },
        },
      });
      if (!scan) {
        throw new HttpError(404, 'SCAN_NOT_FOUND', 'Scan not found.');
      }

      const policy =
        scan.project.defaultPolicy ??
        (await prisma.policy.findUnique({ where: { version: 'policy_v1' } }));
      if (!policy) {
        throw new HttpError(
          422,
          'POLICY_NOT_CONFIGURED',
          'No policy configured for license analysis.',
        );
      }

      const eligibleSboms = [...scan.sboms].sort((a, b) => a.id.localeCompare(b.id));
      const inputFingerprint = sha256Json({
        analyzerType: 'LICENSE',
        analyzerVersion: PHASE8_ANALYZER_VERSION,
        sourceArtifacts: [],
        eligibleSboms: eligibleSboms.map((s) => ({ id: s.id, sha256: s.sha256 })),
        policyRulesSha256: policy.rulesSha256,
      });

      const policySnapshot = {
        version: policy.version,
        licenseProfile: policy.licenseProfile,
        rulesConfig: policy.rulesConfig,
        rulesSha256: policy.rulesSha256,
      };

      const runId = randomUUID();
      await prisma.phase8AnalysisRun.create({
        data: {
          id: runId,
          scanId: scan.id,
          analyzerType: 'LICENSE',
          status: 'RUNNING',
          sourceArtifactIds: [] as Prisma.InputJsonValue,
          eligibleSbomIds: eligibleSboms.map((s) => s.id) as Prisma.InputJsonValue,
          inputFingerprint,
          policyVersion: policy.version,
          policySnapshot: policySnapshot as Prisma.InputJsonValue,
        },
      });

      try {
        const rules = extractLicenseRules(policy.rulesConfig);
        const pending: Prisma.LicenseFindingCreateManyInput[] = [];
        const counts = { clean: 0, reviewWarn: 0, restricted: 0, uncertain: 0 };

        for (const sbom of eligibleSboms) {
          for (const comp of sbom.components) {
            const evaluated = evaluateComponentLicenses(
              comp.licenseDeclared,
              comp.licenseConcluded,
              rules,
            );
            if (evaluated.status === 'CLEAN') counts.clean += 1;
            else if (evaluated.status === 'REVIEW_WARN') counts.reviewWarn += 1;
            else if (evaluated.status === 'RESTRICTED') counts.restricted += 1;
            else counts.uncertain += 1;

            pending.push({
              id: randomUUID(),
              scanId: scan.id,
              analysisRunId: runId,
              sbomArtifactId: sbom.id,
              componentId: comp.id,
              licenseExpression: evaluated.licenseExpression,
              declaredLicense: comp.licenseDeclared,
              concludedLicense: comp.licenseConcluded,
              parsedTree: (evaluated.parsedTree ?? undefined) as Prisma.InputJsonValue | undefined,
              evaluationStatus: evaluated.status,
              policyVersion: policy.version,
              policySnapshot: policySnapshot as Prisma.InputJsonValue,
              reason: evaluated.reason,
              findingKey: sha256Json([scan.id, sbom.id, comp.id, policy.rulesSha256]),
            });
          }
        }

        const summary: LicenseSummaryDto = {
          total: pending.length,
          clean: counts.clean,
          reviewWarn: counts.reviewWarn,
          restricted: counts.restricted,
          uncertain: counts.uncertain,
          policyVersion: policy.version,
        };
        const finalStatus: Phase8RunStatus =
          pending.length > 0 ? 'SUCCEEDED_WITH_FINDINGS' : 'SUCCEEDED_ZERO_FINDINGS';

        await prisma.$transaction(
          async (tx) => {
            await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${'phase8:LICENSE:' + scan.id}))`;
            await tx.licenseFinding.deleteMany({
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
              await tx.licenseFinding.createMany({ data: pending });
            }
          },
          { isolationLevel: 'ReadCommitted', maxWait: 15_000, timeout: 20_000 },
        );

        return { analysisRunId: runId, status: finalStatus, summary };
      } catch (err) {
        const errorCode = err instanceof HttpError ? err.code : 'LICENSE_ANALYSIS_FAILED';
        const errorMessage = err instanceof HttpError ? err.message : 'License analysis failed.';
        await prisma.phase8AnalysisRun
          .update({
            where: { id: runId },
            data: { status: 'FAILED', errorCode, errorMessage, finishedAt: new Date() },
          })
          .catch(() => {});
        throw err;
      }
    },

    async listScanLicenses(ownerId, scanId, query) {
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
          analyzerType: 'LICENSE',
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

      const where: Prisma.LicenseFindingWhereInput = {
        scanId: scan.id,
        analysisRunId: latestSuccess.id,
        ...(query.status ? { evaluationStatus: query.status } : {}),
        ...(query.sbomArtifactId ? { sbomArtifactId: query.sbomArtifactId } : {}),
      };

      const [rows, total] = await Promise.all([
        prisma.licenseFinding.findMany({
          where,
          include: {
            sbomArtifact: { select: { format: true, origin: true } },
            component: { select: { name: true, version: true } },
          },
          orderBy: [{ evaluationStatus: 'asc' }, { id: 'asc' }],
          skip: (page - 1) * limit,
          take: limit,
        }),
        prisma.licenseFinding.count({ where }),
      ]);

      return {
        analysisRunId: latestSuccess.id,
        summary: (latestSuccess.summary as LicenseSummaryDto | null) ?? null,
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
          licenseExpression: r.licenseExpression,
          declaredLicense: r.declaredLicense,
          concludedLicense: r.concludedLicense,
          parsedTree: r.parsedTree,
          evaluationStatus: r.evaluationStatus,
          policyVersion: r.policyVersion,
          reason: r.reason,
          createdAt: r.createdAt.toISOString(),
        })),
        pagination: { page, limit, total, totalPages: Math.max(1, Math.ceil(total / limit)) },
      };
    },
  };
}

export const defaultLicenseAnalysisService: LicenseAnalysisService = createLicenseAnalysisService();
