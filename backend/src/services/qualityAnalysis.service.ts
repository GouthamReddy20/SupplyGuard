import { createHash, randomUUID } from 'node:crypto';
import type {
  FindingSeverity,
  Prisma,
  QualityDimension,
  QualityRunStatus,
  SbomFormat,
} from '@prisma/client';
import { prisma } from '../lib/prisma.js';
import { canonicalizeJson, type JsonValue } from '../lib/policyHash.js';
import { parseAndNormalizeCpe, parseAndNormalizePurl } from '../lib/identifierValidation.js';
import { HttpError } from '../middleware/errorHandler.js';

export const QUALITY_ANALYZER_VERSION = '1.0';

export const MAX_GRAPH_COMPONENTS = 25_000;
export const MAX_GRAPH_EDGES = 50_000;

const D1_TO_D4: QualityDimension[] = [
  'D1_VALIDITY',
  'D2_COMPLETENESS',
  'D3_IDENTIFIERS',
  'D4_GRAPH',
];

export interface QualityFindingDto {
  readonly id: string;
  readonly scanId: string;
  readonly sbomArtifactId: string | null;
  readonly sbomFormat?: SbomFormat | null;
  readonly sbomOrigin?: string | null;
  readonly componentId: string | null;
  readonly componentName?: string | null;
  readonly componentVersion?: string | null;
  readonly dimension: QualityDimension;
  readonly severity: FindingSeverity;
  readonly code: string;
  readonly message: string;
  readonly details: unknown;
  readonly createdAt: string;
}

export interface SbomQualitySummaryDto {
  readonly sbomArtifactId: string;
  readonly format: SbomFormat;
  readonly componentCount: number;
  readonly edgeCount: number;
  readonly directCount: number;
  readonly transitiveCount: number;
  readonly unknownCount: number;
  readonly cycleDetected: boolean;
  readonly graphComplete: boolean;
  readonly dimensionCounts: Readonly<
    Record<string, { info: number; warn: number; critical: number }>
  >;
}

export interface AnalyzeSbomOutcome {
  readonly sbomArtifactId: string;
  readonly status: 'SUCCEEDED' | 'FAILED';
  readonly summary?: SbomQualitySummaryDto;
  readonly errorCode?: string;
  readonly errorMessage?: string;
}

interface PendingFinding {
  readonly id: string;
  readonly scanId: string;
  readonly sbomArtifactId: string;
  readonly componentId: string | null;
  readonly dimension: QualityDimension;
  readonly severity: FindingSeverity;
  readonly code: string;
  readonly message: string;
  readonly details: Prisma.InputJsonValue;
  readonly findingKey: string;
}

function makeFinding(
  scanId: string,
  sbomArtifactId: string,
  componentId: string | null,
  dimension: QualityDimension,
  severity: FindingSeverity,
  code: string,
  message: string,
  discriminator: string,
  details: Record<string, unknown> = {},
): PendingFinding {
  return {
    id: randomUUID(),
    scanId,
    sbomArtifactId,
    componentId,
    dimension,
    severity,
    code,
    message,
    details: details as Prisma.InputJsonValue,
    findingKey: `${sbomArtifactId}:${dimension}:${code}:${componentId ?? 'SBOM'}:${discriminator}`,
  };
}

function detectCyclesIterative(
  nodeIds: readonly string[],
  adj: ReadonlyMap<string, readonly string[]>,
): string[][] {
  // Iterative 3-color DFS: 0 = unvisited, 1 = visiting, 2 = done
  const color = new Map<string, number>();
  const cycles: string[][] = [];

  for (const start of nodeIds) {
    if ((color.get(start) ?? 0) !== 0) continue;
    const stack: Array<{ node: string; idx: number }> = [{ node: start, idx: 0 }];
    const path: string[] = [start];
    color.set(start, 1);

    while (stack.length > 0) {
      const top = stack[stack.length - 1]!;
      const neighbors = adj.get(top.node) ?? [];
      if (top.idx < neighbors.length) {
        const next = neighbors[top.idx]!;
        top.idx += 1;
        const nextColor = color.get(next) ?? 0;
        if (nextColor === 1) {
          const cycleStart = path.indexOf(next);
          if (cycleStart >= 0 && cycles.length < 10) {
            cycles.push([...path.slice(cycleStart), next]);
          }
        } else if (nextColor === 0) {
          color.set(next, 1);
          path.push(next);
          stack.push({ node: next, idx: 0 });
        }
      } else {
        color.set(top.node, 2);
        path.pop();
        stack.pop();
      }
    }
  }
  return cycles;
}

export function evaluateSbomQualityInMemory(params: {
  scanId: string;
  sbomArtifactId: string;
  format: SbomFormat;
  toolName: string | null;
  rawMetadata: Record<string, unknown>;
  components: ReadonlyArray<{
    id: string;
    bomRef: string | null;
    name: string;
    version: string | null;
    purl: string | null;
    cpe: string | null;
    supplier: string | null;
    hasHashes: boolean;
  }>;
  edges: ReadonlyArray<{
    parentComponentId: string;
    childComponentId: string;
  }>;
}): {
  findings: PendingFinding[];
  scopeUpdates: { DIRECT: string[]; TRANSITIVE: string[]; UNKNOWN: string[] };
  summary: SbomQualitySummaryDto;
} {
  const { scanId, sbomArtifactId, format, toolName, rawMetadata, components, edges } = params;
  const findings: PendingFinding[] = [];
  const meta = rawMetadata ?? {};

  // --- D1: Structural Validity ---
  if (components.length === 0) {
    findings.push(
      makeFinding(
        scanId,
        sbomArtifactId,
        null,
        'D1_VALIDITY',
        'WARN',
        'D1_EMPTY_INVENTORY',
        'SBOM contains zero components.',
        'empty',
      ),
    );
  }

  const warnings = Array.isArray(meta.warnings) ? (meta.warnings as string[]) : [];
  for (let i = 0; i < warnings.length; i++) {
    const w = warnings[i]!;
    if (w.startsWith('Duplicate bom-ref') || w.startsWith('Duplicate SPDXID')) {
      findings.push(
        makeFinding(
          scanId,
          sbomArtifactId,
          null,
          'D1_VALIDITY',
          'WARN',
          'D1_DUPLICATE_BOM_REF',
          w,
          `dup-ref-${i}`,
        ),
      );
    } else if (w.startsWith('Skipped self-referential')) {
      findings.push(
        makeFinding(
          scanId,
          sbomArtifactId,
          null,
          'D1_VALIDITY',
          'INFO',
          'D1_SELF_DEPENDENCY',
          w,
          `self-dep-${i}`,
        ),
      );
    }
  }

  const unresolvedDeps = Array.isArray(meta.unresolvedDependencies)
    ? (meta.unresolvedDependencies as Array<{ ref: string; target: string }>)
    : [];
  if (unresolvedDeps.length > 0) {
    findings.push(
      makeFinding(
        scanId,
        sbomArtifactId,
        null,
        'D1_VALIDITY',
        'WARN',
        'D1_UNRESOLVED_DEPENDENCY_REF',
        `${unresolvedDeps.length} dependency reference(s) could not be resolved to components in this SBOM.`,
        'unresolved-deps',
        { count: unresolvedDeps.length, sample: unresolvedDeps.slice(0, 10) },
      ),
    );
  }

  // --- D2: NTIA Minimum Elements & CISA Recommended ---
  const timestamp = meta.timestamp ?? meta.created ?? null;
  if (typeof timestamp !== 'string' || timestamp.trim().length === 0) {
    findings.push(
      makeFinding(
        scanId,
        sbomArtifactId,
        null,
        'D2_COMPLETENESS',
        'WARN',
        'D2_NTIA_MISSING_TIMESTAMP',
        'SBOM is missing creation timestamp (NTIA minimum element).',
        'missing-ts',
      ),
    );
  }

  if (!('authors' in meta)) {
    findings.push(
      makeFinding(
        scanId,
        sbomArtifactId,
        null,
        'D2_COMPLETENESS',
        'INFO',
        'D2_AUTHOR_UNAVAILABLE_LEGACY',
        'Author metadata unavailable in legacy Phase 6 SBOM record.',
        'author-legacy',
      ),
    );
  } else if (meta.authors === null) {
    findings.push(
      makeFinding(
        scanId,
        sbomArtifactId,
        null,
        'D2_COMPLETENESS',
        'WARN',
        'D2_AUTHOR_MALFORMED',
        'SBOM author metadata is malformed.',
        'author-malformed',
      ),
    );
  } else if (Array.isArray(meta.authors) && meta.authors.length === 0) {
    findings.push(
      makeFinding(
        scanId,
        sbomArtifactId,
        null,
        'D2_COMPLETENESS',
        'WARN',
        'D2_NTIA_MISSING_AUTHOR',
        'SBOM is missing author metadata (NTIA minimum element; tool metadata is not an author).',
        'missing-author',
      ),
    );
  }

  if (!toolName) {
    findings.push(
      makeFinding(
        scanId,
        sbomArtifactId,
        null,
        'D2_COMPLETENESS',
        'INFO',
        'D2_CISA_MISSING_TOOL',
        'SBOM is missing creator tool metadata (CISA recommended attribute).',
        'missing-tool',
      ),
    );
  }

  const extIds =
    meta.externalIdentifiers && typeof meta.externalIdentifiers === 'object'
      ? (meta.externalIdentifiers as Record<string, { swid?: string }>)
      : {};

  // --- D3: Identifier Quality ---
  const seenPurls = new Map<string, string>();
  const seenCpes = new Map<string, string>();

  for (let idx = 0; idx < components.length; idx++) {
    const c = components[idx]!;
    if (!c.version) {
      findings.push(
        makeFinding(
          scanId,
          sbomArtifactId,
          c.id,
          'D2_COMPLETENESS',
          'WARN',
          'D2_NTIA_MISSING_VERSION',
          `Component "${c.name}" is missing version (NTIA minimum element).`,
          'missing-version',
        ),
      );
    }
    if (!c.supplier) {
      findings.push(
        makeFinding(
          scanId,
          sbomArtifactId,
          c.id,
          'D2_COMPLETENESS',
          'WARN',
          'D2_NTIA_MISSING_SUPPLIER',
          `Component "${c.name}" is missing supplier (NTIA minimum element).`,
          'missing-supplier',
        ),
      );
    }
    if (!c.hasHashes) {
      findings.push(
        makeFinding(
          scanId,
          sbomArtifactId,
          c.id,
          'D2_COMPLETENESS',
          'INFO',
          'D2_CISA_MISSING_HASHES',
          `Component "${c.name}" is missing cryptographic hashes (CISA recommended attribute).`,
          'missing-hashes',
        ),
      );
    }

    const swid = extIds[c.bomRef ?? `idx:${idx}`]?.swid ?? null;
    const hasAnyExternalId = Boolean(c.purl || c.cpe || swid);
    if (!hasAnyExternalId) {
      findings.push(
        makeFinding(
          scanId,
          sbomArtifactId,
          c.id,
          'D2_COMPLETENESS',
          'WARN',
          'D2_NTIA_MISSING_UNIQUE_ID',
          `Component "${c.name}" lacks an external unique identifier (PURL, CPE, or SWID).`,
          'missing-unique-id',
        ),
      );
    } else if (!c.purl && !c.cpe) {
      findings.push(
        makeFinding(
          scanId,
          sbomArtifactId,
          c.id,
          'D3_IDENTIFIERS',
          'INFO',
          'D3_MISSING_VULN_IDENTIFIERS',
          `Component "${c.name}" has an external identifier but lacks PURL/CPE for vulnerability matching.`,
          'missing-vuln-id',
        ),
      );
    }

    if (c.purl) {
      const res = parseAndNormalizePurl(c.purl);
      if (!res.valid) {
        findings.push(
          makeFinding(
            scanId,
            sbomArtifactId,
            c.id,
            'D3_IDENTIFIERS',
            'WARN',
            'D3_INVALID_PURL_SYNTAX',
            `Component "${c.name}" has malformed PURL: ${res.reason}`,
            'invalid-purl',
            { purl: c.purl },
          ),
        );
      } else if (res.canonical) {
        const prev = seenPurls.get(res.canonical);
        if (prev && prev !== c.id) {
          findings.push(
            makeFinding(
              scanId,
              sbomArtifactId,
              c.id,
              'D3_IDENTIFIERS',
              'WARN',
              'D3_DUPLICATE_PURL',
              `Duplicate canonical PURL "${res.canonical}" on component "${c.name}".`,
              `dup-purl-${res.canonical}`,
              { canonicalPurl: res.canonical },
            ),
          );
        } else {
          seenPurls.set(res.canonical, c.id);
        }
      }
    }

    if (c.cpe) {
      const res = parseAndNormalizeCpe(c.cpe);
      if (!res.valid) {
        findings.push(
          makeFinding(
            scanId,
            sbomArtifactId,
            c.id,
            'D3_IDENTIFIERS',
            'WARN',
            'D3_INVALID_CPE_SYNTAX',
            `Component "${c.name}" has malformed CPE: ${res.reason}`,
            'invalid-cpe',
            { cpe: c.cpe },
          ),
        );
      } else {
        const prev = seenCpes.get(res.canonical);
        if (prev && prev !== c.id) {
          findings.push(
            makeFinding(
              scanId,
              sbomArtifactId,
              c.id,
              'D3_IDENTIFIERS',
              'WARN',
              'D3_DUPLICATE_CPE',
              `Duplicate canonical CPE "${res.canonical}" on component "${c.name}".`,
              `dup-cpe-${res.canonical}`,
              { canonicalCpe: res.canonical },
            ),
          );
        } else {
          seenCpes.set(res.canonical, c.id);
        }
      }
    }
  }

  // --- D4: Dependency Graph Quality & Classification ---
  const depEvidence =
    meta.dependencyEvidence && typeof meta.dependencyEvidence === 'object'
      ? (meta.dependencyEvidence as { status?: string })
      : null;

  if (!depEvidence) {
    findings.push(
      makeFinding(
        scanId,
        sbomArtifactId,
        null,
        'D4_GRAPH',
        'INFO',
        'D4_RELATIONSHIP_EVIDENCE_UNAVAILABLE_LEGACY',
        'Dependency section presence metadata unavailable in legacy Phase 6 SBOM record.',
        'dep-legacy',
      ),
    );
  } else if (depEvidence.status === 'ABSENT' && components.length > 1) {
    findings.push(
      makeFinding(
        scanId,
        sbomArtifactId,
        null,
        'D4_GRAPH',
        'WARN',
        'D4_MISSING_DEPENDENCY_RELATIONSHIPS',
        'SBOM has multiple components but no dependency relationship section (NTIA minimum element).',
        'missing-deps',
      ),
    );
  } else if (depEvidence.status === 'UNSUPPORTED_OR_AMBIGUOUS') {
    findings.push(
      makeFinding(
        scanId,
        sbomArtifactId,
        null,
        'D4_GRAPH',
        'INFO',
        'D4_UNSUPPORTED_OR_AMBIGUOUS_RELATIONSHIPS',
        'SBOM contains unsupported or ambiguous dependency relationship types.',
        'unsupported-deps',
      ),
    );
  }

  const bomRefToIds = new Map<string, string[]>();
  for (const c of components) {
    if (c.bomRef) {
      const list = bomRefToIds.get(c.bomRef) ?? [];
      list.push(c.id);
      bomRefToIds.set(c.bomRef, list);
    }
  }

  const adj = new Map<string, string[]>();
  const participatingNodes = new Set<string>();
  for (const e of edges) {
    const list = adj.get(e.parentComponentId) ?? [];
    list.push(e.childComponentId);
    adj.set(e.parentComponentId, list);
    participatingNodes.add(e.parentComponentId);
    participatingNodes.add(e.childComponentId);
  }

  const directIds = new Set<string>();
  let graphComplete = false;

  if (format === 'CYCLONEDX') {
    const rootComp =
      meta.rootComponent && typeof meta.rootComponent === 'object'
        ? (meta.rootComponent as Record<string, unknown>)
        : null;
    const rootBomRef =
      rootComp && typeof rootComp['bom-ref'] === 'string' ? rootComp['bom-ref'].trim() : null;
    const rootDeps = Array.isArray(meta.rootDependencies)
      ? (meta.rootDependencies as Array<{ ref: string; dependsOn: string[] }>)
      : [];
    if (rootBomRef) {
      for (const rd of rootDeps) {
        if (rd.ref === rootBomRef) {
          for (const targetRef of rd.dependsOn) {
            const ids = bomRefToIds.get(targetRef) ?? [];
            if (ids.length === 1) directIds.add(ids[0]!);
          }
        }
      }
    }
    graphComplete =
      Boolean(rootBomRef) &&
      depEvidence?.status === 'PRESENT' &&
      unresolvedDeps.length === 0 &&
      directIds.size > 0;
  } else {
    const docRels = Array.isArray(meta.documentRelationships)
      ? (meta.documentRelationships as Array<{
          spdxElementId: string;
          relationshipType: string;
          relatedSpdxElement: string;
        }>)
      : [];
    const described = docRels
      .filter((r) => r.spdxElementId === 'SPDXRef-DOCUMENT' && r.relationshipType === 'DESCRIBES')
      .map((r) => r.relatedSpdxElement);
    const rootSpdxId = described.length === 1 ? described[0]! : null;
    const rootCompIds = rootSpdxId ? (bomRefToIds.get(rootSpdxId) ?? []) : [];
    if (rootSpdxId && rootCompIds.length === 1) {
      const rootCid = rootCompIds[0]!;
      for (const childId of adj.get(rootCid) ?? []) {
        directIds.add(childId);
      }
      const unsupportedRels = Array.isArray(meta.unsupportedRelationships)
        ? meta.unsupportedRelationships
        : [];
      const everyPkgCovered = components.every(
        (c) => c.id === rootCid || participatingNodes.has(c.id),
      );
      graphComplete =
        depEvidence?.status === 'PRESENT' &&
        unresolvedDeps.length === 0 &&
        directIds.size > 0 &&
        unsupportedRels.length === 0 &&
        everyPkgCovered;
    }
  }

  // Iterative BFS for DIRECT -> TRANSITIVE
  const transitiveIds = new Set<string>();
  const queue: string[] = Array.from(directIds);
  const visited = new Set<string>(directIds);

  while (queue.length > 0) {
    const curr = queue.shift()!;
    for (const next of adj.get(curr) ?? []) {
      if (!visited.has(next)) {
        visited.add(next);
        if (!directIds.has(next)) {
          transitiveIds.add(next);
        }
        queue.push(next);
      }
    }
  }

  const scopeUpdates: { DIRECT: string[]; TRANSITIVE: string[]; UNKNOWN: string[] } = {
    DIRECT: [],
    TRANSITIVE: [],
    UNKNOWN: [],
  };

  for (const c of components) {
    if (directIds.has(c.id)) scopeUpdates.DIRECT.push(c.id);
    else if (transitiveIds.has(c.id)) scopeUpdates.TRANSITIVE.push(c.id);
    else scopeUpdates.UNKNOWN.push(c.id);
  }

  const cycles = detectCyclesIterative(
    components.map((c) => c.id),
    adj,
  );
  if (cycles.length > 0) {
    findings.push(
      makeFinding(
        scanId,
        sbomArtifactId,
        null,
        'D4_GRAPH',
        'WARN',
        'D4_CYCLE_DETECTED',
        `Detected ${cycles.length} dependency cycle(s) in SBOM graph.`,
        'cycle-detected',
        { cycles },
      ),
    );
  }

  if (graphComplete && scopeUpdates.UNKNOWN.length > 0) {
    findings.push(
      makeFinding(
        scanId,
        sbomArtifactId,
        null,
        'D4_GRAPH',
        'INFO',
        'D4_ORPHANED_COMPONENTS',
        `${scopeUpdates.UNKNOWN.length} component(s) are unreachable from the verified root.`,
        'orphans',
        { count: scopeUpdates.UNKNOWN.length },
      ),
    );
  } else if (scopeUpdates.UNKNOWN.length > 0) {
    findings.push(
      makeFinding(
        scanId,
        sbomArtifactId,
        null,
        'D4_GRAPH',
        'INFO',
        'D4_UNKNOWN_SCOPE_COMPONENTS',
        `${scopeUpdates.UNKNOWN.length} component(s) have UNKNOWN dependency scope due to incomplete or absent root/graph evidence.`,
        'unknown-scope',
        { count: scopeUpdates.UNKNOWN.length },
      ),
    );
  }

  const dimensionCounts: Record<string, { info: number; warn: number; critical: number }> = {
    D1_VALIDITY: { info: 0, warn: 0, critical: 0 },
    D2_COMPLETENESS: { info: 0, warn: 0, critical: 0 },
    D3_IDENTIFIERS: { info: 0, warn: 0, critical: 0 },
    D4_GRAPH: { info: 0, warn: 0, critical: 0 },
  };
  for (const f of findings) {
    const bucket = dimensionCounts[f.dimension]!;
    if (f.severity === 'INFO') bucket.info += 1;
    else if (f.severity === 'WARN') bucket.warn += 1;
    else bucket.critical += 1;
  }

  return {
    findings,
    scopeUpdates,
    summary: {
      sbomArtifactId,
      format,
      componentCount: components.length,
      edgeCount: edges.length,
      directCount: scopeUpdates.DIRECT.length,
      transitiveCount: scopeUpdates.TRANSITIVE.length,
      unknownCount: scopeUpdates.UNKNOWN.length,
      cycleDetected: cycles.length > 0,
      graphComplete,
      dimensionCounts,
    },
  };
}

export interface QualityAnalysisService {
  analyzeScanQuality(ownerId: string, scanId: string): Promise<{ results: AnalyzeSbomOutcome[] }>;
  listScanQualityFindings(
    ownerId: string,
    scanId: string,
    query: {
      dimension?: QualityDimension;
      severity?: FindingSeverity;
      page?: number;
      limit?: number;
    },
  ): Promise<{
    findings: QualityFindingDto[];
    pagination: { page: number; limit: number; total: number; totalPages: number };
  }>;
  getSbomQuality(
    ownerId: string,
    sbomId: string,
    query: { page?: number; limit?: number },
  ): Promise<{
    sbomArtifactId: string;
    findings: QualityFindingDto[];
    pagination: { page: number; limit: number; total: number; totalPages: number };
  }>;
}

function toFindingDto(f: {
  id: string;
  scanId: string;
  sbomArtifactId: string | null;
  componentId: string | null;
  dimension: QualityDimension;
  severity: FindingSeverity;
  code: string;
  message: string;
  details: unknown;
  createdAt: Date;
  sbomArtifact?: { format: SbomFormat; origin: string } | null;
  component?: { name: string; version: string | null } | null;
}): QualityFindingDto {
  return {
    id: f.id,
    scanId: f.scanId,
    sbomArtifactId: f.sbomArtifactId,
    sbomFormat: f.sbomArtifact?.format ?? null,
    sbomOrigin: f.sbomArtifact?.origin ?? null,
    componentId: f.componentId,
    componentName: f.component?.name ?? null,
    componentVersion: f.component?.version ?? null,
    dimension: f.dimension,
    severity: f.severity,
    code: f.code,
    message: f.message,
    details: f.details,
    createdAt: f.createdAt.toISOString(),
  };
}

function countRootDependencyEdges(meta: Record<string, unknown>): number {
  if (!Array.isArray(meta.rootDependencies)) return 0;
  let total = 0;
  for (const rd of meta.rootDependencies) {
    if (rd && typeof rd === 'object' && Array.isArray((rd as { dependsOn?: unknown }).dependsOn)) {
      total += (rd as { dependsOn: unknown[] }).dependsOn.length;
    }
  }
  return total;
}

export function createQualityAnalysisService(): QualityAnalysisService {
  return {
    async analyzeScanQuality(ownerId, scanId) {
      const scan = await prisma.scan.findFirst({
        where: { id: scanId, project: { ownerId } },
        include: { sboms: true },
      });
      if (!scan) {
        throw new HttpError(404, 'SCAN_NOT_FOUND', 'Scan not found.');
      }

      // Preflight all SBOMs before any writes
      for (const sbom of scan.sboms) {
        const meta = (sbom.rawMetadata ?? {}) as Record<string, unknown>;
        const rootCount = countRootDependencyEdges(meta);
        if (
          sbom.componentCount > MAX_GRAPH_COMPONENTS ||
          sbom.edgeCount + rootCount > MAX_GRAPH_EDGES
        ) {
          throw new HttpError(
            422,
            'GRAPH_LIMIT_EXCEEDED',
            `SBOM ${sbom.id} exceeds graph analysis limits (${MAX_GRAPH_COMPONENTS} components / ${MAX_GRAPH_EDGES} edges).`,
          );
        }
      }

      const results: AnalyzeSbomOutcome[] = [];
      for (const sbom of scan.sboms) {
        const runId = randomUUID();
        const metaPre = (sbom.rawMetadata ?? {}) as Record<string, unknown>;
        const preFingerprint = createHash('sha256')
          .update(
            canonicalizeJson({
              analyzerVersion: QUALITY_ANALYZER_VERSION,
              sbomId: sbom.id,
              sbomSha256: sbom.sha256 ?? null,
              format: sbom.format,
              componentCount: sbom.componentCount,
              edgeCount: sbom.edgeCount,
              rootEdgeCount: countRootDependencyEdges(metaPre),
            } as unknown as JsonValue),
            'utf8',
          )
          .digest('hex');

        await prisma.qualityAnalysisRun.create({
          data: {
            id: runId,
            scanId: scan.id,
            sbomArtifactId: sbom.id,
            status: 'RUNNING',
            evaluatedDimensions: D1_TO_D4 as unknown as Prisma.InputJsonValue,
            analyzerVersion: QUALITY_ANALYZER_VERSION,
            inputFingerprint: preFingerprint,
          },
        });

        try {
          const summary = await prisma.$transaction(
            async (tx) => {
              // Acquire per-SBOM advisory lock before reading graph data
              await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${'sbom-quality:' + sbom.id}))`;

              const [components, edges] = await Promise.all([
                tx.component.findMany({ where: { sbomArtifactId: sbom.id } }),
                tx.dependencyEdge.findMany({ where: { sbomArtifactId: sbom.id } }),
              ]);

              const meta = (sbom.rawMetadata ?? {}) as Record<string, unknown>;
              const rootCount = countRootDependencyEdges(meta);
              if (
                components.length > MAX_GRAPH_COMPONENTS ||
                edges.length + rootCount > MAX_GRAPH_EDGES
              ) {
                throw new HttpError(
                  422,
                  'GRAPH_LIMIT_EXCEEDED',
                  `SBOM ${sbom.id} exceeds graph analysis limits.`,
                );
              }

              const txFingerprint = createHash('sha256')
                .update(
                  canonicalizeJson({
                    analyzerVersion: QUALITY_ANALYZER_VERSION,
                    sbomId: sbom.id,
                    sbomSha256: sbom.sha256 ?? null,
                    format: sbom.format,
                    componentCount: components.length,
                    edgeCount: edges.length,
                    rootEdgeCount: rootCount,
                  } as unknown as JsonValue),
                  'utf8',
                )
                .digest('hex');

              const evaluated = evaluateSbomQualityInMemory({
                scanId: scan.id,
                sbomArtifactId: sbom.id,
                format: sbom.format,
                toolName: sbom.toolName,
                rawMetadata: meta,
                components,
                edges,
              });

              // Replace only D1-D4 findings for this SBOM, preserving D5-D7
              await tx.qualityFinding.deleteMany({
                where: {
                  scanId: scan.id,
                  sbomArtifactId: sbom.id,
                  dimension: { in: D1_TO_D4 },
                },
              });

              if (evaluated.scopeUpdates.DIRECT.length > 0) {
                await tx.component.updateMany({
                  where: { id: { in: evaluated.scopeUpdates.DIRECT }, sbomArtifactId: sbom.id },
                  data: { dependencyScope: 'DIRECT' },
                });
              }
              if (evaluated.scopeUpdates.TRANSITIVE.length > 0) {
                await tx.component.updateMany({
                  where: { id: { in: evaluated.scopeUpdates.TRANSITIVE }, sbomArtifactId: sbom.id },
                  data: { dependencyScope: 'TRANSITIVE' },
                });
              }
              if (evaluated.scopeUpdates.UNKNOWN.length > 0) {
                await tx.component.updateMany({
                  where: { id: { in: evaluated.scopeUpdates.UNKNOWN }, sbomArtifactId: sbom.id },
                  data: { dependencyScope: 'UNKNOWN' },
                });
              }

              if (evaluated.findings.length > 0) {
                await tx.qualityFinding.createMany({ data: evaluated.findings });
              }

              const counts = { info: 0, warn: 0, critical: 0 };
              for (const f of evaluated.findings) {
                if (f.severity === 'CRITICAL') counts.critical += 1;
                else if (f.severity === 'WARN') counts.warn += 1;
                else counts.info += 1;
              }
              const runStatus: QualityRunStatus =
                evaluated.findings.length > 0
                  ? 'SUCCEEDED_WITH_FINDINGS'
                  : 'SUCCEEDED_ZERO_FINDINGS';

              await tx.qualityAnalysisRun.update({
                where: { id: runId },
                data: {
                  status: runStatus,
                  inputFingerprint: txFingerprint,
                  findingCounts: counts as unknown as Prisma.InputJsonValue,
                  finishedAt: new Date(),
                },
              });

              return evaluated.summary;
            },
            { isolationLevel: 'ReadCommitted', maxWait: 15_000, timeout: 20_000 },
          );

          results.push({ sbomArtifactId: sbom.id, status: 'SUCCEEDED', summary });
        } catch (err) {
          const code = err instanceof HttpError ? err.code : 'QUALITY_ANALYSIS_FAILED';
          const message = err instanceof HttpError ? err.message : 'Quality analysis failed.';
          await prisma.qualityAnalysisRun
            .update({
              where: { id: runId },
              data: {
                status: 'FAILED',
                errorCode: code,
                errorMessage: message,
                finishedAt: new Date(),
              },
            })
            .catch(() => {});
          results.push({
            sbomArtifactId: sbom.id,
            status: 'FAILED',
            errorCode: code,
            errorMessage: message,
          });
        }
      }

      return { results };
    },

    async listScanQualityFindings(ownerId, scanId, query) {
      const scan = await prisma.scan.findFirst({
        where: { id: scanId, project: { ownerId } },
        select: { id: true },
      });
      if (!scan) {
        throw new HttpError(404, 'SCAN_NOT_FOUND', 'Scan not found.');
      }

      const page = Math.max(1, Math.floor(query.page ?? 1));
      const limit = Math.min(100, Math.max(1, Math.floor(query.limit ?? 50)));
      const where: Prisma.QualityFindingWhereInput = {
        scanId: scan.id,
        ...(query.dimension ? { dimension: query.dimension } : {}),
        ...(query.severity ? { severity: query.severity } : {}),
      };

      const [rows, total] = await Promise.all([
        prisma.qualityFinding.findMany({
          where,
          include: {
            sbomArtifact: { select: { format: true, origin: true } },
            component: { select: { name: true, version: true } },
          },
          orderBy: [{ severity: 'desc' }, { dimension: 'asc' }, { id: 'asc' }],
          skip: (page - 1) * limit,
          take: limit,
        }),
        prisma.qualityFinding.count({ where }),
      ]);

      return {
        findings: rows.map(toFindingDto),
        pagination: { page, limit, total, totalPages: Math.max(1, Math.ceil(total / limit)) },
      };
    },

    async getSbomQuality(ownerId, sbomId, query) {
      const sbom = await prisma.sbomArtifact.findFirst({
        where: { id: sbomId, scan: { project: { ownerId } } },
        select: { id: true },
      });
      if (!sbom) {
        throw new HttpError(404, 'SBOM_NOT_FOUND', 'SBOM not found.');
      }

      const page = Math.max(1, Math.floor(query.page ?? 1));
      const limit = Math.min(100, Math.max(1, Math.floor(query.limit ?? 50)));
      const where: Prisma.QualityFindingWhereInput = { sbomArtifactId: sbom.id };

      const [rows, total] = await Promise.all([
        prisma.qualityFinding.findMany({
          where,
          include: {
            sbomArtifact: { select: { format: true, origin: true } },
            component: { select: { name: true, version: true } },
          },
          orderBy: [{ severity: 'desc' }, { dimension: 'asc' }, { id: 'asc' }],
          skip: (page - 1) * limit,
          take: limit,
        }),
        prisma.qualityFinding.count({ where }),
      ]);

      return {
        sbomArtifactId: sbom.id,
        findings: rows.map(toFindingDto),
        pagination: { page, limit, total, totalPages: Math.max(1, Math.ceil(total / limit)) },
      };
    },
  };
}

export const defaultQualityAnalysisService: QualityAnalysisService = createQualityAnalysisService();
