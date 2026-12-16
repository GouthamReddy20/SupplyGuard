import { createHash } from 'node:crypto';
import type { ImportedProvenanceStatus, SbomFormat } from '@prisma/client';
import { HttpError } from '../middleware/errorHandler.js';

export const MAX_SBOM_BYTES = 10 * 1024 * 1024; // 10 MB
export const MAX_JSON_DEPTH = 64;
export const MAX_COMPONENTS = 50_000;
export const MAX_EDGES = 100_000;

const SUPPORTED_CDX_VERSIONS = new Set(['1.4', '1.5', '1.6']);
const SUPPORTED_SPDX_VERSIONS = new Set(['SPDX-2.2', 'SPDX-2.3']);
const SHA1_HEX_RE = /\b[0-9a-f]{40}\b/i;

export interface NormalizedComponent {
  readonly bomRef: string | null;
  readonly name: string;
  readonly version: string | null;
  readonly purl: string | null;
  readonly cpe: string | null;
  readonly licenseDeclared: string | null;
  readonly licenseConcluded: string | null;
  readonly licenseRaw: unknown;
  readonly supplier: string | null;
  readonly hasHashes: boolean;
  readonly dependencyScope: string | null;
  readonly rawComponentScope?: string | null;
}

export interface NormalizedEdge {
  readonly parentBomRef: string;
  readonly childBomRef: string;
}

export interface ParsedSbomDocument {
  readonly format: SbomFormat;
  readonly specVersion: string;
  readonly sha256: string;
  readonly sizeBytes: number;
  readonly toolName: string | null;
  readonly toolVersion: string | null;
  readonly components: readonly NormalizedComponent[];
  readonly edges: readonly NormalizedEdge[];
  readonly rawMetadata: Record<string, unknown>;
}

function assertJsonDepth(value: unknown, depth = 0): void {
  if (depth > MAX_JSON_DEPTH) {
    throw new HttpError(400, 'INVALID_JSON', `JSON nesting depth exceeds ${MAX_JSON_DEPTH}.`);
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      assertJsonDepth(item, depth + 1);
    }
  } else if (value !== null && typeof value === 'object') {
    for (const v of Object.values(value as Record<string, unknown>)) {
      assertJsonDepth(v, depth + 1);
    }
  }
}

function strOrNull(v: unknown): string | null {
  return typeof v === 'string' && v.trim().length > 0 ? v.trim() : null;
}

function extractCdxLicense(rawLicenses: unknown): {
  licenseDeclared: string | null;
  licenseRaw: unknown;
} {
  if (!Array.isArray(rawLicenses) || rawLicenses.length === 0) {
    return { licenseDeclared: null, licenseRaw: null };
  }
  const expressions: string[] = [];
  for (const entry of rawLicenses) {
    if (entry && typeof entry === 'object') {
      const rec = entry as Record<string, unknown>;
      if (typeof rec.expression === 'string' && rec.expression.trim()) {
        expressions.push(rec.expression.trim());
      } else if (rec.license && typeof rec.license === 'object') {
        const lic = rec.license as Record<string, unknown>;
        const id = strOrNull(lic.id);
        const name = strOrNull(lic.name);
        if (id) expressions.push(id);
        else if (name) expressions.push(name);
      }
    }
  }
  return {
    licenseDeclared: expressions.length > 0 ? expressions.join(' AND ') : null,
    licenseRaw: rawLicenses,
  };
}

function extractCdxTool(metadata: Record<string, unknown> | undefined): {
  toolName: string | null;
  toolVersion: string | null;
} {
  const tools = metadata?.tools;
  if (Array.isArray(tools) && tools.length > 0 && tools[0] && typeof tools[0] === 'object') {
    const t = tools[0] as Record<string, unknown>;
    return { toolName: strOrNull(t.name), toolVersion: strOrNull(t.version) };
  }
  if (tools && typeof tools === 'object' && !Array.isArray(tools)) {
    const components = (tools as Record<string, unknown>).components;
    if (Array.isArray(components) && components.length > 0 && typeof components[0] === 'object') {
      const t = components[0] as Record<string, unknown>;
      return { toolName: strOrNull(t.name), toolVersion: strOrNull(t.version) };
    }
  }
  return { toolName: null, toolVersion: null };
}

function parseCycloneDx(
  doc: Record<string, unknown>,
  sha256: string,
  sizeBytes: number,
): ParsedSbomDocument {
  const specVersion = strOrNull(doc.specVersion);
  if (!specVersion || !SUPPORTED_CDX_VERSIONS.has(specVersion)) {
    throw new HttpError(
      400,
      'UNSUPPORTED_SBOM_FORMAT',
      `Unsupported CycloneDX specVersion: ${specVersion ?? 'missing'}. Supported: 1.4, 1.5, 1.6.`,
    );
  }

  const rawComponents = doc.components === undefined ? [] : doc.components;
  if (!Array.isArray(rawComponents)) {
    throw new HttpError(422, 'INVALID_SBOM', 'CycloneDX components must be an array.');
  }
  if (rawComponents.length > MAX_COMPONENTS) {
    throw new HttpError(413, 'SBOM_TOO_LARGE', `Component count exceeds ${MAX_COMPONENTS}.`);
  }

  const metadata =
    doc.metadata && typeof doc.metadata === 'object' && !Array.isArray(doc.metadata)
      ? (doc.metadata as Record<string, unknown>)
      : undefined;
  const rootComponent =
    metadata?.component && typeof metadata.component === 'object'
      ? (metadata.component as Record<string, unknown>)
      : null;
  const rootBomRef = rootComponent ? strOrNull(rootComponent['bom-ref']) : null;

  const warnings: string[] = [];
  const seenBomRefs = new Set<string>();
  const duplicateBomRefs = new Set<string>();
  const components: NormalizedComponent[] = [];
  const componentScopes: Record<string, string> = {};
  const externalIdentifiers: Record<string, { swid?: string }> = {};

  for (let i = 0; i < rawComponents.length; i++) {
    const item = rawComponents[i];
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      throw new HttpError(422, 'INVALID_SBOM', `Invalid component entry at index ${i}.`);
    }
    const c = item as Record<string, unknown>;
    const name = strOrNull(c.name);
    if (!name) {
      throw new HttpError(422, 'INVALID_SBOM', `Component at index ${i} is missing required name.`);
    }

    const bomRef = strOrNull(c['bom-ref']);
    if (bomRef) {
      if (seenBomRefs.has(bomRef)) {
        duplicateBomRefs.add(bomRef);
        warnings.push(`Duplicate bom-ref detected: ${bomRef}`);
      }
      seenBomRefs.add(bomRef);
    }

    const supplierObj =
      c.supplier && typeof c.supplier === 'object' ? (c.supplier as Record<string, unknown>) : null;
    const { licenseDeclared, licenseRaw } = extractCdxLicense(c.licenses);
    const rawScope = strOrNull(c.scope);
    if (rawScope && bomRef) {
      componentScopes[bomRef] = rawScope;
    }
    const swidObj =
      c.swid && typeof c.swid === 'object' ? (c.swid as Record<string, unknown>) : null;
    const swidTagId = swidObj ? strOrNull(swidObj.tagId) : null;
    if (swidTagId) {
      externalIdentifiers[bomRef ?? `idx:${i}`] = { swid: swidTagId };
    }

    components.push({
      bomRef,
      name,
      version: strOrNull(c.version),
      purl: strOrNull(c.purl),
      cpe: strOrNull(c.cpe),
      licenseDeclared,
      licenseConcluded: null,
      licenseRaw,
      supplier: supplierObj ? strOrNull(supplierObj.name) : null,
      hasHashes: Array.isArray(c.hashes) && c.hashes.length > 0,
      // Never map CycloneDX scope (required/optional/excluded) to SupplyGuard dependencyScope
      dependencyScope: null,
      rawComponentScope: rawScope,
    });
  }

  const rawDeps = doc.dependencies === undefined ? [] : doc.dependencies;
  if (!Array.isArray(rawDeps)) {
    throw new HttpError(422, 'INVALID_SBOM', 'CycloneDX dependencies must be an array.');
  }

  const edges: NormalizedEdge[] = [];
  const edgeKeys = new Set<string>();
  const rootDependencies: Array<{ ref: string; dependsOn: string[] }> = [];
  const unresolvedDependencies: Array<{ ref: string; target: string }> = [];

  for (const dep of rawDeps) {
    if (!dep || typeof dep !== 'object') continue;
    const d = dep as Record<string, unknown>;
    const ref = strOrNull(d.ref);
    if (!ref) continue;
    const dependsOn = Array.isArray(d.dependsOn)
      ? d.dependsOn.map((x) => strOrNull(x)).filter((x): x is string => x !== null)
      : [];

    if (rootBomRef && ref === rootBomRef) {
      const validRootTargets: string[] = [];
      for (const target of dependsOn) {
        if (target === ref) {
          warnings.push(`Skipped self-referential root dependency: ${ref}`);
          continue;
        }
        if (duplicateBomRefs.has(target) || !seenBomRefs.has(target)) {
          unresolvedDependencies.push({ ref, target });
          warnings.push(`Unresolved or ambiguous root dependency target ref: ${target}`);
          continue;
        }
        validRootTargets.push(target);
      }
      rootDependencies.push({ ref, dependsOn: validRootTargets });
      continue;
    }

    if (duplicateBomRefs.has(ref) || !seenBomRefs.has(ref)) {
      for (const target of dependsOn) {
        unresolvedDependencies.push({ ref, target });
      }
      warnings.push(`Unresolved or ambiguous dependency parent ref: ${ref}`);
      continue;
    }

    for (const target of dependsOn) {
      if (rootBomRef && target === rootBomRef) {
        rootDependencies.push({ ref, dependsOn: [target] });
        continue;
      }
      if (target === ref) {
        warnings.push(`Skipped self-referential dependency: ${ref}`);
        continue;
      }
      if (duplicateBomRefs.has(target) || !seenBomRefs.has(target)) {
        unresolvedDependencies.push({ ref, target });
        warnings.push(`Unresolved or ambiguous dependency target ref: ${target}`);
        continue;
      }
      const key = `${ref}\0${target}`;
      if (!edgeKeys.has(key)) {
        edgeKeys.add(key);
        edges.push({ parentBomRef: ref, childBomRef: target });
        if (edges.length > MAX_EDGES) {
          throw new HttpError(413, 'SBOM_TOO_LARGE', `Dependency edge count exceeds ${MAX_EDGES}.`);
        }
      }
    }
  }

  const { toolName, toolVersion } = extractCdxTool(metadata);
  let authors: string[] | null = [];
  if (metadata && 'authors' in metadata) {
    if (!Array.isArray(metadata.authors)) {
      authors = null;
    } else {
      authors = metadata.authors
        .map((a) => {
          if (a && typeof a === 'object') {
            const rec = a as Record<string, unknown>;
            return strOrNull(rec.name) ?? strOrNull(rec.email);
          }
          return null;
        })
        .filter((x): x is string => x !== null);
    }
  }

  const depSectionStatus =
    doc.dependencies === undefined
      ? 'ABSENT'
      : rawDeps.length === 0
        ? 'EMPTY'
        : edges.length > 0 || rootDependencies.length > 0
          ? 'PRESENT'
          : 'UNSUPPORTED_OR_AMBIGUOUS';

  return {
    format: 'CYCLONEDX',
    specVersion,
    sha256,
    sizeBytes,
    toolName,
    toolVersion,
    components,
    edges,
    rawMetadata: {
      serialNumber: strOrNull(doc.serialNumber),
      version: typeof doc.version === 'number' ? doc.version : null,
      timestamp: metadata ? strOrNull(metadata.timestamp) : null,
      authors,
      properties: Array.isArray(metadata?.properties) ? metadata.properties : [],
      rootComponent,
      rootDependencies,
      unresolvedDependencies,
      componentScopes,
      externalIdentifiers,
      dependencyEvidence: {
        status: depSectionStatus,
        packageEdgeCount: edges.length,
        hasRootRelationships: rootDependencies.length > 0,
      },
      warnings,
    },
  };
}

function parseSpdx(
  doc: Record<string, unknown>,
  sha256: string,
  sizeBytes: number,
): ParsedSbomDocument {
  const spdxVersion = strOrNull(doc.spdxVersion);
  if (!spdxVersion || !SUPPORTED_SPDX_VERSIONS.has(spdxVersion)) {
    throw new HttpError(
      400,
      'UNSUPPORTED_SBOM_FORMAT',
      `Unsupported SPDX version: ${spdxVersion ?? 'missing'}. Supported: SPDX-2.2, SPDX-2.3.`,
    );
  }
  if (strOrNull(doc.SPDXID) !== 'SPDXRef-DOCUMENT') {
    throw new HttpError(422, 'INVALID_SBOM', 'SPDX document must have SPDXID "SPDXRef-DOCUMENT".');
  }

  const rawPackages = doc.packages === undefined ? [] : doc.packages;
  if (!Array.isArray(rawPackages)) {
    throw new HttpError(422, 'INVALID_SBOM', 'SPDX packages must be an array.');
  }
  if (rawPackages.length > MAX_COMPONENTS) {
    throw new HttpError(413, 'SBOM_TOO_LARGE', `Package count exceeds ${MAX_COMPONENTS}.`);
  }

  const warnings: string[] = [];
  const seenIds = new Set<string>();
  const duplicateIds = new Set<string>();
  const components: NormalizedComponent[] = [];
  const externalIdentifiers: Record<string, { swid?: string }> = {};

  for (let i = 0; i < rawPackages.length; i++) {
    const item = rawPackages[i];
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      throw new HttpError(422, 'INVALID_SBOM', `Invalid SPDX package at index ${i}.`);
    }
    const p = item as Record<string, unknown>;
    const name = strOrNull(p.name);
    if (!name) {
      throw new HttpError(422, 'INVALID_SBOM', `SPDX package at index ${i} is missing name.`);
    }
    const spdxId = strOrNull(p.SPDXID);
    if (spdxId) {
      if (seenIds.has(spdxId)) {
        duplicateIds.add(spdxId);
        warnings.push(`Duplicate SPDXID detected: ${spdxId}`);
      }
      seenIds.add(spdxId);
    }

    let purl: string | null = null;
    let cpe: string | null = null;
    let swid: string | null = null;
    if (Array.isArray(p.externalRefs)) {
      for (const ref of p.externalRefs) {
        if (ref && typeof ref === 'object') {
          const r = ref as Record<string, unknown>;
          if (r.referenceType === 'purl' && !purl) purl = strOrNull(r.referenceLocator);
          if ((r.referenceType === 'cpe23Type' || r.referenceType === 'cpe22Type') && !cpe) {
            cpe = strOrNull(r.referenceLocator);
          }
          if (r.referenceType === 'swid' && !swid) {
            swid = strOrNull(r.referenceLocator);
          }
        }
      }
    }
    if (swid) {
      externalIdentifiers[spdxId ?? `idx:${i}`] = { swid };
    }

    const licenseDeclared = strOrNull(p.licenseDeclared);
    const licenseConcluded = strOrNull(p.licenseConcluded);
    components.push({
      bomRef: spdxId,
      name,
      version: strOrNull(p.versionInfo),
      purl,
      cpe,
      licenseDeclared,
      licenseConcluded,
      licenseRaw: { licenseDeclared, licenseConcluded },
      supplier: strOrNull(p.supplier),
      hasHashes: Array.isArray(p.checksums) && p.checksums.length > 0,
      dependencyScope: null,
    });
  }

  const rawRels = doc.relationships === undefined ? [] : doc.relationships;
  if (!Array.isArray(rawRels)) {
    throw new HttpError(422, 'INVALID_SBOM', 'SPDX relationships must be an array.');
  }

  const edges: NormalizedEdge[] = [];
  const edgeKeys = new Set<string>();
  const documentRelationships: Array<{
    spdxElementId: string;
    relationshipType: string;
    relatedSpdxElement: string;
  }> = [];
  const unsupportedRelationships: string[] = [];
  const unresolvedDependencies: Array<{ ref: string; target: string }> = [];

  for (const rel of rawRels) {
    if (!rel || typeof rel !== 'object') continue;
    const r = rel as Record<string, unknown>;
    const rawParent = strOrNull(r.spdxElementId);
    const relType = strOrNull(r.relationshipType);
    const rawChild = strOrNull(r.relatedSpdxElement);
    if (!rawParent || !relType || !rawChild) continue;

    if (rawParent === 'SPDXRef-DOCUMENT' || rawChild === 'SPDXRef-DOCUMENT') {
      documentRelationships.push({
        spdxElementId: rawParent,
        relationshipType: relType,
        relatedSpdxElement: rawChild,
      });
      continue;
    }

    if (relType !== 'DEPENDS_ON' && relType !== 'DEPENDENCY_OF') {
      unsupportedRelationships.push(relType);
      continue;
    }

    // Normalize DEPENDENCY_OF (A DEPENDENCY_OF B => B depends on A)
    const parent = relType === 'DEPENDENCY_OF' ? rawChild : rawParent;
    const child = relType === 'DEPENDENCY_OF' ? rawParent : rawChild;
    if (parent === child) {
      warnings.push(`Skipped self-referential SPDX relationship: ${parent}`);
      continue;
    }
    if (
      duplicateIds.has(parent) ||
      duplicateIds.has(child) ||
      !seenIds.has(parent) ||
      !seenIds.has(child)
    ) {
      unresolvedDependencies.push({ ref: parent, target: child });
      warnings.push(`Unresolved or ambiguous SPDX DEPENDS_ON: ${parent} -> ${child}`);
      continue;
    }

    const key = `${parent}\0${child}`;
    if (!edgeKeys.has(key)) {
      edgeKeys.add(key);
      edges.push({ parentBomRef: parent, childBomRef: child });
      if (edges.length > MAX_EDGES) {
        throw new HttpError(413, 'SBOM_TOO_LARGE', `Dependency edge count exceeds ${MAX_EDGES}.`);
      }
    }
  }

  let toolName: string | null = null;
  let toolVersion: string | null = null;
  const creationInfo =
    doc.creationInfo && typeof doc.creationInfo === 'object'
      ? (doc.creationInfo as Record<string, unknown>)
      : undefined;
  let authors: string[] | null = [];
  if (creationInfo && 'creators' in creationInfo) {
    if (!Array.isArray(creationInfo.creators)) {
      authors = null;
    } else {
      for (const c of creationInfo.creators) {
        if (typeof c === 'string') {
          if (c.startsWith('Person:') || c.startsWith('Organization:')) {
            const val = c.slice(c.indexOf(':') + 1).trim();
            if (val) authors.push(val);
          } else if (c.startsWith('Tool:') && !toolName) {
            const rest = c.slice('Tool:'.length).trim();
            const dash = rest.lastIndexOf('-');
            if (dash > 0) {
              toolName = rest.slice(0, dash).trim();
              toolVersion = rest.slice(dash + 1).trim();
            } else {
              toolName = rest;
            }
          }
        }
      }
    }
  }

  const spdxDepStatus =
    doc.relationships === undefined
      ? 'ABSENT'
      : rawRels.length === 0
        ? 'EMPTY'
        : edges.length > 0
          ? 'PRESENT'
          : unsupportedRelationships.length > 0
            ? 'UNSUPPORTED_OR_AMBIGUOUS'
            : 'EMPTY';

  return {
    format: 'SPDX',
    specVersion: spdxVersion.replace(/^SPDX-/, ''),
    sha256,
    sizeBytes,
    toolName,
    toolVersion,
    components,
    edges,
    rawMetadata: {
      name: strOrNull(doc.name),
      documentNamespace: strOrNull(doc.documentNamespace),
      created: creationInfo ? strOrNull(creationInfo.created) : null,
      authors,
      documentRelationships,
      unsupportedRelationships,
      unresolvedDependencies,
      externalIdentifiers,
      dependencyEvidence: {
        status: spdxDepStatus,
        packageEdgeCount: edges.length,
        hasRootRelationships: documentRelationships.some((r) => r.relationshipType === 'DESCRIBES'),
      },
      warnings,
    },
  };
}

export function parseAndValidateSbomBuffer(buffer: Buffer): ParsedSbomDocument {
  if (buffer.length === 0) {
    throw new HttpError(400, 'INVALID_SBOM', 'SBOM file is empty.');
  }
  if (buffer.length > MAX_SBOM_BYTES) {
    throw new HttpError(
      413,
      'SBOM_TOO_LARGE',
      `SBOM exceeds maximum size of ${MAX_SBOM_BYTES} bytes.`,
    );
  }

  const text = buffer.toString('utf8').trim();
  if (text.startsWith('<')) {
    throw new HttpError(
      400,
      'UNSUPPORTED_SBOM_FORMAT',
      'XML/RDF SBOMs are not supported; upload JSON CycloneDX (1.4-1.6) or SPDX (2.2-2.3).',
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new HttpError(400, 'INVALID_JSON', 'SBOM file is not valid JSON.');
  }

  assertJsonDepth(parsed);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new HttpError(400, 'UNSUPPORTED_SBOM_FORMAT', 'SBOM JSON root must be an object.');
  }

  const doc = parsed as Record<string, unknown>;
  const sha256 = createHash('sha256').update(buffer).digest('hex');

  if (doc.bomFormat === 'CycloneDX') {
    return parseCycloneDx(doc, sha256, buffer.length);
  }
  if (typeof doc.spdxVersion === 'string') {
    return parseSpdx(doc, sha256, buffer.length);
  }

  throw new HttpError(
    400,
    'UNSUPPORTED_SBOM_FORMAT',
    'Unrecognized SBOM format. Supported: CycloneDX JSON 1.4-1.6 and SPDX JSON 2.2-2.3.',
  );
}

export function evaluateImportedProvenance(
  parsed: ParsedSbomDocument,
  expectedRepoFullName: string,
  expectedCommitSha: string,
): ImportedProvenanceStatus {
  const haystack = JSON.stringify(parsed.rawMetadata);
  const shaMatch = haystack.match(SHA1_HEX_RE);
  const claimedSha = shaMatch ? shaMatch[0].toLowerCase() : null;

  const expectedRepoLower = expectedRepoFullName.toLowerCase();
  const rootComp = parsed.rawMetadata.rootComponent as Record<string, unknown> | null | undefined;
  const rootName =
    rootComp && typeof rootComp.name === 'string' ? rootComp.name.toLowerCase() : null;
  const docName =
    typeof parsed.rawMetadata.name === 'string' ? parsed.rawMetadata.name.toLowerCase() : null;
  const ns =
    typeof parsed.rawMetadata.documentNamespace === 'string'
      ? parsed.rawMetadata.documentNamespace.toLowerCase()
      : null;

  const claimedRepo =
    (rootName && rootName.includes('/') ? rootName : null) ??
    (docName && docName.includes('/') ? docName : null);

  const repoMatches =
    claimedRepo === expectedRepoLower || Boolean(ns && ns.includes(expectedRepoLower));
  const repoConflicts = Boolean(claimedRepo && claimedRepo !== expectedRepoLower);

  const shaMatches = claimedSha === expectedCommitSha.toLowerCase();
  const shaConflicts = Boolean(claimedSha && claimedSha !== expectedCommitSha.toLowerCase());

  if (repoConflicts || shaConflicts) {
    return 'MISMATCH';
  }
  if (repoMatches && shaMatches) {
    return 'VERIFIED_MATCH';
  }
  return 'UNVERIFIED_EXTERNAL';
}
