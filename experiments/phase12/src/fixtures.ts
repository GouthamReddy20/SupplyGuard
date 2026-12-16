import { createHash } from 'node:crypto';
import type { FixtureSbomInput, VulnGroundTruthPair } from './types.js';

export const FIXED_REF_TIME = '2026-12-15T00:00:00.000Z';
export const FRESH_TIME = '2026-12-14T12:00:00.000Z'; // 12h old
export const EXPRESS_REPO = 'expressjs/express';
export const EXPRESS_COMMIT_SHA = '43fca52d28a422c8be48fd489cbd4f2d6152bab6';

export function sha256Str(s: string): string {
  return createHash('sha256').update(s).digest('hex');
}

export interface CdxCompSpec {
  readonly bomRef?: string;
  readonly name: string;
  readonly version?: string;
  readonly purl?: string;
  readonly cpe?: string;
  readonly swidTagId?: string;
  readonly supplier?: string;
  readonly licenseDeclared?: string;
  readonly licenseExpression?: string;
  readonly hasHashes?: boolean;
  readonly type?: 'application' | 'library';
}

export function buildCdxSbom(opts: {
  readonly specVersion?: string;
  readonly timestamp?: string | null;
  readonly authors?: readonly { name: string }[] | null;
  readonly toolName?: string;
  readonly toolVersion?: string;
  readonly rootRef?: string;
  readonly rootName?: string;
  readonly rootVersion?: string;
  readonly rootSupplier?: string;
  readonly rootPurl?: string;
  readonly metadataProperties?: ReadonlyArray<{ name: string; value: string }>;
  readonly components: readonly CdxCompSpec[];
  readonly dependencies?: ReadonlyArray<{ ref: string; dependsOn?: readonly string[] }> | null;
  readonly externalReferences?: readonly { type: string; url: string }[];
}): string {
  const rootRef = opts.rootRef ?? 'pkg:npm/app-root@1.0.0';
  const doc: Record<string, unknown> = {
    bomFormat: 'CycloneDX',
    specVersion: opts.specVersion ?? '1.5',
    serialNumber: 'urn:uuid:11111111-1111-4111-8111-000000000001',
    version: 1,
    metadata: {
      ...(opts.timestamp !== null ? { timestamp: opts.timestamp ?? FRESH_TIME } : {}),
      ...(opts.authors !== null ? { authors: opts.authors ?? [{ name: 'SupplyGuard Benchmark' }] } : {}),
      ...(opts.metadataProperties ? { properties: opts.metadataProperties } : {}),
      tools: [
        {
          vendor: 'Anchore',
          name: opts.toolName ?? 'syft',
          version: opts.toolVersion ?? '1.18.1',
        },
      ],
      component: {
        'bom-ref': rootRef,
        type: 'application',
        name: opts.rootName ?? 'app-root',
        version: opts.rootVersion ?? '1.0.0',
        ...(opts.rootSupplier ? { supplier: { name: opts.rootSupplier } } : {}),
        ...(opts.rootPurl ? { purl: opts.rootPurl } : {}),
      },
    },
    components: opts.components.map((c) => {
      const entry: Record<string, unknown> = {
        type: c.type ?? 'library',
        name: c.name,
      };
      if (c.bomRef !== undefined) entry['bom-ref'] = c.bomRef;
      if (c.version !== undefined) entry.version = c.version;
      if (c.purl !== undefined) entry.purl = c.purl;
      if (c.cpe !== undefined) entry.cpe = c.cpe;
      if (c.swidTagId !== undefined) entry.swid = { tagId: c.swidTagId, name: c.name };
      if (c.supplier !== undefined) entry.supplier = { name: c.supplier };
      if (c.licenseExpression !== undefined) {
        entry.licenses = [{ expression: c.licenseExpression }];
      } else if (c.licenseDeclared !== undefined) {
        entry.licenses = [{ license: { id: c.licenseDeclared } }];
      }
      if (c.hasHashes !== false) {
        entry.hashes = [{ alg: 'SHA-256', content: sha256Str(`${c.name}@${c.version ?? ''}`) }];
      }
      return entry;
    }),
  };

  if (opts.dependencies !== null) {
    doc.dependencies =
      opts.dependencies ??
      [
        {
          ref: rootRef,
          dependsOn: opts.components
            .filter((c) => c.bomRef && c.bomRef !== rootRef)
            .map((c) => c.bomRef!),
        },
      ];
  }
  if (opts.externalReferences) {
    doc.externalReferences = opts.externalReferences;
  }
  return JSON.stringify(doc, null, 2);
}

export function buildSpdxSbom(opts: {
  readonly spdxVersion?: string;
  readonly created?: string | null;
  readonly creators?: readonly string[];
  readonly packages: ReadonlyArray<{
    readonly spdxId: string;
    readonly name: string;
    readonly version?: string;
    readonly supplier?: string;
    readonly purl?: string;
    readonly licenseDeclared?: string;
    readonly licenseConcluded?: string;
    readonly hasChecksum?: boolean;
  }>;
  readonly relationships?: ReadonlyArray<{
    readonly spdxElementId: string;
    readonly relationshipType: string;
    readonly relatedSpdxElement: string;
  }> | null;
}): string {
  const doc: Record<string, unknown> = {
    spdxVersion: opts.spdxVersion ?? 'SPDX-2.3',
    dataLicense: 'CC0-1.0',
    SPDXID: 'SPDXRef-DOCUMENT',
    name: 'supplyguard-spdx-fixture',
    documentNamespace: 'https://example.org/spdx/fixture-1',
    creationInfo: {
      ...(opts.created !== null ? { created: opts.created ?? FRESH_TIME } : {}),
      creators: opts.creators ?? ['Tool: syft-1.18.1', 'Organization: SupplyGuard Benchmark'],
    },
    packages: opts.packages.map((p) => {
      const pkg: Record<string, unknown> = {
        SPDXID: p.spdxId,
        name: p.name,
        downloadLocation: 'NOASSERTION',
        filesAnalyzed: false,
      };
      if (p.version !== undefined) pkg.versionInfo = p.version;
      if (p.supplier !== undefined) pkg.supplier = `Organization: ${p.supplier}`;
      if (p.licenseDeclared !== undefined) pkg.licenseDeclared = p.licenseDeclared;
      if (p.licenseConcluded !== undefined) pkg.licenseConcluded = p.licenseConcluded;
      if (p.purl !== undefined) {
        pkg.externalRefs = [
          {
            referenceCategory: 'PACKAGE-MANAGER',
            referenceType: 'purl',
            referenceLocator: p.purl,
          },
        ];
      }
      if (p.hasChecksum !== false) {
        pkg.checksums = [{ algorithm: 'SHA256', checksumValue: sha256Str(`${p.name}@${p.version ?? ''}`) }];
      }
      return pkg;
    }),
  };
  if (opts.relationships !== null) {
    doc.relationships = opts.relationships ?? [
      {
        spdxElementId: 'SPDXRef-DOCUMENT',
        relationshipType: 'DESCRIBES',
        relatedSpdxElement: opts.packages[0]?.spdxId ?? 'SPDXRef-Package-0',
      },
    ];
  }
  return JSON.stringify(doc, null, 2);
}

export function buildGrypeReport(opts: {
  readonly vulnDbBuiltAt?: string | null;
  readonly matches: ReadonlyArray<{
    readonly id: string;
    readonly namespace?: string;
    readonly severity: 'Critical' | 'High' | 'Medium' | 'Low' | 'Unknown';
    readonly aliases?: readonly string[];
    readonly packageName: string;
    readonly version: string;
    readonly type?: string;
    readonly purl?: string;
    readonly cpes?: readonly string[];
  }>;
}): string {
  const dbObj =
    opts.vulnDbBuiltAt === null
      ? { schemaVersion: 5 }
      : { built: opts.vulnDbBuiltAt ?? FRESH_TIME, schemaVersion: 5 };
  return JSON.stringify(
    {
      descriptor: {
        name: 'grype',
        version: '0.86.1',
        db: dbObj,
      },
      matches: opts.matches.map((m, idx) => ({
        vulnerability: {
          id: m.id,
          namespace: m.namespace ?? 'github:language:javascript',
          severity: m.severity,
          dataSource: `https://github.com/advisories/${m.id}`,
          fix: { versions: [], state: 'not-fixed' },
        },
        relatedVulnerabilities: (m.aliases ?? []).map((a) => ({ id: a, namespace: 'nvd:cpe' })),
        matchDetails: [{ type: 'exact-direct-match', matcher: 'javascript-matcher' }],
        artifact: {
          id: `art-${idx}`,
          name: m.packageName,
          version: m.version,
          type: m.type ?? 'npm',
          ...(m.purl ? { purl: m.purl } : {}),
          ...(m.cpes ? { cpes: m.cpes } : {}),
        },
      })),
    },
    null,
    2,
  );
}

export function makeSbomInput(
  id: string,
  origin: 'GENERATED' | 'IMPORTED',
  filename: string,
  content: string,
  extra?: Partial<FixtureSbomInput>,
): FixtureSbomInput {
  return {
    id,
    origin,
    filename,
    content,
    sha256: sha256Str(content),
    synthetic: true,
    ...extra,
  };
}

/**
 * Finite vulnerability evaluation universe (U_vuln):
 * 10 independently supported positive pairs + 10 unaffected negative pairs + 3 ambiguous cases.
 */
export const VULN_GROUND_TRUTH_UNIVERSE: readonly VulnGroundTruthPair[] = [
  // 10 Positive vulnerable package-version-advisory pairs
  { pairId: 'VP-01', purl: 'pkg:npm/lodash@4.17.20', packageName: 'lodash', version: '4.17.20', ecosystem: 'npm', advisoryId: 'GHSA-35jh-r3h4-6jhm', aliases: ['CVE-2021-23337'], affectedRange: '< 4.17.21', label: 'POSITIVE', justification: 'Command injection in lodash < 4.17.21 (NVD CVE-2021-23337 / GHSA-35jh-r3h4-6jhm).' },
  { pairId: 'VP-02', purl: 'pkg:npm/minimist@1.2.5', packageName: 'minimist', version: '1.2.5', ecosystem: 'npm', advisoryId: 'GHSA-xvch-5gv4-984h', aliases: ['CVE-2021-44906'], affectedRange: '< 1.2.6', label: 'POSITIVE', justification: 'Prototype pollution in minimist < 1.2.6 (CVE-2021-44906).' },
  { pairId: 'VP-03', purl: 'pkg:npm/axios@0.21.1', packageName: 'axios', version: '0.21.1', ecosystem: 'npm', advisoryId: 'GHSA-cph5-m8f7-6c5x', aliases: ['CVE-2021-3749'], affectedRange: '< 0.21.2', label: 'POSITIVE', justification: 'ReDoS in axios 0.21.1 (CVE-2021-3749).' },
  { pairId: 'VP-04', purl: 'pkg:npm/jsonwebtoken@8.5.1', packageName: 'jsonwebtoken', version: '8.5.1', ecosystem: 'npm', advisoryId: 'GHSA-27h2-hvpr-p74q', aliases: ['CVE-2022-23529'], affectedRange: '<= 8.5.1', label: 'POSITIVE', justification: 'Insecure key retrieval in jsonwebtoken <= 8.5.1 (CVE-2022-23529).' },
  { pairId: 'VP-05', purl: 'pkg:npm/express@4.17.1', packageName: 'express', version: '4.17.1', ecosystem: 'npm', advisoryId: 'GHSA-rv95-896h-c2vc', aliases: ['CVE-2024-29041'], affectedRange: '< 4.19.2', label: 'POSITIVE', justification: 'Open redirect in express < 4.19.2 (CVE-2024-29041).' },
  { pairId: 'VP-06', purl: 'pkg:npm/semver@7.3.5', packageName: 'semver', version: '7.3.5', ecosystem: 'npm', advisoryId: 'GHSA-c2qf-rxjj-qqgw', aliases: ['CVE-2022-25883'], affectedRange: '>= 7.0.0 < 7.5.2', label: 'POSITIVE', justification: 'ReDoS in semver 7.0.0–7.5.1 (CVE-2022-25883).' },
  { pairId: 'VP-07', purl: 'pkg:npm/tough-cookie@4.1.2', packageName: 'tough-cookie', version: '4.1.2', ecosystem: 'npm', advisoryId: 'GHSA-72xf-g2v4-qvf3', aliases: ['CVE-2023-26136'], affectedRange: '< 4.1.3', label: 'POSITIVE', justification: 'Prototype pollution in tough-cookie < 4.1.3 (CVE-2023-26136).' },
  { pairId: 'VP-08', purl: 'pkg:npm/ws@7.4.5', packageName: 'ws', version: '7.4.5', ecosystem: 'npm', advisoryId: 'GHSA-6fc8-4gx4-v693', aliases: ['CVE-2021-32640'], affectedRange: '< 7.4.6', label: 'POSITIVE', justification: 'ReDoS in ws < 7.4.6 (CVE-2021-32640).' },
  { pairId: 'VP-09', purl: 'pkg:npm/tar@6.1.0', packageName: 'tar', version: '6.1.0', ecosystem: 'npm', advisoryId: 'GHSA-r628-mhmh-68r3', aliases: ['CVE-2021-32803'], affectedRange: '< 6.1.7', label: 'POSITIVE', justification: 'Arbitrary file overwrite in node-tar < 6.1.7 (CVE-2021-32803).' },
  { pairId: 'VP-10', purl: 'pkg:npm/ansi-regex@5.0.0', packageName: 'ansi-regex', version: '5.0.0', ecosystem: 'npm', advisoryId: 'GHSA-93q8-gq69-wqmw', aliases: ['CVE-2021-3807'], affectedRange: '>= 5.0.0 < 5.0.1', label: 'POSITIVE', justification: 'ReDoS in ansi-regex 5.0.0 (CVE-2021-3807).' },

  // 10 Negative (unaffected/patched) pairs
  { pairId: 'VN-01', purl: 'pkg:npm/lodash@4.17.21', packageName: 'lodash', version: '4.17.21', ecosystem: 'npm', advisoryId: 'GHSA-35jh-r3h4-6jhm', aliases: ['CVE-2021-23337'], affectedRange: '< 4.17.21', label: 'NEGATIVE', justification: 'Patched in lodash 4.17.21.' },
  { pairId: 'VN-02', purl: 'pkg:npm/minimist@1.2.8', packageName: 'minimist', version: '1.2.8', ecosystem: 'npm', advisoryId: 'GHSA-xvch-5gv4-984h', aliases: ['CVE-2021-44906'], affectedRange: '< 1.2.6', label: 'NEGATIVE', justification: 'Patched in minimist 1.2.8.' },
  { pairId: 'VN-03', purl: 'pkg:npm/axios@1.7.7', packageName: 'axios', version: '1.7.7', ecosystem: 'npm', advisoryId: 'GHSA-cph5-m8f7-6c5x', aliases: ['CVE-2021-3749'], affectedRange: '< 0.21.2', label: 'NEGATIVE', justification: 'Patched in axios 1.7.7.' },
  { pairId: 'VN-04', purl: 'pkg:npm/jsonwebtoken@9.0.2', packageName: 'jsonwebtoken', version: '9.0.2', ecosystem: 'npm', advisoryId: 'GHSA-27h2-hvpr-p74q', aliases: ['CVE-2022-23529'], affectedRange: '<= 8.5.1', label: 'NEGATIVE', justification: 'Patched in jsonwebtoken 9.0.2.' },
  { pairId: 'VN-05', purl: 'pkg:npm/express@4.21.1', packageName: 'express', version: '4.21.1', ecosystem: 'npm', advisoryId: 'GHSA-rv95-896h-c2vc', aliases: ['CVE-2024-29041'], affectedRange: '< 4.19.2', label: 'NEGATIVE', justification: 'Patched in express 4.21.1.' },
  { pairId: 'VN-06', purl: 'pkg:npm/semver@7.6.3', packageName: 'semver', version: '7.6.3', ecosystem: 'npm', advisoryId: 'GHSA-c2qf-rxjj-qqgw', aliases: ['CVE-2022-25883'], affectedRange: '>= 7.0.0 < 7.5.2', label: 'NEGATIVE', justification: 'Patched in semver 7.6.3.' },
  { pairId: 'VN-07', purl: 'pkg:npm/tough-cookie@4.1.4', packageName: 'tough-cookie', version: '4.1.4', ecosystem: 'npm', advisoryId: 'GHSA-72xf-g2v4-qvf3', aliases: ['CVE-2023-26136'], affectedRange: '< 4.1.3', label: 'NEGATIVE', justification: 'Patched in tough-cookie 4.1.4.' },
  { pairId: 'VN-08', purl: 'pkg:npm/ws@8.18.0', packageName: 'ws', version: '8.18.0', ecosystem: 'npm', advisoryId: 'GHSA-6fc8-4gx4-v693', aliases: ['CVE-2021-32640'], affectedRange: '< 7.4.6', label: 'NEGATIVE', justification: 'Patched in ws 8.18.0.' },
  { pairId: 'VN-09', purl: 'pkg:npm/tar@7.4.3', packageName: 'tar', version: '7.4.3', ecosystem: 'npm', advisoryId: 'GHSA-r628-mhmh-68r3', aliases: ['CVE-2021-32803'], affectedRange: '< 6.1.7', label: 'NEGATIVE', justification: 'Patched in tar 7.4.3.' },
  { pairId: 'VN-10', purl: 'pkg:npm/ansi-regex@6.1.0', packageName: 'ansi-regex', version: '6.1.0', ecosystem: 'npm', advisoryId: 'GHSA-93q8-gq69-wqmw', aliases: ['CVE-2021-3807'], affectedRange: '>= 5.0.0 < 5.0.1', label: 'NEGATIVE', justification: 'Patched in ansi-regex 6.1.0.' },

  // 3 Deliberately ambiguous cases reported separately
  { pairId: 'VA-01', purl: 'pkg:npm/lodash@4.17.20', packageName: 'lodash', version: '4.17.20', ecosystem: 'npm', advisoryId: 'GHSA-35jh-r3h4-6jhm', aliases: ['CVE-2021-23337'], affectedRange: '< 4.17.21', label: 'AMBIGUOUS', justification: 'Duplicate identical component PURLs in same SBOM make single-component attribution ambiguous.' },
  { pairId: 'VA-02', purl: 'pkg:npm/unknown-pkg', packageName: 'unknown-pkg', version: '', ecosystem: 'npm', advisoryId: 'CVE-2024-00001', aliases: [], affectedRange: '< 2.0.0', label: 'AMBIGUOUS', justification: 'SBOM component missing installed version cannot be deterministically confirmed as affected or patched.' },
  { pairId: 'VA-03', purl: 'pkg:generic/CustomLib@1.0.0', packageName: 'CustomLib', version: '1.0.0', ecosystem: 'generic', advisoryId: 'CVE-2024-00002', aliases: [], affectedRange: '< 1.1.0', label: 'AMBIGUOUS', justification: 'Unmatched generic ecosystem package absent from SBOM.' },
];

export function buildPerfSbomContent(componentCount: number): {
  readonly sbomContent: string;
  readonly grypeContent: string;
  readonly edgeCount: number;
} {
  const comps: CdxCompSpec[] = [
    {
      bomRef: 'pkg:npm/perf-root@1.0.0',
      type: 'application',
      name: 'perf-root',
      version: '1.0.0',
      purl: 'pkg:npm/perf-root@1.0.0',
      supplier: 'SupplyGuard Perf',
      licenseDeclared: 'MIT',
    },
  ];
  const deps: Array<{ ref: string; dependsOn: string[] }> = [{ ref: 'pkg:npm/perf-root@1.0.0', dependsOn: [] }];
  for (let i = 1; i < componentCount; i++) {
    const ref = `pkg:npm/perf-pkg-${i}@1.0.${i % 10}`;
    comps.push({
      bomRef: ref,
      name: `perf-pkg-${i}`,
      version: `1.0.${i % 10}`,
      purl: ref,
      supplier: 'SupplyGuard Perf',
      licenseDeclared: 'MIT',
    });
    if (i <= Math.min(10, componentCount - 1)) {
      deps[0]!.dependsOn.push(ref);
      deps.push({ ref, dependsOn: [] });
    } else {
      const parentIdx = ((i - 1) % Math.min(10, componentCount - 1)) + 1;
      deps[parentIdx]!.dependsOn.push(ref);
      deps.push({ ref, dependsOn: [] });
    }
  }
  const sbomContent = buildCdxSbom({
    rootRef: 'pkg:npm/perf-root@1.0.0',
    rootName: 'perf-root',
    rootSupplier: 'SupplyGuard Perf',
    rootPurl: 'pkg:npm/perf-root@1.0.0',
    components: comps,
    dependencies: deps,
  });
  const grypeContent = buildGrypeReport({
    matches:
      componentCount >= 10
        ? [
            {
              id: 'CVE-2024-99001',
              severity: 'Low',
              packageName: 'perf-pkg-1',
              version: '1.0.1',
              purl: 'pkg:npm/perf-pkg-1@1.0.1',
            },
          ]
        : [],
  });
  return { sbomContent, grypeContent, edgeCount: componentCount - 1 };
}
