import { describe, expect, it } from 'vitest';
import { evaluateSbomQualityInMemory } from '../services/qualityAnalysis.service.js';
import {
  evaluateImportedProvenance,
  MAX_JSON_DEPTH,
  MAX_SBOM_BYTES,
  parseAndValidateSbomBuffer,
} from '../validators/sbom.validator.js';

describe('sbom.validator', () => {
  it('parses valid CycloneDX 1.4, 1.5, and 1.6 with root-component deps and preserves scope', () => {
    for (const specVersion of ['1.4', '1.5', '1.6']) {
      const payload = {
        bomFormat: 'CycloneDX',
        specVersion,
        metadata: {
          component: { 'bom-ref': 'root-app', name: 'expressjs/express' },
          tools: [{ name: 'syft', version: '1.18.0' }],
        },
        components: [
          {
            'bom-ref': 'pkg-a',
            name: 'lodash',
            version: '4.17.21',
            purl: 'pkg:npm/lodash@4.17.21',
            scope: 'required',
            licenses: [{ expression: 'MIT' }],
            hashes: [{ alg: 'SHA-256', content: 'abc' }],
          },
          {
            'bom-ref': 'pkg-b',
            name: 'ms',
            version: '2.1.3',
            scope: 'optional',
            licenses: [{ license: { id: 'MIT' } }],
          },
        ],
        dependencies: [
          { ref: 'root-app', dependsOn: ['pkg-a'] },
          { ref: 'pkg-a', dependsOn: ['pkg-b', 'pkg-a', 'missing-ref'] },
        ],
      };

      const parsed = parseAndValidateSbomBuffer(Buffer.from(JSON.stringify(payload)));
      expect(parsed.format).toBe('CYCLONEDX');
      expect(parsed.specVersion).toBe(specVersion);
      expect(parsed.components).toHaveLength(2);
      // Never map CycloneDX scope (required/optional) to SupplyGuard dependencyScope
      expect(parsed.components[0]?.dependencyScope).toBeNull();
      expect(parsed.components[0]?.rawComponentScope).toBe('required');
      expect(parsed.edges).toEqual([{ parentBomRef: 'pkg-a', childBomRef: 'pkg-b' }]);
      expect(parsed.rawMetadata.rootDependencies).toEqual([
        { ref: 'root-app', dependsOn: ['pkg-a'] },
      ]);
      expect(parsed.rawMetadata.unresolvedDependencies).toEqual([
        { ref: 'pkg-a', target: 'missing-ref' },
      ]);
    }
  });

  it('parses valid SPDX 2.2 and 2.3 and preserves licenseDeclared/licenseConcluded', () => {
    for (const spdxVersion of ['SPDX-2.2', 'SPDX-2.3']) {
      const payload = {
        spdxVersion,
        SPDXID: 'SPDXRef-DOCUMENT',
        name: 'expressjs/express',
        documentNamespace: 'https://example.com/expressjs/express',
        creationInfo: {
          created: '2026-12-11T00:00:00Z',
          creators: ['Tool: syft-1.18.0'],
        },
        packages: [
          {
            SPDXID: 'SPDXRef-PkgA',
            name: 'accepts',
            versionInfo: '1.3.8',
            licenseDeclared: 'MIT',
            licenseConcluded: 'NOASSERTION',
            externalRefs: [{ referenceType: 'purl', referenceLocator: 'pkg:npm/accepts@1.3.8' }],
          },
          {
            SPDXID: 'SPDXRef-PkgB',
            name: 'mime-types',
            versionInfo: '2.1.35',
            licenseDeclared: 'MIT',
            licenseConcluded: 'MIT',
          },
        ],
        relationships: [
          {
            spdxElementId: 'SPDXRef-DOCUMENT',
            relationshipType: 'DESCRIBES',
            relatedSpdxElement: 'SPDXRef-PkgA',
          },
          {
            spdxElementId: 'SPDXRef-PkgA',
            relationshipType: 'DEPENDS_ON',
            relatedSpdxElement: 'SPDXRef-PkgB',
          },
        ],
      };

      const parsed = parseAndValidateSbomBuffer(Buffer.from(JSON.stringify(payload)));
      expect(parsed.format).toBe('SPDX');
      expect(parsed.specVersion).toBe(spdxVersion.replace('SPDX-', ''));
      expect(parsed.components[0]?.licenseDeclared).toBe('MIT');
      expect(parsed.components[0]?.licenseConcluded).toBe('NOASSERTION');
      expect(parsed.edges).toEqual([{ parentBomRef: 'SPDXRef-PkgA', childBomRef: 'SPDXRef-PkgB' }]);
    }
  });

  it('rejects XML, unsupported versions, malformed JSON, oversized files, and excessive depth', () => {
    expect(() => parseAndValidateSbomBuffer(Buffer.from('<bom></bom>'))).toThrowError(
      /XML\/RDF SBOMs are not supported/,
    );
    expect(() =>
      parseAndValidateSbomBuffer(
        Buffer.from(JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.3' })),
      ),
    ).toThrowError(/Unsupported CycloneDX specVersion/);
    expect(() =>
      parseAndValidateSbomBuffer(
        Buffer.from(JSON.stringify({ spdxVersion: 'SPDX-2.1', SPDXID: 'SPDXRef-DOCUMENT' })),
      ),
    ).toThrowError(/Unsupported SPDX version/);
    expect(() => parseAndValidateSbomBuffer(Buffer.from('{bad'))).toThrowError(/not valid JSON/);

    const oversized = Buffer.alloc(MAX_SBOM_BYTES + 1, 0x20);
    expect(() => parseAndValidateSbomBuffer(oversized)).toThrowError(/exceeds maximum size/);

    const deep: Record<string, unknown> = { bomFormat: 'CycloneDX', specVersion: '1.5' };
    let cursor = deep;
    for (let i = 0; i <= MAX_JSON_DEPTH; i++) {
      const next: Record<string, unknown> = {};
      cursor.nested = next;
      cursor = next;
    }
    expect(() => parseAndValidateSbomBuffer(Buffer.from(JSON.stringify(deep)))).toThrowError(
      /nesting depth exceeds/,
    );
  });

  it('evaluates imported provenance deterministically as VERIFIED_MATCH, MISMATCH, or UNVERIFIED_EXTERNAL', () => {
    const sha = 'a'.repeat(40);
    const makeDoc = (name: string, props: unknown[]) =>
      parseAndValidateSbomBuffer(
        Buffer.from(
          JSON.stringify({
            bomFormat: 'CycloneDX',
            specVersion: '1.5',
            metadata: { component: { name }, properties: props },
            components: [],
          }),
        ),
      );

    expect(
      evaluateImportedProvenance(
        makeDoc('expressjs/express', [{ name: 'commit', value: sha }]),
        'expressjs/express',
        sha,
      ),
    ).toBe('VERIFIED_MATCH');
    expect(
      evaluateImportedProvenance(
        makeDoc('other/repo', [{ name: 'commit', value: sha }]),
        'expressjs/express',
        sha,
      ),
    ).toBe('MISMATCH');
    expect(
      evaluateImportedProvenance(makeDoc('expressjs/express', []), 'expressjs/express', sha),
    ).toBe('UNVERIFIED_EXTERNAL');
  });

  it('rejects ambiguous duplicate bom-refs in dependency resolution without fabricating edges', () => {
    const payload = {
      bomFormat: 'CycloneDX',
      specVersion: '1.5',
      components: [
        { 'bom-ref': 'dup-ref', name: 'pkg-one', version: '1.0.0' },
        { 'bom-ref': 'dup-ref', name: 'pkg-two', version: '2.0.0' },
        { 'bom-ref': 'child-ref', name: 'child', version: '1.0.0' },
      ],
      dependencies: [{ ref: 'dup-ref', dependsOn: ['child-ref'] }],
    };

    const parsed = parseAndValidateSbomBuffer(Buffer.from(JSON.stringify(payload)));
    expect(parsed.edges).toEqual([]);
    expect(parsed.rawMetadata.unresolvedDependencies).toEqual([
      { ref: 'dup-ref', target: 'child-ref' },
    ]);
    expect(parsed.rawMetadata.warnings).toContain('Duplicate bom-ref detected: dup-ref');
  });

  it('validates CycloneDX root-component dependsOn targets (missing, mixed, ambiguous, valid, and non-root) and propagates to quality analysis', () => {
    for (const specVersion of ['1.4', '1.5', '1.6']) {
      // 1. Valid root dependencies
      const validDoc = parseAndValidateSbomBuffer(
        Buffer.from(
          JSON.stringify({
            bomFormat: 'CycloneDX',
            specVersion,
            metadata: { component: { 'bom-ref': 'root', name: 'app', version: '1.0.0' } },
            components: [{ 'bom-ref': 'pkg-a', name: 'pkg-a', version: '1.0.0' }],
            dependencies: [{ ref: 'root', dependsOn: ['pkg-a'] }],
          }),
        ),
      );
      expect(validDoc.rawMetadata.unresolvedDependencies).toEqual([]);
      expect(validDoc.rawMetadata.rootDependencies).toEqual([
        { ref: 'root', dependsOn: ['pkg-a'] },
      ]);

      // 2. Missing + mixed valid/unresolved root targets
      const mixedDoc = parseAndValidateSbomBuffer(
        Buffer.from(
          JSON.stringify({
            bomFormat: 'CycloneDX',
            specVersion,
            metadata: { component: { 'bom-ref': 'root', name: 'app', version: '1.0.0' } },
            components: [{ 'bom-ref': 'pkg-a', name: 'pkg-a', version: '1.0.0' }],
            dependencies: [{ ref: 'root', dependsOn: ['pkg-a', 'pkg-ghost'] }],
          }),
        ),
      );
      expect(mixedDoc.rawMetadata.rootDependencies).toEqual([
        { ref: 'root', dependsOn: ['pkg-a'] },
      ]);
      expect(mixedDoc.rawMetadata.unresolvedDependencies).toEqual([
        { ref: 'root', target: 'pkg-ghost' },
      ]);

      // 3. Ambiguous root target + non-root unresolved target
      const ambigDoc = parseAndValidateSbomBuffer(
        Buffer.from(
          JSON.stringify({
            bomFormat: 'CycloneDX',
            specVersion,
            metadata: { component: { 'bom-ref': 'root', name: 'app', version: '1.0.0' } },
            components: [
              { 'bom-ref': 'dup-pkg', name: 'dup-1', version: '1.0.0' },
              { 'bom-ref': 'dup-pkg', name: 'dup-2', version: '1.0.0' },
              { 'bom-ref': 'pkg-b', name: 'pkg-b', version: '1.0.0' },
            ],
            dependencies: [
              { ref: 'root', dependsOn: ['dup-pkg'] },
              { ref: 'pkg-b', dependsOn: ['missing-child'] },
            ],
          }),
        ),
      );
      expect(ambigDoc.rawMetadata.rootDependencies).toEqual([{ ref: 'root', dependsOn: [] }]);
      expect(ambigDoc.rawMetadata.unresolvedDependencies).toEqual([
        { ref: 'root', target: 'dup-pkg' },
        { ref: 'pkg-b', target: 'missing-child' },
      ]);

      // 4. Quality analysis propagates unresolved root ref into D1_UNRESOLVED_DEPENDENCY_REF (WARN)
      const q = evaluateSbomQualityInMemory({
        scanId: 'scan-1',
        sbomArtifactId: 'sbom-1',
        format: 'CYCLONEDX',
        toolName: 'syft',
        rawMetadata: mixedDoc.rawMetadata,
        components: mixedDoc.components.map((c, idx) => ({
          id: `c-${idx}`,
          bomRef: c.bomRef,
          name: c.name,
          version: c.version,
          purl: c.purl,
          cpe: c.cpe,
          supplier: c.supplier,
          hasHashes: c.hasHashes,
        })),
        edges: [],
      });
      expect(
        q.findings.some((f) => f.code === 'D1_UNRESOLVED_DEPENDENCY_REF' && f.severity === 'WARN'),
      ).toBe(true);
    }
  });
});
