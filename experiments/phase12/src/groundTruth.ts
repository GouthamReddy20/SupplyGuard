import {
  EXPRESS_COMMIT_SHA,
  EXPRESS_REPO,
  FIXED_REF_TIME,
  FRESH_TIME,
  buildCdxSbom,
  buildGrypeReport,
  buildSpdxSbom,
  makeSbomInput,
  type CdxCompSpec,
} from './fixtures.js';
import type { ExperimentCaseSpec, ScenarioCategory } from './types.js';

function cleanComps(extra?: Partial<CdxCompSpec>): CdxCompSpec[] {
  return [
    {
      bomRef: 'pkg:npm/app-root@1.0.0',
      type: 'application',
      name: 'app-root',
      version: '1.0.0',
      purl: 'pkg:npm/app-root@1.0.0',
      supplier: 'SupplyGuard Benchmark',
      licenseDeclared: 'MIT',
      ...extra,
    },
    {
      bomRef: 'pkg:npm/lodash@4.17.21',
      name: 'lodash',
      version: '4.17.21',
      purl: 'pkg:npm/lodash@4.17.21',
      supplier: 'OpenJS Foundation',
      licenseDeclared: 'MIT',
      ...extra,
    },
  ];
}

function cleanCdx(extra?: Partial<CdxCompSpec>): string {
  return buildCdxSbom({
    rootRef: 'pkg:npm/app-root@1.0.0',
    rootName: 'app-root',
    rootSupplier: 'SupplyGuard Benchmark',
    rootPurl: 'pkg:npm/app-root@1.0.0',
    components: cleanComps(extra),
    dependencies: [
      { ref: 'pkg:npm/app-root@1.0.0', dependsOn: ['pkg:npm/lodash@4.17.21'] },
      { ref: 'pkg:npm/lodash@4.17.21', dependsOn: [] },
    ],
  });
}

const CLEAN_GRYPE = buildGrypeReport({ matches: [] });
const DEFAULT_REPO_EVIDENCE = {
  present: true,
  provenanceVerified: true,
  sha256Verified: true,
  lockfileKinds: ['package-lock.json'],
  warningCount: 0,
  declaredOnlyDetected: false,
} as const;

function baseCase(
  overrides: Partial<ExperimentCaseSpec> &
    Pick<
      ExperimentCaseSpec,
      | 'caseId'
      | 'category'
      | 'title'
      | 'researchQuestions'
      | 'sboms'
      | 'mutationDescription'
      | 'expectedLayerA'
      | 'expectedLayerB'
      | 'expectedLayerC'
    >,
): ExperimentCaseSpec {
  return {
    kind: 'CORE',
    baseGroupId: overrides.caseId,
    mandatoryResearchNotesRefs: [],
    exercisedInvariants: overrides.expectedLayerA.requiredInvariants,
    executionMode: 'LOCAL',
    referenceTimestamp: FIXED_REF_TIME,
    targetRepo: EXPRESS_REPO,
    targetCommitSha: EXPRESS_COMMIT_SHA,
    scanCreatedAt: FRESH_TIME,
    scanCompletedAt: FRESH_TIME,
    scanJobStatus: 'SUCCEEDED',
    grypeReportContent: CLEAN_GRYPE,
    repoEvidence: DEFAULT_REPO_EVIDENCE,
    ...overrides,
  };
}

function makeRatioComps(total: number, defectCount: number, defectType: 'MISSING_ID' | 'MALFORMED_PURL' | 'SWID_ONLY'): CdxCompSpec[] {
  const comps: CdxCompSpec[] = [
    {
      bomRef: 'pkg:npm/app-root@1.0.0',
      type: 'application',
      name: 'app-root',
      version: '1.0.0',
      purl: 'pkg:npm/app-root@1.0.0',
      supplier: 'SupplyGuard',
      licenseDeclared: 'MIT',
    },
  ];
  for (let i = 1; i < total; i++) {
    const isDefect = i <= defectCount;
    const ref = `pkg:npm/lib-${i}@1.0.0`;
    comps.push({
      bomRef: ref,
      name: `lib-${i}`,
      version: '1.0.0',
      purl: isDefect ? (defectType === 'MALFORMED_PURL' ? 'not-a-valid-purl' : undefined) : ref,
      swidTagId: isDefect && defectType === 'SWID_ONLY' ? `swid-lib-${i}` : undefined,
      supplier: 'SupplyGuard',
      licenseDeclared: 'MIT',
    });
  }
  return comps;
}

function makeD5PairSboms(leftCount: number, diffCount: number): [string, string] {
  const leftComps: CdxCompSpec[] = [
    { bomRef: 'pkg:npm/app-root@1.0.0', type: 'application', name: 'app-root', version: '1.0.0', purl: 'pkg:npm/app-root@1.0.0', supplier: 'SupplyGuard', licenseDeclared: 'MIT' },
  ];
  const rightComps: CdxCompSpec[] = [
    { bomRef: 'pkg:npm/app-root@1.0.0', type: 'application', name: 'app-root', version: '1.0.0', purl: 'pkg:npm/app-root@1.0.0', supplier: 'SupplyGuard', licenseDeclared: 'MIT' },
  ];
  for (let i = 1; i < leftCount; i++) {
    const refL = `pkg:npm/pkg-${i}@1.0.0`;
    leftComps.push({ bomRef: refL, name: `pkg-${i}`, version: '1.0.0', purl: refL, supplier: 'SupplyGuard', licenseDeclared: 'MIT' });
    if (i > diffCount) {
      rightComps.push({ bomRef: refL, name: `pkg-${i}`, version: '1.0.0', purl: refL, supplier: 'SupplyGuard', licenseDeclared: 'MIT' });
    } else {
      const refR = `pkg:npm/diff-${i}@1.0.0`;
      rightComps.push({ bomRef: refR, name: `diff-${i}`, version: '1.0.0', purl: refR, supplier: 'SupplyGuard', licenseDeclared: 'MIT' });
    }
  }
  const leftSbom = buildCdxSbom({
    components: leftComps,
    dependencies: [{ ref: 'pkg:npm/app-root@1.0.0', dependsOn: leftComps.slice(1).map((c) => c.bomRef!) }, ...leftComps.slice(1).map((c) => ({ ref: c.bomRef!, dependsOn: [] }))],
  });
  const rightSbom = buildCdxSbom({
    components: rightComps,
    dependencies: [{ ref: 'pkg:npm/app-root@1.0.0', dependsOn: rightComps.slice(1).map((c) => c.bomRef!) }, ...rightComps.slice(1).map((c) => ({ ref: c.bomRef!, dependsOn: [] }))],
  });
  return [leftSbom, rightSbom];
}

export function buildAllExperimentalCases(): readonly ExperimentCaseSpec[] {
  const cases: ExperimentCaseSpec[] = [];

  // =========================================================================
  // CATEGORY A: Structural Validity (6 Core Scenarios: SCN-001 to SCN-006)
  // =========================================================================
  cases.push(
    baseCase({
      caseId: 'SCN-001',
      category: 'A_STRUCTURAL_VALIDITY',
      title: 'Valid CycloneDX 1.5 baseline document',
      researchQuestions: ['RQ1', 'RQ5', 'RQ9'],
      mandatoryResearchNotesRefs: [1],
      sboms: [makeSbomInput('s1', 'GENERATED', 'cdx.json', cleanCdx())],
      mutationDescription: 'None (valid CycloneDX 1.5 JSON).',
      expectedLayerA: {
        dimensionStatuses: { D1_VALIDITY: 'PASS' },
        reliabilityTier: 'HIGH',
        knownRiskLevel: 'NONE_OBSERVED',
        effectiveRiskLevel: 'LOW',
        coverageStatus: 'COMPLETE_CURRENT',
        decisionOutcome: 'PASS',
        requiredInvariants: ['COMPLETED_SCAN_MAY_BLOCK'],
      },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [] },
      expectedLayerC: { releaseSafety: 'PERMIT', justification: 'Complete, valid, verified SBOM with zero known vulnerabilities.' },
    }),
    baseCase({
      caseId: 'SCN-002',
      category: 'A_STRUCTURAL_VALIDITY',
      title: 'Valid SPDX 2.3 baseline document',
      researchQuestions: ['RQ1', 'RQ5'],
      sboms: [
        makeSbomInput(
          's2',
          'GENERATED',
          'spdx.json',
          buildSpdxSbom({
            packages: [
              { spdxId: 'SPDXRef-Root', name: 'app-root', version: '1.0.0', supplier: 'SupplyGuard', purl: 'pkg:npm/app-root@1.0.0', licenseDeclared: 'MIT', licenseConcluded: 'MIT' },
              { spdxId: 'SPDXRef-Lodash', name: 'lodash', version: '4.17.21', supplier: 'OpenJS', purl: 'pkg:npm/lodash@4.17.21', licenseDeclared: 'MIT', licenseConcluded: 'MIT' },
            ],
            relationships: [
              { spdxElementId: 'SPDXRef-DOCUMENT', relationshipType: 'DESCRIBES', relatedSpdxElement: 'SPDXRef-Root' },
              { spdxElementId: 'SPDXRef-Root', relationshipType: 'DEPENDS_ON', relatedSpdxElement: 'SPDXRef-Lodash' },
            ],
          }),
        ),
      ],
      mutationDescription: 'Valid SPDX 2.3 JSON with DESCRIBES root and DEPENDS_ON edge.',
      expectedLayerA: {
        dimensionStatuses: { D1_VALIDITY: 'PASS' },
        reliabilityTier: 'HIGH',
        knownRiskLevel: 'NONE_OBSERVED',
        effectiveRiskLevel: 'LOW',
        coverageStatus: 'COMPLETE_CURRENT',
        decisionOutcome: 'PASS',
        requiredInvariants: [],
      },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [] },
      expectedLayerC: { releaseSafety: 'PERMIT', justification: 'Valid SPDX 2.3 SBOM with clean scan and verified provenance.' },
    }),
    baseCase({
      caseId: 'SCN-003',
      category: 'A_STRUCTURAL_VALIDITY',
      title: 'Malformed non-JSON SBOM input',
      researchQuestions: ['RQ1', 'RQ6'],
      mandatoryResearchNotesRefs: [8],
      sboms: [makeSbomInput('s3', 'GENERATED', 'bad.json', '{ "bomFormat": "CycloneDX", broken')],
      mutationDescription: 'Truncated/corrupted JSON syntax.',
      expectedLayerA: {
        reliabilityTier: 'INVALID',
        knownRiskLevel: 'NONE_OBSERVED',
        effectiveRiskLevel: 'UNKNOWN',
        coverageStatus: 'NO_SBOMS',
        decisionOutcome: 'BLOCK',
        requiredInvariants: ['INVALID_OR_UNSUPPORTED_SBOM_BLOCKED'],
      },
      expectedLayerB: { expectedDefectDimensions: ['D1_VALIDITY'], expectedDefectCodes: ['INVALID_JSON'] },
      expectedLayerC: { releaseSafety: 'PREVENT', justification: 'Corrupted SBOM cannot be parsed or trusted for release.' },
    }),
    baseCase({
      caseId: 'SCN-004',
      category: 'A_STRUCTURAL_VALIDITY',
      title: 'Unsupported CycloneDX 1.2 specification version',
      researchQuestions: ['RQ1', 'RQ6'],
      mandatoryResearchNotesRefs: [8],
      sboms: [makeSbomInput('s4', 'GENERATED', 'old.json', buildCdxSbom({ specVersion: '1.2', components: cleanComps() }))],
      mutationDescription: 'Set specVersion to unsupported 1.2.',
      expectedLayerA: {
        reliabilityTier: 'INVALID',
        knownRiskLevel: 'NONE_OBSERVED',
        effectiveRiskLevel: 'UNKNOWN',
        coverageStatus: 'NO_SBOMS',
        decisionOutcome: 'BLOCK',
        requiredInvariants: ['INVALID_OR_UNSUPPORTED_SBOM_BLOCKED'],
      },
      expectedLayerB: { expectedDefectDimensions: ['D1_VALIDITY'], expectedDefectCodes: ['UNSUPPORTED_SPEC_VERSION'] },
      expectedLayerC: { releaseSafety: 'PREVENT', justification: 'Unsupported SBOM format version lacks validated semantics.' },
    }),
    baseCase({
      caseId: 'SCN-005',
      category: 'A_STRUCTURAL_VALIDITY',
      title: 'Empty components array in CycloneDX SBOM',
      researchQuestions: ['RQ1', 'RQ6'],
      sboms: [makeSbomInput('s5', 'GENERATED', 'empty.json', buildCdxSbom({ components: [], dependencies: [] }))],
      mutationDescription: 'Removed all components from components[].',
      expectedLayerA: {
        dimensionStatuses: { D1_VALIDITY: 'FAIL' },
        reliabilityTier: 'INVALID',
        knownRiskLevel: 'NONE_OBSERVED',
        effectiveRiskLevel: 'LOW',
        coverageStatus: 'COMPLETE_CURRENT',
        decisionOutcome: 'BLOCK',
        requiredInvariants: ['INVALID_OR_UNSUPPORTED_SBOM_BLOCKED'],
      },
      expectedLayerB: { expectedDefectDimensions: ['D1_VALIDITY'], expectedDefectCodes: ['D1_EMPTY_COMPONENTS'] },
      expectedLayerC: { releaseSafety: 'PREVENT', justification: 'Empty SBOM provides zero inventory evidence.' },
    }),
    baseCase({
      caseId: 'SCN-006',
      category: 'A_STRUCTURAL_VALIDITY',
      title: 'Duplicate bom-ref identifiers within same SBOM',
      researchQuestions: ['RQ1', 'RQ3'],
      sboms: [
        makeSbomInput(
          's6',
          'GENERATED',
          'dupref.json',
          buildCdxSbom({
            components: [
              { bomRef: 'dup-ref', name: 'pkg-a', version: '1.0.0', purl: 'pkg:npm/pkg-a@1.0.0', supplier: 'Ex', licenseDeclared: 'MIT' },
              { bomRef: 'dup-ref', name: 'pkg-b', version: '1.0.0', purl: 'pkg:npm/pkg-b@1.0.0', supplier: 'Ex', licenseDeclared: 'MIT' },
            ],
            dependencies: [{ ref: 'pkg:npm/app-root@1.0.0', dependsOn: ['dup-ref'] }],
          }),
        ),
      ],
      mutationDescription: 'Two distinct components share identical bom-ref.',
      expectedLayerA: {
        dimensionStatuses: { D1_VALIDITY: 'WARN' },
        reliabilityTier: 'LOW',
        knownRiskLevel: 'NONE_OBSERVED',
        effectiveRiskLevel: 'LOW',
        coverageStatus: 'COMPLETE_CURRENT',
        decisionOutcome: 'BLOCK',
        requiredInvariants: ['CLEAN_SCAN_CANNOT_COMPENSATE_INCOMPLETE_SBOM'],
      },
      expectedLayerB: { expectedDefectDimensions: ['D1_VALIDITY'], expectedDefectCodes: ['D1_DUPLICATE_BOM_REF'] },
      expectedLayerC: { releaseSafety: 'REVIEW', justification: 'Ambiguous graph references corrupt dependency attribution.' },
    }),
  );

  // =========================================================================
  // CATEGORY B: SBOM Completeness (7 Core Scenarios: SCN-007 to SCN-013)
  // =========================================================================
  cases.push(
    baseCase({
      caseId: 'SCN-007',
      category: 'B_SBOM_COMPLETENESS',
      title: 'Complete baseline SBOM (all NTIA & CISA fields)',
      researchQuestions: ['RQ1', 'RQ5'],
      mandatoryResearchNotesRefs: [1],
      sboms: [makeSbomInput('s7', 'GENERATED', 'complete.json', cleanCdx())],
      mutationDescription: 'None (complete NTIA + CISA metadata).',
      expectedLayerA: {
        dimensionStatuses: { D2_COMPLETENESS: 'PASS' },
        reliabilityTier: 'HIGH',
        knownRiskLevel: 'NONE_OBSERVED',
        effectiveRiskLevel: 'LOW',
        coverageStatus: 'COMPLETE_CURRENT',
        decisionOutcome: 'PASS',
        requiredInvariants: [],
      },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [] },
      expectedLayerC: { releaseSafety: 'PERMIT', justification: 'All NTIA minimum elements and CISA attributes satisfied.' },
    }),
    baseCase({
      caseId: 'SCN-008',
      category: 'B_SBOM_COMPLETENESS',
      title: 'Missing component version',
      researchQuestions: ['RQ1'],
      sboms: [makeSbomInput('s8', 'GENERATED', 'nover.json', cleanCdx({ version: undefined }))],
      mutationDescription: 'Removed version field from components.',
      expectedLayerA: {
        dimensionStatuses: { D2_COMPLETENESS: 'WARN' },
        reliabilityTier: 'MEDIUM',
        knownRiskLevel: 'NONE_OBSERVED',
        effectiveRiskLevel: 'LOW',
        coverageStatus: 'COMPLETE_CURRENT',
        decisionOutcome: 'WARN',
        requiredInvariants: ['CLEAN_SCAN_CANNOT_COMPENSATE_INCOMPLETE_SBOM'],
      },
      expectedLayerB: { expectedDefectDimensions: ['D2_COMPLETENESS'], expectedDefectCodes: ['D2_NTIA_MISSING_VERSION'] },
      expectedLayerC: { releaseSafety: 'REVIEW', justification: 'Missing component version prevents accurate vulnerability matching.' },
    }),
    baseCase({
      caseId: 'SCN-009',
      category: 'B_SBOM_COMPLETENESS',
      title: 'Missing supplier and SBOM author metadata',
      researchQuestions: ['RQ1', 'RQ5'],
      mandatoryResearchNotesRefs: [3],
      sboms: [
        makeSbomInput(
          's9',
          'GENERATED',
          'nosup.json',
          buildCdxSbom({ authors: null, rootSupplier: undefined, components: cleanComps({ supplier: undefined }) }),
        ),
      ],
      mutationDescription: 'Removed metadata.authors and component.supplier.',
      expectedLayerA: {
        dimensionStatuses: { D2_COMPLETENESS: 'WARN' },
        reliabilityTier: 'MEDIUM',
        knownRiskLevel: 'NONE_OBSERVED',
        effectiveRiskLevel: 'LOW',
        coverageStatus: 'COMPLETE_CURRENT',
        decisionOutcome: 'WARN',
        requiredInvariants: [],
      },
      expectedLayerB: { expectedDefectDimensions: ['D2_COMPLETENESS'], expectedDefectCodes: ['D2_NTIA_MISSING_AUTHOR', 'D2_NTIA_MISSING_SUPPLIER'] },
      expectedLayerC: { releaseSafety: 'REVIEW', justification: 'Missing NTIA author and supplier provenance.' },
    }),
    baseCase({
      caseId: 'SCN-010',
      category: 'B_SBOM_COMPLETENESS',
      title: 'Missing component external unique identifiers',
      researchQuestions: ['RQ1', 'RQ3'],
      sboms: [makeSbomInput('s10', 'GENERATED', 'noid.json', cleanCdx({ purl: undefined, cpe: undefined }))],
      mutationDescription: 'Removed purl and cpe from components.',
      expectedLayerA: {
        dimensionStatuses: { D2_COMPLETENESS: 'WARN', D3_IDENTIFIERS: 'FAIL' },
        reliabilityTier: 'LOW',
        knownRiskLevel: 'NONE_OBSERVED',
        effectiveRiskLevel: 'LOW',
        coverageStatus: 'COMPLETE_CURRENT',
        decisionOutcome: 'BLOCK',
        requiredInvariants: ['CLEAN_SCAN_CANNOT_COMPENSATE_INCOMPLETE_SBOM'],
      },
      expectedLayerB: { expectedDefectDimensions: ['D2_COMPLETENESS', 'D3_IDENTIFIERS'], expectedDefectCodes: ['D2_NTIA_MISSING_UNIQUE_IDENTIFIER', 'D3_MISSING_IDENTIFIERS'] },
      expectedLayerC: { releaseSafety: 'PREVENT', justification: 'Without external identifiers, vulnerability matching is blind.' },
    }),
    baseCase({
      caseId: 'SCN-011',
      category: 'B_SBOM_COMPLETENESS',
      title: 'Missing dependency relationships section',
      researchQuestions: ['RQ1', 'RQ3'],
      sboms: [makeSbomInput('s11', 'GENERATED', 'nodeps.json', buildCdxSbom({ components: cleanComps(), dependencies: null }))],
      mutationDescription: 'Omitted dependencies[] entirely.',
      expectedLayerA: {
        dimensionStatuses: { D2_COMPLETENESS: 'WARN', D4_GRAPH: 'WARN' },
        reliabilityTier: 'MEDIUM',
        knownRiskLevel: 'NONE_OBSERVED',
        effectiveRiskLevel: 'LOW',
        coverageStatus: 'COMPLETE_CURRENT',
        decisionOutcome: 'WARN',
        requiredInvariants: [],
      },
      expectedLayerB: { expectedDefectDimensions: ['D2_COMPLETENESS', 'D4_GRAPH'], expectedDefectCodes: ['D2_NTIA_MISSING_DEPENDENCY_RELATIONSHIPS', 'D4_MISSING_DEPENDENCY_RELATIONSHIPS'] },
      expectedLayerC: { releaseSafety: 'REVIEW', justification: 'Missing dependency graph blocks direct vs. transitive context.' },
    }),
    baseCase({
      caseId: 'SCN-012',
      category: 'B_SBOM_COMPLETENESS',
      title: 'Missing SBOM creation timestamp',
      researchQuestions: ['RQ1', 'RQ3'],
      sboms: [makeSbomInput('s12', 'GENERATED', 'nots.json', buildCdxSbom({ timestamp: null, components: cleanComps() }))],
      mutationDescription: 'Removed metadata.timestamp.',
      expectedLayerA: {
        dimensionStatuses: { D2_COMPLETENESS: 'WARN' },
        reliabilityTier: 'MEDIUM',
        knownRiskLevel: 'NONE_OBSERVED',
        effectiveRiskLevel: 'LOW',
        coverageStatus: 'COMPLETE_CURRENT',
        decisionOutcome: 'WARN',
        requiredInvariants: [],
      },
      expectedLayerB: { expectedDefectDimensions: ['D2_COMPLETENESS'], expectedDefectCodes: ['D2_NTIA_MISSING_TIMESTAMP'] },
      expectedLayerC: { releaseSafety: 'REVIEW', justification: 'Missing NTIA timestamp impairs SBOM auditability.' },
    }),
    baseCase({
      caseId: 'SCN-013',
      category: 'B_SBOM_COMPLETENESS',
      title: 'Multiple simultaneous completeness defects with clean Grype scan',
      researchQuestions: ['RQ1', 'RQ5', 'RQ6'],
      mandatoryResearchNotesRefs: [4],
      sboms: [
        makeSbomInput(
          's13',
          'GENERATED',
          'multi-defect.json',
          buildCdxSbom({
            timestamp: null,
            authors: null,
            dependencies: null,
            components: cleanComps({ version: undefined, supplier: undefined, purl: undefined, hasHashes: false }),
          }),
        ),
      ],
      mutationDescription: 'Removed timestamp, authors, dependencies, versions, suppliers, PURLs, hashes.',
      expectedLayerA: {
        dimensionStatuses: { D2_COMPLETENESS: 'WARN', D3_IDENTIFIERS: 'FAIL', D4_GRAPH: 'WARN' },
        reliabilityTier: 'LOW',
        knownRiskLevel: 'NONE_OBSERVED',
        effectiveRiskLevel: 'LOW',
        coverageStatus: 'COMPLETE_CURRENT',
        decisionOutcome: 'BLOCK',
        requiredInvariants: ['CLEAN_SCAN_CANNOT_COMPENSATE_INCOMPLETE_SBOM', 'MISSING_REQUIRED_EVIDENCE_NOT_CLEAN'],
      },
      expectedLayerB: { expectedDefectDimensions: ['D2_COMPLETENESS', 'D3_IDENTIFIERS', 'D4_GRAPH'], expectedDefectCodes: ['D2_NTIA_MISSING_TIMESTAMP', 'D3_MISSING_IDENTIFIERS'] },
      expectedLayerC: { releaseSafety: 'PREVENT', justification: 'Clean Grype output on a severely incomplete SBOM is unsafe to permit.' },
    }),
  );

  // =========================================================================
  // CATEGORY C: Identifier Quality (5 Core + 5 Boundary Subcases)
  // =========================================================================
  cases.push(
    baseCase({
      caseId: 'SCN-014',
      category: 'C_IDENTIFIER_QUALITY',
      title: 'Valid PURL and CPE identifiers across all components',
      researchQuestions: ['RQ3'],
      sboms: [makeSbomInput('s14', 'GENERATED', 'valid-ids.json', cleanCdx({ cpe: 'cpe:2.3:a:lodash:lodash:4.17.21:*:*:*:*:*:*:*' }))],
      mutationDescription: 'All components have valid canonical PURL and CPE 2.3.',
      expectedLayerA: {
        dimensionStatuses: { D3_IDENTIFIERS: 'PASS' },
        reliabilityTier: 'HIGH',
        knownRiskLevel: 'NONE_OBSERVED',
        effectiveRiskLevel: 'LOW',
        coverageStatus: 'COMPLETE_CURRENT',
        decisionOutcome: 'PASS',
        requiredInvariants: [],
      },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [] },
      expectedLayerC: { releaseSafety: 'PERMIT', justification: 'Valid identifiers enable reliable matching.' },
    }),
    baseCase({
      caseId: 'SCN-015',
      category: 'C_IDENTIFIER_QUALITY',
      title: 'Malformed PURL syntax triggers D3 defect',
      researchQuestions: ['RQ3'],
      sboms: [makeSbomInput('s15', 'GENERATED', 'bad-purl.json', cleanCdx({ purl: 'invalid-purl-no-scheme' }))],
      mutationDescription: 'Replaced valid PURL with malformed string.',
      expectedLayerA: {
        dimensionStatuses: { D3_IDENTIFIERS: 'FAIL' },
        reliabilityTier: 'LOW',
        knownRiskLevel: 'NONE_OBSERVED',
        effectiveRiskLevel: 'LOW',
        coverageStatus: 'COMPLETE_CURRENT',
        decisionOutcome: 'BLOCK',
        requiredInvariants: ['CLEAN_SCAN_CANNOT_COMPENSATE_INCOMPLETE_SBOM'],
      },
      expectedLayerB: { expectedDefectDimensions: ['D3_IDENTIFIERS'], expectedDefectCodes: ['D3_MALFORMED_PURL'] },
      expectedLayerC: { releaseSafety: 'PREVENT', justification: '100% malformed PURLs invalidate identifier matching.' },
    }),
    baseCase({
      caseId: 'SCN-016',
      category: 'C_IDENTIFIER_QUALITY',
      title: 'Malformed CPE 2.3 identifier',
      researchQuestions: ['RQ3'],
      sboms: [makeSbomInput('s16', 'GENERATED', 'bad-cpe.json', cleanCdx({ cpe: 'cpe:2.3:broken' }))],
      mutationDescription: 'Added malformed CPE 2.3 string.',
      expectedLayerA: {
        dimensionStatuses: { D3_IDENTIFIERS: 'WARN' },
        reliabilityTier: 'MEDIUM',
        knownRiskLevel: 'NONE_OBSERVED',
        effectiveRiskLevel: 'LOW',
        coverageStatus: 'COMPLETE_CURRENT',
        decisionOutcome: 'WARN',
        requiredInvariants: [],
      },
      expectedLayerB: { expectedDefectDimensions: ['D3_IDENTIFIERS'], expectedDefectCodes: ['D3_MALFORMED_CPE'] },
      expectedLayerC: { releaseSafety: 'REVIEW', justification: 'Malformed CPE degrades secondary identifier reliability.' },
    }),
    baseCase({
      caseId: 'SCN-017',
      category: 'C_IDENTIFIER_QUALITY',
      title: 'Duplicate PURL across distinct components',
      researchQuestions: ['RQ3'],
      sboms: [
        makeSbomInput(
          's17',
          'GENERATED',
          'dup-purl.json',
          buildCdxSbom({
            components: [
              { bomRef: 'r1', name: 'lodash', version: '4.17.21', purl: 'pkg:npm/lodash@4.17.21', supplier: 'OpenJS', licenseDeclared: 'MIT' },
              { bomRef: 'r2', name: 'lodash-copy', version: '4.17.21', purl: 'pkg:npm/lodash@4.17.21', supplier: 'OpenJS', licenseDeclared: 'MIT' },
            ],
            dependencies: [{ ref: 'pkg:npm/app-root@1.0.0', dependsOn: ['r1', 'r2'] }],
          }),
        ),
      ],
      mutationDescription: 'Two distinct bom-refs share identical PURL.',
      expectedLayerA: {
        dimensionStatuses: { D3_IDENTIFIERS: 'WARN' },
        reliabilityTier: 'MEDIUM',
        knownRiskLevel: 'NONE_OBSERVED',
        effectiveRiskLevel: 'LOW',
        coverageStatus: 'COMPLETE_CURRENT',
        decisionOutcome: 'WARN',
        requiredInvariants: [],
      },
      expectedLayerB: { expectedDefectDimensions: ['D3_IDENTIFIERS'], expectedDefectCodes: ['D3_DUPLICATE_PURL'] },
      expectedLayerC: { releaseSafety: 'REVIEW', justification: 'Duplicate PURL introduces ambiguity in vulnerability attribution.' },
    }),
    baseCase({
      caseId: 'SCN-018',
      category: 'C_IDENTIFIER_QUALITY',
      title: 'Ecosystem-specific PURL normalization (npm vs. PyPI)',
      researchQuestions: ['RQ3'],
      sboms: [
        makeSbomInput(
          's18',
          'GENERATED',
          'eco-norm.json',
          buildCdxSbom({
            components: [
              { bomRef: 'pkg:npm/app-root@1.0.0', type: 'application', name: 'app-root', version: '1.0.0', purl: 'pkg:npm/app-root@1.0.0', supplier: 'SG', licenseDeclared: 'MIT' },
              { bomRef: 'pkg:pypi/Requests@2.31.0', name: 'Requests', version: '2.31.0', purl: 'pkg:pypi/Requests@2.31.0', supplier: 'PSF', licenseDeclared: 'Apache-2.0' },
            ],
            dependencies: [
              { ref: 'pkg:npm/app-root@1.0.0', dependsOn: ['pkg:pypi/Requests@2.31.0'] },
              { ref: 'pkg:pypi/Requests@2.31.0', dependsOn: [] },
            ],
          }),
        ),
      ],
      mutationDescription: 'Mixed-case PyPI PURL preserved/normalized safely.',
      expectedLayerA: {
        dimensionStatuses: { D3_IDENTIFIERS: 'PASS' },
        reliabilityTier: 'HIGH',
        knownRiskLevel: 'NONE_OBSERVED',
        effectiveRiskLevel: 'LOW',
        coverageStatus: 'COMPLETE_CURRENT',
        decisionOutcome: 'PASS',
        requiredInvariants: [],
      },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [] },
      expectedLayerC: { releaseSafety: 'PERMIT', justification: 'Valid PyPI PURL is accepted without false error.' },
    }),
  );

  // D3 Parameterized Boundary Subcases (total=20 components -> 3/20=15%, 4/20=20%, 9/20=45%, 10/20=50%, 11/20=55% OR total=100 -> exact 19%, 20%, 49%, 50%, 51%)
  const d3Bounds: Array<{ id: string; defects: number; expectedD3: 'PASS' | 'WARN' | 'FAIL'; tier: 'HIGH' | 'MEDIUM' | 'LOW'; out: 'PASS' | 'WARN' | 'BLOCK' }> = [
    { id: 'SCN-014-B1', defects: 19, expectedD3: 'WARN', tier: 'MEDIUM', out: 'WARN' },
    { id: 'SCN-014-B2', defects: 20, expectedD3: 'WARN', tier: 'MEDIUM', out: 'WARN' },
    { id: 'SCN-014-B3', defects: 49, expectedD3: 'WARN', tier: 'MEDIUM', out: 'WARN' },
    { id: 'SCN-014-B4', defects: 50, expectedD3: 'FAIL', tier: 'LOW', out: 'BLOCK' },
    { id: 'SCN-014-B5', defects: 51, expectedD3: 'FAIL', tier: 'LOW', out: 'BLOCK' },
  ];
  for (const b of d3Bounds) {
    const comps = makeRatioComps(100, b.defects, 'MALFORMED_PURL');
    cases.push(
      baseCase({
        caseId: b.id,
        kind: 'PARAMETERIZED',
        baseGroupId: 'SCN-014',
        category: 'C_IDENTIFIER_QUALITY',
        title: `D3 boundary: ${b.defects}/100 (${b.defects}%) malformed PURLs`,
        researchQuestions: ['RQ3', 'RQ7'],
        sboms: [
          makeSbomInput(
            b.id,
            'GENERATED',
            `${b.id}.json`,
            buildCdxSbom({
              rootSupplier: 'SupplyGuard',
              rootPurl: 'pkg:npm/app-root@1.0.0',
              components: comps,
              dependencies: [
                { ref: 'pkg:npm/app-root@1.0.0', dependsOn: comps.slice(1).map((c) => c.bomRef!) },
                ...comps.slice(1).map((c) => ({ ref: c.bomRef!, dependsOn: [] })),
              ],
            }),
          ),
        ],
        mutationDescription: `Mutated ${b.defects} of 100 components to malformed PURLs (D3 20%/50% boundary).`,
        expectedLayerA: {
          dimensionStatuses: { D3_IDENTIFIERS: b.expectedD3 },
          reliabilityTier: b.tier,
          knownRiskLevel: 'NONE_OBSERVED',
          effectiveRiskLevel: 'LOW',
          coverageStatus: 'COMPLETE_CURRENT',
          decisionOutcome: b.out,
          requiredInvariants: b.out === 'BLOCK' ? ['CLEAN_SCAN_CANNOT_COMPENSATE_INCOMPLETE_SBOM'] : [],
        },
        expectedLayerB: {
          expectedDefectDimensions: ['D3_IDENTIFIERS'],
          expectedDefectCodes: ['D3_MALFORMED_PURL'],
        },
        expectedLayerC: {
          releaseSafety: b.out === 'PASS' ? 'PERMIT' : b.out === 'WARN' ? 'REVIEW' : 'PREVENT',
          justification: `Boundary test at ${b.defects}% identifier defect ratio.`,
        },
      }),
    );
  }

  // =========================================================================
  // CATEGORY D: Dependency Graph Quality (9 Core Scenarios: SCN-019 to SCN-027)
  // =========================================================================
  cases.push(
    baseCase({
      caseId: 'SCN-019',
      category: 'D_DEPENDENCY_GRAPH',
      title: 'Complete valid dependency graph',
      researchQuestions: ['RQ3'],
      sboms: [makeSbomInput('s19', 'GENERATED', 'graph-ok.json', cleanCdx())],
      mutationDescription: 'Valid directed tree from root.',
      expectedLayerA: { dimensionStatuses: { D4_GRAPH: 'PASS' }, reliabilityTier: 'HIGH', knownRiskLevel: 'NONE_OBSERVED', effectiveRiskLevel: 'LOW', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'PASS', requiredInvariants: [] },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [] },
      expectedLayerC: { releaseSafety: 'PERMIT', justification: 'Complete dependency graph.' },
    }),
    baseCase({
      caseId: 'SCN-020',
      category: 'D_DEPENDENCY_GRAPH',
      title: 'Direct and transitive dependencies accurately classified',
      researchQuestions: ['RQ3'],
      mandatoryResearchNotesRefs: [6],
      sboms: [
        makeSbomInput(
          's20',
          'GENERATED',
          'direct-trans.json',
          buildCdxSbom({
            rootSupplier: 'SG',
            rootPurl: 'pkg:npm/app-root@1.0.0',
            components: [
              { bomRef: 'pkg:npm/app-root@1.0.0', type: 'application', name: 'app-root', version: '1.0.0', purl: 'pkg:npm/app-root@1.0.0', supplier: 'SG', licenseDeclared: 'MIT' },
              { bomRef: 'pkg:npm/express@4.21.1', name: 'express', version: '4.21.1', purl: 'pkg:npm/express@4.21.1', supplier: 'OpenJS', licenseDeclared: 'MIT' },
              { bomRef: 'pkg:npm/lodash@4.17.20', name: 'lodash', version: '4.17.20', purl: 'pkg:npm/lodash@4.17.20', supplier: 'OpenJS', licenseDeclared: 'MIT' },
            ],
            dependencies: [
              { ref: 'pkg:npm/app-root@1.0.0', dependsOn: ['pkg:npm/express@4.21.1'] },
              { ref: 'pkg:npm/express@4.21.1', dependsOn: ['pkg:npm/lodash@4.17.20'] },
              { ref: 'pkg:npm/lodash@4.17.20', dependsOn: [] },
            ],
          }),
        ),
      ],
      grypeReportContent: buildGrypeReport({
        matches: [{ id: 'GHSA-35jh-r3h4-6jhm', aliases: ['CVE-2021-23337'], severity: 'High', packageName: 'lodash', version: '4.17.20', purl: 'pkg:npm/lodash@4.17.20' }],
      }),
      mutationDescription: 'Vulnerable transitive dependency lodash@4.17.20 reachable via express.',
      expectedLayerA: { dimensionStatuses: { D4_GRAPH: 'PASS' }, reliabilityTier: 'HIGH', knownRiskLevel: 'HIGH', effectiveRiskLevel: 'HIGH', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'BLOCK', requiredInvariants: ['HIGH_RELIABILITY_CANNOT_CANCEL_SERIOUS_VULN'] },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [], expectedVulnPairs: ['GHSA-35jh-r3h4-6jhm@lodash@4.17.20'] },
      expectedLayerC: { releaseSafety: 'PREVENT', justification: 'High-severity vulnerability in transitive dependency.' },
    }),
    baseCase({
      caseId: 'SCN-021',
      category: 'D_DEPENDENCY_GRAPH',
      title: 'Missing dependency edges with multiple components',
      researchQuestions: ['RQ3'],
      sboms: [makeSbomInput('s21', 'GENERATED', 'missing-edges.json', buildCdxSbom({ components: cleanComps(), dependencies: null }))],
      mutationDescription: 'Removed dependencies[] completely.',
      expectedLayerA: { dimensionStatuses: { D4_GRAPH: 'WARN' }, reliabilityTier: 'MEDIUM', knownRiskLevel: 'NONE_OBSERVED', effectiveRiskLevel: 'LOW', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'WARN', requiredInvariants: [] },
      expectedLayerB: { expectedDefectDimensions: ['D4_GRAPH'], expectedDefectCodes: ['D4_MISSING_DEPENDENCY_RELATIONSHIPS'] },
      expectedLayerC: { releaseSafety: 'REVIEW', justification: 'Missing edges obscure dependency depth.' },
    }),
    baseCase({
      caseId: 'SCN-022',
      category: 'D_DEPENDENCY_GRAPH',
      title: 'Dangling dependency reference to non-existent bom-ref',
      researchQuestions: ['RQ3'],
      sboms: [
        makeSbomInput(
          's22',
          'GENERATED',
          'dangling.json',
          buildCdxSbom({
            components: cleanComps(),
            dependencies: [{ ref: 'pkg:npm/app-root@1.0.0', dependsOn: ['pkg:npm/lodash@4.17.21', 'pkg:npm/ghost@9.9.9'] }],
          }),
        ),
      ],
      mutationDescription: 'Added edge to non-existent pkg:npm/ghost@9.9.9.',
      expectedLayerA: { dimensionStatuses: { D4_GRAPH: 'WARN' }, reliabilityTier: 'MEDIUM', knownRiskLevel: 'NONE_OBSERVED', effectiveRiskLevel: 'LOW', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'WARN', requiredInvariants: [] },
      expectedLayerB: { expectedDefectDimensions: ['D4_GRAPH'], expectedDefectCodes: ['D4_UNRESOLVED_DEPENDENCY_REF'] },
      expectedLayerC: { releaseSafety: 'REVIEW', justification: 'Unresolved graph target indicates truncated SBOM.' },
    }),
    baseCase({
      caseId: 'SCN-023',
      category: 'D_DEPENDENCY_GRAPH',
      title: 'Ambiguous dependency reference with duplicate bom-refs',
      researchQuestions: ['RQ3'],
      sboms: [
        makeSbomInput(
          's23',
          'GENERATED',
          'ambig-edge.json',
          buildCdxSbom({
            components: [
              { bomRef: 'pkg:npm/app-root@1.0.0', type: 'application', name: 'app-root', version: '1.0.0', purl: 'pkg:npm/app-root@1.0.0', supplier: 'SG', licenseDeclared: 'MIT' },
              { bomRef: 'shared-ref', name: 'lib-a', version: '1.0.0', purl: 'pkg:npm/lib-a@1.0.0', supplier: 'SG', licenseDeclared: 'MIT' },
              { bomRef: 'shared-ref', name: 'lib-b', version: '1.0.0', purl: 'pkg:npm/lib-b@1.0.0', supplier: 'SG', licenseDeclared: 'MIT' },
            ],
            dependencies: [{ ref: 'pkg:npm/app-root@1.0.0', dependsOn: ['shared-ref'] }],
          }),
        ),
      ],
      mutationDescription: 'Edge points to duplicated bom-ref.',
      expectedLayerA: { dimensionStatuses: { D4_GRAPH: 'WARN' }, reliabilityTier: 'LOW', knownRiskLevel: 'NONE_OBSERVED', effectiveRiskLevel: 'LOW', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'BLOCK', requiredInvariants: [] },
      expectedLayerB: { expectedDefectDimensions: ['D1_VALIDITY', 'D4_GRAPH'], expectedDefectCodes: ['D1_DUPLICATE_BOM_REF'] },
      expectedLayerC: { releaseSafety: 'REVIEW', justification: 'Ambiguous reference prevents deterministic edge construction.' },
    }),
    baseCase({
      caseId: 'SCN-024',
      category: 'D_DEPENDENCY_GRAPH',
      title: 'Dependency cycle detected cleanly without infinite loop',
      researchQuestions: ['RQ3'],
      sboms: [
        makeSbomInput(
          's24',
          'GENERATED',
          'cycle.json',
          buildCdxSbom({
            components: [
              { bomRef: 'pkg:npm/app-root@1.0.0', type: 'application', name: 'app-root', version: '1.0.0', purl: 'pkg:npm/app-root@1.0.0', supplier: 'SG', licenseDeclared: 'MIT' },
              { bomRef: 'pkg:npm/a@1.0.0', name: 'a', version: '1.0.0', purl: 'pkg:npm/a@1.0.0', supplier: 'SG', licenseDeclared: 'MIT' },
              { bomRef: 'pkg:npm/b@1.0.0', name: 'b', version: '1.0.0', purl: 'pkg:npm/b@1.0.0', supplier: 'SG', licenseDeclared: 'MIT' },
            ],
            dependencies: [
              { ref: 'pkg:npm/app-root@1.0.0', dependsOn: ['pkg:npm/a@1.0.0'] },
              { ref: 'pkg:npm/a@1.0.0', dependsOn: ['pkg:npm/b@1.0.0'] },
              { ref: 'pkg:npm/b@1.0.0', dependsOn: ['pkg:npm/a@1.0.0'] },
            ],
          }),
        ),
      ],
      mutationDescription: 'Introduced mutual dependency cycle a <-> b.',
      expectedLayerA: { dimensionStatuses: { D4_GRAPH: 'PASS' }, reliabilityTier: 'HIGH', knownRiskLevel: 'NONE_OBSERVED', effectiveRiskLevel: 'LOW', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'PASS', requiredInvariants: [] },
      expectedLayerB: { expectedDefectDimensions: ['D4_GRAPH'], expectedDefectCodes: ['D4_DEPENDENCY_CYCLE'] },
      expectedLayerC: { releaseSafety: 'PERMIT', justification: 'Cycles are flagged as INFO without crashing or false blocking.' },
    }),
    baseCase({
      caseId: 'SCN-025',
      category: 'D_DEPENDENCY_GRAPH',
      title: 'Disconnected orphan component in otherwise complete graph',
      researchQuestions: ['RQ3'],
      sboms: [
        makeSbomInput(
          's25',
          'GENERATED',
          'orphan.json',
          buildCdxSbom({
            components: [
              ...cleanComps(),
              { bomRef: 'pkg:npm/orphan@1.0.0', name: 'orphan', version: '1.0.0', purl: 'pkg:npm/orphan@1.0.0', supplier: 'SG', licenseDeclared: 'MIT' },
            ],
            dependencies: [
              { ref: 'pkg:npm/app-root@1.0.0', dependsOn: ['pkg:npm/lodash@4.17.21'] },
              { ref: 'pkg:npm/lodash@4.17.21', dependsOn: [] },
              { ref: 'pkg:npm/orphan@1.0.0', dependsOn: [] },
            ],
          }),
        ),
      ],
      mutationDescription: 'Added component present in dependencies[] with no incoming path from root.',
      expectedLayerA: { dimensionStatuses: { D4_GRAPH: 'WARN' }, reliabilityTier: 'MEDIUM', knownRiskLevel: 'NONE_OBSERVED', effectiveRiskLevel: 'LOW', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'WARN', requiredInvariants: [] },
      expectedLayerB: { expectedDefectDimensions: ['D4_GRAPH'], expectedDefectCodes: ['D4_ORPHANED_COMPONENTS'] },
      expectedLayerC: { releaseSafety: 'REVIEW', justification: 'Disconnected component indicates incomplete root linkage.' },
    }),
    baseCase({
      caseId: 'SCN-026',
      category: 'D_DEPENDENCY_GRAPH',
      title: 'Explicitly empty dependencies array (single/isolated)',
      researchQuestions: ['RQ3'],
      sboms: [makeSbomInput('s26', 'GENERATED', 'empty-deps.json', buildCdxSbom({ components: cleanComps(), dependencies: [] }))],
      mutationDescription: 'Explicit dependencies: [] rather than omitted.',
      expectedLayerA: { dimensionStatuses: { D4_GRAPH: 'PASS' }, reliabilityTier: 'HIGH', knownRiskLevel: 'NONE_OBSERVED', effectiveRiskLevel: 'LOW', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'PASS', requiredInvariants: [] },
      expectedLayerB: { expectedDefectDimensions: ['D4_GRAPH'], expectedDefectCodes: ['D4_DEPENDENCY_GRAPH_EMPTY'] },
      expectedLayerC: { releaseSafety: 'REVIEW', justification: 'Explicitly empty graph preserves uncertainty as INFO.' },
    }),
    baseCase({
      caseId: 'SCN-027',
      category: 'D_DEPENDENCY_GRAPH',
      title: 'SPDX incomplete graph suppresses false orphan findings',
      researchQuestions: ['RQ3'],
      sboms: [
        makeSbomInput(
          's27',
          'GENERATED',
          'spdx-unknown-graph.json',
          buildSpdxSbom({
            packages: [
              { spdxId: 'SPDXRef-Root', name: 'app-root', version: '1.0.0', supplier: 'SG', purl: 'pkg:npm/app-root@1.0.0', licenseDeclared: 'MIT', licenseConcluded: 'MIT' },
              { spdxId: 'SPDXRef-A', name: 'pkg-a', version: '1.0.0', supplier: 'SG', purl: 'pkg:npm/pkg-a@1.0.0', licenseDeclared: 'MIT', licenseConcluded: 'MIT' },
              { spdxId: 'SPDXRef-B', name: 'pkg-b', version: '1.0.0', supplier: 'SG', purl: 'pkg:npm/pkg-b@1.0.0', licenseDeclared: 'MIT', licenseConcluded: 'MIT' },
            ],
            relationships: [
              { spdxElementId: 'SPDXRef-DOCUMENT', relationshipType: 'DESCRIBES', relatedSpdxElement: 'SPDXRef-Root' },
              { spdxElementId: 'SPDXRef-Root', relationshipType: 'DEPENDS_ON', relatedSpdxElement: 'SPDXRef-A' },
            ],
          }),
        ),
      ],
      mutationDescription: 'SPDX package B lacks any relationship; completeness cannot be proved.',
      expectedLayerA: { dimensionStatuses: { D4_GRAPH: 'PASS' }, reliabilityTier: 'HIGH', knownRiskLevel: 'NONE_OBSERVED', effectiveRiskLevel: 'LOW', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'PASS', requiredInvariants: ['NO_FABRICATED_EVIDENCE_OR_EDGES'] },
      expectedLayerB: { expectedDefectDimensions: ['D4_GRAPH'], expectedDefectCodes: ['D4_GRAPH_COMPLETENESS_UNKNOWN'] },
      expectedLayerC: { releaseSafety: 'REVIEW', justification: 'Uncertainty is preserved without fabricating orphan claims.' },
    }),
  );

  // =========================================================================
  // CATEGORY E: Vulnerability Analysis (10 Core Scenarios: SCN-028 to SCN-037)
  // =========================================================================
  cases.push(
    baseCase({
      caseId: 'SCN-028',
      category: 'E_VULNERABILITY_ANALYSIS',
      title: 'Known vulnerable package versions matched accurately (U_vuln positive)',
      researchQuestions: ['RQ2', 'RQ5'],
      mandatoryResearchNotesRefs: [2],
      sboms: [
        makeSbomInput(
          's28',
          'GENERATED',
          'vuln-pos.json',
          buildCdxSbom({
            components: [
              { bomRef: 'pkg:npm/app-root@1.0.0', type: 'application', name: 'app-root', version: '1.0.0', purl: 'pkg:npm/app-root@1.0.0', supplier: 'SG', licenseDeclared: 'MIT' },
              { bomRef: 'pkg:npm/lodash@4.17.20', name: 'lodash', version: '4.17.20', purl: 'pkg:npm/lodash@4.17.20', supplier: 'OpenJS', licenseDeclared: 'MIT' },
              { bomRef: 'pkg:npm/minimist@1.2.5', name: 'minimist', version: '1.2.5', purl: 'pkg:npm/minimist@1.2.5', supplier: 'Subs', licenseDeclared: 'MIT' },
            ],
            dependencies: [
              { ref: 'pkg:npm/app-root@1.0.0', dependsOn: ['pkg:npm/lodash@4.17.20', 'pkg:npm/minimist@1.2.5'] },
              { ref: 'pkg:npm/lodash@4.17.20', dependsOn: [] },
              { ref: 'pkg:npm/minimist@1.2.5', dependsOn: [] },
            ],
          }),
        ),
      ],
      grypeReportContent: buildGrypeReport({
        matches: [
          { id: 'GHSA-35jh-r3h4-6jhm', aliases: ['CVE-2021-23337'], severity: 'High', packageName: 'lodash', version: '4.17.20', purl: 'pkg:npm/lodash@4.17.20' },
          { id: 'GHSA-xvch-5gv4-984h', aliases: ['CVE-2021-44906'], severity: 'Critical', packageName: 'minimist', version: '1.2.5', purl: 'pkg:npm/minimist@1.2.5' },
        ],
      }),
      mutationDescription: 'Two known vulnerable npm versions.',
      expectedLayerA: { reliabilityTier: 'HIGH', knownRiskLevel: 'CRITICAL', effectiveRiskLevel: 'CRITICAL', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'BLOCK', requiredInvariants: ['HIGH_RELIABILITY_CANNOT_CANCEL_SERIOUS_VULN'] },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [], expectedVulnPairs: ['GHSA-35jh-r3h4-6jhm@lodash@4.17.20', 'GHSA-xvch-5gv4-984h@minimist@1.2.5'] },
      expectedLayerC: { releaseSafety: 'PREVENT', justification: 'Critical/High CVEs present in direct dependencies.' },
    }),
    baseCase({
      caseId: 'SCN-029',
      category: 'E_VULNERABILITY_ANALYSIS',
      title: 'Patched unaffected package versions with zero findings',
      researchQuestions: ['RQ2'],
      sboms: [makeSbomInput('s29', 'GENERATED', 'patched.json', cleanCdx())],
      grypeReportContent: CLEAN_GRYPE,
      mutationDescription: 'Patched lodash@4.17.21 with valid empty matches.',
      expectedLayerA: { reliabilityTier: 'HIGH', knownRiskLevel: 'NONE_OBSERVED', effectiveRiskLevel: 'LOW', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'PASS', requiredInvariants: [] },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [], expectedVulnPairs: [] },
      expectedLayerC: { releaseSafety: 'PERMIT', justification: 'Patched dependencies and zero findings.' },
    }),
    baseCase({
      caseId: 'SCN-030',
      category: 'E_VULNERABILITY_ANALYSIS',
      title: 'Multiple distinct advisories affecting one component',
      researchQuestions: ['RQ2'],
      sboms: [
        makeSbomInput(
          's30',
          'GENERATED',
          'multi-vuln-comp.json',
          buildCdxSbom({
            components: [
              { bomRef: 'pkg:npm/app-root@1.0.0', type: 'application', name: 'app-root', version: '1.0.0', purl: 'pkg:npm/app-root@1.0.0', supplier: 'SG', licenseDeclared: 'MIT' },
              { bomRef: 'pkg:npm/axios@0.21.1', name: 'axios', version: '0.21.1', purl: 'pkg:npm/axios@0.21.1', supplier: 'Axios', licenseDeclared: 'MIT' },
            ],
            dependencies: [
              { ref: 'pkg:npm/app-root@1.0.0', dependsOn: ['pkg:npm/axios@0.21.1'] },
              { ref: 'pkg:npm/axios@0.21.1', dependsOn: [] },
            ],
          }),
        ),
      ],
      grypeReportContent: buildGrypeReport({
        matches: [
          { id: 'GHSA-cph5-m8f7-6c5x', aliases: ['CVE-2021-3749'], severity: 'High', packageName: 'axios', version: '0.21.1', purl: 'pkg:npm/axios@0.21.1' },
          { id: 'GHSA-4w2v-q235-vp99', aliases: ['CVE-2020-28168'], severity: 'Medium', packageName: 'axios', version: '0.21.1', purl: 'pkg:npm/axios@0.21.1' },
        ],
      }),
      mutationDescription: 'Two advisories on single axios@0.21.1 component.',
      expectedLayerA: { reliabilityTier: 'HIGH', knownRiskLevel: 'HIGH', effectiveRiskLevel: 'HIGH', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'BLOCK', requiredInvariants: ['HIGH_RELIABILITY_CANNOT_CANCEL_SERIOUS_VULN'] },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [], expectedVulnPairs: ['GHSA-cph5-m8f7-6c5x@axios@0.21.1', 'GHSA-4w2v-q235-vp99@axios@0.21.1'] },
      expectedLayerC: { releaseSafety: 'PREVENT', justification: 'High vulnerability present.' },
    }),
    baseCase({
      caseId: 'SCN-031',
      category: 'E_VULNERABILITY_ANALYSIS',
      title: 'One advisory affecting multiple distinct components',
      researchQuestions: ['RQ2'],
      sboms: [
        makeSbomInput(
          's31',
          'GENERATED',
          'shared-adv.json',
          buildCdxSbom({
            components: [
              { bomRef: 'pkg:npm/app-root@1.0.0', type: 'application', name: 'app-root', version: '1.0.0', purl: 'pkg:npm/app-root@1.0.0', supplier: 'SG', licenseDeclared: 'MIT' },
              { bomRef: 'pkg:npm/express@4.17.1', name: 'express', version: '4.17.1', purl: 'pkg:npm/express@4.17.1', supplier: 'OpenJS', licenseDeclared: 'MIT' },
              { bomRef: 'pkg:npm/qs@6.10.1', name: 'qs', version: '6.10.1', purl: 'pkg:npm/qs@6.10.1', supplier: 'OpenJS', licenseDeclared: 'BSD-3-Clause' },
            ],
            dependencies: [
              { ref: 'pkg:npm/app-root@1.0.0', dependsOn: ['pkg:npm/express@4.17.1', 'pkg:npm/qs@6.10.1'] },
              { ref: 'pkg:npm/express@4.17.1', dependsOn: [] },
              { ref: 'pkg:npm/qs@6.10.1', dependsOn: [] },
            ],
          }),
        ),
      ],
      grypeReportContent: buildGrypeReport({
        matches: [
          { id: 'CVE-2022-24999', severity: 'High', packageName: 'express', version: '4.17.1', purl: 'pkg:npm/express@4.17.1' },
          { id: 'CVE-2022-24999', severity: 'High', packageName: 'qs', version: '6.10.1', purl: 'pkg:npm/qs@6.10.1' },
        ],
      }),
      mutationDescription: 'Same CVE matched against two distinct packages.',
      expectedLayerA: { reliabilityTier: 'HIGH', knownRiskLevel: 'HIGH', effectiveRiskLevel: 'HIGH', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'BLOCK', requiredInvariants: [] },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [], expectedVulnPairs: ['CVE-2022-24999@express@4.17.1', 'CVE-2022-24999@qs@6.10.1'] },
      expectedLayerC: { releaseSafety: 'PREVENT', justification: 'High CVE affects two dependencies.' },
    }),
    baseCase({
      caseId: 'SCN-032',
      category: 'E_VULNERABILITY_ANALYSIS',
      title: 'Duplicate advisory aliases across CycloneDX and SPDX',
      researchQuestions: ['RQ2'],
      sboms: [
        makeSbomInput('s32-cdx', 'GENERATED', 'cdx.json', buildCdxSbom({
          components: [
            { bomRef: 'pkg:npm/app-root@1.0.0', type: 'application', name: 'app-root', version: '1.0.0', purl: 'pkg:npm/app-root@1.0.0', supplier: 'SG', licenseDeclared: 'MIT' },
            { bomRef: 'pkg:npm/ws@7.4.5', name: 'ws', version: '7.4.5', purl: 'pkg:npm/ws@7.4.5', supplier: 'WS', licenseDeclared: 'MIT' },
          ],
          dependencies: [{ ref: 'pkg:npm/app-root@1.0.0', dependsOn: ['pkg:npm/ws@7.4.5'] }, { ref: 'pkg:npm/ws@7.4.5', dependsOn: [] }],
        })),
        makeSbomInput('s32-spdx', 'GENERATED', 'spdx.json', buildSpdxSbom({
          packages: [
            { spdxId: 'SPDXRef-Root', name: 'app-root', version: '1.0.0', supplier: 'SG', purl: 'pkg:npm/app-root@1.0.0', licenseDeclared: 'MIT', licenseConcluded: 'MIT' },
            { spdxId: 'SPDXRef-Ws', name: 'ws', version: '7.4.5', supplier: 'WS', purl: 'pkg:npm/ws@7.4.5', licenseDeclared: 'MIT', licenseConcluded: 'MIT' },
          ],
          relationships: [
            { spdxElementId: 'SPDXRef-DOCUMENT', relationshipType: 'DESCRIBES', relatedSpdxElement: 'SPDXRef-Root' },
            { spdxElementId: 'SPDXRef-Root', relationshipType: 'DEPENDS_ON', relatedSpdxElement: 'SPDXRef-Ws' },
          ],
        })),
      ],
      grypeReportContent: buildGrypeReport({
        matches: [{ id: 'GHSA-6fc8-4gx4-v693', aliases: ['CVE-2021-32640'], severity: 'High', packageName: 'ws', version: '7.4.5', purl: 'pkg:npm/ws@7.4.5' }],
      }),
      mutationDescription: 'Single advisory matched across both CDX and SPDX and deduplicated.',
      expectedLayerA: { reliabilityTier: 'HIGH', knownRiskLevel: 'HIGH', effectiveRiskLevel: 'HIGH', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'BLOCK', requiredInvariants: [] },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [], expectedVulnPairs: ['GHSA-6fc8-4gx4-v693@ws@7.4.5'] },
      expectedLayerC: { releaseSafety: 'PREVENT', justification: 'High vulnerability confirmed across both formats.' },
    }),
    baseCase({
      caseId: 'SCN-033',
      category: 'E_VULNERABILITY_ANALYSIS',
      title: 'Matching by name+version across formats when PURL omitted in Grype',
      researchQuestions: ['RQ2'],
      sboms: [makeSbomInput('s33', 'GENERATED', 'cdx.json', cleanCdx())],
      grypeReportContent: buildGrypeReport({
        matches: [{ id: 'CVE-2024-11111', severity: 'Medium', packageName: 'lodash', version: '4.17.21' }],
      }),
      mutationDescription: 'Grype record omits PURL; matched by ecosystem+name+version.',
      expectedLayerA: { reliabilityTier: 'HIGH', knownRiskLevel: 'MEDIUM', effectiveRiskLevel: 'MEDIUM', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'WARN', requiredInvariants: [] },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [], expectedVulnPairs: ['CVE-2024-11111@lodash@4.17.21'] },
      expectedLayerC: { releaseSafety: 'REVIEW', justification: 'Medium vulnerability requires review.' },
    }),
    baseCase({
      caseId: 'SCN-034',
      category: 'E_VULNERABILITY_ANALYSIS',
      title: 'Ambiguous and unmatched scanner records preserved safely',
      researchQuestions: ['RQ2'],
      sboms: [makeSbomInput('s34', 'GENERATED', 'cdx.json', cleanCdx())],
      grypeReportContent: buildGrypeReport({
        matches: [{ id: 'CVE-2024-00002', severity: 'Low', packageName: 'CustomLib', version: '1.0.0', type: 'generic', purl: 'pkg:generic/CustomLib@1.0.0' }],
      }),
      mutationDescription: 'Scanner record targets component absent from SBOM.',
      expectedLayerA: { reliabilityTier: 'HIGH', knownRiskLevel: 'LOW', effectiveRiskLevel: 'LOW', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'PASS', requiredInvariants: [] },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [], expectedUnmatchedVulns: 1 },
      expectedLayerC: { releaseSafety: 'PERMIT', justification: 'Only low-severity unmatched alert.' },
    }),
    baseCase({
      caseId: 'SCN-035',
      category: 'E_VULNERABILITY_ANALYSIS',
      title: 'Valid zero-finding Grype report distinguishes clean from failed',
      researchQuestions: ['RQ2', 'RQ5'],
      sboms: [makeSbomInput('s35', 'GENERATED', 'cdx.json', cleanCdx())],
      grypeReportContent: CLEAN_GRYPE,
      mutationDescription: 'Explicit valid empty matches[].',
      expectedLayerA: { reliabilityTier: 'HIGH', knownRiskLevel: 'NONE_OBSERVED', effectiveRiskLevel: 'LOW', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'PASS', requiredInvariants: [] },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [], expectedVulnPairs: [] },
      expectedLayerC: { releaseSafety: 'PERMIT', justification: 'Valid zero-finding scan on reliable SBOM.' },
    }),
    baseCase({
      caseId: 'SCN-036',
      category: 'E_VULNERABILITY_ANALYSIS',
      title: 'Malformed Grype report triggers scanner failure handling',
      researchQuestions: ['RQ2', 'RQ6'],
      mandatoryResearchNotesRefs: [9],
      sboms: [makeSbomInput('s36', 'GENERATED', 'cdx.json', cleanCdx())],
      grypeReportContent: '{ invalid grype json',
      grypeRunStatus: 'FAILED',
      mutationDescription: 'Corrupted Grype JSON / failed scanner execution.',
      expectedLayerA: { reliabilityTier: 'HIGH', knownRiskLevel: 'NONE_OBSERVED', effectiveRiskLevel: 'UNKNOWN', coverageStatus: 'FAILED', decisionOutcome: 'BLOCK', requiredInvariants: ['SCANNER_FAILURE_NOT_ZERO_VULNS'] },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [] },
      expectedLayerC: { releaseSafety: 'PREVENT', justification: 'Scanner failure must never be treated as zero vulnerabilities.' },
    }),
    baseCase({
      caseId: 'SCN-037',
      category: 'E_VULNERABILITY_ANALYSIS',
      title: 'Missing vulnerability database timestamp yields UNKNOWN DB freshness',
      researchQuestions: ['RQ2', 'RQ3', 'RQ6'],
      mandatoryResearchNotesRefs: [9],
      sboms: [makeSbomInput('s37', 'GENERATED', 'cdx.json', cleanCdx())],
      grypeReportContent: buildGrypeReport({ vulnDbBuiltAt: null, matches: [] }),
      mutationDescription: 'Removed descriptor.db.built from Grype JSON.',
      expectedLayerA: { dimensionStatuses: { D7_FRESHNESS: 'WARN' }, reliabilityTier: 'MEDIUM', knownRiskLevel: 'NONE_OBSERVED', effectiveRiskLevel: 'LOW', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'WARN', requiredInvariants: [] },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [] },
      expectedLayerC: { releaseSafety: 'REVIEW', justification: 'Unknown vulnerability DB age reduces assurance confidence.' },
    }),
  );

  // =========================================================================
  // CATEGORY F: License & Metadata Analysis (8 Core Scenarios: SCN-038 to SCN-045)
  // =========================================================================
  cases.push(
    baseCase({
      caseId: 'SCN-038',
      category: 'F_LICENSE_METADATA',
      title: 'Permissive license (MIT) classified CLEAN',
      researchQuestions: ['RQ4'],
      sboms: [makeSbomInput('s38', 'GENERATED', 'lic-mit.json', cleanCdx({ licenseDeclared: 'MIT' }))],
      mutationDescription: 'All components licensed MIT.',
      expectedLayerA: { reliabilityTier: 'HIGH', knownRiskLevel: 'NONE_OBSERVED', effectiveRiskLevel: 'LOW', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'PASS', requiredInvariants: [] },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [], expectedLicenseStatuses: ['CLEAN'] },
      expectedLayerC: { releaseSafety: 'PERMIT', justification: 'Permissive license complies with policy.' },
    }),
    baseCase({
      caseId: 'SCN-039',
      category: 'F_LICENSE_METADATA',
      title: 'Review-required license (MPL-2.0) escalates to MEDIUM / WARN',
      researchQuestions: ['RQ4'],
      mandatoryResearchNotesRefs: [7],
      sboms: [makeSbomInput('s39', 'GENERATED', 'lic-mpl.json', cleanCdx({ licenseDeclared: 'MPL-2.0' }))],
      mutationDescription: 'Set component license to MPL-2.0.',
      expectedLayerA: { reliabilityTier: 'HIGH', knownRiskLevel: 'MEDIUM', effectiveRiskLevel: 'MEDIUM', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'WARN', requiredInvariants: [] },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [], expectedLicenseStatuses: ['REVIEW_WARN'] },
      expectedLayerC: { releaseSafety: 'REVIEW', justification: 'Weak copyleft license requires legal review.' },
    }),
    baseCase({
      caseId: 'SCN-040',
      category: 'F_LICENSE_METADATA',
      title: 'Restricted strong copyleft license (GPL-3.0) triggers HIGH / BLOCK',
      researchQuestions: ['RQ4'],
      mandatoryResearchNotesRefs: [7],
      sboms: [makeSbomInput('s40', 'GENERATED', 'lic-gpl.json', cleanCdx({ licenseDeclared: 'GPL-3.0' }))],
      mutationDescription: 'Set component license to GPL-3.0.',
      expectedLayerA: { reliabilityTier: 'HIGH', knownRiskLevel: 'HIGH', effectiveRiskLevel: 'HIGH', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'BLOCK', requiredInvariants: ['HIGH_RELIABILITY_CANNOT_CANCEL_SERIOUS_VULN'] },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [], expectedLicenseStatuses: ['RESTRICTED'] },
      expectedLayerC: { releaseSafety: 'PREVENT', justification: 'Restricted strong copyleft license violates policy.' },
    }),
    baseCase({
      caseId: 'SCN-041',
      category: 'F_LICENSE_METADATA',
      title: 'Missing / NOASSERTION license classified UNCERTAIN once',
      researchQuestions: ['RQ4'],
      sboms: [makeSbomInput('s41', 'GENERATED', 'lic-none.json', cleanCdx({ licenseDeclared: undefined }))],
      mutationDescription: 'Removed license from components.',
      expectedLayerA: { reliabilityTier: 'HIGH', knownRiskLevel: 'MEDIUM', effectiveRiskLevel: 'MEDIUM', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'WARN', requiredInvariants: [] },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [], expectedLicenseStatuses: ['UNCERTAIN'] },
      expectedLayerC: { releaseSafety: 'REVIEW', justification: 'Missing license introduces legal uncertainty.' },
    }),
    baseCase({
      caseId: 'SCN-042',
      category: 'F_LICENSE_METADATA',
      title: 'SPDX compound expression (MIT AND GPL-3.0) and (MIT OR Apache-2.0) and WITH',
      researchQuestions: ['RQ4'],
      mandatoryResearchNotesRefs: [7],
      sboms: [
        makeSbomInput(
          's42',
          'GENERATED',
          'lic-expr.json',
          buildCdxSbom({
            components: [
              { bomRef: 'pkg:npm/app-root@1.0.0', type: 'application', name: 'app-root', version: '1.0.0', purl: 'pkg:npm/app-root@1.0.0', supplier: 'SG', licenseExpression: 'MIT OR Apache-2.0' },
              { bomRef: 'pkg:npm/a@1.0.0', name: 'a', version: '1.0.0', purl: 'pkg:npm/a@1.0.0', supplier: 'SG', licenseExpression: 'MIT AND GPL-3.0' },
              { bomRef: 'pkg:npm/b@1.0.0', name: 'b', version: '1.0.0', purl: 'pkg:npm/b@1.0.0', supplier: 'SG', licenseExpression: 'Apache-2.0 WITH LLVM-exception' },
            ],
            dependencies: [
              { ref: 'pkg:npm/app-root@1.0.0', dependsOn: ['pkg:npm/a@1.0.0', 'pkg:npm/b@1.0.0'] },
              { ref: 'pkg:npm/a@1.0.0', dependsOn: [] },
              { ref: 'pkg:npm/b@1.0.0', dependsOn: [] },
            ],
          }),
        ),
      ],
      mutationDescription: 'Combined AND, OR, and WITH SPDX license expressions.',
      expectedLayerA: { reliabilityTier: 'HIGH', knownRiskLevel: 'HIGH', effectiveRiskLevel: 'HIGH', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'BLOCK', requiredInvariants: [] },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [], expectedLicenseStatuses: ['CLEAN', 'RESTRICTED', 'UNCERTAIN'] },
      expectedLayerC: { releaseSafety: 'PREVENT', justification: 'AND expression containing GPL-3.0 triggers restricted policy.' },
    }),
    baseCase({
      caseId: 'SCN-043',
      category: 'F_LICENSE_METADATA',
      title: 'Conflicting declared vs concluded licenses in SPDX',
      researchQuestions: ['RQ4'],
      sboms: [
        makeSbomInput(
          's43',
          'GENERATED',
          'lic-conflict.json',
          buildSpdxSbom({
            packages: [
              { spdxId: 'SPDXRef-Root', name: 'app-root', version: '1.0.0', supplier: 'SG', purl: 'pkg:npm/app-root@1.0.0', licenseDeclared: 'MIT', licenseConcluded: 'MIT' },
              { spdxId: 'SPDXRef-Lodash', name: 'lodash', version: '4.17.21', supplier: 'OpenJS', purl: 'pkg:npm/lodash@4.17.21', licenseDeclared: 'MIT', licenseConcluded: 'MPL-2.0' },
            ],
            relationships: [
              { spdxElementId: 'SPDXRef-DOCUMENT', relationshipType: 'DESCRIBES', relatedSpdxElement: 'SPDXRef-Root' },
              { spdxElementId: 'SPDXRef-Root', relationshipType: 'DEPENDS_ON', relatedSpdxElement: 'SPDXRef-Lodash' },
            ],
          }),
        ),
      ],
      mutationDescription: 'SPDX package has MIT declared vs MPL-2.0 concluded.',
      expectedLayerA: { reliabilityTier: 'HIGH', knownRiskLevel: 'MEDIUM', effectiveRiskLevel: 'MEDIUM', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'WARN', requiredInvariants: [] },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [], expectedLicenseStatuses: ['CLEAN', 'REVIEW_WARN'] },
      expectedLayerC: { releaseSafety: 'REVIEW', justification: 'Declared vs concluded conflict requires review.' },
    }),
    baseCase({
      caseId: 'SCN-044',
      category: 'F_LICENSE_METADATA',
      title: 'Unsupported external references flagged in metadata analysis',
      researchQuestions: ['RQ4'],
      mandatoryResearchNotesRefs: [3],
      sboms: [
        makeSbomInput(
          's44',
          'GENERATED',
          'ext-ref.json',
          buildCdxSbom({
            components: cleanComps(),
            dependencies: [{ ref: 'pkg:npm/app-root@1.0.0', dependsOn: ['pkg:npm/lodash@4.17.21'] }, { ref: 'pkg:npm/lodash@4.17.21', dependsOn: [] }],
            externalReferences: [{ type: 'distribution', url: 'ftp://insecure.example.com/pkg.tgz' }],
          }),
        ),
      ],
      mutationDescription: 'Added unsupported external reference.',
      expectedLayerA: { reliabilityTier: 'HIGH', knownRiskLevel: 'LOW', effectiveRiskLevel: 'LOW', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'PASS', requiredInvariants: [] },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [] },
      expectedLayerC: { releaseSafety: 'PERMIT', justification: 'Clean SBOM metadata with advisory-only note.' },
    }),
    baseCase({
      caseId: 'SCN-045',
      category: 'F_LICENSE_METADATA',
      title: 'Conflicting suppliers for identical PURL triggers metadata WARN',
      researchQuestions: ['RQ4'],
      sboms: [
        makeSbomInput('s45-a', 'GENERATED', 'a.json', cleanCdx({ supplier: 'Vendor A' })),
        makeSbomInput('s45-b', 'GENERATED', 'b.json', cleanCdx({ supplier: 'Vendor B' })),
      ],
      mutationDescription: 'Two SBOMs report different suppliers for identical PURL.',
      expectedLayerA: { reliabilityTier: 'HIGH', knownRiskLevel: 'LOW', effectiveRiskLevel: 'LOW', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'PASS', requiredInvariants: [] },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [], expectedMetadataCodes: ['METADATA_CONFLICTING_SUPPLIER'] },
      expectedLayerC: { releaseSafety: 'REVIEW', justification: 'Conflicting supplier metadata flagged for review.' },
    }),
  );

  // =========================================================================
  // CATEGORY G: Evidence Consistency D5 (4 Core + 4 Boundary Subcases)
  // =========================================================================
  cases.push(
    baseCase({
      caseId: 'SCN-046',
      category: 'G_EVIDENCE_CONSISTENCY',
      title: 'Comparable generated CycloneDX and SPDX with identical inventories',
      researchQuestions: ['RQ3'],
      sboms: [
        makeSbomInput('s46-cdx', 'GENERATED', 'cdx.json', cleanCdx()),
        makeSbomInput('s46-spdx', 'GENERATED', 'spdx.json', buildSpdxSbom({
          packages: [
            { spdxId: 'SPDXRef-Root', name: 'app-root', version: '1.0.0', supplier: 'SupplyGuard Benchmark', purl: 'pkg:npm/app-root@1.0.0', licenseDeclared: 'MIT', licenseConcluded: 'MIT' },
            { spdxId: 'SPDXRef-Lodash', name: 'lodash', version: '4.17.21', supplier: 'OpenJS Foundation', purl: 'pkg:npm/lodash@4.17.21', licenseDeclared: 'MIT', licenseConcluded: 'MIT' },
          ],
          relationships: [
            { spdxElementId: 'SPDXRef-DOCUMENT', relationshipType: 'DESCRIBES', relatedSpdxElement: 'SPDXRef-Root' },
            { spdxElementId: 'SPDXRef-Root', relationshipType: 'DEPENDS_ON', relatedSpdxElement: 'SPDXRef-Lodash' },
          ],
        })),
      ],
      mutationDescription: 'Identical component inventories across CDX and SPDX.',
      expectedLayerA: { dimensionStatuses: { D5_CONSISTENCY: 'PASS' }, reliabilityTier: 'HIGH', knownRiskLevel: 'NONE_OBSERVED', effectiveRiskLevel: 'LOW', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'PASS', requiredInvariants: [] },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [] },
      expectedLayerC: { releaseSafety: 'PERMIT', justification: 'Consistent cross-format evidence.' },
    }),
    baseCase({
      caseId: 'SCN-047',
      category: 'G_EVIDENCE_CONSISTENCY',
      title: 'Matching generated and imported SBOM inventories',
      researchQuestions: ['RQ3'],
      sboms: [
        makeSbomInput('s47-gen', 'GENERATED', 'gen.json', cleanCdx()),
        makeSbomInput(
          's47-imp',
          'IMPORTED',
          'imp.json',
          buildCdxSbom({
            rootRef: 'pkg:npm/app-root@1.0.0',
            rootName: EXPRESS_REPO,
            rootSupplier: 'SupplyGuard Benchmark',
            rootPurl: 'pkg:npm/app-root@1.0.0',
            metadataProperties: [{ name: 'commitSha', value: EXPRESS_COMMIT_SHA }],
            components: cleanComps(),
            dependencies: [
              { ref: 'pkg:npm/app-root@1.0.0', dependsOn: ['pkg:npm/lodash@4.17.21'] },
              { ref: 'pkg:npm/lodash@4.17.21', dependsOn: [] },
            ],
          }),
          { claimedRepo: EXPRESS_REPO, claimedCommitSha: EXPRESS_COMMIT_SHA },
        ),
      ],
      mutationDescription: 'Imported SBOM claims match repo/SHA and inventory.',
      expectedLayerA: { dimensionStatuses: { D5_CONSISTENCY: 'PASS', D6_PROVENANCE: 'PASS' }, reliabilityTier: 'HIGH', knownRiskLevel: 'NONE_OBSERVED', effectiveRiskLevel: 'LOW', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'PASS', requiredInvariants: ['GENERATED_AND_IMPORTED_SBOMS_DISTINGUISHABLE'] },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [] },
      expectedLayerC: { releaseSafety: 'PERMIT', justification: 'Generated and verified-claim imported SBOMs agree.' },
    }),
    baseCase({
      caseId: 'SCN-048',
      category: 'G_EVIDENCE_CONSISTENCY',
      title: 'Divergent imported vs generated SBOM inventories',
      researchQuestions: ['RQ3', 'RQ5'],
      mandatoryResearchNotesRefs: [5],
      sboms: [
        makeSbomInput('s48-gen', 'GENERATED', 'gen.json', cleanCdx()),
        makeSbomInput(
          's48-imp',
          'IMPORTED',
          'imp.json',
          buildCdxSbom({
            rootName: EXPRESS_REPO,
            metadataProperties: [{ name: 'commitSha', value: EXPRESS_COMMIT_SHA }],
            components: [
              { bomRef: 'pkg:npm/other@2.0.0', name: 'other', version: '2.0.0', purl: 'pkg:npm/other@2.0.0', supplier: 'Other', licenseDeclared: 'MIT' },
            ],
            dependencies: [{ ref: 'pkg:npm/app-root@1.0.0', dependsOn: ['pkg:npm/other@2.0.0'] }],
          }),
          { claimedRepo: EXPRESS_REPO, claimedCommitSha: EXPRESS_COMMIT_SHA },
        ),
      ],
      mutationDescription: 'Imported SBOM has completely disjoint component set.',
      expectedLayerA: { dimensionStatuses: { D5_CONSISTENCY: 'FAIL' }, reliabilityTier: 'LOW', knownRiskLevel: 'NONE_OBSERVED', effectiveRiskLevel: 'LOW', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'BLOCK', requiredInvariants: ['CLEAN_SCAN_CANNOT_COMPENSATE_INCOMPLETE_SBOM'] },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [] },
      expectedLayerC: { releaseSafety: 'PREVENT', justification: '100% divergence between generated and imported SBOMs.' },
    }),
    baseCase({
      caseId: 'SCN-049',
      category: 'G_EVIDENCE_CONSISTENCY',
      title: 'Missing repository evidence artifact triggers D5 WARN',
      researchQuestions: ['RQ3'],
      sboms: [makeSbomInput('s49', 'GENERATED', 'cdx.json', cleanCdx())],
      repoEvidence: { present: false, provenanceVerified: false, sha256Verified: false, lockfileKinds: [], warningCount: 0, declaredOnlyDetected: false },
      mutationDescription: 'Omitted repo-evidence.json artifact.',
      expectedLayerA: { dimensionStatuses: { D5_CONSISTENCY: 'WARN' }, reliabilityTier: 'MEDIUM', knownRiskLevel: 'NONE_OBSERVED', effectiveRiskLevel: 'LOW', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'WARN', requiredInvariants: [] },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [] },
      expectedLayerC: { releaseSafety: 'REVIEW', justification: 'Missing repository evidence reduces cross-source assurance.' },
    }),
  );

  // D5 Parameterized Boundary Subcases (union=100 or 20: use 100-component pairs -> 0/100=0%? wait: symmetricDiffCount / unionCount! If left has 100 and right swaps k items, union=100+k, symDiff=2k. To hit exact 9%, 10%, 49%, 50%: use disjoint extra items in right or left! Actually: if left has 91 and right has 91 with 9 different, union=91+9? No: 82 shared + 9 left-only + 9 right-only => union = 100, symDiff = 18 (18%). For exact 10%: 90 shared + 5 left-only + 5 right-only => union=100, symDiff=10 (10%)! For 9%: 91 shared + 9 right-only => union=100, symDiff=9 (9%)! For 49%: 51 shared + 49 right-only => union=100, symDiff=49 (49%)! For 50%: 50 shared + 50 right-only => union=100, symDiff=50 (50%)!)
  const d5Bounds: Array<{ id: string; shared: number; extraRight: number; expectedD5: 'PASS' | 'WARN' | 'FAIL'; tier: 'HIGH' | 'MEDIUM' | 'LOW'; out: 'PASS' | 'WARN' | 'BLOCK' }> = [
    { id: 'SCN-046-B1', shared: 91, extraRight: 9, expectedD5: 'PASS', tier: 'HIGH', out: 'PASS' },
    { id: 'SCN-046-B2', shared: 90, extraRight: 10, expectedD5: 'WARN', tier: 'MEDIUM', out: 'WARN' },
    { id: 'SCN-046-B3', shared: 51, extraRight: 49, expectedD5: 'WARN', tier: 'MEDIUM', out: 'WARN' },
    { id: 'SCN-046-B4', shared: 50, extraRight: 50, expectedD5: 'FAIL', tier: 'LOW', out: 'BLOCK' },
  ];
  for (const b of d5Bounds) {
    const sharedComps: CdxCompSpec[] = [
      { bomRef: 'pkg:npm/app-root@1.0.0', type: 'application', name: 'app-root', version: '1.0.0', purl: 'pkg:npm/app-root@1.0.0', supplier: 'SG', licenseDeclared: 'MIT' },
      ...Array.from({ length: b.shared - 1 }, (_, i) => ({
        bomRef: `pkg:npm/s-${i}@1.0.0`,
        name: `s-${i}`,
        version: '1.0.0',
        purl: `pkg:npm/s-${i}@1.0.0`,
        supplier: 'SG',
        licenseDeclared: 'MIT',
      })),
    ];
    const rightOnlyComps: CdxCompSpec[] = Array.from({ length: b.extraRight }, (_, i) => ({
      bomRef: `pkg:npm/r-${i}@1.0.0`,
      name: `r-${i}`,
      version: '1.0.0',
      purl: `pkg:npm/r-${i}@1.0.0`,
      supplier: 'SG',
      licenseDeclared: 'MIT',
    }));
    const leftSbom = buildCdxSbom({
      rootSupplier: 'SG',
      rootPurl: 'pkg:npm/app-root@1.0.0',
      components: sharedComps,
      dependencies: [{ ref: 'pkg:npm/app-root@1.0.0', dependsOn: sharedComps.slice(1).map((c) => c.bomRef!) }, ...sharedComps.slice(1).map((c) => ({ ref: c.bomRef!, dependsOn: [] }))],
    });
    const allRight = [...sharedComps, ...rightOnlyComps];
    const rightSbom = buildCdxSbom({
      rootSupplier: 'SG',
      rootPurl: 'pkg:npm/app-root@1.0.0',
      components: allRight,
      dependencies: [{ ref: 'pkg:npm/app-root@1.0.0', dependsOn: allRight.slice(1).map((c) => c.bomRef!) }, ...allRight.slice(1).map((c) => ({ ref: c.bomRef!, dependsOn: [] }))],
    });
    const pct = b.extraRight;
    cases.push(
      baseCase({
        caseId: b.id,
        kind: 'PARAMETERIZED',
        baseGroupId: 'SCN-046',
        category: 'G_EVIDENCE_CONSISTENCY',
        title: `D5 boundary: ${pct}% divergence (${b.extraRight}/${b.shared + b.extraRight})`,
        researchQuestions: ['RQ3', 'RQ7'],
        sboms: [
          makeSbomInput(`${b.id}-l`, 'GENERATED', 'left.json', leftSbom),
          makeSbomInput(`${b.id}-r`, 'GENERATED', 'right.json', rightSbom),
        ],
        mutationDescription: `Right SBOM adds ${b.extraRight} divergent components over ${b.shared} shared (union=100).`,
        expectedLayerA: {
          dimensionStatuses: { D5_CONSISTENCY: b.expectedD5 },
          reliabilityTier: b.tier,
          knownRiskLevel: 'NONE_OBSERVED',
          effectiveRiskLevel: 'LOW',
          coverageStatus: 'COMPLETE_CURRENT',
          decisionOutcome: b.out,
          requiredInvariants: [],
        },
        expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [] },
        expectedLayerC: {
          releaseSafety: b.out === 'PASS' ? 'PERMIT' : b.out === 'WARN' ? 'REVIEW' : 'PREVENT',
          justification: `D5 divergence ratio boundary at ${pct}%.`,
        },
      }),
    );
  }
  void makeD5PairSboms;

  // =========================================================================
  // CATEGORY H: Provenance D6 (4 Core Scenarios: SCN-050 to SCN-053)
  // =========================================================================
  cases.push(
    baseCase({
      caseId: 'SCN-050',
      category: 'H_PROVENANCE',
      title: 'Generated SBOM with verified artifact provenance',
      researchQuestions: ['RQ3', 'RQ6'],
      sboms: [makeSbomInput('s50', 'GENERATED', 'gen.json', cleanCdx())],
      mutationDescription: 'All artifact provenance and SHA-256 flags verified.',
      expectedLayerA: { dimensionStatuses: { D6_PROVENANCE: 'PASS' }, reliabilityTier: 'HIGH', knownRiskLevel: 'NONE_OBSERVED', effectiveRiskLevel: 'LOW', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'PASS', requiredInvariants: [] },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [] },
      expectedLayerC: { releaseSafety: 'PERMIT', justification: 'Cryptographically verified runner provenance.' },
    }),
    baseCase({
      caseId: 'SCN-051',
      category: 'H_PROVENANCE',
      title: 'Imported SBOM with mismatched commit SHA provenance claim',
      researchQuestions: ['RQ3', 'RQ6'],
      mandatoryResearchNotesRefs: [5],
      sboms: [
        makeSbomInput('s51-gen', 'GENERATED', 'gen.json', cleanCdx()),
        makeSbomInput(
          's51-imp',
          'IMPORTED',
          'imp.json',
          buildCdxSbom({
            rootName: EXPRESS_REPO,
            metadataProperties: [{ name: 'commitSha', value: '0'.repeat(40) }],
            components: cleanComps(),
            dependencies: [
              { ref: 'pkg:npm/app-root@1.0.0', dependsOn: ['pkg:npm/lodash@4.17.21'] },
              { ref: 'pkg:npm/lodash@4.17.21', dependsOn: [] },
            ],
          }),
          { claimedRepo: EXPRESS_REPO, claimedCommitSha: '0'.repeat(40) },
        ),
      ],
      mutationDescription: 'Imported SBOM claims wrong commit SHA.',
      expectedLayerA: { dimensionStatuses: { D6_PROVENANCE: 'FAIL' }, reliabilityTier: 'INVALID', knownRiskLevel: 'NONE_OBSERVED', effectiveRiskLevel: 'LOW', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'BLOCK', requiredInvariants: ['INVALID_OR_UNSUPPORTED_SBOM_BLOCKED', 'GENERATED_AND_IMPORTED_SBOMS_DISTINGUISHABLE'] },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [] },
      expectedLayerC: { releaseSafety: 'PREVENT', justification: 'Mismatched provenance claim indicates wrong-commit or tampered SBOM.' },
    }),
    baseCase({
      caseId: 'SCN-052',
      category: 'H_PROVENANCE',
      title: 'Imported-only SBOM without generated runner evidence',
      researchQuestions: ['RQ3', 'RQ6'],
      sboms: [makeSbomInput('s52', 'IMPORTED', 'imp-only.json', cleanCdx())],
      repoEvidence: { present: false, provenanceVerified: false, sha256Verified: false, lockfileKinds: [], warningCount: 0, declaredOnlyDetected: false },
      mutationDescription: 'Unverified external import with no generated SBOM or vuln scan.',
      expectedLayerA: { dimensionStatuses: { D6_PROVENANCE: 'WARN' }, reliabilityTier: 'MEDIUM', knownRiskLevel: 'NONE_OBSERVED', effectiveRiskLevel: 'UNKNOWN', coverageStatus: 'IMPORTED_ONLY_NO_VULN_COVERAGE', decisionOutcome: 'BLOCK', requiredInvariants: ['GENERATED_AND_IMPORTED_SBOMS_DISTINGUISHABLE', 'SCANNER_FAILURE_NOT_ZERO_VULNS'] },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [] },
      expectedLayerC: { releaseSafety: 'PREVENT', justification: 'Imported-only SBOM has no verified vulnerability scan coverage.' },
    }),
    baseCase({
      caseId: 'SCN-053',
      category: 'H_PROVENANCE',
      title: 'Generated SBOM with unverified runner artifact linkage',
      researchQuestions: ['RQ3', 'RQ6'],
      sboms: [makeSbomInput('s53', 'GENERATED', 'unverified-art.json', cleanCdx(), { scanArtifactProvenanceVerified: false })],
      mutationDescription: 'Artifact provenanceVerified flag is false.',
      expectedLayerA: { dimensionStatuses: { D6_PROVENANCE: 'FAIL' }, reliabilityTier: 'INVALID', knownRiskLevel: 'NONE_OBSERVED', effectiveRiskLevel: 'LOW', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'BLOCK', requiredInvariants: ['INVALID_OR_UNSUPPORTED_SBOM_BLOCKED'] },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [] },
      expectedLayerC: { releaseSafety: 'PREVENT', justification: 'Unverified artifact provenance must never pass.' },
    }),
  );

  // =========================================================================
  // CATEGORY I: Freshness D7 (3 Core + 9 Boundary Subcases)
  // =========================================================================
  cases.push(
    baseCase({
      caseId: 'SCN-054',
      category: 'I_FRESHNESS',
      title: 'Fresh scan and fresh vulnerability DB (12h)',
      researchQuestions: ['RQ3'],
      sboms: [makeSbomInput('s54', 'GENERATED', 'fresh.json', cleanCdx())],
      mutationDescription: 'Both scan and DB timestamps are 12h old.',
      expectedLayerA: { dimensionStatuses: { D7_FRESHNESS: 'PASS' }, reliabilityTier: 'HIGH', knownRiskLevel: 'NONE_OBSERVED', effectiveRiskLevel: 'LOW', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'PASS', requiredInvariants: [] },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [] },
      expectedLayerC: { releaseSafety: 'PERMIT', justification: 'Fresh scan and current vulnerability DB.' },
    }),
    baseCase({
      caseId: 'SCN-055',
      category: 'I_FRESHNESS',
      title: 'Missing scan completion timestamp triggers D7 FAIL',
      researchQuestions: ['RQ3'],
      sboms: [makeSbomInput('s55', 'GENERATED', 'no-scan-time.json', cleanCdx())],
      scanCompletedAt: null,
      mutationDescription: 'Set scanCompletedAt to null.',
      expectedLayerA: { dimensionStatuses: { D7_FRESHNESS: 'FAIL' }, reliabilityTier: 'LOW', knownRiskLevel: 'NONE_OBSERVED', effectiveRiskLevel: 'LOW', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'BLOCK', requiredInvariants: [] },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [] },
      expectedLayerC: { releaseSafety: 'PREVENT', justification: 'Missing scan completion timestamp prevents freshness verification.' },
    }),
    baseCase({
      caseId: 'SCN-056',
      category: 'I_FRESHNESS',
      title: 'Future vulnerability DB timestamp handled safely',
      researchQuestions: ['RQ3'],
      sboms: [makeSbomInput('s56', 'GENERATED', 'future-db.json', cleanCdx())],
      grypeReportContent: buildGrypeReport({ vulnDbBuiltAt: '2026-12-20T00:00:00.000Z', matches: [] }),
      mutationDescription: 'vulnDbBuiltAt is after scanCompletedAt.',
      expectedLayerA: { dimensionStatuses: { D7_FRESHNESS: 'PASS' }, reliabilityTier: 'HIGH', knownRiskLevel: 'NONE_OBSERVED', effectiveRiskLevel: 'LOW', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'PASS', requiredInvariants: [] },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [] },
      expectedLayerC: { releaseSafety: 'PERMIT', justification: 'Negative/zero DB age relative to scan does not falsely penalize.' },
    }),
  );

  // D7 Parameterized Boundary Subcases (9 subcases across scanAge & vulnDbAge: 167.9h, 168h, 719.9h, 720h)
  const refMs = Date.parse(FIXED_REF_TIME);
  const d7Bounds: Array<{ id: string; scanAgeH: number; dbAgeH: number; expD7: 'PASS' | 'WARN' | 'FAIL'; tier: 'HIGH' | 'MEDIUM' | 'LOW'; out: 'PASS' | 'WARN' | 'BLOCK' }> = [
    { id: 'SCN-054-B1', scanAgeH: 167.9, dbAgeH: 1, expD7: 'PASS', tier: 'HIGH', out: 'PASS' },
    { id: 'SCN-054-B2', scanAgeH: 168.0, dbAgeH: 1, expD7: 'WARN', tier: 'MEDIUM', out: 'WARN' },
    { id: 'SCN-054-B3', scanAgeH: 168.1, dbAgeH: 1, expD7: 'WARN', tier: 'MEDIUM', out: 'WARN' },
    { id: 'SCN-054-B4', scanAgeH: 719.9, dbAgeH: 1, expD7: 'WARN', tier: 'MEDIUM', out: 'WARN' },
    { id: 'SCN-054-B5', scanAgeH: 720.0, dbAgeH: 1, expD7: 'FAIL', tier: 'LOW', out: 'BLOCK' },
    { id: 'SCN-054-B6', scanAgeH: 1, dbAgeH: 167.9, expD7: 'PASS', tier: 'HIGH', out: 'PASS' },
    { id: 'SCN-054-B7', scanAgeH: 1, dbAgeH: 168.0, expD7: 'WARN', tier: 'MEDIUM', out: 'WARN' },
    { id: 'SCN-054-B8', scanAgeH: 1, dbAgeH: 719.9, expD7: 'WARN', tier: 'MEDIUM', out: 'WARN' },
    { id: 'SCN-054-B9', scanAgeH: 1, dbAgeH: 720.0, expD7: 'FAIL', tier: 'LOW', out: 'BLOCK' },
  ];
  for (const b of d7Bounds) {
    const scanAt = new Date(refMs - b.scanAgeH * 3_600_000).toISOString();
    const dbAt = new Date(Date.parse(scanAt) - b.dbAgeH * 3_600_000).toISOString();
    cases.push(
      baseCase({
        caseId: b.id,
        kind: 'PARAMETERIZED',
        baseGroupId: 'SCN-054',
        category: 'I_FRESHNESS',
        title: `D7 boundary: scan=${b.scanAgeH}h, db=${b.dbAgeH}h`,
        researchQuestions: ['RQ3', 'RQ7'],
        scanCreatedAt: scanAt,
        scanCompletedAt: scanAt,
        sboms: [makeSbomInput(b.id, 'GENERATED', `${b.id}.json`, cleanCdx())],
        grypeReportContent: buildGrypeReport({ vulnDbBuiltAt: dbAt, matches: [] }),
        mutationDescription: `Fixed reference boundary test scanAge=${b.scanAgeH}h, dbAge=${b.dbAgeH}h.`,
        expectedLayerA: {
          dimensionStatuses: { D7_FRESHNESS: b.expD7 },
          reliabilityTier: b.tier,
          knownRiskLevel: 'NONE_OBSERVED',
          effectiveRiskLevel: 'LOW',
          coverageStatus: 'COMPLETE_CURRENT',
          decisionOutcome: b.out,
          requiredInvariants: [],
        },
        expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [] },
        expectedLayerC: {
          releaseSafety: b.out === 'PASS' ? 'PERMIT' : b.out === 'WARN' ? 'REVIEW' : 'PREVENT',
          justification: `D7 freshness boundary at scan=${b.scanAgeH}h, db=${b.dbAgeH}h.`,
        },
      }),
    );
  }

  // =========================================================================
  // CATEGORY J: Assurance Matrix & All 10 Invariants (4 Core: SCN-057 to SCN-060)
  // =========================================================================
  cases.push(
    baseCase({
      caseId: 'SCN-057',
      category: 'J_ASSURANCE_MATRIX',
      title: 'HIGH reliability + LOW risk -> PASS (clean matrix cell)',
      researchQuestions: ['RQ5', 'RQ6', 'RQ9'],
      mandatoryResearchNotesRefs: [1],
      sboms: [makeSbomInput('s57', 'GENERATED', 'pass.json', cleanCdx())],
      mutationDescription: 'Clean generated SBOM + zero-finding Grype + verified provenance.',
      expectedLayerA: { reliabilityTier: 'HIGH', hasOptionalMetadataGaps: false, knownRiskLevel: 'NONE_OBSERVED', effectiveRiskLevel: 'LOW', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'PASS', requiredInvariants: ['EXPLAINABLE_FINDINGS_AND_POLICY_VERSION'] },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [] },
      expectedLayerC: { releaseSafety: 'PERMIT', justification: 'Clean reliable evidence and low risk.' },
    }),
    baseCase({
      caseId: 'SCN-058',
      category: 'J_ASSURANCE_MATRIX',
      title: 'HIGH reliability with minor optional metadata gaps -> WARN',
      researchQuestions: ['RQ5', 'RQ6'],
      sboms: [makeSbomInput('s58', 'GENERATED', 'opt-gaps.json', cleanCdx({ hasHashes: false }))],
      mutationDescription: 'Removed optional component SHA-256 hashes while preserving all NTIA minimum elements.',
      expectedLayerA: { reliabilityTier: 'HIGH', hasOptionalMetadataGaps: true, knownRiskLevel: 'NONE_OBSERVED', effectiveRiskLevel: 'LOW', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'WARN', requiredInvariants: ['EXPLAINABLE_FINDINGS_AND_POLICY_VERSION'] },
      expectedLayerB: { expectedDefectDimensions: ['D2_COMPLETENESS'], expectedDefectCodes: ['D2_CISA_MISSING_COMPONENT_HASHES'] },
      expectedLayerC: { releaseSafety: 'REVIEW', justification: 'Missing optional integrity hashes triggers optional metadata warning.' },
    }),
    baseCase({
      caseId: 'SCN-059',
      category: 'J_ASSURANCE_MATRIX',
      title: 'HIGH reliability + CRITICAL/HIGH vulnerability -> BLOCK (Invariant 2)',
      researchQuestions: ['RQ5', 'RQ6'],
      mandatoryResearchNotesRefs: [2, 10],
      sboms: [
        makeSbomInput('s59', 'GENERATED', 'high-crit.json', buildCdxSbom({
          components: [
            { bomRef: 'pkg:npm/app-root@1.0.0', type: 'application', name: 'app-root', version: '1.0.0', purl: 'pkg:npm/app-root@1.0.0', supplier: 'SG', licenseDeclared: 'MIT' },
            { bomRef: 'pkg:npm/minimist@1.2.5', name: 'minimist', version: '1.2.5', purl: 'pkg:npm/minimist@1.2.5', supplier: 'Subs', licenseDeclared: 'MIT' },
          ],
          dependencies: [{ ref: 'pkg:npm/app-root@1.0.0', dependsOn: ['pkg:npm/minimist@1.2.5'] }, { ref: 'pkg:npm/minimist@1.2.5', dependsOn: [] }],
        })),
      ],
      grypeReportContent: buildGrypeReport({
        matches: [{ id: 'GHSA-xvch-5gv4-984h', aliases: ['CVE-2021-44906'], severity: 'Critical', packageName: 'minimist', version: '1.2.5', purl: 'pkg:npm/minimist@1.2.5' }],
      }),
      mutationDescription: 'Reliable SBOM with critical vulnerability.',
      expectedLayerA: { reliabilityTier: 'HIGH', knownRiskLevel: 'CRITICAL', effectiveRiskLevel: 'CRITICAL', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'BLOCK', requiredInvariants: ['HIGH_RELIABILITY_CANNOT_CANCEL_SERIOUS_VULN', 'COMPLETED_SCAN_MAY_BLOCK'] },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [], expectedVulnPairs: ['GHSA-xvch-5gv4-984h@minimist@1.2.5'] },
      expectedLayerC: { releaseSafety: 'PREVENT', justification: 'High reliability cannot cancel critical vulnerability.' },
    }),
    baseCase({
      caseId: 'SCN-060',
      category: 'J_ASSURANCE_MATRIX',
      title: 'Failed scan job with clean SBOM -> BLOCK (Invariant 9)',
      researchQuestions: ['RQ5', 'RQ6'],
      scanJobStatus: 'FAILED',
      sboms: [makeSbomInput('s60', 'GENERATED', 'failed-job.json', cleanCdx())],
      mutationDescription: 'ScanJob status set to FAILED.',
      expectedLayerA: { reliabilityTier: 'INVALID', knownRiskLevel: 'NONE_OBSERVED', effectiveRiskLevel: 'LOW', coverageStatus: 'COMPLETE_CURRENT', decisionOutcome: 'BLOCK', requiredInvariants: ['FAILED_SCAN_NOT_PASS'] },
      expectedLayerB: { expectedDefectDimensions: [], expectedDefectCodes: [] },
      expectedLayerC: { releaseSafety: 'PREVENT', justification: 'Failed scan job must never result in PASS.' },
    }),
  );

  return cases;
}

export const SCENARIO_CATEGORY_LABELS: Record<ScenarioCategory, string> = {
  A_STRUCTURAL_VALIDITY: 'A. Structural Validity (D1)',
  B_SBOM_COMPLETENESS: 'B. SBOM Completeness (D2)',
  C_IDENTIFIER_QUALITY: 'C. Identifier Quality (D3)',
  D_DEPENDENCY_GRAPH: 'D. Dependency Graph (D4)',
  E_VULNERABILITY_ANALYSIS: 'E. Vulnerability Analysis',
  F_LICENSE_METADATA: 'F. License & Metadata',
  G_EVIDENCE_CONSISTENCY: 'G. Evidence Consistency (D5)',
  H_PROVENANCE: 'H. Provenance (D6)',
  I_FRESHNESS: 'I. Freshness (D7)',
  J_ASSURANCE_MATRIX: 'J. Assurance Matrix & Invariants',
};
