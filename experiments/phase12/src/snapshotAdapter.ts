import { createHash, randomUUID } from 'node:crypto';
import { PHASE12_POLICY_V2_RULES } from './policyV2.js';
import { computePolicyRulesSha256 } from '../../../backend/src/lib/policyHash.js';
import {
  ASSURANCE_ALGORITHM_VERSION,
  SNAPSHOT_SCHEMA_VERSION,
  buildReconciledInventory,
  compareSbomInventories,
  evaluateAssuranceFromSnapshot,
  isD5CompatiblePair,
  replayAssuranceDecision,
  resolveEffectivePolicy,
  type AssuranceInputSnapshot,
  type PureAssuranceOutput,
  type SnapshotD5Pair,
  type SnapshotPhase8Analyzer,
  type SnapshotSbom,
} from '../../../backend/src/services/assurance.service.js';
import {
  evaluateComponentLicenses,
  extractLicenseRules,
} from '../../../backend/src/services/licenseAnalysis.service.js';
import { evaluateScanMetadataInMemory } from '../../../backend/src/services/metadataAnalysis.service.js';
import { evaluateSbomQualityInMemory } from '../../../backend/src/services/qualityAnalysis.service.js';
import {
  matchRecordInSbom,
  parseAndValidateGrypeReport,
  type ComponentCandidate,
} from '../../../backend/src/services/vulnerabilityAnalysis.service.js';
import {
  parseAndNormalizeCpe,
  parseAndNormalizePurl,
} from '../../../backend/src/lib/identifierValidation.js';
import {
  evaluateImportedProvenance,
  parseAndValidateSbomBuffer,
  type ParsedSbomDocument,
} from '../../../backend/src/validators/sbom.validator.js';
import type { ExperimentCaseSpec } from './types.js';

export interface ExecutedPipelineArtifacts {
  readonly validationPassedCount: number;
  readonly validationFailedCount: number;
  readonly validationErrors: readonly string[];
  readonly normalizedComponentCount: number;
  readonly normalizedEdgeCount: number;
  readonly qualityFindingCodes: readonly string[];
  readonly qualityDimensions: readonly string[];
  readonly vulnMatchedCount: number;
  readonly vulnUnmatchedCount: number;
  readonly vulnMatchedAdvisories: readonly string[];
  readonly vulnMatchedPairs: readonly string[];
  readonly licenseStatuses: readonly ('CLEAN' | 'REVIEW_WARN' | 'RESTRICTED' | 'UNCERTAIN')[];
  readonly metadataCodes: readonly string[];
  readonly snapshot: AssuranceInputSnapshot;
  readonly assurance: PureAssuranceOutput;
  readonly replay: PureAssuranceOutput;
  readonly replayMatches: boolean;
}

const POLICY_V2_OBJECT = {
  id: '00000000-0000-4000-8000-000000000002',
  version: 'policy_v2',
  rulesConfig: PHASE12_POLICY_V2_RULES,
  rulesSha256: computePolicyRulesSha256(PHASE12_POLICY_V2_RULES),
};

export function executeSupplyGuardPipelineLocally(
  spec: ExperimentCaseSpec,
  policyOverride?: ReturnType<typeof resolveEffectivePolicy>,
): ExecutedPipelineArtifacts {
  const effectivePolicy = policyOverride ?? resolveEffectivePolicy(POLICY_V2_OBJECT);
  const scanId = `exp-scan-${spec.caseId}`;
  const validationErrors: string[] = [];

  interface ValidSbomEntry {
    readonly specInput: ExperimentCaseSpec['sboms'][number];
    readonly parsed: ParsedSbomDocument;
    readonly importedProvenanceStatus: 'VERIFIED_MATCH' | 'MISMATCH' | 'UNVERIFIED_EXTERNAL' | null;
    readonly components: Array<{
      id: string;
      bomRef: string | null;
      name: string;
      version: string | null;
      purl: string | null;
      cpe: string | null;
      licenseDeclared: string | null;
      licenseConcluded: string | null;
      supplier: string | null;
      hasHashes: boolean;
      dependencyScope: string | null;
    }>;
    readonly edges: Array<{ parentComponentId: string; childComponentId: string }>;
    readonly qualityResult: ReturnType<typeof evaluateSbomQualityInMemory>;
  }

  const validSboms: ValidSbomEntry[] = [];
  let validationFailedCount = 0;

  for (const sInput of spec.sboms) {
    try {
      const parsed = parseAndValidateSbomBuffer(Buffer.from(sInput.content, 'utf8'));
      const bomRefToIds = new Map<string, string[]>();
      const components = parsed.components.map((c, idx) => {
        const id = `comp-${sInput.id}-${idx}`;
        if (c.bomRef) {
          const list = bomRefToIds.get(c.bomRef) ?? [];
          list.push(id);
          bomRefToIds.set(c.bomRef, list);
        }
        return {
          id,
          bomRef: c.bomRef,
          name: c.name,
          version: c.version,
          purl: c.purl,
          cpe: c.cpe,
          licenseDeclared: c.licenseDeclared,
          licenseConcluded: c.licenseConcluded,
          supplier: c.supplier,
          hasHashes: c.hasHashes,
          dependencyScope: null as string | null,
        };
      });

      const edges: Array<{ parentComponentId: string; childComponentId: string }> = [];
      for (const e of parsed.edges) {
        const parents = bomRefToIds.get(e.parentBomRef) ?? [];
        const children = bomRefToIds.get(e.childBomRef) ?? [];
        if (parents.length === 1 && children.length === 1) {
          edges.push({ parentComponentId: parents[0]!, childComponentId: children[0]! });
        }
      }

      const qualityResult = evaluateSbomQualityInMemory({
        scanId,
        sbomArtifactId: sInput.id,
        format: parsed.format,
        toolName: parsed.toolName,
        rawMetadata: parsed.rawMetadata,
        components,
        edges,
      });

      const directSet = new Set(qualityResult.scopeUpdates.DIRECT);
      const transSet = new Set(qualityResult.scopeUpdates.TRANSITIVE);
      for (const comp of components) {
        if (directSet.has(comp.id)) comp.dependencyScope = 'DIRECT';
        else if (transSet.has(comp.id)) comp.dependencyScope = 'TRANSITIVE';
        else comp.dependencyScope = 'UNKNOWN';
      }

      const importedProvenanceStatus =
        sInput.origin === 'IMPORTED'
          ? evaluateImportedProvenance(parsed, spec.targetRepo, spec.targetCommitSha)
          : null;

      validSboms.push({
        specInput: sInput,
        parsed,
        importedProvenanceStatus,
        components,
        edges,
        qualityResult,
      });
    } catch (err) {
      validationFailedCount += 1;
      validationErrors.push((err as Error).message);
    }
  }

  const qualityFindingCodes: string[] = [];
  const qualityDimensions = new Set<string>();
  const snapshotSboms: SnapshotSbom[] = validSboms.map((v) => {
    for (const f of v.qualityResult.findings) {
      qualityFindingCodes.push(f.code);
      qualityDimensions.add(f.dimension);
    }
    const meta = v.parsed.rawMetadata;
    const depEvidence =
      meta.dependencyEvidence && typeof meta.dependencyEvidence === 'object'
        ? (meta.dependencyEvidence as Record<string, unknown>)
        : null;
    const depStatus = typeof depEvidence?.status === 'string' ? depEvidence.status : null;
    const isGenerated = v.specInput.origin === 'GENERATED';
    const artPresent = v.specInput.scanArtifactPresent ?? isGenerated;
    const artTypeOk = v.specInput.scanArtifactTypeMatches ?? isGenerated;
    const artShaOk = v.specInput.scanArtifactSha256Matches ?? isGenerated;
    const artProvOk = v.specInput.scanArtifactProvenanceVerified ?? isGenerated;

    const qualityHasFindings = v.qualityResult.findings.length > 0;
    return {
      id: v.specInput.id,
      origin: v.specInput.origin,
      format: v.parsed.format,
      specVersion: v.parsed.specVersion,
      sha256: v.specInput.sha256,
      scanArtifactId: isGenerated ? `art-${v.specInput.id}` : null,
      scanArtifactPresent: artPresent,
      scanArtifactTypeMatches: artTypeOk,
      scanArtifactSha256Matches: artShaOk,
      scanArtifactProvenanceVerified: artProvOk,
      importedProvenanceStatus: v.importedProvenanceStatus,
      componentCount: v.components.length,
      edgeCount: v.edges.length,
      dependencyEvidenceStatus: depStatus,
      graphComplete: v.qualityResult.summary.graphComplete,
      qualityRun: {
        id: `qrun-${v.specInput.id}`,
        status: qualityHasFindings ? 'SUCCEEDED_WITH_FINDINGS' : 'SUCCEEDED_ZERO_FINDINGS',
        analyzerVersion: '1.0',
        inputFingerprint: v.specInput.sha256,
        expectedInputFingerprint: v.specInput.sha256,
        isCurrent: true,
        finishedAt: spec.scanCompletedAt ?? spec.scanCreatedAt,
      },
      qualityFindings: v.qualityResult.findings.map((f) => ({
        dimension: f.dimension,
        severity: f.severity,
        code: f.code,
        componentId: f.componentId,
      })),
    };
  });

  // D5 pairs using production isD5CompatiblePair + buildReconciledInventory + compareSbomInventories
  const d5Pairs: SnapshotD5Pair[] = [];
  for (let i = 0; i < validSboms.length; i++) {
    for (let j = i + 1; j < validSboms.length; j++) {
      const left = validSboms[i]!;
      const right = validSboms[j]!;
      const leftMeta = {
        scanId,
        origin: left.specInput.origin,
        importedProvenanceStatus: left.importedProvenanceStatus,
      };
      const rightMeta = {
        scanId,
        origin: right.specInput.origin,
        importedProvenanceStatus: right.importedProvenanceStatus,
      };
      if (!isD5CompatiblePair(leftMeta, rightMeta)) {
        d5Pairs.push({
          leftSbomId: left.specInput.id,
          rightSbomId: right.specInput.id,
          comparable: false,
          reason: 'INCOMPATIBLE_PROVENANCE_OR_ORIGIN',
          unionCount: 0,
          symmetricDiffCount: 0,
          divergenceRatio: 0,
          ambiguousCount: 0,
          sampleMissingFromRight: [],
          sampleExtraInRight: [],
        });
      } else {
        const leftInv = buildReconciledInventory(
          left.components.map((c) => ({
            name: c.name,
            version: c.version,
            purl: c.purl,
            cpe: c.cpe,
            bomRef: c.bomRef,
          })),
          null,
        );
        const rightInv = buildReconciledInventory(
          right.components.map((c) => ({
            name: c.name,
            version: c.version,
            purl: c.purl,
            cpe: c.cpe,
            bomRef: c.bomRef,
          })),
          null,
        );
        d5Pairs.push(compareSbomInventories(left.specInput.id, right.specInput.id, leftInv, rightInv));
      }
    }
  }

  // Vulnerability analysis (only against GENERATED SBOMs, matching production)
  const generatedSboms = validSboms.filter((v) => v.specInput.origin === 'GENERATED');
  const vulnBySeverity: Record<'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN', number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    UNKNOWN: 0,
  };
  let vulnMatchedCount = 0;
  let vulnUnmatchedCount = 0;
  const vulnMatchedAdvisories = new Set<string>();
  const vulnMatchedPairs: string[] = [];
  let directHighCritVulnCount = 0;
  let vulnDbBuiltAt: string | null = null;
  let vulnDbFreshness: 'KNOWN' | 'UNKNOWN' = 'UNKNOWN';
  let grypeParsedOk = false;
  let grypeRecordCount = 0;

  if (generatedSboms.length > 0 && spec.grypeReportContent !== null) {
    try {
      const parsedGrype = parseAndValidateGrypeReport(Buffer.from(spec.grypeReportContent, 'utf8'));
      grypeParsedOk = true;
      grypeRecordCount = parsedGrype.records.length;
      vulnDbBuiltAt = parsedGrype.vulnDbBuiltAt;
      vulnDbFreshness = parsedGrype.vulnDbBuiltAt ? 'KNOWN' : 'UNKNOWN';

      const dedupMatchGroups = new Set<string>();
      for (const rec of parsedGrype.records) {
        let matchedAny = false;
        for (const sbom of generatedSboms) {
          const candidates: ComponentCandidate[] = sbom.components.map((c) => {
            const p = c.purl ? parseAndNormalizePurl(c.purl) : null;
            const cpe = c.cpe ? parseAndNormalizeCpe(c.cpe) : null;
            return {
              id: c.id,
              name: c.name,
              version: c.version,
              purl: c.purl,
              cpe: c.cpe,
              dependencyScope: c.dependencyScope,
              canonicalPurl: p && p.valid ? p.canonical : null,
              purlType: p && p.valid ? p.type : null,
              canonicalCpe: cpe && cpe.valid ? cpe.canonical : null,
            };
          });
          const res = matchRecordInSbom(rec, candidates);
          if (res.matched) {
            matchedAny = true;
            vulnMatchedCount += 1;
            vulnMatchedAdvisories.add(rec.primaryVulnId);
            vulnMatchedPairs.push(`${rec.primaryVulnId}@${res.matched.name}@${res.matched.version ?? ''}`);
            const groupKey = createHash('sha256')
              .update(`${rec.primaryVulnId}|${rec.canonicalPackageName}|${rec.installedVersion ?? ''}`)
              .digest('hex');
            if (!dedupMatchGroups.has(groupKey)) {
              dedupMatchGroups.add(groupKey);
              vulnBySeverity[rec.severity] += 1;
            }
            if (
              res.matched.dependencyScope === 'DIRECT' &&
              (rec.severity === 'CRITICAL' || rec.severity === 'HIGH')
            ) {
              directHighCritVulnCount += 1;
            }
          }
        }
        if (!matchedAny) {
          vulnUnmatchedCount += 1;
          // Preserve unmatched finding severity so risk engine reflects unknown/unmatched scanner alerts
          vulnBySeverity[rec.severity] += 1;
        }
      }
    } catch {
      grypeParsedOk = false;
    }
  }

  // License & Metadata analysis
  const licenseRules = extractLicenseRules(PHASE12_POLICY_V2_RULES);
  const licenseStatuses: ('CLEAN' | 'REVIEW_WARN' | 'RESTRICTED' | 'UNCERTAIN')[] = [];
  const licenseByStatus: Record<'CLEAN' | 'REVIEW_WARN' | 'RESTRICTED' | 'UNCERTAIN', number> = {
    CLEAN: 0,
    REVIEW_WARN: 0,
    RESTRICTED: 0,
    UNCERTAIN: 0,
  };
  for (const sbom of validSboms) {
    for (const c of sbom.components) {
      const ev = evaluateComponentLicenses(c.licenseDeclared, c.licenseConcluded, licenseRules);
      licenseStatuses.push(ev.status);
      licenseByStatus[ev.status] += 1;
    }
  }

  const metaFindings =
    validSboms.length > 0
      ? evaluateScanMetadataInMemory({
          scanId,
          analysisRunId: `meta-${spec.caseId}`,
          sboms: validSboms.map((v) => ({
            id: v.specInput.id,
            rawMetadata: v.parsed.rawMetadata,
            components: v.components.map((c) => ({
              id: c.id,
              bomRef: c.bomRef,
              name: c.name,
              version: c.version,
              purl: c.purl,
              supplier: c.supplier,
            })),
          })),
        })
      : [];
  const metadataCodes = metaFindings.map((m) => m.code);
  const metadataWarnCount = metaFindings.filter((m) => m.severity === 'WARN').length;

  const vulnAnalyzer: SnapshotPhase8Analyzer =
    generatedSboms.length === 0
      ? {
          analyzerType: 'VULNERABILITY',
          latestRunId: null,
          latestStatus: null,
          latestSucceededRunId: null,
          coverageStatus: 'NOT_APPLICABLE_NO_GENERATED_SBOM',
          vulnDbBuiltAt: null,
          vulnDbFreshness: 'UNKNOWN',
        }
      : spec.grypeRunStatus === 'FAILED' || !grypeParsedOk
        ? {
            analyzerType: 'VULNERABILITY',
            latestRunId: `vrun-${spec.caseId}`,
            latestStatus: 'FAILED',
            latestSucceededRunId: null,
            coverageStatus: 'FAILED_LATEST',
            vulnDbBuiltAt: null,
            vulnDbFreshness: 'UNKNOWN',
          }
        : {
            analyzerType: 'VULNERABILITY',
            latestRunId: `vrun-${spec.caseId}`,
            latestStatus:
              spec.grypeRunStatus ??
              (grypeRecordCount > 0 ? 'SUCCEEDED_WITH_FINDINGS' : 'SUCCEEDED_ZERO_FINDINGS'),
            latestSucceededRunId: `vrun-${spec.caseId}`,
            coverageStatus: 'CURRENT',
            vulnDbBuiltAt,
            vulnDbFreshness,
          };

  const licAnalyzer: SnapshotPhase8Analyzer =
    validSboms.length === 0
      ? {
          analyzerType: 'LICENSE',
          latestRunId: null,
          latestStatus: null,
          latestSucceededRunId: null,
          coverageStatus: 'NEVER_RUN',
          vulnDbBuiltAt: null,
          vulnDbFreshness: 'UNKNOWN',
        }
      : {
          analyzerType: 'LICENSE',
          latestRunId: `lrun-${spec.caseId}`,
          latestStatus:
            spec.licenseRunStatus ??
            (licenseStatuses.length > 0 ? 'SUCCEEDED_WITH_FINDINGS' : 'SUCCEEDED_ZERO_FINDINGS'),
          latestSucceededRunId: `lrun-${spec.caseId}`,
          coverageStatus: spec.licenseRunStatus === 'FAILED' ? 'FAILED_LATEST' : 'CURRENT',
          vulnDbBuiltAt: null,
          vulnDbFreshness: 'UNKNOWN',
        };

  const metaAnalyzer: SnapshotPhase8Analyzer =
    validSboms.length === 0
      ? {
          analyzerType: 'METADATA',
          latestRunId: null,
          latestStatus: null,
          latestSucceededRunId: null,
          coverageStatus: 'NEVER_RUN',
          vulnDbBuiltAt: null,
          vulnDbFreshness: 'UNKNOWN',
        }
      : {
          analyzerType: 'METADATA',
          latestRunId: `mrun-${spec.caseId}`,
          latestStatus:
            spec.metadataRunStatus ??
            (metaFindings.length > 0 ? 'SUCCEEDED_WITH_FINDINGS' : 'SUCCEEDED_ZERO_FINDINGS'),
          latestSucceededRunId: `mrun-${spec.caseId}`,
          coverageStatus: spec.metadataRunStatus === 'FAILED' ? 'FAILED_LATEST' : 'CURRENT',
          vulnDbBuiltAt: null,
          vulnDbFreshness: 'UNKNOWN',
        };

  const snapshot: AssuranceInputSnapshot = {
    snapshotVersion: SNAPSHOT_SCHEMA_VERSION,
    algorithmVersion: ASSURANCE_ALGORITHM_VERSION,
    evaluationReferenceAt: spec.referenceTimestamp,
    effectivePolicy,
    scan: {
      id: scanId,
      resolvedCommitSha: spec.targetCommitSha,
      createdAt: spec.scanCreatedAt,
      startedAt: spec.scanCreatedAt,
      scanJobStatus: spec.scanJobStatus,
      scanJobCompletedAt: spec.scanCompletedAt,
      anyArtifactProvenanceFailed: validSboms.some(
        (v) => v.specInput.origin === 'GENERATED' && v.specInput.scanArtifactProvenanceVerified === false,
      ),
    },
    sboms: snapshotSboms,
    d5Pairs,
    repoEvidence: spec.repoEvidence?.present
      ? {
          artifactId: `repo-${spec.caseId}`,
          sha256: createHash('sha256').update(spec.caseId).digest('hex'),
          provenanceVerified: spec.repoEvidence.provenanceVerified,
          sha256Verified: spec.repoEvidence.sha256Verified,
          parsed: true,
          lockfileKinds: spec.repoEvidence.lockfileKinds,
          warningCount: spec.repoEvidence.warningCount,
          declaredOnlyDetected: spec.repoEvidence.declaredOnlyDetected,
        }
      : null,
    phase8: {
      vulnerability: vulnAnalyzer,
      license: licAnalyzer,
      metadata: metaAnalyzer,
      vulnBySeverity,
      unmatchedVulnCount: vulnUnmatchedCount,
      directHighCritVulnCount,
      licenseByStatus,
      metadataWarnCount,
    },
  };

  const assurance = evaluateAssuranceFromSnapshot(snapshot);
  const replay = replayAssuranceDecision(snapshot);
  const replayMatches = JSON.stringify(assurance) === JSON.stringify(replay);

  void randomUUID;
  return {
    validationPassedCount: validSboms.length,
    validationFailedCount,
    validationErrors,
    normalizedComponentCount: validSboms.reduce((s, v) => s + v.components.length, 0),
    normalizedEdgeCount: validSboms.reduce((s, v) => s + v.edges.length, 0),
    qualityFindingCodes,
    qualityDimensions: Array.from(qualityDimensions),
    vulnMatchedCount,
    vulnUnmatchedCount,
    vulnMatchedAdvisories: Array.from(vulnMatchedAdvisories),
    vulnMatchedPairs,
    licenseStatuses,
    metadataCodes,
    snapshot,
    assurance,
    replay,
    replayMatches,
  };
}
