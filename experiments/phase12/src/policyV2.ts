import type { JsonValue } from '../../../backend/src/lib/policyHash.js';

export const PHASE12_POLICY_V2_RULES: JsonValue = {
  policyVersion: 'policy_v2',
  invariants: [
    'CLEAN_SCAN_CANNOT_COMPENSATE_INCOMPLETE_SBOM',
    'HIGH_RELIABILITY_CANNOT_CANCEL_SERIOUS_VULN',
    'MISSING_REQUIRED_EVIDENCE_NOT_CLEAN',
    'SCANNER_FAILURE_NOT_ZERO_VULNS',
    'INVALID_OR_UNSUPPORTED_SBOM_BLOCKED',
    'GENERATED_AND_IMPORTED_SBOMS_DISTINGUISHABLE',
    'EXPLAINABLE_FINDINGS_AND_POLICY_VERSION',
    'COMPLETED_SCAN_MAY_BLOCK',
    'FAILED_SCAN_NOT_PASS',
    'NO_FABRICATED_EVIDENCE_OR_EDGES',
  ],
  licensePolicy: {
    permissive: ['MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', 'ISC', '0BSD', 'CC0-1.0', 'Unlicense'],
    reviewWarn: ['LGPL-2.1', 'LGPL-3.0', 'MPL-2.0', 'EPL-2.0', 'CDDL-1.0'],
    strongCopyleft: ['GPL-2.0', 'GPL-3.0', 'AGPL-3.0', 'SSPL-1.0'],
    treatMissingAsUncertainty: true,
  },
  assuranceRules: {
    d3: { warnMissingOrMalformedRatio: 0.2, blockMissingOrMalformedRatio: 0.5 },
    d5: { warnDivergenceRatio: 0.1, blockDivergenceRatio: 0.5 },
    freshness: {
      warnScanAgeHours: 168,
      blockScanAgeHours: 720,
      warnVulnDbAgeHours: 168,
      blockVulnDbAgeHours: 720,
    },
    licenseEscalation: {
      cleanAsRisk: 'LOW',
      reviewWarnAsRisk: 'MEDIUM',
      uncertainAsRisk: 'MEDIUM',
      restrictedAsRisk: 'HIGH',
    },
  },
};
