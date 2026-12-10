import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { PrismaClient } from '@prisma/client';
import dotenv from 'dotenv';
import { computePolicyRulesSha256, type JsonValue } from '../src/lib/policyHash.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
dotenv.config({ path: path.resolve(__dirname, '..', '.env'), quiet: true });

export const DEFAULT_POLICY_VERSION = 'policy_v1';

export const DEFAULT_POLICY_RULES: JsonValue = {
  policyVersion: 'policy_v1',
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
    permissive: [
      'MIT',
      'Apache-2.0',
      'BSD-2-Clause',
      'BSD-3-Clause',
      'ISC',
      '0BSD',
      'CC0-1.0',
      'Unlicense',
    ],
    reviewWarn: ['LGPL-2.1', 'LGPL-3.0', 'MPL-2.0', 'EPL-2.0', 'CDDL-1.0'],
    strongCopyleft: ['GPL-2.0', 'GPL-3.0', 'AGPL-3.0', 'SSPL-1.0'],
    treatMissingAsUncertainty: true,
  },
};

async function main(): Promise<void> {
  if (!process.env.DATABASE_URL?.trim()) {
    throw new Error('DATABASE_URL is required to run seed.');
  }

  const prisma = new PrismaClient();
  try {
    const existing = await prisma.policy.findUnique({
      where: { version: DEFAULT_POLICY_VERSION },
    });

    if (existing) {
      console.log(`Policy "${DEFAULT_POLICY_VERSION}" already exists; skipping seed.`);
      return;
    }

    const rulesSha256 = computePolicyRulesSha256(DEFAULT_POLICY_RULES);
    await prisma.policy.create({
      data: {
        version: DEFAULT_POLICY_VERSION,
        name: 'SupplyGuard Baseline Policy v1 (OSS Review)',
        licenseProfile: 'OSS_REVIEW',
        rulesConfig: DEFAULT_POLICY_RULES,
        rulesSha256,
        isImmutable: true,
      },
    });

    console.log(
      `Seeded immutable default policy "${DEFAULT_POLICY_VERSION}" (sha256=${rulesSha256}).`,
    );
  } finally {
    await prisma.$disconnect();
  }
}

main().catch((err) => {
  console.error('Seed failed:', err instanceof Error ? err.message : String(err));
  process.exit(1);
});
