-- CreateEnum
CREATE TYPE "QualityRunStatus" AS ENUM ('RUNNING', 'SUCCEEDED_WITH_FINDINGS', 'SUCCEEDED_ZERO_FINDINGS', 'FAILED');

-- CreateEnum
CREATE TYPE "AssuranceRunStatus" AS ENUM ('RUNNING', 'SUCCEEDED', 'FAILED');

-- CreateEnum
CREATE TYPE "ReliabilityTier" AS ENUM ('HIGH', 'MEDIUM', 'LOW', 'INVALID');

-- CreateEnum
CREATE TYPE "SecurityRiskLevel" AS ENUM ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL', 'UNKNOWN');

-- CreateEnum
CREATE TYPE "KnownRiskLevel" AS ENUM ('NONE_OBSERVED', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL');

-- CreateEnum
CREATE TYPE "AssuranceOutcome" AS ENUM ('PASS', 'WARN', 'BLOCK');

-- CreateEnum
CREATE TYPE "DimensionApplicability" AS ENUM ('APPLICABLE', 'NOT_APPLICABLE');

-- CreateEnum
CREATE TYPE "DimensionStatus" AS ENUM ('PASS', 'WARN', 'FAIL', 'UNKNOWN');

-- CreateTable
CREATE TABLE "QualityAnalysisRun" (
    "id" UUID NOT NULL,
    "scanId" UUID NOT NULL,
    "sbomArtifactId" UUID NOT NULL,
    "status" "QualityRunStatus" NOT NULL,
    "evaluatedDimensions" JSONB NOT NULL,
    "analyzerVersion" TEXT NOT NULL,
    "inputFingerprint" CHAR(64) NOT NULL,
    "findingCounts" JSONB,
    "errorCode" TEXT,
    "errorMessage" TEXT,
    "startedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "finishedAt" TIMESTAMP(3),

    CONSTRAINT "QualityAnalysisRun_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "AssuranceDecision" (
    "id" UUID NOT NULL,
    "scanId" UUID NOT NULL,
    "policyId" UUID NOT NULL,
    "policyVersion" TEXT NOT NULL,
    "dbPolicyHash" CHAR(64) NOT NULL,
    "adapterVersion" TEXT,
    "effectivePolicyHash" CHAR(64) NOT NULL,
    "effectivePolicySnapshot" JSONB NOT NULL,
    "licensePolicyHash" CHAR(64) NOT NULL,
    "algorithmVersion" TEXT NOT NULL,
    "evaluationReferenceAt" TIMESTAMP(3) NOT NULL,
    "evidenceFingerprint" CHAR(64),
    "evaluationFingerprint" CHAR(64),
    "inputSnapshot" JSONB,
    "status" "AssuranceRunStatus" NOT NULL,
    "reliabilityTier" "ReliabilityTier",
    "hasMinorOptionalMetadataGaps" BOOLEAN NOT NULL DEFAULT false,
    "knownRiskLevel" "KnownRiskLevel",
    "effectiveRiskLevel" "SecurityRiskLevel",
    "coverageStatus" TEXT,
    "decisionOutcome" "AssuranceOutcome",
    "triggeredInvariants" JSONB,
    "rationale" JSONB,
    "errorCode" TEXT,
    "errorMessage" TEXT,
    "startedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "finishedAt" TIMESTAMP(3),

    CONSTRAINT "AssuranceDecision_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "AssuranceDecision_succeeded_fields_chk" CHECK (
        (
            "status" = 'SUCCEEDED'
            AND "decisionOutcome" IS NOT NULL
            AND "reliabilityTier" IS NOT NULL
            AND "knownRiskLevel" IS NOT NULL
            AND "effectiveRiskLevel" IS NOT NULL
            AND "coverageStatus" IS NOT NULL
            AND "evidenceFingerprint" IS NOT NULL
            AND "evaluationFingerprint" IS NOT NULL
            AND "inputSnapshot" IS NOT NULL
            AND "triggeredInvariants" IS NOT NULL
            AND "rationale" IS NOT NULL
            AND "finishedAt" IS NOT NULL
        )
        OR ("status" <> 'SUCCEEDED' AND "decisionOutcome" IS NULL)
    )
);

-- CreateTable
CREATE TABLE "AssuranceDimensionResult" (
    "id" UUID NOT NULL,
    "scanId" UUID NOT NULL,
    "assuranceDecisionId" UUID NOT NULL,
    "dimension" "QualityDimension" NOT NULL,
    "applicability" "DimensionApplicability" NOT NULL,
    "status" "DimensionStatus" NOT NULL,
    "mandatory" BOOLEAN NOT NULL,
    "reasonCodes" JSONB NOT NULL,
    "explanation" TEXT NOT NULL,
    "metrics" JSONB NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "AssuranceDimensionResult_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "QualityAnalysisRun_scanId_sbomArtifactId_status_finishedAt__idx" ON "QualityAnalysisRun"("scanId", "sbomArtifactId", "status", "finishedAt" DESC, "id" DESC);

-- CreateIndex
CREATE INDEX "QualityAnalysisRun_sbomArtifactId_startedAt_id_idx" ON "QualityAnalysisRun"("sbomArtifactId", "startedAt" DESC, "id" DESC);

-- CreateIndex
CREATE UNIQUE INDEX "AssuranceDecision_scanId_id_key" ON "AssuranceDecision"("scanId", "id");

-- CreateIndex
CREATE INDEX "AssuranceDecision_scanId_status_finishedAt_id_idx" ON "AssuranceDecision"("scanId", "status", "finishedAt" DESC, "id" DESC);

-- CreateIndex
CREATE INDEX "AssuranceDecision_scanId_evidenceFingerprint_idx" ON "AssuranceDecision"("scanId", "evidenceFingerprint");

-- CreateIndex
CREATE UNIQUE INDEX "AssuranceDimensionResult_assuranceDecisionId_dimension_key" ON "AssuranceDimensionResult"("assuranceDecisionId", "dimension");

-- CreateIndex
CREATE INDEX "AssuranceDimensionResult_scanId_assuranceDecisionId_idx" ON "AssuranceDimensionResult"("scanId", "assuranceDecisionId");

-- AddForeignKey
ALTER TABLE "QualityAnalysisRun" ADD CONSTRAINT "QualityAnalysisRun_scanId_fkey" FOREIGN KEY ("scanId") REFERENCES "Scan"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "QualityAnalysisRun" ADD CONSTRAINT "QualityAnalysisRun_scanId_sbomArtifactId_fkey" FOREIGN KEY ("scanId", "sbomArtifactId") REFERENCES "SbomArtifact"("scanId", "id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AssuranceDecision" ADD CONSTRAINT "AssuranceDecision_scanId_fkey" FOREIGN KEY ("scanId") REFERENCES "Scan"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AssuranceDecision" ADD CONSTRAINT "AssuranceDecision_policyId_fkey" FOREIGN KEY ("policyId") REFERENCES "Policy"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AssuranceDimensionResult" ADD CONSTRAINT "AssuranceDimensionResult_scanId_assuranceDecisionId_fkey" FOREIGN KEY ("scanId", "assuranceDecisionId") REFERENCES "AssuranceDecision"("scanId", "id") ON DELETE CASCADE ON UPDATE CASCADE;

-- ============================================================================
-- Phase 9 Finalization & Immutability Triggers (without pg_trigger_depth)
-- ============================================================================

CREATE OR REPLACE FUNCTION enforce_assurance_decision_lifecycle()
RETURNS TRIGGER AS $$
DECLARE
  dim_count INTEGER;
  distinct_dim_count INTEGER;
BEGIN
  IF OLD."status" = 'SUCCEEDED' THEN
    RAISE EXCEPTION 'Finalized AssuranceDecision (%) is immutable and cannot be updated', OLD."id";
  END IF;

  IF OLD."status" = 'FAILED' THEN
    RAISE EXCEPTION 'Failed AssuranceDecision (%) cannot transition to %', OLD."id", NEW."status";
  END IF;

  IF NEW."status" = 'SUCCEEDED' THEN
    SELECT COUNT(*), COUNT(DISTINCT "dimension")
      INTO dim_count, distinct_dim_count
      FROM "AssuranceDimensionResult"
     WHERE "assuranceDecisionId" = NEW."id";

    IF dim_count <> 7 OR distinct_dim_count <> 7 THEN
      RAISE EXCEPTION 'AssuranceDecision (%) requires exactly 7 unique dimension results before SUCCEEDED finalization (found % / %)', NEW."id", dim_count, distinct_dim_count;
    END IF;
  END IF;

  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_assurance_decision_lifecycle
BEFORE UPDATE ON "AssuranceDecision"
FOR EACH ROW
EXECUTE FUNCTION enforce_assurance_decision_lifecycle();

CREATE OR REPLACE FUNCTION prevent_direct_assurance_decision_delete()
RETURNS TRIGGER AS $$
BEGIN
  IF EXISTS (SELECT 1 FROM "Scan" WHERE "id" = OLD."scanId") THEN
    RAISE EXCEPTION 'Direct deletion of AssuranceDecision (%) is prohibited while parent Scan exists', OLD."id";
  END IF;
  RETURN OLD;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_assurance_decision_no_direct_delete
BEFORE DELETE ON "AssuranceDecision"
FOR EACH ROW
EXECUTE FUNCTION prevent_direct_assurance_decision_delete();

CREATE OR REPLACE FUNCTION enforce_assurance_dimension_immutability()
RETURNS TRIGGER AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NOT EXISTS (
      SELECT 1 FROM "AssuranceDecision"
       WHERE "id" = NEW."assuranceDecisionId" AND "status" = 'RUNNING'
    ) THEN
      RAISE EXCEPTION 'Cannot insert AssuranceDimensionResult for non-RUNNING decision %', NEW."assuranceDecisionId";
    END IF;
    RETURN NEW;
  END IF;

  IF TG_OP = 'UPDATE' THEN
    RAISE EXCEPTION 'AssuranceDimensionResult (%) is immutable and cannot be updated', OLD."id";
  END IF;

  IF TG_OP = 'DELETE' THEN
    IF EXISTS (SELECT 1 FROM "AssuranceDecision" WHERE "id" = OLD."assuranceDecisionId") THEN
      RAISE EXCEPTION 'Direct deletion of AssuranceDimensionResult (%) is prohibited while parent decision exists', OLD."id";
    END IF;
    RETURN OLD;
  END IF;

  RETURN NULL;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_assurance_dimension_immutability
BEFORE INSERT OR UPDATE OR DELETE ON "AssuranceDimensionResult"
FOR EACH ROW
EXECUTE FUNCTION enforce_assurance_dimension_immutability();

-- RLS & Least-Privilege Grants
ALTER TABLE "QualityAnalysisRun" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "AssuranceDecision" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "AssuranceDimensionResult" ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE "QualityAnalysisRun", "AssuranceDecision", "AssuranceDimensionResult" FROM anon, authenticated, PUBLIC;
REVOKE ALL ON FUNCTION enforce_assurance_decision_lifecycle() FROM anon, authenticated, PUBLIC;
REVOKE ALL ON FUNCTION prevent_direct_assurance_decision_delete() FROM anon, authenticated, PUBLIC;
REVOKE ALL ON FUNCTION enforce_assurance_dimension_immutability() FROM anon, authenticated, PUBLIC;

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE "QualityAnalysisRun", "AssuranceDecision", "AssuranceDimensionResult" TO supplyguard_app;

CREATE POLICY "supplyguard_app_quality_run_all"
  ON "QualityAnalysisRun" FOR ALL TO supplyguard_app USING (true) WITH CHECK (true);

CREATE POLICY "supplyguard_app_assurance_decision_all"
  ON "AssuranceDecision" FOR ALL TO supplyguard_app USING (true) WITH CHECK (true);

CREATE POLICY "supplyguard_app_assurance_dimension_all"
  ON "AssuranceDimensionResult" FOR ALL TO supplyguard_app USING (true) WITH CHECK (true);
