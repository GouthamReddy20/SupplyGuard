-- CreateEnum
CREATE TYPE "Phase8AnalyzerType" AS ENUM ('VULNERABILITY', 'LICENSE', 'METADATA');

-- CreateEnum
CREATE TYPE "Phase8RunStatus" AS ENUM ('RUNNING', 'SUCCEEDED_WITH_FINDINGS', 'SUCCEEDED_ZERO_FINDINGS', 'PARTIAL', 'FAILED');

-- CreateEnum
CREATE TYPE "VulnerabilitySeverity" AS ENUM ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN');

-- CreateEnum
CREATE TYPE "DependencyContext" AS ENUM ('DIRECT', 'TRANSITIVE', 'UNKNOWN');

-- CreateEnum
CREATE TYPE "LicenseEvaluationStatus" AS ENUM ('CLEAN', 'REVIEW_WARN', 'RESTRICTED', 'UNCERTAIN');

-- CreateEnum
CREATE TYPE "MetadataFindingSeverity" AS ENUM ('INFO', 'WARN');

-- CreateTable
CREATE TABLE "Phase8AnalysisRun" (
    "id" UUID NOT NULL,
    "scanId" UUID NOT NULL,
    "analyzerType" "Phase8AnalyzerType" NOT NULL,
    "status" "Phase8RunStatus" NOT NULL,
    "sourceArtifactIds" JSONB NOT NULL,
    "eligibleSbomIds" JSONB NOT NULL,
    "inputFingerprint" CHAR(64) NOT NULL,
    "policyVersion" TEXT,
    "policySnapshot" JSONB,
    "reportMetadata" JSONB,
    "summary" JSONB,
    "errorCode" TEXT,
    "errorMessage" TEXT,
    "startedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "finishedAt" TIMESTAMP(3),

    CONSTRAINT "Phase8AnalysisRun_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "VulnerabilityFinding" (
    "id" UUID NOT NULL,
    "scanId" UUID NOT NULL,
    "analysisRunId" UUID NOT NULL,
    "scanArtifactId" UUID NOT NULL,
    "sbomArtifactId" UUID,
    "componentId" UUID,
    "sourceTool" TEXT NOT NULL DEFAULT 'GRYPE',
    "grypeVersion" TEXT,
    "vulnDbBuiltAt" TEXT,
    "primaryVulnId" TEXT NOT NULL,
    "vulnNamespace" TEXT,
    "cveId" TEXT,
    "aliases" JSONB NOT NULL,
    "packageName" TEXT NOT NULL,
    "installedVersion" TEXT,
    "unmatchedIdentifier" TEXT,
    "scannerRecordKey" CHAR(64) NOT NULL,
    "matchGroupKey" CHAR(64) NOT NULL,
    "severity" "VulnerabilitySeverity" NOT NULL,
    "cvssMetrics" JSONB NOT NULL,
    "maxCvssScore" DOUBLE PRECISION,
    "dependencyContext" "DependencyContext" NOT NULL DEFAULT 'UNKNOWN',
    "fixState" TEXT,
    "fixedVersions" JSONB NOT NULL,
    "dataSource" TEXT,
    "rawMatch" JSONB NOT NULL,
    "findingKey" CHAR(64) NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "VulnerabilityFinding_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "VulnerabilityFinding_nullable_component_chk" CHECK ("sbomArtifactId" IS NOT NULL OR "componentId" IS NULL)
);

-- CreateTable
CREATE TABLE "LicenseFinding" (
    "id" UUID NOT NULL,
    "scanId" UUID NOT NULL,
    "analysisRunId" UUID NOT NULL,
    "sbomArtifactId" UUID,
    "componentId" UUID,
    "licenseExpression" TEXT,
    "declaredLicense" TEXT,
    "concludedLicense" TEXT,
    "parsedTree" JSONB,
    "evaluationStatus" "LicenseEvaluationStatus" NOT NULL,
    "policyVersion" TEXT NOT NULL,
    "policySnapshot" JSONB NOT NULL,
    "reason" TEXT NOT NULL,
    "findingKey" CHAR(64) NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "LicenseFinding_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "LicenseFinding_nullable_component_chk" CHECK ("sbomArtifactId" IS NOT NULL OR "componentId" IS NULL)
);

-- CreateTable
CREATE TABLE "MetadataFinding" (
    "id" UUID NOT NULL,
    "scanId" UUID NOT NULL,
    "analysisRunId" UUID NOT NULL,
    "sbomArtifactId" UUID,
    "componentId" UUID,
    "code" TEXT NOT NULL,
    "severity" "MetadataFindingSeverity" NOT NULL,
    "message" TEXT NOT NULL,
    "details" JSONB,
    "findingKey" CHAR(64) NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "MetadataFinding_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "MetadataFinding_nullable_component_chk" CHECK ("sbomArtifactId" IS NOT NULL OR "componentId" IS NULL)
);

-- CreateIndex
CREATE UNIQUE INDEX "Phase8AnalysisRun_scanId_id_key" ON "Phase8AnalysisRun"("scanId", "id");

-- CreateIndex
CREATE INDEX "Phase8AnalysisRun_scanId_analyzerType_status_finishedAt_id_idx" ON "Phase8AnalysisRun"("scanId", "analyzerType", "status", "finishedAt" DESC, "id" DESC);

-- CreateIndex
CREATE UNIQUE INDEX "VulnerabilityFinding_scanId_findingKey_key" ON "VulnerabilityFinding"("scanId", "findingKey");

-- CreateIndex
CREATE INDEX "VulnerabilityFinding_scanId_analysisRunId_severity_idx" ON "VulnerabilityFinding"("scanId", "analysisRunId", "severity");

-- CreateIndex
CREATE INDEX "VulnerabilityFinding_scanId_matchGroupKey_idx" ON "VulnerabilityFinding"("scanId", "matchGroupKey");

-- CreateIndex
CREATE INDEX "VulnerabilityFinding_sbomArtifactId_idx" ON "VulnerabilityFinding"("sbomArtifactId");

-- CreateIndex
CREATE INDEX "VulnerabilityFinding_componentId_idx" ON "VulnerabilityFinding"("componentId");

-- CreateIndex
CREATE UNIQUE INDEX "LicenseFinding_scanId_findingKey_key" ON "LicenseFinding"("scanId", "findingKey");

-- CreateIndex
CREATE INDEX "LicenseFinding_scanId_analysisRunId_evaluationStatus_idx" ON "LicenseFinding"("scanId", "analysisRunId", "evaluationStatus");

-- CreateIndex
CREATE INDEX "LicenseFinding_sbomArtifactId_idx" ON "LicenseFinding"("sbomArtifactId");

-- CreateIndex
CREATE INDEX "LicenseFinding_componentId_idx" ON "LicenseFinding"("componentId");

-- CreateIndex
CREATE UNIQUE INDEX "MetadataFinding_scanId_findingKey_key" ON "MetadataFinding"("scanId", "findingKey");

-- CreateIndex
CREATE INDEX "MetadataFinding_scanId_analysisRunId_code_idx" ON "MetadataFinding"("scanId", "analysisRunId", "code");

-- CreateIndex
CREATE INDEX "MetadataFinding_sbomArtifactId_idx" ON "MetadataFinding"("sbomArtifactId");

-- CreateIndex
CREATE INDEX "MetadataFinding_componentId_idx" ON "MetadataFinding"("componentId");

-- AddForeignKey
ALTER TABLE "Phase8AnalysisRun" ADD CONSTRAINT "Phase8AnalysisRun_scanId_fkey" FOREIGN KEY ("scanId") REFERENCES "Scan"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "VulnerabilityFinding" ADD CONSTRAINT "VulnerabilityFinding_scanId_fkey" FOREIGN KEY ("scanId") REFERENCES "Scan"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "VulnerabilityFinding" ADD CONSTRAINT "VulnerabilityFinding_scanId_analysisRunId_fkey" FOREIGN KEY ("scanId", "analysisRunId") REFERENCES "Phase8AnalysisRun"("scanId", "id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "VulnerabilityFinding" ADD CONSTRAINT "VulnerabilityFinding_scanId_scanArtifactId_fkey" FOREIGN KEY ("scanId", "scanArtifactId") REFERENCES "ScanArtifact"("scanId", "id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "VulnerabilityFinding" ADD CONSTRAINT "VulnerabilityFinding_scanId_sbomArtifactId_fkey" FOREIGN KEY ("scanId", "sbomArtifactId") REFERENCES "SbomArtifact"("scanId", "id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "VulnerabilityFinding" ADD CONSTRAINT "VulnerabilityFinding_sbomArtifactId_componentId_fkey" FOREIGN KEY ("sbomArtifactId", "componentId") REFERENCES "Component"("sbomArtifactId", "id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "LicenseFinding" ADD CONSTRAINT "LicenseFinding_scanId_fkey" FOREIGN KEY ("scanId") REFERENCES "Scan"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "LicenseFinding" ADD CONSTRAINT "LicenseFinding_scanId_analysisRunId_fkey" FOREIGN KEY ("scanId", "analysisRunId") REFERENCES "Phase8AnalysisRun"("scanId", "id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "LicenseFinding" ADD CONSTRAINT "LicenseFinding_scanId_sbomArtifactId_fkey" FOREIGN KEY ("scanId", "sbomArtifactId") REFERENCES "SbomArtifact"("scanId", "id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "LicenseFinding" ADD CONSTRAINT "LicenseFinding_sbomArtifactId_componentId_fkey" FOREIGN KEY ("sbomArtifactId", "componentId") REFERENCES "Component"("sbomArtifactId", "id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "MetadataFinding" ADD CONSTRAINT "MetadataFinding_scanId_fkey" FOREIGN KEY ("scanId") REFERENCES "Scan"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "MetadataFinding" ADD CONSTRAINT "MetadataFinding_scanId_analysisRunId_fkey" FOREIGN KEY ("scanId", "analysisRunId") REFERENCES "Phase8AnalysisRun"("scanId", "id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "MetadataFinding" ADD CONSTRAINT "MetadataFinding_scanId_sbomArtifactId_fkey" FOREIGN KEY ("scanId", "sbomArtifactId") REFERENCES "SbomArtifact"("scanId", "id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "MetadataFinding" ADD CONSTRAINT "MetadataFinding_sbomArtifactId_componentId_fkey" FOREIGN KEY ("sbomArtifactId", "componentId") REFERENCES "Component"("sbomArtifactId", "id") ON DELETE CASCADE ON UPDATE CASCADE;

-- RLS & Least-Privilege Grants
ALTER TABLE "Phase8AnalysisRun" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "VulnerabilityFinding" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "LicenseFinding" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "MetadataFinding" ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE "Phase8AnalysisRun", "VulnerabilityFinding", "LicenseFinding", "MetadataFinding" FROM anon, authenticated, PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE "Phase8AnalysisRun", "VulnerabilityFinding", "LicenseFinding", "MetadataFinding" TO supplyguard_app;

CREATE POLICY "supplyguard_app_phase8_run_all"
  ON "Phase8AnalysisRun" FOR ALL TO supplyguard_app USING (true) WITH CHECK (true);

CREATE POLICY "supplyguard_app_vuln_finding_all"
  ON "VulnerabilityFinding" FOR ALL TO supplyguard_app USING (true) WITH CHECK (true);

CREATE POLICY "supplyguard_app_license_finding_all"
  ON "LicenseFinding" FOR ALL TO supplyguard_app USING (true) WITH CHECK (true);

CREATE POLICY "supplyguard_app_metadata_finding_all"
  ON "MetadataFinding" FOR ALL TO supplyguard_app USING (true) WITH CHECK (true);
