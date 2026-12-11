-- CreateEnum
CREATE TYPE "ScanJobStatus" AS ENUM (
    'PENDING_DISPATCH',
    'DISPATCHED',
    'RUNNING',
    'SUCCEEDED',
    'FAILED',
    'TIMED_OUT'
);

-- CreateEnum
CREATE TYPE "ArtifactType" AS ENUM (
    'MANIFEST',
    'SYFT_CDX',
    'SYFT_SPDX',
    'GRYPE_JSON',
    'REPO_EVIDENCE',
    'IMPORTED_SBOM_RAW'
);

-- CreateTable
CREATE TABLE "ScanJob" (
    "id" UUID NOT NULL,
    "scanId" UUID NOT NULL,
    "runnerRepo" TEXT NOT NULL,
    "workflowId" TEXT NOT NULL,
    "workflowPath" TEXT NOT NULL,
    "workflowRunId" TEXT,
    "runAttempt" INTEGER NOT NULL DEFAULT 1,
    "displayTitle" TEXT NOT NULL,
    "triggerEvent" TEXT NOT NULL DEFAULT 'workflow_dispatch',
    "jobStatus" "ScanJobStatus" NOT NULL DEFAULT 'PENDING_DISPATCH',
    "dispatchAttempts" INTEGER NOT NULL DEFAULT 0,
    "pollAttempts" INTEGER NOT NULL DEFAULT 0,
    "dispatchAttemptedAt" TIMESTAMP(3),
    "dispatchedAt" TIMESTAMP(3),
    "finishedAt" TIMESTAMP(3),
    "lastErrorCode" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ScanJob_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ScanArtifact" (
    "id" UUID NOT NULL,
    "scanId" UUID NOT NULL,
    "scanJobId" UUID NOT NULL,
    "artifactName" TEXT NOT NULL,
    "artifactType" "ArtifactType" NOT NULL,
    "storageBucket" TEXT NOT NULL,
    "storageKey" TEXT NOT NULL,
    "sha256" CHAR(64) NOT NULL,
    "sizeBytes" INTEGER NOT NULL,
    "provenanceVerified" BOOLEAN NOT NULL DEFAULT false,
    "provenanceDetails" JSONB,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ScanArtifact_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "ScanJob_scanId_key" ON "ScanJob"("scanId");

-- CreateIndex
CREATE UNIQUE INDEX "ScanArtifact_scanId_artifactName_key" ON "ScanArtifact"("scanId", "artifactName");

-- CreateIndex
CREATE INDEX "ScanArtifact_scanId_idx" ON "ScanArtifact"("scanId");

-- AddForeignKey
ALTER TABLE "ScanJob"
ADD CONSTRAINT "ScanJob_scanId_fkey"
FOREIGN KEY ("scanId") REFERENCES "Scan"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ScanArtifact"
ADD CONSTRAINT "ScanArtifact_scanId_fkey"
FOREIGN KEY ("scanId") REFERENCES "Scan"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ScanArtifact"
ADD CONSTRAINT "ScanArtifact_scanJobId_fkey"
FOREIGN KEY ("scanJobId") REFERENCES "ScanJob"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- ============================================================================
-- SupplyGuard Security Controls (Phase 5)
-- ============================================================================

ALTER TABLE "ScanJob" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "ScanArtifact" ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE "ScanJob", "ScanArtifact" FROM anon, authenticated, PUBLIC;

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE "ScanJob", "ScanArtifact" TO supplyguard_app;

CREATE POLICY "supplyguard_app_scan_job_all"
ON "ScanJob"
FOR ALL
TO supplyguard_app
USING (true)
WITH CHECK (true);

CREATE POLICY "supplyguard_app_scan_artifact_all"
ON "ScanArtifact"
FOR ALL
TO supplyguard_app
USING (true)
WITH CHECK (true);
