-- CreateEnum
CREATE TYPE "ScanLifecycleStatus" AS ENUM (
    'QUEUED',
    'DISPATCHED',
    'RUNNING',
    'COLLECTING_RESULTS',
    'PROCESSING',
    'COMPLETED',
    'FAILED',
    'TIMED_OUT',
    'CANCELLED'
);

-- CreateTable
CREATE TABLE "Scan" (
    "id" UUID NOT NULL,
    "projectId" UUID NOT NULL,
    "requestedRef" TEXT NOT NULL,
    "resolvedCommitSha" CHAR(40) NOT NULL,
    "lifecycleStatus" "ScanLifecycleStatus" NOT NULL DEFAULT 'QUEUED',
    "idempotencyKey" TEXT,
    "errorCode" TEXT,
    "errorMessage" TEXT,
    "startedAt" TIMESTAMP(3),
    "completedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "Scan_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "Scan_projectId_idempotencyKey_key" ON "Scan"("projectId", "idempotencyKey");

-- CreateIndex
CREATE INDEX "Scan_projectId_createdAt_idx" ON "Scan"("projectId", "createdAt" DESC);

-- CreateIndex
CREATE INDEX "Scan_projectId_resolvedCommitSha_lifecycleStatus_idx" ON "Scan"("projectId", "resolvedCommitSha", "lifecycleStatus");

-- CreateIndex (Partial unique index for active non-terminal scan deduplication)
CREATE UNIQUE INDEX "Scan_active_project_commit_unique"
ON "Scan" ("projectId", "resolvedCommitSha")
WHERE "lifecycleStatus" IN ('QUEUED', 'DISPATCHED', 'RUNNING', 'COLLECTING_RESULTS', 'PROCESSING');

-- AddForeignKey
ALTER TABLE "Scan"
ADD CONSTRAINT "Scan_projectId_fkey"
FOREIGN KEY ("projectId") REFERENCES "Project"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- ============================================================================
-- SupplyGuard Security Controls (Phase 4)
-- ============================================================================

ALTER TABLE "Scan" ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE "Scan" FROM anon, authenticated, PUBLIC;

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE "Scan" TO supplyguard_app;

CREATE POLICY "supplyguard_app_scan_all"
ON "Scan"
FOR ALL
TO supplyguard_app
USING (true)
WITH CHECK (true);
