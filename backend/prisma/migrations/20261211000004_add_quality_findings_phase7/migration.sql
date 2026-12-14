-- CreateEnum
CREATE TYPE "QualityDimension" AS ENUM ('D1_VALIDITY', 'D2_COMPLETENESS', 'D3_IDENTIFIERS', 'D4_GRAPH', 'D5_CONSISTENCY', 'D6_PROVENANCE', 'D7_FRESHNESS');

-- CreateEnum
CREATE TYPE "FindingSeverity" AS ENUM ('INFO', 'WARN', 'CRITICAL');

-- CreateIndex
CREATE UNIQUE INDEX "SbomArtifact_scanId_id_key" ON "SbomArtifact"("scanId", "id");

-- CreateTable
CREATE TABLE "QualityFinding" (
    "id" UUID NOT NULL,
    "scanId" UUID NOT NULL,
    "sbomArtifactId" UUID,
    "componentId" UUID,
    "dimension" "QualityDimension" NOT NULL,
    "severity" "FindingSeverity" NOT NULL,
    "code" TEXT NOT NULL,
    "message" TEXT NOT NULL,
    "details" JSONB,
    "findingKey" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "QualityFinding_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "QualityFinding_scanId_idx" ON "QualityFinding"("scanId");

-- CreateIndex
CREATE INDEX "QualityFinding_sbomArtifactId_dimension_idx" ON "QualityFinding"("sbomArtifactId", "dimension");

-- CreateIndex
CREATE INDEX "QualityFinding_componentId_idx" ON "QualityFinding"("componentId");

-- CreateIndex
CREATE UNIQUE INDEX "QualityFinding_scanId_findingKey_key" ON "QualityFinding"("scanId", "findingKey");

-- AddForeignKey
ALTER TABLE "QualityFinding" ADD CONSTRAINT "QualityFinding_scanId_fkey" FOREIGN KEY ("scanId") REFERENCES "Scan"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "QualityFinding" ADD CONSTRAINT "QualityFinding_scanId_sbomArtifactId_fkey" FOREIGN KEY ("scanId", "sbomArtifactId") REFERENCES "SbomArtifact"("scanId", "id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "QualityFinding" ADD CONSTRAINT "QualityFinding_sbomArtifactId_componentId_fkey" FOREIGN KEY ("sbomArtifactId", "componentId") REFERENCES "Component"("sbomArtifactId", "id") ON DELETE CASCADE ON UPDATE CASCADE;

-- RLS & Least-Privilege Grants
ALTER TABLE "QualityFinding" ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE "QualityFinding" FROM anon, authenticated, PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE "QualityFinding" TO supplyguard_app;
