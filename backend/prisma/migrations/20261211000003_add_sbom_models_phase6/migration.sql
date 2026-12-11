-- CreateEnum
CREATE TYPE "SbomOrigin" AS ENUM ('GENERATED', 'IMPORTED');

-- CreateEnum
CREATE TYPE "SbomFormat" AS ENUM ('CYCLONEDX', 'SPDX');

-- CreateEnum
CREATE TYPE "ImportedProvenanceStatus" AS ENUM ('VERIFIED_MATCH', 'MISMATCH', 'UNVERIFIED_EXTERNAL');

-- CreateIndex
CREATE UNIQUE INDEX "ScanArtifact_scanId_id_key" ON "ScanArtifact"("scanId", "id");

-- CreateTable
CREATE TABLE "SbomArtifact" (
    "id" UUID NOT NULL,
    "scanId" UUID NOT NULL,
    "scanArtifactId" UUID,
    "origin" "SbomOrigin" NOT NULL,
    "format" "SbomFormat" NOT NULL,
    "specVersion" TEXT NOT NULL,
    "sha256" CHAR(64) NOT NULL,
    "toolName" TEXT,
    "toolVersion" TEXT,
    "importedProvenanceStatus" "ImportedProvenanceStatus",
    "rawMetadata" JSONB NOT NULL,
    "componentCount" INTEGER NOT NULL DEFAULT 0,
    "edgeCount" INTEGER NOT NULL DEFAULT 0,
    "storageBucket" TEXT NOT NULL,
    "storageKey" TEXT NOT NULL,
    "sizeBytes" INTEGER NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "SbomArtifact_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Component" (
    "id" UUID NOT NULL,
    "sbomArtifactId" UUID NOT NULL,
    "bomRef" TEXT,
    "name" TEXT NOT NULL,
    "version" TEXT,
    "purl" TEXT,
    "cpe" TEXT,
    "licenseDeclared" TEXT,
    "licenseConcluded" TEXT,
    "licenseRaw" JSONB,
    "supplier" TEXT,
    "hasHashes" BOOLEAN NOT NULL DEFAULT false,
    "dependencyScope" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "Component_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "DependencyEdge" (
    "id" UUID NOT NULL,
    "sbomArtifactId" UUID NOT NULL,
    "parentComponentId" UUID NOT NULL,
    "childComponentId" UUID NOT NULL,
    "parentBomRef" TEXT NOT NULL,
    "childBomRef" TEXT NOT NULL,

    CONSTRAINT "DependencyEdge_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "SbomArtifact_scanId_idx" ON "SbomArtifact"("scanId");

-- CreateIndex
CREATE UNIQUE INDEX "SbomArtifact_scanId_origin_format_sha256_key" ON "SbomArtifact"("scanId", "origin", "format", "sha256");

-- CreateIndex
CREATE INDEX "Component_sbomArtifactId_idx" ON "Component"("sbomArtifactId");

-- CreateIndex
CREATE INDEX "Component_sbomArtifactId_bomRef_idx" ON "Component"("sbomArtifactId", "bomRef");

-- CreateIndex
CREATE UNIQUE INDEX "Component_sbomArtifactId_id_key" ON "Component"("sbomArtifactId", "id");

-- CreateIndex
CREATE INDEX "DependencyEdge_sbomArtifactId_idx" ON "DependencyEdge"("sbomArtifactId");

-- CreateIndex
CREATE UNIQUE INDEX "DependencyEdge_sbomArtifactId_parentComponentId_childCompon_key" ON "DependencyEdge"("sbomArtifactId", "parentComponentId", "childComponentId");

-- AddForeignKey
ALTER TABLE "SbomArtifact" ADD CONSTRAINT "SbomArtifact_scanId_fkey" FOREIGN KEY ("scanId") REFERENCES "Scan"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "SbomArtifact" ADD CONSTRAINT "SbomArtifact_scanId_scanArtifactId_fkey" FOREIGN KEY ("scanId", "scanArtifactId") REFERENCES "ScanArtifact"("scanId", "id") ON DELETE NO ACTION ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Component" ADD CONSTRAINT "Component_sbomArtifactId_fkey" FOREIGN KEY ("sbomArtifactId") REFERENCES "SbomArtifact"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "DependencyEdge" ADD CONSTRAINT "DependencyEdge_sbomArtifactId_fkey" FOREIGN KEY ("sbomArtifactId") REFERENCES "SbomArtifact"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "DependencyEdge" ADD CONSTRAINT "DependencyEdge_sbomArtifactId_parentComponentId_fkey" FOREIGN KEY ("sbomArtifactId", "parentComponentId") REFERENCES "Component"("sbomArtifactId", "id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "DependencyEdge" ADD CONSTRAINT "DependencyEdge_sbomArtifactId_childComponentId_fkey" FOREIGN KEY ("sbomArtifactId", "childComponentId") REFERENCES "Component"("sbomArtifactId", "id") ON DELETE CASCADE ON UPDATE CASCADE;

-- RLS & Least-Privilege Grants
ALTER TABLE "SbomArtifact" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "Component" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "DependencyEdge" ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE "SbomArtifact", "Component", "DependencyEdge" FROM anon, authenticated, PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE "SbomArtifact", "Component", "DependencyEdge" TO supplyguard_app;
