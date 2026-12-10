-- CreateSchema
CREATE SCHEMA IF NOT EXISTS "public";

-- CreateEnum
CREATE TYPE "UserRole" AS ENUM ('RESEARCHER', 'ADMIN');

-- CreateEnum
CREATE TYPE "LicenseProfile" AS ENUM ('OSS_REVIEW', 'STRICT_COMMERCIAL');

-- CreateTable
CREATE TABLE "User" (
    "id" UUID NOT NULL,
    "supabaseAuthId" UUID NOT NULL,
    "email" TEXT NOT NULL,
    "displayName" TEXT,
    "role" "UserRole" NOT NULL DEFAULT 'RESEARCHER',
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "User_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Policy" (
    "id" UUID NOT NULL,
    "version" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "licenseProfile" "LicenseProfile" NOT NULL DEFAULT 'OSS_REVIEW',
    "rulesConfig" JSONB NOT NULL,
    "rulesSha256" TEXT NOT NULL,
    "isImmutable" BOOLEAN NOT NULL DEFAULT true,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "Policy_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Project" (
    "id" UUID NOT NULL,
    "ownerId" UUID NOT NULL,
    "defaultPolicyId" UUID,
    "name" TEXT NOT NULL,
    "repoOwner" TEXT NOT NULL,
    "repoName" TEXT NOT NULL,
    "repoUrl" TEXT NOT NULL,
    "defaultBranch" TEXT NOT NULL DEFAULT 'main',
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "Project_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "User_supabaseAuthId_key" ON "User"("supabaseAuthId");

-- CreateIndex
CREATE UNIQUE INDEX "User_email_key" ON "User"("email");

-- CreateIndex
CREATE UNIQUE INDEX "Policy_version_key" ON "Policy"("version");

-- CreateIndex
CREATE INDEX "Project_ownerId_createdAt_idx" ON "Project"("ownerId", "createdAt" DESC);

-- CreateIndex
CREATE UNIQUE INDEX "Project_ownerId_repoOwner_repoName_key" ON "Project"("ownerId", "repoOwner", "repoName");

-- AddForeignKey
ALTER TABLE "Project" ADD CONSTRAINT "Project_ownerId_fkey" FOREIGN KEY ("ownerId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Project" ADD CONSTRAINT "Project_defaultPolicyId_fkey" FOREIGN KEY ("defaultPolicyId") REFERENCES "Policy"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- ============================================================================
-- SupplyGuard Security Controls (Phase 3, Task 3.2)
-- ============================================================================

-- 1. Enforce lowercase normalized emails at database level
ALTER TABLE "User" ADD CONSTRAINT "User_email_lowercase_check" CHECK ("email" = lower("email"));

-- 2. Policy immutability: reject isImmutable=false and block all UPDATE/DELETE
ALTER TABLE "Policy" ADD CONSTRAINT "Policy_isImmutable_check" CHECK ("isImmutable" = true);

CREATE OR REPLACE FUNCTION prevent_policy_mutation()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'Policy (%) is immutable and cannot be %', OLD.version, TG_OP;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_policy_immutable
BEFORE UPDATE OR DELETE ON "Policy"
FOR EACH ROW
EXECUTE FUNCTION prevent_policy_mutation();

-- 3. Enable Row-Level Security on all Phase 3 tables (zero anon/authenticated policies)
ALTER TABLE "User" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "Policy" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "Project" ENABLE ROW LEVEL SECURITY;

-- 4. Mitigate Supabase default ACLs by revoking default table/function privileges
REVOKE ALL ON TABLE "User", "Policy", "Project"
FROM anon, authenticated, PUBLIC;

REVOKE ALL ON FUNCTION prevent_policy_mutation()
FROM anon, authenticated, PUBLIC;

-- 5. Least-privilege grants and RLS policies for dedicated backend runtime role
GRANT USAGE ON SCHEMA public TO "supplyguard_app";
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE "User", "Project" TO "supplyguard_app";
GRANT SELECT, INSERT ON TABLE "Policy" TO "supplyguard_app";

CREATE POLICY "supplyguard_app_user_all"
  ON "User"
  FOR ALL
  TO "supplyguard_app"
  USING (true)
  WITH CHECK (true);

CREATE POLICY "supplyguard_app_project_all"
  ON "Project"
  FOR ALL
  TO "supplyguard_app"
  USING (true)
  WITH CHECK (true);

CREATE POLICY "supplyguard_app_policy_select"
  ON "Policy"
  FOR SELECT
  TO "supplyguard_app"
  USING (true);

CREATE POLICY "supplyguard_app_policy_insert"
  ON "Policy"
  FOR INSERT
  TO "supplyguard_app"
  WITH CHECK ("isImmutable" = true);


