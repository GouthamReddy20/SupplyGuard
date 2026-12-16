# SupplyGuard — Phase Handoff & Review Summary

**Current Status:** Phase 13 Completed & Released (`v1.0.0`) — **Production Deployed**  
**Workspace:** `C:\Users\Admin\OneDrive\Desktop\Goutham-DevsecOps` (`GouthamReddy20/SupplyGuard`, branch `main`)

---

## 1. Completed Milestones

- **Phase 0 & Phase 1:** Approved and closed.
- **Phase 2 (`c93fb68`):** Windows-native npm workspaces monorepo (`frontend/` + `backend/`) with TypeScript, ESLint, Prettier, and Vitest.
- **Task 3.1 (`500f23f`):** `.env.*` Git exclusion, `.env.example` templates, fail-fast `env.ts`, and explicit CORS origin allowlist.
- **Task 3.2 (`98a9b67`):** Prisma `6.19.3`, `supplyguard_app` least-privilege Session Pooler runtime role, `User`/`Policy`/`Project` schema, deployed `20261210000001_init_phase3` migration (RLS, `Policy` immutability trigger/`CHECK`, `User` lowercase `CHECK`), and seeded `policy_v1`.
- **Task 3.3 (`0cb62fb`):**
  - Added `jose@^6.3.1` and enforced `SUPABASE_URL` derivation/consistency in `backend/src/config/env.ts` (rejecting standalone JWKS/issuer endpoints when `SUPABASE_URL` is absent).
  - Created `backend/src/lib/prisma.ts` singleton + graceful `SIGINT`/`SIGTERM` shutdown in `backend/src/server.ts`.
  - Created `backend/src/services/userProfile.service.ts` (Supabase `sub` → `User` lookup/provisioning, `RESEARCHER` default, `P2002` concurrency recovery, `409 EMAIL_CONFLICT` preservation, `503 DATABASE_UNAVAILABLE`).
  - Created `backend/src/middleware/requireAuth.ts` (`ES256`/`RS256` allowlist, required `exp` & `sub`, `nbf`, `iss`, `aud: 'authenticated'`, UUID `sub`, signed `email` claim, `cooldownDuration` JWKS rotation, fail-closed `503 AUTH_NOT_CONFIGURED`).
  - Created `backend/src/routes/auth.route.ts` (`GET /api/v1/auth/me` returning minimized `{ user: { id, email, displayName, role } }`) and updated `backend/src/app.ts` (removing `registerTestRoutes`).
- **Task 3.4 (`d6e872c`, `90aaace`):**
  - Added `zod@^4.6.7` in `backend/package.json` and enhanced `backend/src/middleware/errorHandler.ts` with `ValidationErrorDetail` and strict `400 INVALID_JSON` handling (`entity.parse.failed`).
  - Created `backend/src/validators/githubUrl.ts`, `backend/src/validators/project.schema.ts`, `backend/src/services/project.service.ts`, and `backend/src/routes/projects.route.ts` with strict `ownerId` scoping, exact `P2002`/`P2003` mapping, and `deleteMany` count checks.
  - Added automated unit/integration tests in `backend/src/__tests__/githubUrl.test.ts` and `backend/src/__tests__/projects.test.ts`.
- **Task 3.5 (`67da898`, `15b7212`):**
  - Added `@supabase/supabase-js@^2.120.0` in `frontend/package.json` and structured public env validation in `frontend/src/config/env.ts` (`VITE_API_BASE_URL`, `VITE_SUPABASE_URL`, `VITE_SUPABASE_ANON_KEY`).
  - Created `frontend/src/types/api.ts`, `frontend/src/lib/supabase.ts`, and `frontend/src/lib/api.ts` (per-request `getSession()` token lookup, single coordinated refresh-and-retry on `401 TOKEN_EXPIRED`, immediate fail-closed handling on permanent `401` codes, `204` & `content-type` JSON handling, `AbortError` preservation).
  - Created `frontend/src/auth/AuthContext.ts` and `frontend/src/auth/AuthProvider.tsx` with dual generation counters (`authEventGenerationRef` + `sessionIdentityGenerationRef`), synchronous `onAuthStateChange` handling (including `INITIAL_SESSION, null` fix in `15b7212`), and `/api/v1/auth/me` profile sync.
  - Created Sign-In-only `AuthForm.tsx`, `BackendStatusBadge.tsx`, `ProjectForm.tsx`, `ProjectList.tsx`, `ProjectDetail.tsx`, and `DeleteProjectDialog.tsx`, integrated into `frontend/src/App.tsx`.
  - Added 18 offline frontend tests (including all 4 concurrency/initialization regression tests) alongside 44 backend tests; verified `frontend/dist/` contains zero backend secret patterns.

---

## 2. Phase 3 & Phase 4 Live Verification Summary

1. **Phase 3 (Supabase Auth & Project CRUD):** `ES256` JWKS endpoint live (`200`), `prisma migrate status` up to date, `supplyguard_app` connected, `policy_v1` immutable seed verified, 2 `RESEARCHER` accounts provisioned, Account A/B `404` isolation and cleanup verified.
2. **Phase 4 (GitHub Integration & Scan Queueing — `25ee44d`):** `20261211000001_add_scan_phase4` deployed; Account A registered `expressjs/express` (`11252009-15e5-42a3-bfe2-1ad8d1f51fab`) and queued scan `05824b7c-f894-470d-af70-dff6e19a249d` (`202`, `master`, `43fca52d28a422c8be48fd489cbd4f2d6152bab6`, `QUEUED`); Account B received `404` on `GET /scans/:id`, `GET /projects/:id/scans`, and `POST /projects/:id/scans`; Account A deleted the temporary project (`204`) and PostgreSQL confirmed `0` remaining temporary `Project` or `Scan` rows.

3. **Phase 5 (Trusted GitHub Actions Runner & Artifact Ingestion):** Private `GouthamReddy20/supplyguard-runner` (`68c6b3e4384f0f1fb0c201e3c1fd60b9a0d4d2ec`) verified via live E2E run `48754963807` (`expressjs/express` @ `43fca52d28a422c8be48fd489cbd4f2d6152bab6`): provenance, ZIP SHA-256 digest, manifest checksums, and all 5 artifacts (`manifest.json`, `grype-report.json`, `repo-evidence.json`, `sbom-cyclonedx.json`, `sbom-spdx.json`) ingested into private `supplyguard-artifacts` bucket; `ScanJob=SUCCEEDED`, `Scan=COLLECTING_RESULTS`, and DB/Storage cleanup verified (`0` remaining records/objects). Phase 5 completes artifact collection only; downstream SBOM/vulnerability analysis belongs to Phases 6–9. Unresolved Prisma CLI/toolchain `npm audit` findings (4 high-severity advisories) remain documented as a Phase 13 packaging risk.

4. **Phase 6 (SBOM Generation, Import & Validation):** Deployed `20261211000003_add_sbom_models_phase6` (`SbomArtifact`, `Component`, `DependencyEdge` with composite same-SBOM and same-scan FKs + RLS), implemented `sbom.validator.ts`, `sbom.service.ts`, `sboms.route.ts`, and `ScanSbomPanel.tsx` (`GENERATED` vs `IMPORTED`, CycloneDX `1.4–1.6` & SPDX `2.2–2.3`, isolated per-attempt storage keys, paginated retrieval). `Scan.lifecycleStatus` remains `COLLECTING_RESULTS`.

5. **Phase 7 (SBOM Quality & Dependency Analysis — `7e99eb0`):** Deployed `20261211000004_add_quality_findings_phase7` and `20261214000001_add_rls_policies_phase6_phase7` (`6` migrations up to date), verified PostgreSQL RLS (`true`), `supplyguard_app` grants, composite FKs, and live API smoke test (SBOM import `201`, idempotent repeat analysis, `D5_CONSISTENCY` preserved, `401`/`404` authz, `Scan.lifecycleStatus=COLLECTING_RESULTS`, DB + Storage cleanup verified). Clean-copy validation outside OneDrive (workaround for local OneDrive `jsdom` `EPERM`): `84` backend + `22` frontend tests passed. Four Prisma CLI `npm audit` advisories remain deferred to Phase 13.

6. **Phase 8 (Vulnerability, License & Metadata Analysis — `393ed11`, `70aa477`):** Completed and closed.

7. **Phase 9 (Evidence Reliability & Assurance Engine — `472e5fb`):** Completed and closed.

8. **Phase 10 (Frontend Dashboard & Reports — Implemented & Corrected, Pending Independent Formal Closure):**
   - **Targeted Corrections:** Fixed `ScanWorkspace.tsx` + `ScanSbomPanel.tsx` + `ScanFindingsPanel.tsx` via shared `scanEligibility.ts` and allowlisted `GET /scans/:id` `eligibility` (independent `Analyze Vulnerabilities`/`Licenses`/`Metadata`, workspace SBOM ingest/import, disabled vuln analysis for imported-only SBOMs); replaced `setInterval` with single-in-flight recursive `setTimeout` polling (`5s`, max `24` attempts, max `2m` elapsed, `AbortController`, `401` stop); added `50,000 + 1` vulnerability overflow detection + `PARTIAL_TRUNCATED` UI banner and `12s` response deadline in `dashboard.service.ts`; reused Phase 9 `isD5CompatiblePair` + scope/provenance checks in `sbom.service.ts`.
   - **Manual Testing Corrections (Latest):** Fixed `ScanWorkspace.tsx` auto-refresh after actions, findings pagination (`pagination.total`) & filters (`dimension`, `severity`, `status`, `sbomArtifactId`), `getLatestAssurance` currentness/stale/failed-attempt display, `History` `Open Report` gating (`status === 'SUCCEEDED'`), and `Pipeline Progress` clarity; fixed `StatusBadge.tsx` `HIGH` severity badge (`orange` vs emerald reliability tier); enriched backend finding DTOs (`qualityAnalysis.service.ts`, `vulnerabilityAnalysis.service.ts`, `licenseAnalysis.service.ts`, `metadataAnalysis.service.ts`) with SBOM format/origin & component names; removed unsupported lockfile assumption in `assuranceReport.service.ts` `REC_D4_RESOLVE_DEPENDENCY_GRAPH`; enhanced `SbomExplorer.tsx` neighborhood & comparison metadata; unified light theme across `Projects`, `ProjectDetail`, `DeleteProjectDialog`, `ScanComparisonPanel`, and removed duplicate `ScanSbomPanel` from `ProjectDetail.tsx`; fixed `@media print` in `index.css` and mobile responsiveness (`390px`/`320px` zero horizontal overflow verified in browser).
   - **Validation:** Clean-copy validation outside OneDrive passed (`npm ci`, `prisma generate`, `format:check`, `typecheck`, `lint`, `168/168` tests [`129` backend + `39` frontend], `build`, `prisma migrate status` `8` migrations up to date). Fixed `runnerDispatch.service.ts` to persist `provenanceVerified: true` on all 5 verified runner artifacts, and independently revalidated & recovered manual test scan `c8f8a946-5038-4e1c-b370-b07f73d078b6` (`49316042450`, `updatedCount: 5`, `hasVerifiedGeneratedSbomArtifacts: true`, `hasVerifiedGrypeArtifact: true`).

9. **Phase 11 (Integration & Security Testing — Completed & Validated):**
   - **Dependency Reproducibility:** Pinned `jsdom@29.1.1` in root and `frontend/package.json` (`package-lock.json` regenerated), resolving the Node `v22.19.0` optional-peer `EPERM`/`jsdom@31` failure so standard `npm ci` works cleanly outside OneDrive without junctions or ignored lifecycle scripts.
   - **Security Hardening:** Implemented `backend/src/middleware/rateLimit.ts` (`BoundedRateLimitStore` max `10,000` buckets, `60/min` unauth IP, `120/min` auth general, `20/min` auth expensive, `trust proxy = false`, `429` + `Retry-After`, single-process in-memory limit documented for Phase 13); implemented `CurrentnessSemaphore` (`10` active, `25` queued, `5s` `REPO_EVIDENCE` download timeout, `AbortSignal` cleanup, `CURRENTNESS_CHECK_UNAVAILABLE`) in `assurance.service.ts` and `dashboard.service.ts`; fixed `errorHandler.ts` to return `413 PAYLOAD_TOO_LARGE` instead of `500` on `entity.too.large`.
   - **Automated & Live Verification:** Added `phase11AuthzMatrix.test.ts`, `phase11Security.test.ts`, `phase11InputSecurity.test.ts`, `phase11Concurrency.test.ts`, and `phase11FrontendSecurity.test.tsx`; verified fresh live GH Actions E2E (`expressjs/express` @ `master`), live Account A/B `404` isolation across all 29 resource-scoped endpoints, PostgreSQL RLS (`17` tables) & `PUBLIC`/`anon` zero-grant checks, atomic DB rollback, 50-project `dashboard/overview` latency (`5.3s`), and manifest cleanup (`0` leftover test rows/accounts, `c8f8a946-5038-4e1c-b370-b07f73d078b6` intact). Documented 4 Prisma `6.19.3` CLI `npm audit` advisories as an approved Phase 13 deferral (`prisma@7` major upgrade out of scope).

10. **Phase 12 (Controlled Experiments & Evaluation — Completed & Remediated):**
    - **Experimental Harness & Remediation (`experiments/phase12/`):** Frozen at `a9561e4` (`78` distinct cases, `U_vuln` `10` pos / `10` neg / `3` ambiguous). Remediated `sbom.validator.ts:221–224` root-component `dependsOn` unresolved-ref bypass (`SCN-022` `PASS`→`BLOCK` in `post-remediation-scn022.json`; persisted historical SBOMs require re-ingestion).
    - **Reconciled Metrics & Limitations:** `59/78 (75.6%)` Layer A decision agreement (`19` decision / `26` full-tuple divergences); `78/78 (100.0%)` deterministic replay (distinct from full DB/storage adapter equivalence); Layer C release-safety accuracy `60/78 (76.9%)` & unsafe acceptance `4/57 (7.0%)` vs Baseline B `32/78 (41.0%)` / `46/57 (80.7%)` and Baseline A `29/78 (37.2%)` / `49/57 (86.0%)`; defect metrics: original strict `TP=10/FP=52/FN=16` vs 1-to-1 finding-level `TP=26/FP=281/FN=4/TN=UNDEFINED`; vuln matching `TP=10/TN=2/FP=0/FN=0` (real Grype detection `NOT VERIFIED`, `9` negative pairs `VN-02`–`VN-10` unexecuted individually); `1` complete `expressjs/express` CI sample (`49737879619`: `3s` runner overhead over `84s` scan-step proxy); live `HIGH`-reliability `PASS` remains `UNVERIFIED`; `4` Prisma `6.19.3` `--omit=dev` advisories remain a Phase 13 production dependency-tree concern.

11. **Phase 13 (Deployment & Final Documentation — Completed & Released `v1.0.0`):**
    - **Hosted Deployment:** Frontend on Vercel Hobby (`https://supplyguard-bay.vercel.app`, SPA rewrite in `frontend/vercel.json`, `VITE_API_BASE_URL=https://supplyguard-backend-2hmk.onrender.com/api/v1`) and Backend on Render Free Singapore (`https://supplyguard-backend-2hmk.onrender.com`, `render.yaml`, deployed app revision `41f8af0c142f6a927bf7453bf6dc8ca7d79e8e8e`).
    - **Runtime Packaging & Hardening:** `scripts/package-runtime.mjs` (`npm run package:runtime`) prunes dev dependencies and removes `prisma`, `@prisma/config`, `deepmerge-ts`, `effect`, and `.bin/prisma*` (`RESIDUAL_CLI_DIRS: 0`, `73 MiB` Render deployment, `RUNTIME_PACKAGED_CLEAN`) while preserving `.prisma/client` and `@prisma/client`; `TRUST_PROXY_HOPS=0` (`app.set('trust proxy', false)`); `DIRECT_URL` omitted from Render runtime; separate read-only `GITHUB_TOKEN` configured for public repo metadata lookups.
    - **Hosted Verification & Cleanup:** Verified frontend `200`, SPA deep-link `200`, `0` bundle secrets (`sb_secret_` match is `@supabase/supabase-js` guard), `/api/v1/health` `200` (`242 ms`), CORS allow/reject, Helmet headers, Account A/B `404` isolation, `429 RATE_LIMITED` (`Retry-After: 54`), `expressjs/express` (`43fca52`) GH Actions run `49791245276` (`SUCCEEDED`, `5` `provenanceVerified` artifacts, `2` SBOMs, `BLOCK`/`LOW`/`MEDIUM`/`COMPLETE_CURRENT`), browser login/dashboard/scan/report/exports/logout with `0` console/network errors, and complete synthetic cleanup (`c8f8a946-5038-4e1c-b370-b07f73d078b6` preserved).
    - **Documentation & Release:** Created `README.md`, `docs/USER_AND_DEMO_GUIDE.md`, and `docs/DEPLOYMENT_AND_RUNBOOK.md`; tagged `v1.0.0`.

---

## 3. Next Recommended Step

**Release `v1.0.0` is live and closed.** Future optional enhancements (GitHub App private repos, PR checks, Redis rate-limit store, Vite chunk splitting) belong to Phase 14 only if explicitly authorized.
