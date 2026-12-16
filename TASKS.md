# SupplyGuard — Phase Roadmap & Tasks

> **Governance Rule:** Work proceeds strictly phase by phase. Do not begin any subsequent phase without explicit approval from the project owner.

## Phase Overview

- [x] **Phase 0:** Project foundation and documentation *(Approved & Closed)*
- [x] **Phase 1:** Research and technical design *(Approved & Closed)*
- [x] **Phase 2:** Development environment and application skeleton *(Completed — `c93fb68`)*
- [x] **Phase 3:** Database and authentication *(Completed — `500f23f`, `98a9b67`, `0cb62fb`, `d6e872c`, `90aaace`, `67da898`, `15b7212`; live Supabase Auth & cross-user isolation verified)*
- [x] **Phase 4:** Project intake and GitHub integration *(Completed — `25ee44d` + corrective verification; live Account A/B scan isolation & cleanup verified)*
- [x] **Phase 5:** Trusted GitHub Actions analysis infrastructure *(Completed)*
- [x] **Phase 6:** SBOM generation and import *(Completed & Closed — `18a63df`)*
- [x] **Phase 7:** SBOM quality and dependency analysis *(Completed & Closed — `7e99eb0`, `d44967f`)*
- [x] **Phase 8:** Vulnerability, license and metadata analysis *(Completed & Closed — `393ed11`, `70aa477`)*
- [x] **Phase 9:** Evidence reliability and assurance engine *(Completed & Closed — `472e5fb`)*
- [x] **Phase 10:** Frontend dashboard and reports *(Completed & Closed — `f9d0fbb`)*
- [x] **Phase 11:** Integration and security testing *(Completed & Closed — `ab59811`)*
- [x] **Phase 12:** Controlled experiments and evaluation *(Completed & Validated)*
- [x] **Phase 13:** Deployment and final documentation *(Completed & Released — `v1.0.0`, app commit `41f8af0`)*
- [ ] **Phase 14:** Optional extensions

---

## Phase 0 — Project Foundation and Documentation (Approved & Closed)

- [x] Inspect workspace (`C:\Users\Admin\OneDrive\Desktop\Goutham-DevsecOps`) and verify existing files/environment
- [x] Verify local toolchain availability (`Node v22.19.0`, `npm 11.0.0`, `git 2.51.0.windows.1`)
- [x] Establish baseline documentation (`PROJECT_CONTEXT.md`, `DECISIONS.md`, `TASKS.md`, `IMPLEMENTATION_STATUS.md`, `RESEARCH_NOTES.md`, `HANDOFF.md`)
- [x] Document approved architecture decisions, deviations, environment hazards, and unresolved questions
- [x] Confirm zero application code, database schema, APIs, or workflows were prematurely created
- [x] **Gate:** Project owner & ChatGPT review and explicit authorization to begin Phase 1

---

## Phase 1 — Research and Technical Design (Approved & Closed)

- [x] Resolve open architectural/scoping questions (`UQ-01` through `UQ-06` in `DECISIONS.md` and `TECHNICAL_DESIGN.md`) with documented recommendations
- [x] Conduct literature & prior-art survey on SBOM quality evaluation, dependency reliability, vulnerability matching, and policy-based assurance (`RESEARCH_NOTES.md` with verified citations)
- [x] Design evidence-reliability model, dimensions, categorical invariants, and assurance policy schema without arbitrary magic weights (`TECHNICAL_DESIGN.md` Section 6)
- [x] Design REST API contract, scan lifecycle state machine, database ER model, and GitHub Actions artifact/provenance protocol (`TECHNICAL_DESIGN.md` Sections 2–5)
- [x] Define controlled experimental design, ground-truth dataset criteria, and baseline comparators (`TECHNICAL_DESIGN.md` Section 7 & `RESEARCH_NOTES.md`)
- [x] Apply Phase 1 post-review design corrections (`PD-01`–`PD-07`, expanded ER model, `/api/v1/` contracts, `display_title` + multi-identifier correlation, policy immutability enforcement, SLSA wording consistency, private Supabase Storage, and separated reliability/risk matrix)
- [x] **Gate:** ChatGPT & project owner final review of Phase 1 corrections and explicit authorization to begin Phase 2

---

## Phase 2 — Development Environment and Application Skeleton (Completed — `c93fb68`)

- [x] Initialize dedicated `.git` inside `Goutham-DevsecOps` (`main` pushed to `GouthamReddy20/SupplyGuard`)
- [x] Scaffold npm workspaces monorepo (`frontend/` React 19 + Vite 8 + Tailwind 4; `backend/` Node 22 + Express 5 + TypeScript 5.9 + ESLint 10 + Prettier + Vitest 5)

---

## Phase 3 — Database and Authentication (Completed & Verified)

- [x] **Task 3.1:** Environment templates, `.gitignore` `.env.*` protection, fail-fast `env.ts`, and explicit CORS origin allowlist (`500f23f`)
- [x] **Task 3.2:** Prisma `6.19.3` setup, least-privilege `supplyguard_app` role provisioning, `User`/`Policy`/`Project` schema, shadow-DB-free `20261210000001_init_phase3` migration (RLS lockdown, `Policy` immutability trigger/`CHECK`, `User` lowercase email `CHECK`), and idempotent `policy_v1` seed (`98a9b67`)
- [x] **Task 3.3:** `jose` asymmetric (`ES256`/`RS256`) JWKS JWT middleware (`requireAuth`), `userProfile.service.ts`, `GET /api/v1/auth/me`, `prisma.ts` singleton + graceful shutdown, and offline JWKS/concurrency tests (`0cb62fb`)
- [x] **Task 3.4:** Project management CRUD APIs (`/api/v1/projects*`), strict GitHub URL normalization, Zod validation, and ownership tests (`d6e872c`, `90aaace`)
- [x] **Task 3.5:** Frontend Supabase Auth integration, `INITIAL_SESSION, null` fix, and protected project intake UI (`67da898`, `15b7212`; offline tests, bundle secret scan, and live Account A/B end-to-end verification passed)

---

## Phases 4–14 — Planned High-Level Milestones (Not Yet Started)

- **Phase 2:** Initialize local `.git` repository inside workspace; scaffold TypeScript/Express backend and React/Vite/Tailwind frontend skeletons, linting, and test runners (Windows-native).
- **Phase 3:** Configure Supabase PostgreSQL + Prisma ORM schema, migrations, authentication, and project ownership enforcement.
- **Phase 4:** Implement GitHub repository URL/SSRF validation, branch/tag → immutable commit SHA resolution, project intake, and scan queueing/idempotency.
- **Phase 5 (Completed):** Established private `GouthamReddy20/supplyguard-runner` (`68c6b3e4384f0f1fb0c201e3c1fd60b9a0d4d2ec`) with 40-char SHA-pinned workflow, bounded static collector, Syft & Grype (`v7.4.3`), manifest/SHA-256 verification, private `supplyguard-artifacts` upload, and live E2E verification (`48754963807`, 5 artifacts, `ScanJob=SUCCEEDED`, `Scan=COLLECTING_RESULTS`, cleanup verified). Phase 5 completes artifact collection only; downstream SBOM/vulnerability analysis belongs to Phases 6–9.
- **Phase 6 (Completed):** Implemented CycloneDX JSON `1.4–1.6` & SPDX JSON `2.2–2.3` validation, normalization (`SbomArtifact`, `Component`, `DependencyEdge` with composite FKs and RLS), generated SBOM ingestion, user SBOM import with isolated per-attempt storage keys, provenance metadata matching, paginated `/api/v1/sboms/:sbomId`, and `ScanSbomPanel` UI.
- **Phase 7 (Completed & Closed — `7e99eb0`):** Deployed `20261211000004_add_quality_findings_phase7` and `20261214000001_add_rls_policies_phase6_phase7`, verified PostgreSQL RLS/grants/composite FKs and live API smoke test (`D1–D4`, `D5–D7` preservation, idempotency, `401`/`404`, `COLLECTING_RESULTS`, cleanup verified), `84` backend + `22` frontend tests passing (clean copy outside OneDrive; 4 Prisma CLI advisories deferred to Phase 13).
- **Phase 8:** Implement Grype vulnerability normalization, direct/transitive context mapping, license policy checks, and failure-safe error handling.
- **Phase 9:** Implement independent Evidence Reliability assessor, Security Risk assessor, and explainable Assurance Engine (`PASS` / `WARN` / `BLOCK` + policy versioning + all 10 invariants).
- **Phase 10:** Build dashboard UI for project intake, scan lifecycle monitoring, findings, evidence reliability vs. security risk breakdown, SBOM comparison, and reports.
- **Phase 11 (Completed & Validated):** Pinned `jsdom@29.1.1` for deterministic `npm ci` without workarounds (`Node >= 22.13.0`); added bounded in-memory HTTP rate limiting (`rateLimit.ts`), global `CurrentnessSemaphore` (`assurance.service.ts` + `dashboard.service.ts`), and `413 PAYLOAD_TOO_LARGE` error handling (`errorHandler.ts`); added automated Phase 11 security/authz/input/concurrency/frontend suites; executed live GH Actions E2E, Account A/B 29-endpoint `404` isolation, PostgreSQL RLS (`17` tables) & rollback, 50-project dashboard latency (`5.3s`), and manifest cleanup; documented Security Verification Matrix & Findings Register in `TECHNICAL_DESIGN.md` (with 4 Prisma CLI `npm audit` advisories deferred to Phase 13).
- **Phase 12 (Completed & Remediated):** Implemented `experiments/phase12/` (`60` core + `18` parameterized = `78` distinct cases, frozen ground truth at `a9561e4`, OFAT sensitivity, local CPU perf, `3` GH dispatches including `1` complete `expressjs/express` CI sample `49737879619`); SupplyGuard Layer C unsafe acceptance `4/57 (7.0%)` vs Baseline B `46/57 (80.7%)` & Baseline A `49/57 (86.0%)`, `78/78` replay determinism, `sbom.validator.ts:221–224` root-target unresolved-ref fix (`SCN-022` `PASS`→`BLOCK`), and 1-to-1 finding-level defect reanalysis (`TP=26/FP=281/FN=4`); live `HIGH`-reliability `PASS` & real Grype accuracy remain unverified.
- **Phase 13 (Completed & Released — `v1.0.0`):** Deployed Frontend to Vercel Hobby (`https://supplyguard-bay.vercel.app`) and Backend to Render Free (`https://supplyguard-backend-2hmk.onrender.com`, verified app commit `41f8af0`), added `scripts/package-runtime.mjs` (`npm run package:runtime`) excluding Prisma CLI/config/effect/deepmerge-ts (`RESIDUAL_CLI_DIRS: 0`), added `TRUST_PROXY_HOPS=0` and optional production `DIRECT_URL`, verified live hosted API/CORS/Helmet/`429` rate-limiting/`404` isolation/`expressjs/express` GH Actions run `49791245276` + browser UI + cleanup (with documented reconciliation qualifications), finalized `README.md` and `docs/` (including `docs/screenshots/`, backup/recovery, and rollback procedures), and preserved release tag `v1.0.0` at `ad97158`.
- **Phase 14:** Optional extensions (e.g., GitHub App private repos, commit checks/PR blocking, ZIP uploads) only if approved.
