# SupplyGuard — Phase Roadmap & Tasks

> **Governance Rule:** Work proceeds strictly phase by phase. Do not begin any subsequent phase without explicit approval from the project owner.

## Phase Overview

- [x] **Phase 0:** Project foundation and documentation *(Approved & Closed)*
- [x] **Phase 1:** Research and technical design *(Final Corrections Complete — Awaiting Final Review; Phase 2 Not Started)*
- [ ] **Phase 2:** Development environment and application skeleton
- [ ] **Phase 3:** Database and authentication
- [ ] **Phase 4:** Project intake and GitHub integration
- [ ] **Phase 5:** Trusted GitHub Actions analysis infrastructure
- [ ] **Phase 6:** SBOM generation and import
- [ ] **Phase 7:** SBOM quality and dependency analysis
- [ ] **Phase 8:** Vulnerability, license and metadata analysis
- [ ] **Phase 9:** Evidence reliability and assurance engine
- [ ] **Phase 10:** Frontend dashboard and reports
- [ ] **Phase 11:** Integration and security testing
- [ ] **Phase 12:** Controlled experiments and evaluation
- [ ] **Phase 13:** Deployment and final documentation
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

## Phase 1 — Research and Technical Design (Final Corrections Complete — Awaiting Final Review; Phase 2 Not Started)

- [x] Resolve open architectural/scoping questions (`UQ-01` through `UQ-06` in `DECISIONS.md` and `TECHNICAL_DESIGN.md`) with documented recommendations
- [x] Conduct literature & prior-art survey on SBOM quality evaluation, dependency reliability, vulnerability matching, and policy-based assurance (`RESEARCH_NOTES.md` with verified citations)
- [x] Design evidence-reliability model, dimensions, categorical invariants, and assurance policy schema without arbitrary magic weights (`TECHNICAL_DESIGN.md` Section 6)
- [x] Design REST API contract, scan lifecycle state machine, database ER model, and GitHub Actions artifact/provenance protocol (`TECHNICAL_DESIGN.md` Sections 2–5)
- [x] Define controlled experimental design, ground-truth dataset criteria, and baseline comparators (`TECHNICAL_DESIGN.md` Section 7 & `RESEARCH_NOTES.md`)
- [x] Apply Phase 1 post-review design corrections (`PD-01`–`PD-07`, expanded ER model, `/api/v1/` contracts, `display_title` + multi-identifier correlation, policy immutability enforcement, SLSA wording consistency, private Supabase Storage, and separated reliability/risk matrix)
- [ ] **Gate:** ChatGPT & project owner final review of Phase 1 corrections and explicit authorization to begin Phase 2

---

## Phases 2–14 — Planned High-Level Milestones (Not Yet Started)

- **Phase 2:** Initialize local `.git` repository inside workspace; scaffold TypeScript/Express backend and React/Vite/Tailwind frontend skeletons, linting, and test runners (Windows-native).
- **Phase 3:** Configure Supabase PostgreSQL + Prisma ORM schema, migrations, authentication, and project ownership enforcement.
- **Phase 4:** Implement GitHub repository URL/SSRF validation, branch/tag → immutable commit SHA resolution, project intake, and scan queueing/idempotency.
- **Phase 5:** Establish dedicated SupplyGuard analysis repository with pinned GitHub Actions workflow running Syft & Grype + artifact integrity/provenance handshake with backend.
- **Phase 6:** Implement CycloneDX and SPDX SBOM ingestion, schema/size/depth limits, and separate persistence of generated vs. imported SBOMs.
- **Phase 7:** Implement SBOM completeness, identifier (PURL/CPE), metadata, dependency graph, and independent repository manifest consistency checks.
- **Phase 8:** Implement Grype vulnerability normalization, direct/transitive context mapping, license policy checks, and failure-safe error handling.
- **Phase 9:** Implement independent Evidence Reliability assessor, Security Risk assessor, and explainable Assurance Engine (`PASS` / `WARN` / `BLOCK` + policy versioning + all 10 invariants).
- **Phase 10:** Build dashboard UI for project intake, scan lifecycle monitoring, findings, evidence reliability vs. security risk breakdown, SBOM comparison, and reports.
- **Phase 11:** Execute integration tests and negative security tests (malformed SBOMs, SSRF, injection, scanner failure, forged artifacts, authz bypass).
- **Phase 12:** Run controlled experiments across all 10 required scenarios, compare Baselines A & B vs. Proposed approach, and record verified metrics.
- **Phase 13:** Deploy Frontend (Vercel), Backend (Render), Database (Supabase), and finalize capstone documentation/reproducibility package.
- **Phase 14:** Optional extensions (e.g., GitHub App private repos, commit checks/PR blocking, ZIP uploads) only if approved.
