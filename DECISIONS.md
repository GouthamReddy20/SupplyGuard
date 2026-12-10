# SupplyGuard — Architecture & Policy Decisions

This log records all locked baseline decisions, deviations from prior assumptions, and open/unresolved questions that require explicit resolution before implementation.

---

## 1. Approved Baseline Decisions (Locked)

| ID | Decision | Rationale / Constraint |
|---|---|---|
| AD-01 | Start with **public GitHub repositories** only. | Private repository support via GitHub App is deferred to future extensions (Phase 14). |
| AD-02 | Support **both SBOM generation and SBOM import** (CycloneDX and SPDX). | Required for research comparisons and real-world intake. |
| AD-03 | **Preserve generated and imported SBOMs separately**; never silently replace one with another. | Prevents loss of provenance and enables inconsistency detection. |
| AD-04 | Display `PASS` / `WARN` / `BLOCK` in the **web dashboard** initially. | Automated commit checks / PR release blocking are deferred extensions. |
| AD-05 | Begin with a **single-user academic prototype** while maintaining auth and ownership checks. | Keeps scope realistic for capstone delivery without sacrificing security posture. |
| AD-06 | **Defer ZIP uploads** until the core GitHub repository pipeline is stable. | Reduces early intake surface area and attack complexity. |
| AD-07 | **AWS is optional** (not required in core architecture). | Hosting uses Vercel (frontend), Render (backend), Supabase (DB), and GitHub Actions (runners). |
| AD-08 | **GitHub-hosted runners execute Syft and Grype** inside a dedicated SupplyGuard analysis repository. | Avoids Docker/WSL2 locally and isolates untrusted target repositories from backend infrastructure. |
| AD-09 | **Backend owns the final assurance decision**; the runner collects evidence only. | Prevents tampering or policy drift in CI runner environments. |
| AD-10 | **Evaluate evidence reliability separately from security risk** using explainable policy rules and policy versioning. | Core research thesis and mandatory assurance invariants. |
| AD-11 | **No arbitrary mathematical weights or thresholds**; formulas must be researched and experimentally justified. | Deferred to Phase 1 (research/design) and Phase 12 (experimental validation). |
| AD-12 | **Windows-native local development** with no Docker, WSL2, or local PostgreSQL prerequisites. | Hardware constraint: Intel i5-4300U, 8 GB RAM. |
| AD-13 | **Resolve target branch/tag to an immutable commit SHA** prior to analysis. | Ensures reproducibility and prevents TOCTOU / branch-mutation issues. |
| AD-14 | **Never execute target repository code, build scripts, or package installs** during the initial analysis pipeline. | Target repository content is untrusted data. |

---

## 2. Recorded Deviations from Original Project Guide

- **DEV-01 — Removal of Dockerized Local Execution:** Local Docker / WSL2 / local PostgreSQL execution is replaced by Windows-native Node.js/TypeScript development connected to managed Supabase PostgreSQL, with Syft and Grype running remotely on GitHub-hosted Actions runners.
- **DEV-02 — Original Project Guide Availability in Local Workspace:** During Phase 0 workspace inspection, `C:\Users\Admin\OneDrive\Desktop\Goutham-DevsecOps` contained zero files, so the original project guide was not present in the local development workspace. However, the original project guide and submitted abstract remain authoritative project reference documents available in the wider project context. All deviations must be evaluated against those references and the subsequently approved architecture.

---

## 3. Remaining Open Items & Environment Hazards

All Phase 1 architectural/scoping questions (`UQ-01`–`UQ-06`) have been resolved in Section 4 (`PD-01`–`PD-06`), and `PD-07` defines the non-arbitrary 2-layer reliability rubric whose empirical calibration is scheduled for Phase 12. Only the local workspace environment hazard remains open for Phase 2 execution:

| ID | Topic | Description | Planned Action | Target Phase |
|---|---|---|---|---|
| **UQ-08** | **Local Workspace & Git Environment Hazards** | Phase 0 inspection revealed: (1) `C:\Users\Admin\.git` exists 3 levels above the workspace, causing `git status` in an uninitialized workspace to track the entire home directory; (2) workspace is inside `OneDrive\Desktop`, which can conflict with `node_modules` / build artifacts. | Initialize a dedicated `.git` inside `Goutham-DevsecOps` in Phase 2 (never commit to `C:\Users\Admin\.git`), and confirm whether the user wants to keep the OneDrive path or exclude build dirs/move later. | Phase 2 |

---

## 4. Phase 1 Approved & Corrected Design Decisions

Detailed analysis, alternatives, assumptions, and limitations are documented in `TECHNICAL_DESIGN.md` (Section 1).

| Resolved Item | Decision ID | Approved Resolution | Status |
|---|---|---|---|
| `UQ-01` | **PD-01** | **2-Repo Topology:** Application monorepo (`frontend/`, `backend/`, `docs/`) + separate trusted analysis repo (`supplyguard-runner`). | **Approved** |
| `UQ-02` | **PD-02** | **Supabase Auth + Strict `ownerId`:** Frontend authenticates with Supabase Auth; backend verifies Supabase-issued JWTs and enforces `ownerId` authorization via Prisma user/profile records; `service_role` key never exposed to frontend. | **Approved** |
| `UQ-03` | **PD-03** | **Workflow Dispatch (HTTP 200/204), Run Correlation, Provenance & Storage:** Handle both HTTP `200` (`workflow_run_id`) and HTTP `204` (deterministic multi-identifier correlation using `scan_id`, `display_title`, trusted repo, `workflow_id`, normalized `path`, `workflow_dispatch` event, bounded `created_at` window, and `manifest.json` verification—never using `name` or title alone, and rejecting ambiguous/multiple matches). Raw artifacts stored in private Supabase Storage; relational metadata/hashes in PostgreSQL. Fine-grained PAT for v1 vs. GitHub App token upgrade path. | **Approved (Corrected)** |
| `UQ-04` | **PD-04** | **Initial Manifest Evidence (npm & Maven only):** Support static npm (`package.json` declared vs. lockfile-resolved) and Maven (`pom.xml` declared only); defer Python and Go. Never claim complete resolution where static evidence is insufficient. | **Approved** |
| `UQ-05` | **PD-05** | **JSON-Only v1 SBOMs + Provenance:** CycloneDX `1.4`–`1.6` and SPDX `2.2`–`2.3` JSON (`<= 10 MB` multipart upload); store `GENERATED` and `IMPORTED` separately; validate format versions and imported project/commit provenance. | **Approved** |
| `UQ-06` | **PD-06** | **SPDX Expression Parser & Uncertainty Semantics:** Proper SPDX parser (`AND`, `OR`, `WITH`); missing/`NOASSERTION`/unparseable licenses reported as uncertainty (not confirmed violations) without double-counting. | **Approved** |
| `UQ-07` | **PD-07** | **2-Layer Rubric (No Arbitrary Weights):** Categorical invariants + 7-dimension reliability rubric kept completely separate from Security Risk (with separated scan age and vuln-DB age); thresholds calibrated and sensitivity-tested in Phase 12. | **Approved (Calibration in Phase 12)** |
