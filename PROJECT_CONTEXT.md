# SupplyGuard — Project Context

**Project Name:** SupplyGuard: Risk-Aware Software Supply Chain Assurance Platform  
**Project Type:** Research-oriented Final-Year Capstone Project  
**Current Phase:** Phase 1 (Final Corrections Complete — Awaiting Final Review; Phase 2 Not Started)  

---

## 1. Project Objective

Build a web-based software supply-chain assurance platform that inspects public GitHub repositories, their dependency evidence, SBOM quality, and security risks prior to release, producing explainable release assurance decisions (`PASS`, `WARN`, `BLOCK`).

**Central Research Direction:**  
Evidence-reliability-aware software supply-chain assurance. SupplyGuard is **not** merely an SBOM generator, vulnerability scanner, or dashboard. Its core contribution is evaluating **evidence reliability** separately from **security risk** so that missing, incomplete, inconsistent, or untrusted supply-chain evidence cannot masquerade as a clean security outcome.

### Required Platform Capabilities
1. Accept a software project via a public GitHub repository URL.
2. Discover dependencies to the extent supported by available repository evidence and analysis tools.
3. Generate an SBOM or import an existing SBOM (preserving generated and imported SBOMs separately without silent replacement).
4. Support CycloneDX and SPDX formats.
5. Evaluate SBOM quality, completeness, identifiers, metadata, and dependency relationships.
6. Analyze direct and transitive dependencies where evidence supports it.
7. Identify known vulnerabilities using suitable security-analysis tooling.
8. Identify relevant license and metadata issues.
9. Assess evidence reliability separately from security risk.
10. Produce an explainable `PASS`, `WARN`, or `BLOCK` assurance decision.
11. Display findings, recommendations, scan history, and decisions in a web dashboard.
12. Support reproducible analysis through GitHub Actions.
13. Provide automated tests and controlled experimental evaluation.

---

## 2. Approved Technology Architecture

| Layer | Approved Technology | Hosting / Runtime |
|---|---|---|
| **Frontend** | React, TypeScript, Vite, Tailwind CSS | Vercel |
| **Backend** | Node.js, Express, TypeScript, REST API | Render |
| **Database** | Supabase PostgreSQL, Prisma ORM | Supabase (managed) |
| **SBOM Generation** | Syft (CycloneDX & SPDX) | GitHub-hosted Actions runner |
| **Vulnerability Analysis** | Grype | GitHub-hosted Actions runner |
| **CI/CD & Analysis** | GitHub Actions (dedicated SupplyGuard analysis repository) | GitHub-hosted runners |
| **Local Development** | Windows-native (no Docker, no WSL2, no local PostgreSQL prerequisite) | Intel i5-4300U, 8 GB RAM |

---

## 3. Core System Architecture & Data Flow

```text
User Dashboard (React / Vite / Tailwind)
  → Backend REST API (Node.js / Express / TypeScript)
  → Project and Scan Orchestrator
  → GitHub Integration (resolve ref → immutable commit SHA)
  → Dedicated SupplyGuard GitHub Actions Workflow (trusted repo)
  → GitHub-hosted Analysis Runner
  → Syft (SBOM) & Grype (Vulnerabilities) + Repo Evidence Extraction
  → Analysis Artifacts
  → Backend Artifact Validation (provenance, commit SHA, scan ID, schema/limits)
  → Evidence Normalization
  → SBOM Quality & Dependency Analysis
  → Evidence Reliability Assessment
  → Security Risk Assessment
  → Assurance Engine (Backend-owned policy evaluation)
  → Supabase PostgreSQL (via Prisma)
  → Dashboard and Reports
```

### Trust Boundaries & Security Model
- **Target repositories and imported SBOMs are untrusted input.**
- The trusted analysis workflow lives in a **dedicated SupplyGuard analysis repository**, never inside the target repository.
- Target branches/tags are resolved to an **immutable commit SHA** before analysis; every scan and artifact is bound to that exact SHA.
- **No target code execution:** During the initial analysis pipeline, do not execute scripts, build commands, install packages, or run target repository code. Treat target repository content strictly as data.
- **Decision ownership:** The GitHub Actions runner collects evidence only; the **backend owns the final assurance decision**.
- **Security controls required across phases:** GitHub URL/path validation, SSRF prevention, shell command injection prevention (no interpolation of untrusted values), artifact provenance/integrity validation, scan ID + commit SHA + workflow-run binding, file-size/parser-depth/execution-time limits, malformed SBOM handling, authentication/authorization & project ownership checks, secret management & log redaction, idempotency, and external API timeout/failure handling.

---

## 4. Assurance-Engine Principles & Invariants

Evidence reliability and security risk are distinct dimensions evaluated independently:

- **Evidence Reliability:** SBOM completeness, component identifiers, dependency relationship quality, consistency between SBOM and independent repository evidence, provenance, freshness, and evidence validity.
- **Security Risk:** Vulnerability severity, affected components, direct vs. transitive dependency context, fix availability (where known), and applicable license policies.

### Mandatory Invariants
1. A clean vulnerability scan must **not** compensate for an incomplete or unreliable SBOM.
2. High evidence reliability must **not** cancel a serious vulnerability.
3. Missing required evidence must **never** be treated as clean evidence.
4. Scanner failure must **never** be interpreted as zero vulnerabilities.
5. Invalid or unsupported SBOMs must **not** silently pass.
6. Generated and imported SBOMs must remain distinguishable.
7. Every assurance decision must be explainable through recorded findings and a policy version.
8. A completed scan can produce `BLOCK`.
9. A failed scan is **not** a valid `PASS`.
10. Do not invent evidence or infer dependency relationships unsupported by available sources.

### Decision Semantics
- **PASS:** Sufficiently trustworthy evidence and no unacceptable risk.
- **WARN:** Issues or uncertainty require human review.
- **BLOCK:** Serious risk or major evidence/reliability problem under the configured policy.

*Note: Exact reliability formulas, weights, and thresholds must be researched, justified, documented, and experimentally validated rather than arbitrarily invented.*

---

## 5. Scan Lifecycle

Execution states:
`QUEUED → DISPATCHED → RUNNING → COLLECTING_RESULTS → PROCESSING → COMPLETED`

Terminal failure/abort states:
`FAILED`, `TIMED_OUT`, `CANCELLED`

**Execution status and assurance outcome are strictly separated:** a `COMPLETED` scan may yield `BLOCK`, and a `FAILED` / `TIMED_OUT` / `CANCELLED` scan must never receive an assurance `PASS`.
