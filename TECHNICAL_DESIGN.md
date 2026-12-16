# SupplyGuard — Phase 1 Technical Design & Architecture Specification

**Version:** `1.2-phase1` (Final Phase 1 Corrections — Awaiting Final Review)  
**Status:** Phase 1 Corrections Complete (Pending Final ChatGPT & Owner Sign-Off; Phase 2 Not Started)  
**Authoritative Baseline:** Master Project Instruction, `PROJECT_CONTEXT.md`, `DECISIONS.md` (`AD-01`–`AD-14`, `PD-01`–`PD-07`)

---

## 1. Approved & Corrected Decisions (`PD-01`–`PD-07`)

### 1.1 `PD-01` (`UQ-01`) — Two-Repository Topology *(Approved)*
- **Decision:** Two-repository topology:
  1. **Application Monorepo** (`Goutham-DevsecOps` / `supplyguard-app`): `frontend/` (React/Vite/Tailwind → Vercel), `backend/` (Node/Express/TS/Prisma → Render), and `docs/`.
  2. **Dedicated Trusted Analysis Repository** (`supplyguard-runner`): separate GitHub repository containing **only** pinned GitHub Actions workflows and non-executing static evidence-collection scripts.
- **Alternatives Considered:** Three separate repositories (`frontend`, `backend`, `runner`). Rejected to avoid cross-repo TypeScript contract drift and unnecessary overhead on an i5-4300U / 8 GB RAM machine.
- **Assumptions & Limitations:** Assumes a dedicated `supplyguard-runner` repository is provisioned under the project owner's GitHub account in Phase 5.

### 1.2 `PD-02` (`UQ-02`) — Supabase Auth & Strict `ownerId` Authorization *(Approved)*
- **Decision:** Use **Supabase Auth** for user authentication. The frontend authenticates with Supabase Auth and sends **Supabase-issued JWTs** (`Authorization: Bearer <token>`) to the Express backend. The backend verifies the JWT signature and claims (`iss`, `aud`, `exp`, `sub`) securely (via Supabase JWKS / JWT verification) and maps `sub` to an application `User` profile record in PostgreSQL (via Prisma).
- **Authorization & Secret Isolation:**
  - Every `Project`, `Scan`, `SbomArtifact`, and `AssuranceDecision` query/mutation enforces `project.ownerId === req.user.id`.
  - **Never expose Supabase service-role credentials (`SUPABASE_SERVICE_ROLE_KEY`) in the frontend.** Frontend uses only the public Supabase URL and anon key.
- **Alternatives Considered:** Custom backend password/JWT auth. Replaced to leverage managed Supabase Auth and eliminate custom password-reset/credential-storage surface.
- **Assumptions & Limitations:** Single-user academic prototype initially provisions one researcher account in Supabase Auth; multi-user isolation is structurally enforced by `ownerId` from day one.

### 1.3 `PD-03` (`UQ-03`) — GitHub Workflow Dispatch, Run Correlation & Provenance *(Corrected & Approved)*
- **Decision:** Use a deterministic `workflow_dispatch` + `scan_id`-correlated GitHub Actions protocol supporting **both** HTTP `200` and HTTP `204` dispatch responses, paired with strict provenance verification and artifact ZIP retrieval.
- **Workflow Dispatch & Run Correlation Protocol:**
  1. **Idempotent Dispatch Guard:** Before dispatching, check `ScanJob` uniqueness and `Scan.idempotencyKey` so transient backend retries do **not** trigger duplicate workflow runs for the same `Scan`.
  2. **Dispatch Request:** Backend calls `POST /repos/{owner}/{repo}/actions/workflows/{workflow_id}/dispatches` with `ref`, `inputs: { scan_id, target_repo, commit_sha }`, and `return_run_details: true` where supported.
  3. **Case A — HTTP `200` Response (with `workflow_run_id` & `run_url`):** Persist `workflowRunId` and `runUrl` immediately in `ScanJob.workflowRunId` and transition `Scan` to `DISPATCHED`.
  4. **Case B — HTTP `204` Response (no `workflow_run_id` returned):** Execute deterministic fallback correlation:
     - Pass unique `scan_id` (UUID) as workflow input and configure the workflow's explicit `run-name: "supplyguard-${{ inputs.scan_id }}"`.
     - **Do NOT use the GitHub Actions run `name` field** to match the custom run title (`name` reflects the workflow's static YAML name). Use **`display_title`**, which reflects the dynamic `run-name`.
     - Poll `GET /repos/{owner}/{repo}/actions/workflows/{workflow_id}/runs?event=workflow_dispatch` (or repo runs filtered by `workflow_id`) on the **trusted SupplyGuard runner repository**.
     - Correlate candidate runs using **all** of the following independent identifiers (never verifying a run by `display_title` alone):
       1. Trusted SupplyGuard repository (`SUPPLYGUARD_RUNNER_OWNER/SUPPLYGUARD_RUNNER_REPO`).
       2. Expected `workflow_id` (configured numeric workflow ID).
       3. Normalized workflow `path` (e.g., `.github/workflows/analyze.yml`).
       4. `event === "workflow_dispatch"`.
       5. Expected `display_title === "supplyguard-" + scan_id`.
       6. Bounded `created_at` time window relative to `ScanJob.dispatchedAt` (`[dispatchedAt - 5s, dispatchedAt + 120s]`).
     - **Delayed Visibility, Timeouts & Ambiguity Rejection:** Because GitHub Actions list endpoints may exhibit brief eventual-consistency delay after `204`, if `matches.length === 0`, continue bounded exponential-backoff polling until the correlation/execution timeout ceiling (`TIMED_OUT`, no `AssuranceDecision`). If `matches.length > 1`, **never** accept an ambiguous run—fail the job immediately (`FAILED`, `errorCode: "AMBIGUOUS_WORKFLOW_RUN"`).
     - **Duplicate Dispatch Safety:** `ScanJob` enforces a unique `scanId` constraint and `Scan.idempotencyKey` deduplicates concurrent trigger requests so a failed/retried HTTP dispatch never creates unlinked duplicate runs.
     - **Final Artifact Confirmation:** Once the single matched run completes, download its artifact ZIP and verify `manifest.json` `scan_id === scan.id` (alongside `commit_sha`, `target_repo`, and `run_id`) before accepting any evidence.
- **Provenance Verification Requirements:** Backend must verify:
  1. Trusted runner repository (`SUPPLYGUARD_RUNNER_OWNER/SUPPLYGUARD_RUNNER_REPO`).
  2. Expected workflow identity (`.github/workflows/analyze.yml`).
  3. Bound `run_id` (`ScanJob.workflowRunId`) and `event === "workflow_dispatch"`.
  4. Target `target_repo`, `commit_sha`, and `scan_id` in `manifest.json`.
  5. SHA-256 digests of every extracted file against `manifest.json`.
- **Integrity vs. Authenticated Provenance & SLSA Framing:**
  - **Hash Integrity:** SHA-256 verification proves byte-level consistency between extracted artifact files and `manifest.json`; it does not by itself prove who generated `manifest.json`.
  - **Authenticated Provenance:** Provenance rests on GitHub's authenticated API response confirming the run executed inside the access-controlled `supplyguard-runner` repository under the expected workflow, event, `run_id`, `scan_id`, and `commit_sha`.
  - **SLSA Scope Statement:** SupplyGuard v1 provides **immutable commit binding and trusted-runner execution isolation**. These controls do **not** constitute full SLSA provenance attestation. Signed SLSA provenance remains a deferred extension.
- **GitHub App Installation Token vs. Fine-Grained PAT:**
  - *Fine-Grained PAT:* Scoped solely to `supplyguard-runner` (`actions:read`, `actions:write`). Selected for v1 single-user Windows-native prototype simplicity, stored only in backend env vars with log redaction and 90-day rotation.
  - *GitHub App Installation Token:* Short-lived (1-hour TTL), non-personal identity, repo-scoped. Documented as the recommended production/multi-user upgrade path (Phase 14).

### 1.4 `PD-04` (`UQ-04`) — Initial Independent Manifest Evidence: npm & Maven *(Approved)*
- **Decision:** Initial v1 static independent manifest evidence supports **npm** and **Maven** only. **Python and Go are deferred** to later extensions.
- **Declared vs. Lockfile-Resolved Distinction:**
  - **npm:** *Declared* (`package.json`) vs. *Lockfile-resolved* (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`).
  - **Maven:** *Declared* (`pom.xml` `<dependencies>`) only; without a resolved lockfile, static `pom.xml` parsing never claims complete transitive dependency resolution.
- **No Fabricated Completeness:** Where lockfiles are absent or static parsing cannot resolve parent POMs/properties, `EvidenceRecord` records `resolutionLevel = "DECLARED_ONLY"` / `"PARTIAL"` and never invents transitive edges.

### 1.5 `PD-05` (`UQ-05`) — JSON-Only CycloneDX & SPDX Ingestion + Provenance *(Approved)*
- **Decision:** Support **JSON encodings only** for **CycloneDX (`1.4`, `1.5`, `1.6`)** and **SPDX (`2.2`, `2.3`)** in v1.
- **Validation & Provenance:** Reject XML/RDF/Tag-Value/YAML or unsupported versions with `400` / `UNSUPPORTED_SBOM_FORMAT`. Preserve `GENERATED` and `IMPORTED` SBOMs separately. Validate and record imported SBOM project/commit provenance (`VERIFIED_MATCH`, `MISMATCH`, `UNVERIFIED_EXTERNAL`).

### 1.6 `PD-06` (`UQ-06`) — SPDX License-Expression Parser & Uncertainty Semantics *(Approved)*
- **Decision:** Use a proper **SPDX license-expression parser** supporting `AND`, `OR`, `WITH`, and parentheses.
- **Uncertainty vs. Violation & No Double-Counting:** `NOASSERTION`, `NONE`, empty, or unparseable license expressions are reported once as **license/metadata uncertainty** (`UNCERTAIN`), never as a confirmed license violation (`RESTRICTED`), and never double-counted as both a confirmed violation and a duplicate metadata defect.

### 1.7 `PD-07` (`UQ-07`) — Categorical Invariants & 7-Dimension Rubric *(Approved)*
- **Decision:** Retain Layer 1 categorical invariants and Layer 2 7-dimension reliability rubric without arbitrary weights or thresholds. Thresholds will be calibrated and sensitivity-tested empirically in Phase 12.

---

## 2. System, Security & Artifact Storage Architecture

```text
+-----------------------------------------------------------------------+
| Frontend (React + TypeScript + Vite + Tailwind) [Vercel]              |
|  - Supabase Auth (anon key only; NEVER service_role key)              |
|  - Project Intake, Scan Trigger, Multipart SBOM Upload (<= 10 MB)     |
|  - Assurance Reports & Findings Dashboard                             |
+-----------------------------------+-----------------------------------+
                                    | HTTPS + Supabase JWT (/api/v1/*)
                                    v
+-----------------------------------------------------------------------+
| Backend REST API (Node.js + Express + TypeScript) [Render]            |
|  - Supabase JWT Verification + Strict ownerId Authorization           |
|  - URL/SSRF Validator, Multipart/JSON Size & Depth Limits             |
|  - Scan Orchestrator, ScanJob Polling & Correlation                   |
|  - Provenance & Integrity Validator                                   |
|  - Evidence Normalizer -> Quality/Consistency -> Reliability -> Risk   |
|  - Assurance Engine (Backend-owned Policy Evaluation)                 |
+---------+-----------------------------------+-------------------------+
          | Prisma ORM (TLS)                  | HTTPS (Least-Priv PAT)
          v                                   v
+-------------------------+     +---------------------------------------+
| Supabase PostgreSQL     |     | GitHub Actions (Trusted Repo)         |
|  - Metadata, Hashes     |     | supplyguard-runner                    |
|  - Normalized Entities  |     |  - run-name: supplyguard-${scan_id}   |
|  - Findings & Decisions |     |  - Checkout target @ exact SHA        |
+-------------------------+     |    (persist-credentials: false)       |
          ^                     |  - Static npm/Maven Collector         |
          | Backend-only        |  - Syft (CDX + SPDX JSON)             |
          v                     |  - Grype (Vuln Scan JSON)             |
+-------------------------+     |  - manifest.json + ZIP Artifact       |
| Supabase Storage        |     +---------------------------------------+
| (Private Bucket)        |
|  - Raw Generated SBOMs  |
|  - Raw Imported SBOMs   |
|  - Raw Grype JSON       |
|  - Repo Evidence & Man. |
+-------------------------+
```

### 2.1 Artifact Storage Architecture (Supabase Storage + PostgreSQL)
- **Raw Artifact Storage (Supabase Storage — Private Bucket `supplyguard-artifacts`):**
  - Stores raw **generated SBOMs** (`sbom.cdx.json`, `sbom.spdx.json`), raw **imported SBOMs**, raw **Grype scan output** (`grype.json`), raw **static repository evidence** (`repo-evidence.json`), and **`manifest.json`**.
  - **Private Access Only:** Bucket is strictly private. **No public artifact URLs are ever exposed** to the frontend or external callers. Only the Express backend accesses objects using `SUPABASE_SERVICE_ROLE_KEY` after verifying `project.ownerId === req.user.id`.
  - **Deterministic Object Naming:** `projects/{projectId}/scans/{scanId}/{artifactType}/{sha256}.json`.
  - **Hash Verification & Size Limits:** Backend computes and verifies `sha256` on upload and download; enforces `<= 10 MB` per imported SBOM and `<= 25 MB` uncompressed runner ZIP (`<= 20` entries, Zip-Slip rejection).
  - **Retention Assumptions:** Raw artifacts in Supabase Storage follow a configurable retention policy (default 90 days in v1, or deleted immediately on project deletion) while relational audit metadata and decisions remain in PostgreSQL.
- **Relational Metadata & Normalized Data (Supabase PostgreSQL via Prisma):**
  - Stores `ScanArtifact` (`storageBucket`, `storageKey`, `sha256`, `sizeBytes`, `provenanceVerified`, `provenanceDetails`), `SbomArtifact` metadata (`origin`, `format`, `specVersion`, `sha256`, `importedProvenanceStatus`, `storageKey`), `Component`, `DependencyEdge`, normalized findings, assessments, immutable `Policy` snapshots, and `AssuranceDecision`.

---

## 3. Expanded Database ER Model

*Note: Design specification only — no Prisma schema or migrations created in Phase 1.*

```mermaid
erDiagram
    User ||--o{ Project : owns
    Policy ||--o{ Project : default_policy
    Project ||--o{ Scan : has
    Scan ||--o{ ScanJob : executes_via
    Scan ||--o{ ScanArtifact : tracks_storage
    Scan ||--o{ EvidenceRecord : collects
    Scan ||--o{ SbomArtifact : produces_or_ingests
    SbomArtifact ||--o{ Component : normalizes
    SbomArtifact ||--o{ DependencyEdge : defines
    Scan ||--o{ VulnerabilityFinding : records
    Scan ||--o{ LicenseFinding : records
    Scan ||--o{ QualityFinding : records
    Component ||--o{ VulnerabilityFinding : affects_nullable
    Component ||--o{ LicenseFinding : applies_to_nullable
    Component ||--o{ QualityFinding : flagged_on_nullable
    SbomArtifact ||--o{ VulnerabilityFinding : sourced_from_nullable
    SbomArtifact ||--o{ LicenseFinding : sourced_from_nullable
    SbomArtifact ||--o{ QualityFinding : sourced_from_nullable
    ScanArtifact ||--o{ VulnerabilityFinding : raw_evidence_source
    Scan ||--o| EvidenceReliabilityAssessment : evaluates
    Scan ||--o| SecurityRiskAssessment : evaluates
    Policy ||--o{ AssuranceDecision : governs
    Scan ||--o| AssuranceDecision : concludes

    User {
        uuid id PK
        string supabaseAuthId UK
        string email UK
        string displayName
        string role
        datetime createdAt
    }

    Project {
        uuid id PK
        uuid ownerId FK
        uuid defaultPolicyId FK
        string name
        string repoOwner
        string repoName
        string repoUrl
        string defaultBranch
        datetime createdAt
        datetime updatedAt
    }

    Policy {
        uuid id PK
        string version UK "immutable once referenced"
        string name
        string licenseProfile "OSS_REVIEW | STRICT_COMMERCIAL"
        jsonb rulesConfig
        string rulesSha256
        boolean isImmutable
        datetime createdAt
    }

    Scan {
        uuid id PK
        uuid projectId FK
        string requestedRef
        string resolvedCommitSha
        string lifecycleStatus "QUEUED..COMPLETED | FAILED | TIMED_OUT | CANCELLED"
        string idempotencyKey
        string errorCode
        string errorMessage
        datetime startedAt
        datetime completedAt
        datetime createdAt
    }

    ScanJob {
        uuid id PK
        uuid scanId UK
        string runnerRepo
        string workflowId
        string workflowPath
        string workflowRunId "nullable until correlated"
        string displayTitle "supplyguard-{scanId}"
        string triggerEvent "workflow_dispatch"
        string jobStatus "DISPATCHED | RUNNING | SUCCEEDED | FAILED | TIMED_OUT"
        int pollAttempts
        datetime dispatchedAt
        datetime finishedAt
    }

    ScanArtifact {
        uuid id PK
        uuid scanId FK
        uuid scanJobId FK
        string artifactName
        string artifactType "MANIFEST | SYFT_CDX | SYFT_SPDX | GRYPE_JSON | REPO_EVIDENCE | IMPORTED_SBOM_RAW"
        string storageBucket
        string storageKey
        string sha256
        int sizeBytes
        boolean provenanceVerified
        jsonb provenanceDetails
        datetime createdAt
    }

    EvidenceRecord {
        uuid id PK
        uuid scanId FK
        string sourceType "NPM_MANIFEST | NPM_LOCKFILE | MAVEN_POM | SYFT_SBOM | IMPORTED_SBOM | GRYPE_SCAN"
        string resolutionLevel "LOCKFILE_RESOLVED | DECLARED_ONLY | TOOL_GENERATED | IMPORTED"
        string ecosystem "npm | maven | mixed | unknown"
        int declaredCount
        int resolvedCount
        jsonb normalizedSummary
        datetime collectedAt
    }

    SbomArtifact {
        uuid id PK
        uuid scanId FK
        uuid scanArtifactId FK
        string origin "GENERATED | IMPORTED"
        string format "CYCLONEDX | SPDX"
        string specVersion
        string sha256
        string toolName
        string toolVersion
        string importedProvenanceStatus "NA | VERIFIED_MATCH | MISMATCH | UNVERIFIED_EXTERNAL"
        jsonb rawMetadata
        int componentCount
        int edgeCount
        datetime createdAt
    }

    Component {
        uuid id PK
        uuid sbomArtifactId FK
        string bomRef
        string name
        string version
        string purl
        string cpe
        string licenseExpression
        string supplier
        boolean hasHashes
        string dependencyScope "DIRECT | TRANSITIVE | UNKNOWN"
    }

    DependencyEdge {
        uuid id PK
        uuid sbomArtifactId FK
        string parentBomRef
        string childBomRef
    }

    VulnerabilityFinding {
        uuid id PK
        uuid scanId FK
        uuid scanArtifactId FK
        uuid sbomArtifactId FK "nullable if unmapped"
        uuid componentId FK "nullable if unmapped"
        string sourceTool "GRYPE"
        string vulnDbVersion
        string cveId
        string unmatchedIdentifier "preserved when componentId is null"
        string severity "CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN"
        string dependencyContext "DIRECT | TRANSITIVE | UNKNOWN"
        string fixState
        string fixedVersion
        jsonb rawMatch "full raw scanner evidence preserved"
    }

    LicenseFinding {
        uuid id PK
        uuid scanId FK
        uuid sbomArtifactId FK "nullable"
        uuid componentId FK "nullable"
        string licenseExpression
        string evaluationStatus "CLEAN | REVIEW_WARN | RESTRICTED | UNCERTAIN"
        string reason
    }

    QualityFinding {
        uuid id PK
        uuid scanId FK
        uuid sbomArtifactId FK "nullable for scan-level"
        uuid componentId FK "nullable for SBOM/scan-level"
        string dimension "D1_VALIDITY | D2_COMPLETENESS | D3_IDENTIFIERS | D4_GRAPH | D5_CONSISTENCY | D6_PROVENANCE | D7_FRESHNESS"
        string severity "INFO | WARN | CRITICAL"
        string code
        string message
        jsonb details
    }

    QualityAnalysisRun {
        uuid id PK
        uuid scanId FK
        uuid sbomArtifactId FK
        string status "RUNNING | SUCCEEDED_WITH_FINDINGS | SUCCEEDED_ZERO_FINDINGS | FAILED"
        jsonb evaluatedDimensions
        string analyzerVersion
        string inputFingerprint
        jsonb findingCounts
        datetime startedAt
        datetime finishedAt
    }

    AssuranceDecision {
        uuid id PK
        uuid scanId FK
        uuid policyId FK
        string policyVersion
        string dbPolicyHash "SHA-256 of Policy.rulesConfig"
        string adapterVersion "nullable; p1_assurance_adapter_v1 for policy_v1"
        string effectivePolicyHash "SHA-256 of effectivePolicySnapshot"
        jsonb effectivePolicySnapshot "frozen effective policy rules"
        string licensePolicyHash "SHA-256 of licensePolicy subset"
        string algorithmVersion
        datetime evaluationReferenceAt
        string evidenceFingerprint "excludes evaluationReferenceAt"
        string evaluationFingerprint "includes evaluationReferenceAt + D7 sub-signals"
        jsonb inputSnapshot "bounded <= 512 KiB canonical normalized snapshot"
        string status "RUNNING | SUCCEEDED | FAILED"
        string reliabilityTier "HIGH | MEDIUM | LOW | INVALID"
        boolean hasMinorOptionalMetadataGaps
        string knownRiskLevel "NONE_OBSERVED | LOW | MEDIUM | HIGH | CRITICAL"
        string effectiveRiskLevel "LOW | MEDIUM | HIGH | CRITICAL | UNKNOWN"
        string coverageStatus
        string decisionOutcome "PASS | WARN | BLOCK"
        jsonb triggeredInvariants
        jsonb rationale
        datetime startedAt
        datetime finishedAt
    }

    AssuranceDimensionResult {
        uuid id PK
        uuid scanId FK
        uuid assuranceDecisionId FK
        string dimension "D1_VALIDITY .. D7_FRESHNESS"
        string applicability "APPLICABLE | NOT_APPLICABLE"
        string status "PASS | WARN | FAIL | UNKNOWN"
        boolean mandatory
        jsonb reasonCodes
        string explanation
        jsonb metrics
    }
```

### 3.1 Key Schema Guarantees & Policy Immutability Enforcement
- **Unmatched Findings Never Discarded:** `VulnerabilityFinding`, `LicenseFinding`, and `QualityFinding` have **nullable** `componentId` and `sbomArtifactId` FKs. When a finding cannot be mapped to a normalized `Component` (e.g., unmatched CPE/PURL in Grype or scan-level defect), it is persisted with `componentId = null`, `unmatchedIdentifier` populated, and full `rawMatch` / `ScanArtifact` linkage preserved.
- **Policy Immutability Enforcement Strategy (Supabase PostgreSQL + Prisma):**
  1. **No In-Place Modification or Deletion of Referenced Policies:** Once a `Policy` row is referenced by at least one `AssuranceDecision`, its `rulesConfig`, `version`, `licenseProfile`, and `rulesSha256` must never be edited or deleted. Policy updates must always insert a new `Policy` row with a distinct `version` (enforced by a `UNIQUE` constraint on `Policy.version`).
  2. **Pre-Evaluation Integrity Check (Backend Layer):** Before evaluating any scan, the backend Assurance Engine recomputes the canonical JSON SHA-256 of `Policy.rulesConfig` and verifies it equals `Policy.rulesSha256` (failing closed if mismatched).
  3. **Decision-Level Provenance Snapshot:** Every `AssuranceDecision` persists `policyId` (FK), `policyVersion`, `policySnapshot` (frozen `rulesConfig` JSONB), and `policySnapshotHash` (`rulesSha256`) so historical decisions remain self-contained and auditable.
  4. **Enforcement Boundaries (Backend + Database):**
     - *Backend/Prisma Layer:* The `Policy` service/repository exposes create-new-version operations only (no `update`/`delete` endpoints for referenced policies) and rejects any administrative modification if `AssuranceDecision.count({ where: { policyId } }) > 0`.
     - *Database Layer (Supabase PostgreSQL):* `AssuranceDecision.policyId` uses **`ON DELETE RESTRICT`** so PostgreSQL blocks deletion of any referenced `Policy` row. In addition, Phase 3 SQL migrations will include a PostgreSQL **`BEFORE UPDATE OR DELETE` trigger** on `"Policy"` that checks `EXISTS (SELECT 1 FROM "AssuranceDecision" WHERE "policyId" = OLD.id)` and raises an exception if a referenced policy row is modified or deleted—providing database-level immutability alongside Prisma's application-layer controls.

---

## 4. REST API Contracts (`/api/v1/`)

All protected endpoints require `Authorization: Bearer <supabase_jwt>` and enforce `project.ownerId === req.user.id` (`404`/`403` on non-owned resources).

- **Error Envelope:**
  `{ "error": { "code": "VALIDATION_ERROR", "message": "...", "details": [{ "field": "...", "issue": "..." }], "requestId": "uuid" } }`
- **Pagination Envelope:**
  `{ "items": [], "pagination": { "page": 1, "limit": 20, "total": 42, "totalPages": 3 } }`

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/v1/health` | Liveness check (`200`) |
| `GET` | `/api/v1/auth/me` | Authenticated `User` profile (`200`, `401`) |
| `POST` | `/api/v1/projects` | Register public GitHub repo (`201`, `400`, `409`) |
| `GET` | `/api/v1/projects` | Paginated list of owned projects (`?page=1&limit=20`) |
| `GET` | `/api/v1/projects/:id` | Owned project detail + recent scans (`404` if not owned/found) |
| `DELETE` | `/api/v1/projects/:id` | Delete owned project & cascade private storage artifacts (`204`, `404`) |
| `POST` | `/api/v1/projects/:id/scans` | Trigger scan (`Idempotency-Key` header optional; `202` / `400` / `422`) |
| `GET` | `/api/v1/scans/:id` | Scan status + allowlisted `eligibility` (`latestJobStatus`, `canDispatch`, `canReconcile`, `hasVerifiedGeneratedSbomArtifacts`, `hasVerifiedGrypeArtifact`, SBOM counts) |
| `POST` | `/api/v1/scans/:id/sboms/import` | Multipart upload (`file` <= 10 MB) stored in private Supabase Storage + normalized in DB (`201`, `400`, `413`) |
| `GET` | `/api/v1/scans/:id/findings` | Paginated findings (`?type=vuln\|license\|quality&page=1&limit=50`) |
| `GET` | `/api/v1/scans/:id/sboms/compare` | Diff between `GENERATED` and `IMPORTED` SBOMs (`200`) |
| `GET` | `/api/v1/scans/:id/report` | Full explainable assurance report JSON (`200`) |
| `POST` | `/api/v1/scans/:id/cancel` | Cancel active scan (`200`, `409` if terminal) |
| `GET` | `/api/v1/dashboard/overview` | Bounded (max 50 projects) portfolio assurance breakdown, globally deduplicated vulnerability summary, and recent scans (`200`) |
| `GET` | `/api/v1/sboms/compare` | Deterministic SBOM inventory diff (`leftSbomId`, `rightSbomId`, paginated; `200`, `400`, `404`) |
| `GET` | `/api/v1/sboms/:sbomId/components/:componentId/neighborhood` | Bounded 25-parent / 25-child dependency neighborhood (`200`, `400`, `404`) |
| `GET` | `/api/v1/scans/:id/assurance/:decisionId/report` | Versioned printable assurance report (`reportVersion: 1.0`, separated currentness check, deterministic recommendations; `200`, `404`, `409`) |
| `GET` | `/api/v1/assurance/compare` | Cross-decision comparison with policy/algorithm comparability notes (`200`, `400`, `404`) |

---

## 5. Scan Lifecycle & Failure Semantics

1. **`FAILED`:** Execution/workflow/artifact/provenance failure → **no** `AssuranceDecision` (`null`).
2. **`TIMED_OUT`:** Polling timeout exceeded → **no** `AssuranceDecision` (`null`).
3. **`CANCELLED`:** User cancellation → **no** `AssuranceDecision` (`null`).
4. **`COMPLETED` with incomplete/unreliable required evidence or scanner/DB failure (`manifest.json`):** Analysis completes and produces `BLOCK` via Layer 1 categorical invariants.
5. **`COMPLETED` with valid evidence & findings:** Policy evaluates independent `EvidenceReliabilityAssessment` × `SecurityRiskAssessment` → `PASS` | `WARN` | `BLOCK`.

---

## 6. Evidence-Reliability & Assurance Engine Model (Clean Separation)

### 6.1 Seven Reliability Dimensions & Freshness Separation
1. **D1. Schema & Structural Validity**
2. **D2. NTIA/CISA Core Completeness**
3. **D3. Identifier Quality** (PURL/CPE coverage)
4. **D4. Dependency Graph Quality** (edges, direct vs. transitive)
5. **D5. Cross-Source Consistency** (SBOM vs. static npm/Maven `EvidenceRecord` + `GENERATED` vs. `IMPORTED` diff)
6. **D6. Provenance & Integrity** (commit binding, GH Actions provenance verification, `manifest.json` hashes, imported SBOM provenance)
7. **D7. Freshness (Separated Sub-Signals):**
   - **Scan Age:** `now - scan.completedAt`
   - **Vulnerability-DB Age:** `scan.completedAt - grypeDbBuiltAt`

### 6.2 Deduplication Rules
- Missing/`NOASSERTION` license is recorded **once** as `LicenseFinding(evaluationStatus: "UNCERTAIN")` and counted once in metadata uncertainty—never penalized as both a confirmed license violation and a duplicate metadata defect.
- Absent lockfile (e.g., Maven `pom.xml` only) is recorded **once** under `D4`/`D5` (`DECLARED_ONLY`), never cascaded into duplicate penalties.

### 6.3 Separated Assurance Decision Matrix (No Numerical Weights)

Evidence Reliability and Security Risk are evaluated **completely independently**. Security Risk categories are strictly `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`, and `UNKNOWN`. Optional metadata gaps affect **only** `EvidenceReliabilityAssessment` (`hasMinorOptionalMetadataGaps` + `optionalMetadataWarnings`), never Security Risk.

| Evidence Reliability Tier | `LOW` Risk | `MEDIUM` Risk | `HIGH` / `CRITICAL` Risk | `UNKNOWN` Risk *(Scanner/DB Failure)* |
|---|---|---|---|---|
| **`HIGH`** *(Clean)* | **`PASS`** | **`WARN`** | **`BLOCK`** *(Invariant)* | **`BLOCK`** *(Invariant)* |
| **`HIGH`** *(Minor Optional Metadata Gaps)* | **`WARN`** *(Optional Metadata Warning)* | **`WARN`** | **`BLOCK`** *(Invariant)* | **`BLOCK`** *(Invariant)* |
| **`MEDIUM`** *(Partial / Moderate Reliability Gaps)* | **`WARN`** | **`WARN`** | **`BLOCK`** *(Invariant)* | **`BLOCK`** *(Invariant)* |
| **`LOW`** *(Missing/Unreliable Required Evidence)* | **`BLOCK`** *(Invariant 1 & 3)* | **`BLOCK`** *(Invariant)* | **`BLOCK`** *(Invariant)* | **`BLOCK`** *(Invariant)* |
| **`INVALID`** *(Invalid/Unsupported SBOM or Provenance)* | **`BLOCK`** *(Invariant 5)* | **`BLOCK`** *(Invariant)* | **`BLOCK`** *(Invariant)* | **`BLOCK`** *(Invariant)* |

---

## 7. Controlled Experimental Methodology & Deferred Extensions

- **Methodology:** Baselines A (Vuln-only) and B (Vuln + basic schema/non-empty check) vs. Proposed (SupplyGuard) across the 10 controlled scenarios (`RESEARCH_NOTES.md`), with Phase 12 calibration and sensitivity testing of rubric thresholds.
- **Deferred Extensions (Post-v1 / Phase 14):** Python & Go manifest parsers, GitHub App installation token auth, private repository support, ZIP repository uploads, PR/commit check status gating, signed SLSA provenance attestations, and function-call reachability analysis.

---

## 8. Phase 11 Security Hardening, Verification Matrix & Findings Register

### 8.1 Security Hardening Controls Added in Phase 11

- **Deterministic Dependency Resolution (`jsdom@29.1.1`):** Pinned `jsdom` to `29.1.1` in root and `frontend/package.json` (`Node >= 22.13.0` compatible) so standard `npm ci` with normal lifecycle scripts completes without OneDrive/junction workarounds.
- **Bounded HTTP Rate Limiting (`backend/src/middleware/rateLimit.ts`):**
  - `BoundedRateLimitStore` (`MAX_RATE_LIMIT_BUCKETS = 10_000`, expired-bucket sweep + fail-closed saturation protection so active quotas are never evicted or reset when all `10,000` slots are occupied).
  - Unauthenticated / invalid-token requests: `60/min` per socket IP (`trust proxy = false`, spoofed `X-Forwarded-For` ignored).
  - Authenticated general endpoints: `120/min` per verified `user:<id>`.
  - Authenticated expensive endpoints (`POST /analyze/*`, `POST /assurance/evaluate`, `GET /assurance/latest`, `GET /assurance/*/report`, `GET /dashboard/overview`): `20/min` per verified `user:<id>`.
  - Returns HTTP `429` (`RATE_LIMITED`) with `Retry-After`.
  - **Architectural Limitation (Phase 13 Note):** The store is single-process in-memory; multi-instance horizontal scaling in Phase 13 requires a shared external store (e.g., Redis) or reverse-proxy rate-limiting with explicit `trust proxy` hop configuration.
- **Global Currentness Evaluation Bounding (`assurance.service.ts`, `dashboard.service.ts`):**
  - `CurrentnessSemaphore` bounds process-wide `REPO_EVIDENCE` storage downloads to `10` active, `25` queued (`CURRENTNESS_QUEUE_WAIT_MS = 10_000`), and `5,000 ms` per download (`REPO_EVIDENCE_DOWNLOAD_TIMEOUT_MS`), holding permits until settlement and propagating `AbortSignal` cleanup from `dashboard.service.ts` (`12s` response deadline). Queue overflow, timeout, or abort maps deterministically to `CURRENTNESS_CHECK_UNAVAILABLE`.
- **Payload Size Error Handling (`backend/src/middleware/errorHandler.ts`):** Maps `entity.too.large` / status `413` from `express.json({ limit: '1mb' })` to HTTP `413` (`PAYLOAD_TOO_LARGE`) instead of `500`.

### 8.2 Security Verification Matrix (Phase 11)

| Control Area | Verification Evidence | Outcome |
|---|---|---|
| Authentication & JWKS | `phase11AuthzMatrix.test.ts` (33 protected endpoints -> `401`), `requireAuth.ts` fail-closed `ES256`/`RS256` | **PASS** |
| Cross-Tenant Ownership (`404` Non-Disclosure) | Automated (`29` resource-scoped + `3` tenant-scoped) & Live Account A/B (`29/29` `404` + empty `projects`/`dashboard/overview`) | **PASS** |
| Database RLS & Least-Privilege Grants | Live PostgreSQL check (`17/17` tables `relrowsecurity = true`, `0` unauthorized `anon`/`PUBLIC` grants) | **PASS** |
| Rate Limiting & DoS Bounds | `phase11Security.test.ts` (`BoundedRateLimitStore` cap, `429` + `Retry-After`, spoofed `X-Forwarded-For`, `CurrentnessSemaphore`) | **PASS** |
| Input, Upload & Archive Security | `phase11InputSecurity.test.ts` (ZIP traversal, symlink, duplicate entry, zip-bomb ratio, unsafe redirect, manifest mismatch, `10 MiB` / depth `64`), `413 PAYLOAD_TOO_LARGE` | **PASS** |
| Concurrency & Transaction Integrity | `phase11Concurrency.test.ts` (atomic `claimDispatchAttempt`, tx rollback), live DB Quality/License rollback, concurrent `evaluateScanAssurance` dedup | **PASS** |
| Runner E2E & Provenance | Fresh live GH Actions E2E (`expressjs/express`), `provenanceVerified: true` on all 5 artifacts, `COMPLETE_CURRENT` + `BLOCK` | **PASS** |
| Frontend XSS, URL & CSV Safety | `phase11FrontendSecurity.test.tsx` (React escaping, `javascript:` rejection, `sanitizeReturnToPath`, CSV formula neutralization, double-submit guard) | **PASS** |

### 8.3 Findings Register

| ID | Finding | Severity | Resolution / Status |
|---|---|---|---|
| `P11-F1` | `express.json({ limit: '1mb' })` `PayloadTooLargeError` (`entity.too.large`) returned HTTP `500` instead of `413` | Medium | **Fixed** in `backend/src/middleware/errorHandler.ts` (`413 PAYLOAD_TOO_LARGE`), verified by `phase11Security.test.ts` |
| `P11-F2` | `jsdom@31.0.1` transitive peer/engine incompatibility caused `npm ci` failures on `Node v22.19.0` | Medium | **Fixed** by pinning `jsdom@29.1.1` in `package.json` + `frontend/package.json` + `package-lock.json` |
| `P11-F3` | `npm audit` / `npm audit --omit=dev` reports 4 high-severity advisories (`prisma@6.19.3`, `@prisma/config`, `deepmerge-ts`, `effect`) via `@prisma/client` `peerOptional prisma@"*"` | Low (CLI-only, never invoked at Express runtime; fix requires breaking `prisma@7`) | **Mitigated in Phase 13** via `scripts/package-runtime.mjs` (`npm prune --omit=dev` + deterministic removal of `prisma`, `@prisma/config`, `deepmerge-ts`, `effect`, `.bin/prisma*`; verified `RESIDUAL_CLI_DIRS: 0` locally and on Render Linux `41f8af0`); lockfile-based `npm audit` still reports the optional peer in `package-lock.json` |
| `P11-F4` | `BoundedRateLimitStore.evictForCapacity` evicted oldest active bucket when `size >= 10,000`, which could reset active exhausted quotas under key-flooding | Medium | **Fixed** in `backend/src/middleware/rateLimit.ts` (sweeps expired entries, then fails closed for new keys when all `10,000` buckets are active), verified by `phase11Security.test.ts` |
| `P12-F1` | `sbom.validator.ts:221–224` skipped `unresolvedDependencies` validation on CycloneDX root-component `dependsOn` targets (`SCN-022`) | Medium | **Fixed** in `backend/src/validators/sbom.validator.ts` (validates root `dependsOn` targets against `seenBomRefs`/`duplicateBomRefs`, verified by `sbomValidation.test.ts`; persisted historical SBOMs require re-ingestion) |
| `P12-F2` | `d3.warnMissingOrMalformedRatio` (`0.20`) is shadowed by `hasWarnFinding` in `assurance.service.ts:718` | Low (Policy Semantics) | **Documented** in Phase 12 sensitivity findings (`policy_v2` preserved unchanged) |

---

## 9. Phase 13 Production Deployment & Runtime Packaging

- **Frontend Hosting (Vercel Hobby):** `https://supplyguard-bay.vercel.app` (`frontend/vercel.json` SPA rewrite, `VITE_API_BASE_URL=https://supplyguard-backend-2hmk.onrender.com/api/v1`, public `VITE_SUPABASE_URL` & `VITE_SUPABASE_ANON_KEY` only).
- **Backend Hosting (Render Free, Singapore):** `https://supplyguard-backend-2hmk.onrender.com` (`render.yaml`, Node `22.24.0`, `TRUST_PROXY_HOPS=0` -> `app.set('trust proxy', false)`, `DIRECT_URL` omitted at runtime, separate read-only `GITHUB_TOKEN` for public GitHub API lookups, `GITHUB_RUNNER_PAT` scoped to `supplyguard-runner`).
- **Secure Runtime Packaging (`scripts/package-runtime.mjs`):** Runs `npm prune --omit=dev` followed by deterministic removal of `prisma`, `@prisma/config`, `deepmerge-ts`, `effect`, and `.bin/prisma*` while preserving `.prisma/client`, `@prisma/client`, and `backend/dist/server.js` (`RUNTIME_PACKAGED_CLEAN`, `RESIDUAL_CLI_DIRS: 0`, `73 MiB` compressed Render slug).
- **Hosted Verification Closure:** Verified live CORS allowlist (`supplyguard-bay.vercel.app` allowed, untrusted origin rejected), Helmet headers, `401` unauthenticated rejection, `429 RATE_LIMITED` (`Retry-After: 54`) under `TRUST_PROXY_HOPS=0`, Account A/B `404` isolation, `expressjs/express` (`43fca52`) live runner E2E (`49791245276`, 5 `provenanceVerified` artifacts, `BLOCK`/`LOW`/`MEDIUM`/`COMPLETE_CURRENT`), browser UI + deep-link reload + JSON/CSV/print report, and synthetic cleanup.
