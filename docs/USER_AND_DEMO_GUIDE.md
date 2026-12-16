# SupplyGuard — User & Demo Guide

This guide walks through using the live SupplyGuard web application at **https://supplyguard-bay.vercel.app**.

---

## 1. Signing In

1. Open **https://supplyguard-bay.vercel.app/login**.
2. Confirm the header status indicator reads **`Backend API Status: Connected (ok)`** (note: on Render Free, the first request after idle sleep may take a few seconds to wake the backend).
3. Sign in with an existing SupplyGuard researcher account. *(Self-service registration is intentionally disabled for controlled research access.)*
4. Sessions persist across browser reloads via Supabase Auth; use **Sign out** in the top bar to end your session.

---

## 2. Portfolio Assurance Overview (`/`)

After signing in, the **Overview Dashboard** displays:
- **Portfolio Counters:** Current `PASS`, `WARN`, `BLOCK`, `Stale`, `Unevaluated`, and `Currentness N/A` counts across owned projects (bounded to the 50 most recent projects).
- **Deduplicated Vulnerability Posture:** Distinct advisories aggregated across current scans.
- **Recent Scans:** Quick links into each project and scan workspace.

![Portfolio Assurance Overview](screenshots/overview-dashboard.png)

---

## 3. Registering a Project & Queueing a Scan (`/projects`)

1. Navigate to **Projects** (`/projects`).
2. Enter a **Project Name** and a public **GitHub Repository URL** (e.g., `https://github.com/expressjs/express`).
3. SupplyGuard verifies the repository via the GitHub API and records its canonical URL and default branch.
4. Open the project (`/projects/:projectId`) and click **Queue Scan** (optionally specifying a branch or tag ref). SupplyGuard resolves the ref to an immutable 40-character commit SHA.

---

## 4. Scan Workspace (`/scans/:scanId`)

Inside a scan workspace, you can collect evidence via the trusted runner or import SBOMs directly:

### Option A: Trusted GitHub Actions Runner
1. Click **Dispatch Runner** to trigger `GouthamReddy20/supplyguard-runner` for the scan's immutable commit SHA.
2. Click **Reconcile** (or allow polling to settle) until the `ScanJob` reaches `SUCCEEDED` and all 5 artifacts (`manifest.json`, `grype-report.json`, `repo-evidence.json`, `sbom-cyclonedx.json`, `sbom-spdx.json`) are ingested with `provenanceVerified: true`.
3. Click **Ingest Generated SBOMs** to validate and persist components and dependency edges.

### Option B: Direct SBOM Import
1. In the **SBOM Explorer / Import** section, upload or paste a **CycloneDX JSON (`1.4–1.6`)** or **SPDX JSON (`2.2–2.3`)** document.
2. SupplyGuard validates the schema, normalizes components/edges, and records `IMPORTED` provenance. *(Note: Vulnerability matching against Grype requires generated runner artifacts; imported-only scans can still run Quality, License, Metadata, and Assurance evaluation.)*

![Scan Workspace](screenshots/scan-workspace.png)

---

## 5. Running Analysis & Viewing Assurance Reports

1. Trigger individual analyzers from the workspace:
   - **Analyze Quality** (`D1–D4` structural validity, NTIA/CISA completeness, identifiers, dependency graph)
   - **Analyze Vulnerabilities** (requires verified `GENERATED` SBOMs + `grype-report.json`)
   - **Analyze Licenses** (SPDX expression policy evaluation)
   - **Analyze Metadata** (provenance & repository metadata checks)
2. Click **Evaluate Assurance** to compute the 7-dimension reliability tier, effective security risk, triggered invariants, rationale codes, and final decision (`PASS`, `WARN`, or `BLOCK`).
3. Open **History** → **Open Printable Report** (`/scans/:scanId/reports/:decisionId`) to inspect the immutable decision snapshot, print/save as PDF, or export **JSON** and formula-safe **CSV** reports.

![Assurance Report](screenshots/assurance-report.png)

> **Screenshot Note:** The screenshots above were captured from the live hosted frontend (`https://supplyguard-bay.vercel.app`) during Phase 13 browser verification using a temporary synthetic demo project (`Demo-Express-Showcase`, `SBOMs: 0 ingested`). Populated SBOM component/dependency tables and findings pagination views were verified separately via hosted runner E2E API tests and Phase 10 local browser verification.
