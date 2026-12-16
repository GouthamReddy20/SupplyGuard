# SupplyGuard — Risk-Aware Software Supply Chain Assurance Platform

SupplyGuard is a research-oriented software supply chain assurance platform that separates **evidence reliability** (`HIGH`, `MEDIUM`, `LOW`, `INVALID`) from **security risk** (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) before issuing explainable release decisions (`PASS`, `WARN`, `BLOCK`) with deterministic replay and immutable policy snapshots.

---

## Live Hosted Deployment (`v1.0.0`)

- **Frontend (Vercel Hobby):** https://supplyguard-bay.vercel.app
- **Backend API (Render Free, Singapore):** https://supplyguard-backend-2hmk.onrender.com (`/api/v1/health`)
- **Database & Auth:** Supabase PostgreSQL (17 RLS-protected tables, 8 Prisma migrations) + Supabase Auth (`ES256`/`RS256` JWKS)
- **Trusted Analysis Runner:** Private `GouthamReddy20/supplyguard-runner` (SHA-pinned Syft + Grype `v7.4.3`, manifest + SHA-256 provenance verification)

---

## Key Capabilities

1. **GitHub Repository Intake & Immutable Commit Resolution:** Validates public GitHub URLs, resolves branch/tag refs to immutable 40-character commit SHAs, and supports idempotent scan queueing.
2. **Trusted Runner Evidence Collection:** Dispatches `GouthamReddy20/supplyguard-runner`, verifies workflow provenance, archive digest, manifest checksums, and stores all 5 evidence artifacts (`manifest.json`, `grype-report.json`, `repo-evidence.json`, `sbom-cyclonedx.json`, `sbom-spdx.json`) in private Supabase Storage.
3. **SBOM Ingestion, Validation & Normalization:** Supports generated SBOMs and user-imported CycloneDX JSON (`1.4–1.6`) and SPDX JSON (`2.2–2.3`) with component and dependency-edge persistence.
4. **Multi-Dimensional Analysis (D1–D7):**
   - **D1–D4:** Structural validity, NTIA/CISA completeness, PURL/CPE/SWID identifier quality, and iterative dependency-graph reachability.
   - **D5–D7:** Cross-SBOM consistency, Grype vulnerability matching, SPDX license expression policy evaluation, and provenance/metadata checks.
5. **Explainable Assurance Engine & Reports:** Evaluates all 10 named policy invariants (`policy_v2`), records immutable `AssuranceDecision` snapshots with `evidenceFingerprint` deduplication, checks currentness, and exports Printable/PDF, JSON, and formula-safe CSV reports.

---

## Repository Structure

```text
├── frontend/                  # React 19 + Vite 8 + Tailwind 4 SPA
│   └── vercel.json            # Vercel SPA rewrite rules
├── backend/                   # Node 22 + Express 5 + TypeScript 5.9 + Prisma 6.19.3
│   ├── prisma/                # Schema, 8 SQL migrations, policy seeds
│   └── src/                   # Routes, services, validators, middleware, tests
├── experiments/phase12/       # Controlled evaluation harness (78 cases, baselines)
├── scripts/
│   └── package-runtime.mjs    # Secure production runtime packager (excludes Prisma CLI)
├── docs/
│   ├── USER_AND_DEMO_GUIDE.md
│   └── DEPLOYMENT_AND_RUNBOOK.md
├── render.yaml                # Render backend build & runtime configuration
├── TECHNICAL_DESIGN.md        # Authoritative architecture & security register
├── IMPLEMENTATION_STATUS.md   # Phase 0–13 delivery status
├── TASKS.md                   # Phase roadmap
└── HANDOFF.md                 # Engineering handoff summary
```

---

## Local Development Quick Start

### Prerequisites
- **Node.js** `>= 22.13.0` (verified on `v22.19.0` / `v22.24.0`) and **npm** `>= 10`
- A Supabase project with the 8 committed Prisma migrations applied and `policy_v1` / `policy_v2` seeded

### Setup & Validation

```bash
npm ci
npm run prisma:generate --workspace=backend
```

Configure `backend/.env` from [backend/.env.example](backend/.env.example) and `frontend/.env` from [frontend/.env.example](frontend/.env.example), then run:

```bash
# Development servers
npm run dev --workspace=backend   # http://localhost:4000
npm run dev --workspace=frontend  # http://localhost:5173

# Verification suite
npm run format:check
npm run typecheck
npm run lint
npm test
npm run build
```

---

## Documentation Index

- [User & Demo Guide](docs/USER_AND_DEMO_GUIDE.md) — End-to-end walkthrough of the hosted UI, SBOM import, analysis, and assurance reports.
- [Deployment & Runbook](docs/DEPLOYMENT_AND_RUNBOOK.md) — Production environment variables, token least-privilege & renewal, CORS/Supabase redirects, runtime packaging, and free-tier limitations.
- [Technical Design](TECHNICAL_DESIGN.md) — ER model, API contracts, assurance policy model, and Phase 11–13 security register.
