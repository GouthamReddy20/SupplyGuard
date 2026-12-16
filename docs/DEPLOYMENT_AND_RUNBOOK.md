# SupplyGuard — Deployment & Operations Runbook

This runbook documents the production architecture, environment configuration, security controls, and operational limitations for SupplyGuard `v1.0.0`.

---

## 1. Production Architecture

| Component | Host / Provider | Production URL / Identifier | Deployed App Commit |
|---|---|---|---|
| **Frontend SPA** | Vercel Hobby | `https://supplyguard-bay.vercel.app` | `41f8af0c142f6a927bf7453bf6dc8ca7d79e8e8e` |
| **Backend API** | Render Free (Singapore) | `https://supplyguard-backend-2hmk.onrender.com` | `41f8af0c142f6a927bf7453bf6dc8ca7d79e8e8e` |
| **Database & Auth** | Supabase (`Goutham-DevSecOps`) | PostgreSQL (8 migrations, 17 RLS tables) + JWKS | `20261215000001_add_assurance_engine_phase9` |
| **Trusted Runner** | GitHub Actions (`GouthamReddy20/supplyguard-runner`) | Workflow `449478063` (`.github/workflows/analyze.yml`) | `68c6b3e4384f0f1fb0c201e3c1fd60b9a0d4d2ec` |

> **Commit Note:** `41f8af0c142f6a927bf7453bf6dc8ca7d79e8e8e` is the deployed application revision on Render and Vercel. Subsequent documentation-only commits and the `v1.0.0` tag do not alter runtime application code.

---

## 2. Environment Variables & Secrets

### Frontend (Vercel) — Public Variables Only
Never place service-role keys, database URLs, or GitHub PATs in Vercel.

| Variable | Required Value / Format | Notes |
|---|---|---|
| `VITE_API_BASE_URL` | `https://supplyguard-backend-2hmk.onrender.com/api/v1` | **Must include `/api/v1`** (see `frontend/src/config/env.ts`). Omitting `/api/v1` causes `404` on `/health` and `/auth/me`. |
| `VITE_SUPABASE_URL` | `https://<project-ref>.supabase.co` | Public Supabase project URL. |
| `VITE_SUPABASE_ANON_KEY` | Supabase anon/publishable key | Public client key only; RLS protects all tables. |

### Backend (Render) — Secret & Runtime Variables
Configured in Render Dashboard (marked `sync: false` in `render.yaml` for secrets):

| Variable | Purpose | Least-Privilege / Security Notes |
|---|---|---|
| `NODE_ENV` | `production` | Enables production env checks. |
| `TRUST_PROXY_HOPS` | `0` | Sets Express `app.set('trust proxy', false)` so spoofed `X-Forwarded-For` headers cannot bypass rate limiting. |
| `CORS_ORIGIN` | `https://supplyguard-bay.vercel.app` | Exact allowed frontend origin; untrusted origins receive no `Access-Control-Allow-Origin`. |
| `DATABASE_URL` | Supabase Transaction Pooler (port `6543`) | Uses least-privilege `supplyguard_app` role. |
| `DIRECT_URL` | **Omitted in Render runtime** | CLI-only schema-owner connection for `prisma migrate deploy` / `seed`; never needed at runtime. |
| `SUPABASE_URL` | `https://<project-ref>.supabase.co` | Used to derive JWKS (`ES256`/`RS256`) and issuer validation. |
| `SUPABASE_SERVICE_ROLE_KEY` | Supabase service-role key | Used only for private `supplyguard-artifacts` Storage access. |
| `SUPABASE_ARTIFACTS_BUCKET` | `supplyguard-artifacts` | Private Supabase Storage bucket. |
| `GITHUB_TOKEN` | Fine-grained PAT (read-only public repos) | **Distinct from `GITHUB_RUNNER_PAT`.** Prevents Render's shared outbound IP from hitting GitHub's 60 req/hr unauthenticated rate limit (`503 GITHUB_RATE_LIMITED`). |
| `GITHUB_RUNNER_PAT` | Fine-grained PAT scoped to `supplyguard-runner` | **Distinct from `GITHUB_TOKEN`.** Used solely to dispatch workflow `449478063` and download runner artifacts from `GouthamReddy20/supplyguard-runner`. |
| `SUPPLYGUARD_RUNNER_OWNER` | `GouthamReddy20` | Trusted runner owner. |
| `SUPPLYGUARD_RUNNER_REPO` | `supplyguard-runner` | Trusted runner repository. |
| `SUPPLYGUARD_RUNNER_REPO_ID` | Numeric GitHub repository ID | Verified during artifact provenance checks. |
| `SUPPLYGUARD_WORKFLOW_ID` | `449478063` | Expected workflow ID. |
| `SUPPLYGUARD_WORKFLOW_PATH` | `.github/workflows/analyze.yml` | Expected workflow path. |

---

## 3. Token Least-Privilege, Expiration & Renewal

- **Separation of Privilege:** `GITHUB_TOKEN` (public repository metadata & ref-to-SHA resolution) and `GITHUB_RUNNER_PAT` (private runner dispatch & artifact download) must remain separate tokens so a token used for general GitHub API lookups never carries workflow dispatch or private-repo permissions.
- **Expiration & Renewal:** Fine-grained GitHub PATs have mandatory expiration dates. Rotate both tokens before expiration in **GitHub Settings → Developer settings → Fine-grained tokens**, update the corresponding secret in **Render Dashboard → Environment**, and trigger a manual redeploy (zero code changes required).

---

## 4. Production CORS & Supabase Auth Configuration

1. **Supabase Auth URL Configuration:**
   - **Site URL:** `https://supplyguard-bay.vercel.app`
   - **Redirect URLs:** `https://supplyguard-bay.vercel.app/**`
2. **Vercel SPA Routing:** [frontend/vercel.json](../../frontend/vercel.json) rewrites all non-asset routes to `/index.html` so direct deep links (e.g., `/scans/:scanId`) return HTTP `200` on reload.
3. **Render Build & Start:** [render.yaml](../../render.yaml) runs:
   ```bash
   npm ci --include=dev && npm run prisma:generate --workspace=backend && npm run build --workspace=backend && npm run package:runtime
   ```
   (`--include=dev` is required because Render sets `NODE_ENV=production` during build, and TypeScript compilation requires dev `@types/*` packages before `package:runtime` prunes devDependencies.)

---

## 5. Runtime Packaging Security Qualifications (`P11-F3`)

- `@prisma/client@6.19.3` declares `peerOptional prisma@"*"`, causing `npm ci` / `npm audit` to pull `prisma@6.19.3`, `@prisma/config`, `deepmerge-ts`, and `effect` (4 high-severity CLI-only advisories).
- `scripts/package-runtime.mjs` (`npm run package:runtime`) runs `npm prune --omit=dev` and deterministically removes `node_modules/prisma`, `@prisma/config`, `deepmerge-ts`, `effect`, and `.bin/prisma*` while preserving `.prisma/client`, `@prisma/client`, and `backend/dist/server.js`.
- Verified `RESIDUAL_CLI_DIRS: 0` (`RUNTIME_PACKAGED_CLEAN`, `73 MiB` Render deployment). Note that lockfile-based `npm audit` still reports the optional peer in `package-lock.json` even though those package trees are absent from the deployed runtime image.

---

## 6. Operational Limitations & Future Optimizations

- **Render Free Cold Starts & Single-Process Rate Limiting:** Render Free instances sleep after inactivity (cold start observed during initial wake-up) and run as a single Node.js process. `BoundedRateLimitStore` (`backend/src/middleware/rateLimit.ts`) is in-memory; horizontal scaling would require an external store (e.g., Redis) and calibrated `TRUST_PROXY_HOPS`.
- **Non-Blocking Vite Chunk Size Warning:** `vite build` reports a non-blocking warning that the main JS bundle (`563.81 kB`, `150.72 kB` gzip) exceeds `500 kB`. Route-level code splitting (`React.lazy`) is deferred as a future optimization and intentionally avoided here to preserve release stability.
- **Database Migrations:** All 8 Prisma migrations must be applied manually via `DIRECT_URL` from an operator/CI environment (`npm run prisma:migrate:deploy --workspace=backend`); Render never runs migrations at runtime.
