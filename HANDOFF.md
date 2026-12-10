# SupplyGuard — Phase Handoff & Review Summary

**Current Status:** Phase 3, Task 3.4 Complete — **Awaiting Review & Authorization for Task 3.5**  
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
- **Task 3.4:**
  - Added `zod@^4.6.7` in `backend/package.json` and enhanced `backend/src/middleware/errorHandler.ts` with `ValidationErrorDetail` and `400 INVALID_JSON` handling for malformed JSON (`entity.parse.failed`).
  - Created `backend/src/validators/githubUrl.ts` with pre-`URL` raw path/traversal/percent-encoding rejection and canonical lowercase `https://github.com/<owner>/<repo>` normalization.
  - Created `backend/src/validators/project.schema.ts` with `z.strictObject` schemas (rejecting `ownerId`/`userId` spoofing), Git branch/ref component validation, pagination query validation, and UUID parameter validation.
  - Created `backend/src/services/project.service.ts` with `ProjectDto` omission of `ownerId`, deterministic `createdAt DESC, id DESC` pagination, verified `defaultPolicyId` / `policy_v1` resolution, `deleteMany` `{ count === 0 }` -> `404 PROJECT_NOT_FOUND`, and precise `P2002`/`P2003`/DB-outage error mapping.
  - Created `backend/src/routes/projects.route.ts` (protected by real `requireAuth` by default) and mounted `/api/v1/projects` in `backend/src/app.ts` (after ordering `requestIdMiddleware` ahead of `express.json()`).
  - Added automated unit/integration tests in `backend/src/__tests__/githubUrl.test.ts` and `backend/src/__tests__/projects.test.ts`.

---

## 2. Pending Owner Actions (For Live End-to-End Supabase Auth Testing)

1. Confirm **Email/Password** provider is enabled in Supabase Auth.
2. Confirm asymmetric JWT signing keys (**`ES256`** or **`RS256`**) are active in Supabase Auth → Signing Keys.
3. Create a test researcher user in Supabase Auth and set `SUPABASE_URL` in gitignored `backend/.env`.

*(Note: All Task 3.3 offline JWT, JWKS rotation, concurrency, and failure tests pass without live Supabase Auth credentials.)*

---

## 3. Next Recommended Step

Review Task 3.4 and authorize **Phase 3, Task 3.5: Frontend Supabase Auth Integration and Protected Project Intake UI**.
