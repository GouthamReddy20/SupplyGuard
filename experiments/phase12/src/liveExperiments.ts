import 'dotenv/config';
import fs from 'node:fs';
import path from 'node:path';
import { createClient } from '@supabase/supabase-js';
import request from 'supertest';
import { createApp } from '../../../backend/src/app.js';
import { prisma } from '../../../backend/src/lib/prisma.js';
import { EXPRESS_COMMIT_SHA, EXPRESS_REPO } from './fixtures.js';

export const MAX_PHASE12_LIVE_DISPATCHES = 3;
const BUCKET = process.env.SUPABASE_STORAGE_BUCKET || 'supplyguard-artifacts';
const CLEANUP_MANIFEST_PATH =
  'C:\\Users\\Admin\\.gemini\\antigravity\\brain\\4cd14ec0-832c-455b-83b9-ba9d0be70b19\\scratch\\p12_live_manifest.json';

interface CleanupManifest {
  authUserIds: string[];
  dbUserIds: string[];
  projectIds: string[];
  scanIds: string[];
  storageKeys: string[];
  workflowRunIds: string[];
  dispatchesUsed: number;
}

function readFrontendAnonKey(): string {
  const p = path.resolve(process.cwd(), 'frontend', '.env');
  const raw = fs.readFileSync(p, 'utf8');
  const m = raw.match(/^VITE_SUPABASE_ANON_KEY=(.+)$/m);
  if (!m) throw new Error('VITE_SUPABASE_ANON_KEY missing in frontend/.env');
  return m[1]!.trim().replace(/^["']|["']$/g, '');
}

function loadManifest(): CleanupManifest {
  if (fs.existsSync(CLEANUP_MANIFEST_PATH)) {
    return JSON.parse(fs.readFileSync(CLEANUP_MANIFEST_PATH, 'utf8')) as CleanupManifest;
  }
  return {
    authUserIds: [],
    dbUserIds: [],
    projectIds: [],
    scanIds: [],
    storageKeys: [],
    workflowRunIds: [],
    dispatchesUsed: 0,
  };
}

function saveManifest(m: CleanupManifest): void {
  fs.mkdirSync(path.dirname(CLEANUP_MANIFEST_PATH), { recursive: true });
  fs.writeFileSync(CLEANUP_MANIFEST_PATH, JSON.stringify(m, null, 2));
}

async function fetchWorkflowStepTimings(workflowRunId: string) {
  const pat = process.env.GITHUB_RUNNER_PAT;
  if (!pat) return null;
  const res = await fetch(
    `https://api.github.com/repos/GouthamReddy20/supplyguard-runner/actions/runs/${workflowRunId}/jobs`,
    {
      headers: {
        Authorization: `Bearer ${pat}`,
        Accept: 'application/vnd.github+json',
      },
    },
  );
  if (!res.ok) return null;
  const data = (await res.json()) as {
    jobs: Array<{
      started_at: string;
      completed_at: string;
      steps?: Array<{ name: string; started_at?: string; completed_at?: string; conclusion?: string }>;
    }>;
  };
  const job = data.jobs[0];
  if (!job) return null;
  const stepMs = (namePrefix: string): number => {
    const s = job.steps?.find((x) => x.name.startsWith(namePrefix));
    if (!s?.started_at || !s?.completed_at) return 0;
    return Math.max(0, Date.parse(s.completed_at) - Date.parse(s.started_at));
  };
  const syftCdxMs = stepMs('Generate CycloneDX SBOM');
  const syftSpdxMs = stepMs('Generate SPDX SBOM');
  const grypeMs = stepMs('Run vulnerability scan (Grype)') + stepMs('Stage and validate Grype report');
  const collectorMs = stepMs('Run bounded static evidence collector');
  const manifestMs = stepMs('Build manifest');
  const uploadMs = stepMs('Upload SupplyGuard evidence artifact');
  const totalRunnerExecMs =
    job.started_at && job.completed_at
      ? Math.max(0, Date.parse(job.completed_at) - Date.parse(job.started_at))
      : 0;

  return {
    baselineScanStepProxyMs: syftCdxMs + grypeMs,
    syftCdxMs,
    syftSpdxMs,
    grypeMs,
    collectorMs,
    manifestMs,
    uploadMs,
    additionalRunnerOverheadMs: syftSpdxMs + collectorMs + manifestMs + uploadMs,
    totalRunnerExecMs,
  };
}

export interface LiveRunRecord {
  readonly label: string;
  readonly targetRepo: string;
  readonly targetRef: string;
  readonly resolvedCommitSha: string | null;
  readonly workflowRunId: string | null;
  readonly status: 'SUCCEEDED' | 'FAILED';
  readonly errorCode?: string;
  readonly queueAndDispatchMs: number;
  readonly runnerSteps: Awaited<ReturnType<typeof fetchWorkflowStepTimings>>;
  readonly reconcileIngestionMs: number;
  readonly sbomIngestMs: number;
  readonly qualityMs: number;
  readonly vulnMs: number;
  readonly licenseMs: number;
  readonly metadataMs: number;
  readonly assuranceMs: number;
  readonly endToEndMs: number;
  readonly provenanceAllVerified: boolean;
  readonly artifactCount: number;
  readonly assuranceOutcome: string | null;
  readonly reliabilityTier: string | null;
  readonly hasOptionalMetadataGaps: boolean | null;
  readonly effectiveRiskLevel: string | null;
  readonly coverageStatus: string | null;
  readonly triggeredInvariants: readonly string[];
}

export async function runLiveExperimentGroup(mode: 'live-pass' | 'live-ci-overhead'): Promise<{
  readonly mode: string;
  readonly dispatchesUsedTotal: number;
  readonly dispatchBudgetRemaining: number;
  readonly runs: readonly LiveRunRecord[];
  readonly cleanupVerified: {
    readonly cleanOk: boolean;
    readonly leftoverAuth: number;
    readonly remDbUsers: number;
    readonly remProjects: number;
    readonly remScans: number;
    readonly remStorage: number;
    readonly teamTaskManagerIntact: boolean;
  };
}> {
  const admin = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!, {
    auth: { persistSession: false, autoRefreshToken: false },
  });
  const anon = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_ANON_KEY || readFrontendAnonKey(), {
    auth: { persistSession: false, autoRefreshToken: false },
  });

  const manifest = loadManifest();
  const runs: LiveRunRecord[] = [];
  const targets =
    mode === 'live-pass'
      ? [{ label: 'live-pass-attempt', repo: 'GouthamReddy20/SupplyGuard', ref: 'main' }]
      : [
          { label: 'ci-overhead-run-1', repo: EXPRESS_REPO, ref: 'master' },
          { label: 'ci-overhead-run-2', repo: EXPRESS_REPO, ref: 'master' },
        ];

  const app = createApp();
  const createdStorageInThisRun: string[] = [];

  try {
    const suffix = Date.now();
    const email = `p12-${mode}-${suffix}@supplyguard.test`;
    const pass = `SgP12!${suffix}Zz`;
    const u = await admin.auth.admin.createUser({ email, password: pass, email_confirm: true });
    if (u.error || !u.data.user) throw new Error(`Auth create failed: ${u.error?.message}`);
    manifest.authUserIds.push(u.data.user.id);
    saveManifest(manifest);

    const s = await anon.auth.signInWithPassword({ email, password: pass });
    const token = s.data.session?.access_token;
    if (!token) throw new Error('Auth sign-in failed');

    const me = await request(app).get('/api/v1/auth/me').set('Authorization', `Bearer ${token}`);
    manifest.dbUserIds.push(me.body.user.id);
    saveManifest(manifest);

    for (const t of targets) {
      if (manifest.dispatchesUsed >= MAX_PHASE12_LIVE_DISPATCHES) {
        runs.push({
          label: t.label,
          targetRepo: t.repo,
          targetRef: t.ref,
          resolvedCommitSha: null,
          workflowRunId: null,
          status: 'FAILED',
          errorCode: 'LIVE_DISPATCH_BUDGET_EXHAUSTED',
          queueAndDispatchMs: 0,
          runnerSteps: null,
          reconcileIngestionMs: 0,
          sbomIngestMs: 0,
          qualityMs: 0,
          vulnMs: 0,
          licenseMs: 0,
          metadataMs: 0,
          assuranceMs: 0,
          endToEndMs: 0,
          provenanceAllVerified: false,
          artifactCount: 0,
          assuranceOutcome: null,
          reliabilityTier: null,
          hasOptionalMetadataGaps: null,
          effectiveRiskLevel: null,
          coverageStatus: null,
          triggeredInvariants: [],
        });
        continue;
      }

      const e2eStart = Date.now();
      const projRes = await request(app)
        .post('/api/v1/projects')
        .set('Authorization', `Bearer ${token}`)
        .send({ name: `P12-${t.label}-${suffix}`, repoUrl: `https://github.com/${t.repo}` });
      if (projRes.status !== 201) {
        throw new Error(`Create project failed: ${projRes.status} ${JSON.stringify(projRes.body)}`);
      }
      const projectId = projRes.body.project.id as string;
      manifest.projectIds.push(projectId);
      saveManifest(manifest);

      const scanRes = await request(app)
        .post(`/api/v1/projects/${projectId}/scans`)
        .set('Authorization', `Bearer ${token}`)
        .send({ ref: t.ref });
      if (scanRes.status !== 202 && scanRes.status !== 200) {
        throw new Error(`Create scan failed: ${scanRes.status}`);
      }
      const scanId = scanRes.body.scan.id as string;
      const resolvedCommitSha = scanRes.body.scan.resolvedCommitSha as string;
      manifest.scanIds.push(scanId);
      saveManifest(manifest);

      const dispStart = Date.now();
      const dispRes = await request(app)
        .post(`/api/v1/scans/${scanId}/dispatch`)
        .set('Authorization', `Bearer ${token}`);
      if (dispRes.status !== 202 && dispRes.status !== 200) {
        throw new Error(`Dispatch failed: ${dispRes.status} ${JSON.stringify(dispRes.body)}`);
      }
      manifest.dispatchesUsed += 1;
      saveManifest(manifest);

      let jobStatus = dispRes.body.jobStatus as string;
      let workflowRunId = (dispRes.body.workflowRunId as string | null) ?? null;
      let reconcileIngestionMs = 0;

      for (let poll = 0; poll < 18; poll++) {
        if (jobStatus === 'SUCCEEDED' || jobStatus === 'FAILED' || jobStatus === 'TIMED_OUT') break;
        await new Promise((r) => setTimeout(r, 10_000));
        const rStart = Date.now();
        const rec = await request(app)
          .post(`/api/v1/scans/${scanId}/reconcile`)
          .set('Authorization', `Bearer ${token}`);
        reconcileIngestionMs = Date.now() - rStart;
        jobStatus = rec.body.jobStatus;
        if (rec.body.workflowRunId) workflowRunId = rec.body.workflowRunId;
        if (jobStatus === 'SUCCEEDED' || jobStatus === 'FAILED' || jobStatus === 'TIMED_OUT') break;
      }

      if (workflowRunId) {
        manifest.workflowRunIds.push(workflowRunId);
        saveManifest(manifest);
      }

      const artifacts = await prisma.scanArtifact.findMany({
        where: { scanId },
        select: { storageKey: true, provenanceVerified: true },
      });
      for (const a of artifacts) {
        manifest.storageKeys.push(a.storageKey);
        createdStorageInThisRun.push(a.storageKey);
      }
      saveManifest(manifest);

      const queueAndDispatchMs = Date.now() - dispStart - reconcileIngestionMs;
      const runnerSteps = workflowRunId ? await fetchWorkflowStepTimings(workflowRunId) : null;

      if (jobStatus !== 'SUCCEEDED') {
        runs.push({
          label: t.label,
          targetRepo: t.repo,
          targetRef: t.ref,
          resolvedCommitSha,
          workflowRunId,
          status: 'FAILED',
          errorCode: `RUNNER_${jobStatus}`,
          queueAndDispatchMs,
          runnerSteps,
          reconcileIngestionMs,
          sbomIngestMs: 0,
          qualityMs: 0,
          vulnMs: 0,
          licenseMs: 0,
          metadataMs: 0,
          assuranceMs: 0,
          endToEndMs: Date.now() - e2eStart,
          provenanceAllVerified: artifacts.length === 5 && artifacts.every((a) => a.provenanceVerified),
          artifactCount: artifacts.length,
          assuranceOutcome: null,
          reliabilityTier: null,
          hasOptionalMetadataGaps: null,
          effectiveRiskLevel: null,
          coverageStatus: null,
          triggeredInvariants: [],
        });
        continue;
      }

      const tIng = Date.now();
      await request(app).post(`/api/v1/scans/${scanId}/sboms/ingest-generated`).set('Authorization', `Bearer ${token}`);
      const sbomIngestMs = Date.now() - tIng;

      const sboms = await prisma.sbomArtifact.findMany({ where: { scanId }, select: { storageKey: true } });
      for (const sb of sboms) {
        manifest.storageKeys.push(sb.storageKey);
        createdStorageInThisRun.push(sb.storageKey);
      }
      saveManifest(manifest);

      const tQ = Date.now();
      await request(app).post(`/api/v1/scans/${scanId}/quality/analyze`).set('Authorization', `Bearer ${token}`);
      const qualityMs = Date.now() - tQ;

      const tV = Date.now();
      await request(app).post(`/api/v1/scans/${scanId}/analyze-vulnerabilities`).set('Authorization', `Bearer ${token}`);
      const vulnMs = Date.now() - tV;

      const tL = Date.now();
      await request(app).post(`/api/v1/scans/${scanId}/analyze-licenses`).set('Authorization', `Bearer ${token}`);
      const licenseMs = Date.now() - tL;

      const tM = Date.now();
      await request(app).post(`/api/v1/scans/${scanId}/analyze-metadata`).set('Authorization', `Bearer ${token}`);
      const metadataMs = Date.now() - tM;

      const tA = Date.now();
      const evalRes = await request(app)
        .post(`/api/v1/scans/${scanId}/assurance/evaluate`)
        .set('Authorization', `Bearer ${token}`)
        .send({});
      const assuranceMs = Date.now() - tA;

      const dec = evalRes.body?.decision;
      runs.push({
        label: t.label,
        targetRepo: t.repo,
        targetRef: t.ref,
        resolvedCommitSha,
        workflowRunId,
        status: 'SUCCEEDED',
        queueAndDispatchMs,
        runnerSteps,
        reconcileIngestionMs,
        sbomIngestMs,
        qualityMs,
        vulnMs,
        licenseMs,
        metadataMs,
        assuranceMs,
        endToEndMs: Date.now() - e2eStart,
        provenanceAllVerified: artifacts.length === 5 && artifacts.every((a) => a.provenanceVerified),
        artifactCount: artifacts.length,
        assuranceOutcome: dec?.decisionOutcome ?? null,
        reliabilityTier: dec?.reliabilityTier ?? null,
        hasOptionalMetadataGaps: dec?.hasMinorOptionalMetadataGaps ?? null,
        effectiveRiskLevel: dec?.effectiveRiskLevel ?? null,
        coverageStatus: dec?.coverageStatus ?? null,
        triggeredInvariants: Array.isArray(dec?.triggeredInvariants) ? dec.triggeredInvariants : [],
      });
    }
  } finally {
    for (const pid of manifest.projectIds) {
      await prisma.project.deleteMany({ where: { id: pid } }).catch(() => undefined);
    }
    for (const uid of manifest.dbUserIds) {
      await prisma.user.deleteMany({ where: { id: uid } }).catch(() => undefined);
    }
    for (const aid of manifest.authUserIds) {
      await admin.auth.admin.deleteUser(aid).catch(() => undefined);
    }
    if (manifest.storageKeys.length > 0) {
      await admin.storage.from(BUCKET).remove(manifest.storageKeys).catch(() => undefined);
    }
  }

  const [remAuth, remDbUsers, remProjects, remScans, tmScan] = await Promise.all([
    admin.auth.admin.listUsers(),
    prisma.user.findMany({ where: { id: { in: manifest.dbUserIds } }, select: { id: true } }),
    prisma.project.findMany({ where: { id: { in: manifest.projectIds } }, select: { id: true } }),
    prisma.scan.findMany({ where: { id: { in: manifest.scanIds } }, select: { id: true } }),
    prisma.scan.findUnique({ where: { id: 'c8f8a946-5038-4e1c-b370-b07f73d078b6' }, select: { id: true } }),
  ]);
  const leftoverAuth = remAuth.data?.users.filter((u) => manifest.authUserIds.includes(u.id)).length ?? 0;

  let remStorage = 0;
  for (const k of createdStorageInThisRun) {
    const folder = k.slice(0, k.lastIndexOf('/'));
    const file = k.slice(k.lastIndexOf('/') + 1);
    const { data } = await admin.storage.from(BUCKET).list(folder);
    if (data?.some((x) => x.name === file)) remStorage += 1;
  }

  const cleanOk =
    leftoverAuth === 0 &&
    remDbUsers.length === 0 &&
    remProjects.length === 0 &&
    remScans.length === 0 &&
    remStorage === 0;

  if (cleanOk && fs.existsSync(CLEANUP_MANIFEST_PATH)) {
    // Keep dispatchesUsed in results/checkpoints, remove temp cleanup manifest
    fs.unlinkSync(CLEANUP_MANIFEST_PATH);
  }

  await prisma.$disconnect();

  return {
    mode,
    dispatchesUsedTotal: manifest.dispatchesUsed,
    dispatchBudgetRemaining: Math.max(0, MAX_PHASE12_LIVE_DISPATCHES - manifest.dispatchesUsed),
    runs,
    cleanupVerified: {
      cleanOk,
      leftoverAuth,
      remDbUsers: remDbUsers.length,
      remProjects: remProjects.length,
      remScans: remScans.length,
      remStorage,
      teamTaskManagerIntact: Boolean(tmScan),
    },
  };
}
