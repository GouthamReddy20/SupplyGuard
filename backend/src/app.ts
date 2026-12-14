import cors from 'cors';
import express, { type Express, type RequestHandler } from 'express';
import helmet from 'helmet';
import { env } from './config/env.js';
import { errorHandler } from './middleware/errorHandler.js';
import { notFoundHandler } from './middleware/notFound.js';
import { requestIdMiddleware } from './middleware/requestId.js';
import { createAuthRouter } from './routes/auth.route.js';
import { healthRouter } from './routes/health.route.js';
import { createProjectsRouter } from './routes/projects.route.js';
import { createScansRouter } from './routes/scans.route.js';
import { createSbomRouter } from './routes/sboms.route.js';
import { createQualityRouter } from './routes/quality.route.js';
import { createFindingsRouter, type FindingsRouterOptions } from './routes/findings.route.js';
import { createAssuranceRouter } from './routes/assurance.route.js';
import { createDashboardRouter } from './routes/dashboard.route.js';
import type { SbomService } from './services/sbom.service.js';
import type { QualityAnalysisService } from './services/qualityAnalysis.service.js';
import type { AssuranceService } from './services/assurance.service.js';
import type { DashboardService } from './services/dashboard.service.js';
import type { ProjectService } from './services/project.service.js';
import type { RunnerDispatchService } from './services/runnerDispatch.service.js';
import type { ScanService } from './services/scan.service.js';

export interface CreateAppOptions {
  authMiddleware?: RequestHandler;
  projectService?: ProjectService;
  scanService?: ScanService;
  runnerService?: RunnerDispatchService;
  sbomService?: SbomService;
  qualityService?: QualityAnalysisService;
  findingsOptions?: FindingsRouterOptions;
  assuranceService?: AssuranceService;
  dashboardService?: DashboardService;
}

export function createApp(options: CreateAppOptions = {}): Express {
  const app = express();

  app.use(helmet());
  app.use(
    cors({
      origin: (origin, callback) => {
        if (!origin || env.corsOrigins.includes(origin)) {
          callback(null, true);
          return;
        }
        callback(null, false);
      },
    }),
  );
  app.use(requestIdMiddleware);
  app.use(express.json({ limit: '1mb' }));

  app.use('/api/v1', healthRouter);
  app.use('/api/v1/auth', createAuthRouter(options.authMiddleware));
  app.use('/api/v1/projects', createProjectsRouter(options.authMiddleware, options.projectService));
  app.use(
    '/api/v1',
    createScansRouter(options.authMiddleware, options.scanService, options.runnerService),
  );
  app.use('/api/v1', createSbomRouter(options.sbomService, options.authMiddleware));
  app.use('/api/v1', createQualityRouter(options.qualityService, options.authMiddleware));
  app.use('/api/v1', createFindingsRouter(options.findingsOptions, options.authMiddleware));
  app.use('/api/v1', createAssuranceRouter(options.assuranceService, options.authMiddleware));
  app.use('/api/v1', createDashboardRouter(options.dashboardService, options.authMiddleware));

  app.use(notFoundHandler);
  app.use(errorHandler);

  return app;
}
