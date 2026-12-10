import cors from 'cors';
import express, { type Express, type RequestHandler } from 'express';
import helmet from 'helmet';
import { env } from './config/env.js';
import { errorHandler } from './middleware/errorHandler.js';
import { notFoundHandler } from './middleware/notFound.js';
import { requestIdMiddleware } from './middleware/requestId.js';
import { createAuthRouter } from './routes/auth.route.js';
import { healthRouter } from './routes/health.route.js';

export interface CreateAppOptions {
  authMiddleware?: RequestHandler;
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
  app.use(express.json({ limit: '1mb' }));
  app.use(requestIdMiddleware);

  app.use('/api/v1', healthRouter);
  app.use('/api/v1/auth', createAuthRouter(options.authMiddleware));

  app.use(notFoundHandler);
  app.use(errorHandler);

  return app;
}
