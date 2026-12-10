import dotenv from 'dotenv';

dotenv.config();

const rawPort = Number(process.env.PORT ?? 4000);

export const env = {
  port: Number.isInteger(rawPort) && rawPort > 0 ? rawPort : 4000,
  nodeEnv: process.env.NODE_ENV ?? 'development',
  corsOrigin: process.env.CORS_ORIGIN ?? 'http://localhost:5173',
} as const;
