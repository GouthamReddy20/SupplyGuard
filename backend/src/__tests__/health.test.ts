import express from 'express';
import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { createApp } from '../app.js';
import { HttpError, errorHandler } from '../middleware/errorHandler.js';
import { requestIdMiddleware } from '../middleware/requestId.js';

describe('Backend skeleton routes & error handling', () => {
  it('GET /api/v1/health returns 200 ok with request id header', async () => {
    const app = createApp();
    const res = await request(app).get('/api/v1/health');

    expect(res.status).toBe(200);
    expect(res.body.status).toBe('ok');
    expect(res.body.service).toBe('supplyguard-backend');
    expect(typeof res.body.timestamp).toBe('string');
    expect(res.headers['x-request-id']).toBeTruthy();
  });

  it('returns uniform 404 error envelope for unknown routes', async () => {
    const app = createApp();
    const res = await request(app).get('/api/v1/does-not-exist');

    expect(res.status).toBe(404);
    expect(res.body.error.code).toBe('NOT_FOUND');
    expect(typeof res.body.error.message).toBe('string');
    expect(typeof res.body.error.requestId).toBe('string');
  });

  it('forwards async route errors to uniform error handler (Express 5)', async () => {
    const testApp = express();
    testApp.use(requestIdMiddleware);
    testApp.get('/api/v1/test-async-error', async () => {
      throw new HttpError(500, 'TEST_FAILURE', 'Simulated async failure');
    });
    testApp.use(errorHandler);

    const res = await request(testApp).get('/api/v1/test-async-error');

    expect(res.status).toBe(500);
    expect(res.body.error).toEqual({
      code: 'TEST_FAILURE',
      message: 'Simulated async failure',
      requestId: expect.any(String),
    });
  });

  it('allows configured CORS origin and omits header for disallowed origin', async () => {
    const app = createApp();

    const allowed = await request(app).get('/api/v1/health').set('Origin', 'http://localhost:5173');
    expect(allowed.status).toBe(200);
    expect(allowed.headers['access-control-allow-origin']).toBe('http://localhost:5173');

    const disallowed = await request(app)
      .get('/api/v1/health')
      .set('Origin', 'https://evil.example.com');
    expect(disallowed.status).toBe(200);
    expect(disallowed.headers['access-control-allow-origin']).toBeUndefined();
  });
});
