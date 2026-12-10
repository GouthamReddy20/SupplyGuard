import { randomUUID } from 'node:crypto';
import http from 'node:http';
import { Prisma } from '@prisma/client';
import { SignJWT, UnsecuredJWT, exportJWK, generateKeyPair, type JWK } from 'jose';
import request from 'supertest';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createApp } from '../app.js';
import { createRequireAuth } from '../middleware/requireAuth.js';
import {
  createUserProfileResolver,
  type UserRecord,
  type UserRepository,
} from '../services/userProfile.service.js';

const TEST_ISSUER = 'https://test-project.supabase.co/auth/v1';

interface MockJwksServer {
  url: string;
  fetchCount: number;
  setKeys: (keys: JWK[]) => void;
  setStatus: (status: number) => void;
  close: () => Promise<void>;
}

async function startMockJwksServer(): Promise<MockJwksServer> {
  let activeKeys: JWK[] = [];
  let statusCode = 200;
  let fetchCount = 0;

  const server = http.createServer((_req, res) => {
    fetchCount += 1;
    if (statusCode !== 200) {
      res.writeHead(statusCode, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'jwks unavailable' }));
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ keys: activeKeys }));
  });

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve());
  });

  const addr = server.address();
  if (!addr || typeof addr === 'string') {
    throw new Error('Failed to bind mock JWKS server');
  }

  return {
    url: `http://127.0.0.1:${addr.port}/auth/v1/.well-known/jwks.json`,
    get fetchCount() {
      return fetchCount;
    },
    setKeys(keys: JWK[]) {
      activeKeys = keys;
    },
    setStatus(status: number) {
      statusCode = status;
    },
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}

function createInMemoryUserRepo(seedUsers: UserRecord[] = []): UserRepository {
  const users = new Map<string, UserRecord>(seedUsers.map((u) => [u.id, { ...u }]));

  return {
    async findUnique({ where: { supabaseAuthId } }) {
      for (const user of users.values()) {
        if (user.supabaseAuthId === supabaseAuthId) {
          return { ...user };
        }
      }
      return null;
    },
    async create({ data }) {
      for (const existing of users.values()) {
        if (existing.supabaseAuthId === data.supabaseAuthId || existing.email === data.email) {
          throw new Prisma.PrismaClientKnownRequestError('Unique constraint failed', {
            code: 'P2002',
            clientVersion: '6.19.3',
          });
        }
      }
      const created: UserRecord = {
        id: randomUUID(),
        supabaseAuthId: data.supabaseAuthId,
        email: data.email,
        displayName: null,
        role: data.role,
      };
      users.set(created.id, created);
      return { ...created };
    },
    async update({ where: { id }, data }) {
      const current = users.get(id);
      if (!current) {
        throw new Error('User not found');
      }
      for (const existing of users.values()) {
        if (existing.id !== id && existing.email === data.email) {
          throw new Prisma.PrismaClientKnownRequestError('Unique constraint failed', {
            code: 'P2002',
            clientVersion: '6.19.3',
          });
        }
      }
      const updated: UserRecord = { ...current, email: data.email };
      users.set(id, updated);
      return { ...updated };
    },
  };
}

describe('JWT authentication middleware & /api/v1/auth/me', () => {
  let jwksServer: MockJwksServer;
  let es256Key1: Awaited<ReturnType<typeof generateKeyPair>>;
  let es256Key2: Awaited<ReturnType<typeof generateKeyPair>>;
  let rs256Key: Awaited<ReturnType<typeof generateKeyPair>>;
  let es256Jwk1: JWK;
  let es256Jwk2: JWK;
  let rs256Jwk: JWK;

  beforeAll(async () => {
    jwksServer = await startMockJwksServer();
    es256Key1 = await generateKeyPair('ES256');
    es256Key2 = await generateKeyPair('ES256');
    rs256Key = await generateKeyPair('RS256');

    es256Jwk1 = {
      ...(await exportJWK(es256Key1.publicKey)),
      kid: 'es-kid-1',
      alg: 'ES256',
      use: 'sig',
    };
    es256Jwk2 = {
      ...(await exportJWK(es256Key2.publicKey)),
      kid: 'es-kid-2',
      alg: 'ES256',
      use: 'sig',
    };
    rs256Jwk = {
      ...(await exportJWK(rs256Key.publicKey)),
      kid: 'rs-kid-1',
      alg: 'RS256',
      use: 'sig',
    };
  });

  afterAll(async () => {
    await jwksServer.close();
  });

  beforeEach(() => {
    jwksServer.setStatus(200);
    jwksServer.setKeys([es256Jwk1, rs256Jwk]);
  });

  function makeApp(repo: UserRepository = createInMemoryUserRepo(), jwksCooldownMs = 0) {
    const authMiddleware = createRequireAuth({
      jwksUrl: jwksServer.url,
      jwtIssuer: TEST_ISSUER,
      jwksCooldownMs,
      resolveUser: createUserProfileResolver(repo),
    });
    return createApp({ authMiddleware });
  }

  it('authenticates valid ES256 JWT, provisions RESEARCHER, and omits supabaseAuthId', async () => {
    const sub = randomUUID();
    const token = await new SignJWT({ email: 'Researcher@Example.com' })
      .setProtectedHeader({ alg: 'ES256', kid: 'es-kid-1' })
      .setIssuer(TEST_ISSUER)
      .setAudience('authenticated')
      .setSubject(sub)
      .setExpirationTime('10m')
      .sign(es256Key1.privateKey);

    const res = await request(makeApp())
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${token}`);

    expect(res.status).toBe(200);
    expect(res.body.user).toEqual({
      id: expect.any(String),
      email: 'researcher@example.com',
      displayName: null,
      role: 'RESEARCHER',
    });
    expect(res.body.user.supabaseAuthId).toBeUndefined();
  });

  it('authenticates valid RS256 JWT', async () => {
    const sub = randomUUID();
    const token = await new SignJWT({ email: 'rs256@example.com' })
      .setProtectedHeader({ alg: 'RS256', kid: 'rs-kid-1' })
      .setIssuer(TEST_ISSUER)
      .setAudience('authenticated')
      .setSubject(sub)
      .setExpirationTime('10m')
      .sign(rs256Key.privateKey);

    const res = await request(makeApp())
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${token}`);

    expect(res.status).toBe(200);
    expect(res.body.user.email).toBe('rs256@example.com');
  });

  it('rejects missing and malformed Authorization headers with 401', async () => {
    const app = makeApp();

    const missing = await request(app).get('/api/v1/auth/me');
    expect(missing.status).toBe(401);
    expect(missing.body.error.code).toBe('MISSING_TOKEN');

    for (const badHeader of ['Basic abc123', 'Bearer', 'Bearer tok1 tok2']) {
      const res = await request(app).get('/api/v1/auth/me').set('Authorization', badHeader);
      expect(res.status).toBe(401);
      expect(res.body.error.code).toBe('INVALID_AUTH_HEADER');
    }
  });

  it('explicitly rejects tokens missing exp claim and rejects expired or future nbf tokens', async () => {
    const app = makeApp();
    const sub = randomUUID();

    const missingExp = await new SignJWT({ email: 'noexp@example.com' })
      .setProtectedHeader({ alg: 'ES256', kid: 'es-kid-1' })
      .setIssuer(TEST_ISSUER)
      .setAudience('authenticated')
      .setSubject(sub)
      .sign(es256Key1.privateKey);
    const resNoExp = await request(app)
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${missingExp}`);
    expect(resNoExp.status).toBe(401);
    expect(resNoExp.body.error.code).toBe('INVALID_TOKEN');

    const expired = await new SignJWT({ email: 'expired@example.com' })
      .setProtectedHeader({ alg: 'ES256', kid: 'es-kid-1' })
      .setIssuer(TEST_ISSUER)
      .setAudience('authenticated')
      .setSubject(sub)
      .setExpirationTime('-5m')
      .sign(es256Key1.privateKey);
    const resExpired = await request(app)
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${expired}`);
    expect(resExpired.status).toBe(401);
    expect(resExpired.body.error.code).toBe('TOKEN_EXPIRED');

    const futureNbf = await new SignJWT({ email: 'nbf@example.com' })
      .setProtectedHeader({ alg: 'ES256', kid: 'es-kid-1' })
      .setIssuer(TEST_ISSUER)
      .setAudience('authenticated')
      .setSubject(sub)
      .setNotBefore('10m')
      .setExpirationTime('20m')
      .sign(es256Key1.privateKey);
    const resNbf = await request(app)
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${futureNbf}`);
    expect(resNbf.status).toBe(401);
    expect(resNbf.body.error.code).toBe('INVALID_TOKEN');
  });

  it('rejects wrong signature, HS256, PS256, and unsigned alg=none tokens', async () => {
    const app = makeApp();
    const sub = randomUUID();

    const wrongSig = await new SignJWT({ email: 'bad@example.com' })
      .setProtectedHeader({ alg: 'ES256', kid: 'es-kid-1' })
      .setIssuer(TEST_ISSUER)
      .setAudience('authenticated')
      .setSubject(sub)
      .setExpirationTime('10m')
      .sign(es256Key2.privateKey);
    expect(
      (await request(app).get('/api/v1/auth/me').set('Authorization', `Bearer ${wrongSig}`)).status,
    ).toBe(401);

    const hs256 = await new SignJWT({ email: 'hs@example.com' })
      .setProtectedHeader({ alg: 'HS256' })
      .setIssuer(TEST_ISSUER)
      .setAudience('authenticated')
      .setSubject(sub)
      .setExpirationTime('10m')
      .sign(new TextEncoder().encode('super-secret-hs256-key-at-least-32-bytes'));
    expect(
      (await request(app).get('/api/v1/auth/me').set('Authorization', `Bearer ${hs256}`)).status,
    ).toBe(401);

    const ps256Key = await generateKeyPair('PS256');
    const ps256 = await new SignJWT({ email: 'ps@example.com' })
      .setProtectedHeader({ alg: 'PS256', kid: 'rs-kid-1' })
      .setIssuer(TEST_ISSUER)
      .setAudience('authenticated')
      .setSubject(sub)
      .setExpirationTime('10m')
      .sign(ps256Key.privateKey);
    expect(
      (await request(app).get('/api/v1/auth/me').set('Authorization', `Bearer ${ps256}`)).status,
    ).toBe(401);

    const algNone = new UnsecuredJWT({ email: 'none@example.com' })
      .setIssuer(TEST_ISSUER)
      .setAudience('authenticated')
      .setSubject(sub)
      .setExpirationTime('10m')
      .encode();
    expect(
      (await request(app).get('/api/v1/auth/me').set('Authorization', `Bearer ${algNone}`)).status,
    ).toBe(401);
  });

  it('rejects wrong issuer, wrong audience, invalid sub, and missing email', async () => {
    const app = makeApp();
    const sub = randomUUID();

    const wrongIss = await new SignJWT({ email: 'a@example.com' })
      .setProtectedHeader({ alg: 'ES256', kid: 'es-kid-1' })
      .setIssuer('https://evil.supabase.co/auth/v1')
      .setAudience('authenticated')
      .setSubject(sub)
      .setExpirationTime('10m')
      .sign(es256Key1.privateKey);
    expect(
      (await request(app).get('/api/v1/auth/me').set('Authorization', `Bearer ${wrongIss}`)).status,
    ).toBe(401);

    const wrongAud = await new SignJWT({ email: 'a@example.com' })
      .setProtectedHeader({ alg: 'ES256', kid: 'es-kid-1' })
      .setIssuer(TEST_ISSUER)
      .setAudience('anon')
      .setSubject(sub)
      .setExpirationTime('10m')
      .sign(es256Key1.privateKey);
    expect(
      (await request(app).get('/api/v1/auth/me').set('Authorization', `Bearer ${wrongAud}`)).status,
    ).toBe(401);

    const badSub = await new SignJWT({ email: 'a@example.com' })
      .setProtectedHeader({ alg: 'ES256', kid: 'es-kid-1' })
      .setIssuer(TEST_ISSUER)
      .setAudience('authenticated')
      .setSubject('not-a-uuid')
      .setExpirationTime('10m')
      .sign(es256Key1.privateKey);
    const resSub = await request(app)
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${badSub}`);
    expect(resSub.status).toBe(401);
    expect(resSub.body.error.code).toBe('INVALID_SUBJECT');

    const noEmail = await new SignJWT({})
      .setProtectedHeader({ alg: 'ES256', kid: 'es-kid-1' })
      .setIssuer(TEST_ISSUER)
      .setAudience('authenticated')
      .setSubject(sub)
      .setExpirationTime('10m')
      .sign(es256Key1.privateKey);
    const resEmail = await request(app)
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${noEmail}`);
    expect(resEmail.status).toBe(401);
    expect(resEmail.body.error.code).toBe('EMAIL_CLAIM_REQUIRED');
  });

  it('distinguishes unknown kid (401) from JWKS outage (503) and verifies real key rotation', async () => {
    const app = makeApp(createInMemoryUserRepo(), 0);
    const sub = randomUUID();
    const startFetches = jwksServer.fetchCount;

    const token1 = await new SignJWT({ email: 'rotate@example.com' })
      .setProtectedHeader({ alg: 'ES256', kid: 'es-kid-1' })
      .setIssuer(TEST_ISSUER)
      .setAudience('authenticated')
      .setSubject(sub)
      .setExpirationTime('10m')
      .sign(es256Key1.privateKey);

    const ok1 = await request(app).get('/api/v1/auth/me').set('Authorization', `Bearer ${token1}`);
    expect(ok1.status).toBe(200);
    expect(jwksServer.fetchCount).toBe(startFetches + 1);

    // Unknown kid against healthy JWKS returns 401 INVALID_TOKEN
    const unknownKidToken = await new SignJWT({ email: 'rotate@example.com' })
      .setProtectedHeader({ alg: 'ES256', kid: 'unknown-kid' })
      .setIssuer(TEST_ISSUER)
      .setAudience('authenticated')
      .setSubject(sub)
      .setExpirationTime('10m')
      .sign(es256Key1.privateKey);
    const unknownRes = await request(app)
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${unknownKidToken}`);
    expect(unknownRes.status).toBe(401);
    expect(unknownRes.body.error.code).toBe('INVALID_TOKEN');

    // Rotate key on JWKS server (replace es-kid-1 with es-kid-2)
    jwksServer.setKeys([es256Jwk2]);

    const token2 = await new SignJWT({ email: 'rotate@example.com' })
      .setProtectedHeader({ alg: 'ES256', kid: 'es-kid-2' })
      .setIssuer(TEST_ISSUER)
      .setAudience('authenticated')
      .setSubject(sub)
      .setExpirationTime('10m')
      .sign(es256Key2.privateKey);

    const ok2 = await request(app).get('/api/v1/auth/me').set('Authorization', `Bearer ${token2}`);
    expect(ok2.status).toBe(200);
    expect(jwksServer.fetchCount).toBeGreaterThan(startFetches + 1);

    // Old key token1 is now rejected after key replacement
    const oldRejected = await request(app)
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${token1}`);
    expect(oldRejected.status).toBe(401);

    // JWKS server returning HTTP 500 -> 503 AUTH_PROVIDER_UNAVAILABLE for new kid
    jwksServer.setStatus(500);
    const missingKidDuringOutage = await new SignJWT({ email: 'rotate@example.com' })
      .setProtectedHeader({ alg: 'ES256', kid: 'unseen-kid-outage' })
      .setIssuer(TEST_ISSUER)
      .setAudience('authenticated')
      .setSubject(sub)
      .setExpirationTime('10m')
      .sign(es256Key2.privateKey);
    const outageRes = await request(app)
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${missingKidDuringOutage}`);
    expect(outageRes.status).toBe(503);
    expect(outageRes.body.error.code).toBe('AUTH_PROVIDER_UNAVAILABLE');
  });

  it('returns 503 AUTH_PROVIDER_UNAVAILABLE when JWKS endpoint is unreachable', async () => {
    const closedServer = await startMockJwksServer();
    const closedUrl = closedServer.url;
    await closedServer.close();

    const app = createApp({
      authMiddleware: createRequireAuth({
        jwksUrl: closedUrl,
        jwtIssuer: TEST_ISSUER,
        resolveUser: createUserProfileResolver(createInMemoryUserRepo()),
      }),
    });

    const token = await new SignJWT({ email: 'down@example.com' })
      .setProtectedHeader({ alg: 'ES256', kid: 'es-kid-1' })
      .setIssuer(TEST_ISSUER)
      .setAudience('authenticated')
      .setSubject(randomUUID())
      .setExpirationTime('10m')
      .sign(es256Key1.privateKey);

    const res = await request(app).get('/api/v1/auth/me').set('Authorization', `Bearer ${token}`);
    expect(res.status).toBe(503);
    expect(res.body.error.code).toBe('AUTH_PROVIDER_UNAVAILABLE');
  });

  it('fails closed (503) on /api/v1/auth/me when auth is unconfigured while /api/v1/health stays 200', async () => {
    const app = createApp({
      authMiddleware: createRequireAuth({
        jwksUrl: '',
        jwtIssuer: '',
      }),
    });

    const health = await request(app).get('/api/v1/health');
    expect(health.status).toBe(200);

    const me = await request(app).get('/api/v1/auth/me');
    expect(me.status).toBe(503);
    expect(me.body.error.code).toBe('AUTH_NOT_CONFIGURED');
  });

  it('ignores JWT user_metadata/app_metadata role spoofing and preserves persisted ADMIN role', async () => {
    const existingSub = randomUUID();
    const repo = createInMemoryUserRepo([
      {
        id: randomUUID(),
        supabaseAuthId: existingSub,
        email: 'admin@example.com',
        displayName: 'Lead Admin',
        role: 'ADMIN',
      },
    ]);
    const app = makeApp(repo);

    // Spoofing attempt on new user
    const spoofToken = await new SignJWT({
      email: 'spoof@example.com',
      role: 'service_role',
      user_metadata: { role: 'ADMIN' },
      app_metadata: { role: 'ADMIN' },
    })
      .setProtectedHeader({ alg: 'ES256', kid: 'es-kid-1' })
      .setIssuer(TEST_ISSUER)
      .setAudience('authenticated')
      .setSubject(randomUUID())
      .setExpirationTime('10m')
      .sign(es256Key1.privateKey);

    const spoofRes = await request(app)
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${spoofToken}`);
    expect(spoofRes.status).toBe(200);
    expect(spoofRes.body.user.role).toBe('RESEARCHER');

    // Existing ADMIN keeps persisted role
    const adminToken = await new SignJWT({ email: 'admin@example.com' })
      .setProtectedHeader({ alg: 'ES256', kid: 'es-kid-1' })
      .setIssuer(TEST_ISSUER)
      .setAudience('authenticated')
      .setSubject(existingSub)
      .setExpirationTime('10m')
      .sign(es256Key1.privateKey);

    const adminRes = await request(app)
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${adminToken}`);
    expect(adminRes.status).toBe(200);
    expect(adminRes.body.user.role).toBe('ADMIN');
    expect(adminRes.body.user.displayName).toBe('Lead Admin');
  });

  it('handles email updates, concurrent P2002 provisioning, 409 EMAIL_CONFLICT, and 503 DB outage', async () => {
    const sub1 = randomUUID();
    const sub2 = randomUUID();
    const sharedRepo = createInMemoryUserRepo([
      {
        id: randomUUID(),
        supabaseAuthId: sub1,
        email: 'taken@example.com',
        displayName: null,
        role: 'RESEARCHER',
      },
    ]);
    const app = makeApp(sharedRepo);

    // Different supabaseAuthId claiming existing email -> 409 EMAIL_CONFLICT (NOT 503)
    const conflictToken = await new SignJWT({ email: 'taken@example.com' })
      .setProtectedHeader({ alg: 'ES256', kid: 'es-kid-1' })
      .setIssuer(TEST_ISSUER)
      .setAudience('authenticated')
      .setSubject(sub2)
      .setExpirationTime('10m')
      .sign(es256Key1.privateKey);
    const conflictRes = await request(app)
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${conflictToken}`);
    expect(conflictRes.status).toBe(409);
    expect(conflictRes.body.error.code).toBe('EMAIL_CONFLICT');

    // Existing user email update succeeds
    const updateToken = await new SignJWT({ email: 'new-email@example.com' })
      .setProtectedHeader({ alg: 'ES256', kid: 'es-kid-1' })
      .setIssuer(TEST_ISSUER)
      .setAudience('authenticated')
      .setSubject(sub1)
      .setExpirationTime('10m')
      .sign(es256Key1.privateKey);
    const updateRes = await request(app)
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${updateToken}`);
    expect(updateRes.status).toBe(200);
    expect(updateRes.body.user.email).toBe('new-email@example.com');

    // Concurrent first-login P2002 on supabaseAuthId recovers cleanly
    const raceSub = randomUUID();
    const raceUser: UserRecord = {
      id: randomUUID(),
      supabaseAuthId: raceSub,
      email: 'race@example.com',
      displayName: null,
      role: 'RESEARCHER',
    };
    let findCalls = 0;
    const raceRepo: UserRepository = {
      async findUnique() {
        findCalls += 1;
        return findCalls === 1 ? null : raceUser;
      },
      async create() {
        throw new Prisma.PrismaClientKnownRequestError('Unique constraint failed', {
          code: 'P2002',
          clientVersion: '6.19.3',
        });
      },
      async update() {
        throw new Error('Unexpected update');
      },
    };
    const raceRes = await createUserProfileResolver(raceRepo)({
      supabaseAuthId: raceSub,
      email: 'race@example.com',
    });
    expect(raceRes).toEqual(raceUser);

    // Database outage -> 503 DATABASE_UNAVAILABLE
    const downRepo: UserRepository = {
      async findUnique() {
        throw new Error('P1001: database unreachable');
      },
      async create() {
        throw new Error('unreachable');
      },
      async update() {
        throw new Error('unreachable');
      },
    };
    const downApp = makeApp(downRepo);
    const downRes = await request(downApp)
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${updateToken}`);
    expect(downRes.status).toBe(503);
    expect(downRes.body.error.code).toBe('DATABASE_UNAVAILABLE');
  });
});
