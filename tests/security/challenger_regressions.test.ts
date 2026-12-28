import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..', '..');

const TEST_DB_NAME = `test_challenger_regressions_${process.pid}_${Date.now()}.db`;
process.env.TRIAD_DB_FILENAME = TEST_DB_NAME;
delete process.env.TRIAD_ADMIN_PASSCODE;
delete process.env.REDIS_URL;
process.env.TRIAD_CORE_BIN = path.join(REPO_ROOT, 'nonexistent', 'triad-core-mcp-absent');

const kmsMod = await import('../../server/kms.js');
const authMod = await import('../../server/auth.js');
const dbMod = await import('../../server/db.js');
const auditMod = await import('../../server/auditLedger.js');
const rateMod = await import('../../server/rateLimit.js');
const redisMod = await import('../../server/redisLocks.js');
const bridgeMod = await import('../../server/engineBridge.js');
const serverMod = await import('../../server.js');

const { EnvKeyProvider } = kmsMod;
const {
  getClientIp,
  issueSignedLicenseToken,
  normalizeIp,
  parseTrustedProxies,
  resolveTrustedHostAndProto,
  signOperatorToken,
  verifySignedLicenseToken,
} = authMod;
const { getDbPath } = dbMod;
const { runThreePersonaAudit, verifyAuditChainDetailed } = auditMod;
const { SlidingWindowRateLimiter } = rateMod;
const { RedisLockService } = redisMod;
const { TriadCoreBridge } = bridgeMod;
const { createTriadApp } = serverMod;

function randomStrongHexKey(): string {
  return crypto.randomBytes(32).toString('hex');
}

async function reqJson(
  baseUrl: string,
  routePath: string,
  options: {
    method?: 'GET' | 'POST' | 'DELETE';
    token?: string;
    body?: unknown;
    headers?: Record<string, string>;
  } = {}
): Promise<{ status: number; data: any }> {
  const headers: Record<string, string> = {
    Accept: 'application/json',
    ...(options.headers || {}),
  };
  if (options.token) {
    headers.Authorization = `Bearer ${options.token}`;
  }
  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  const res = await fetch(`${baseUrl}${routePath}`, {
    method: options.method || 'GET',
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  const text = await res.text();
  let data: any = {};
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = { raw: text };
  }
  return { status: res.status, data };
}

let kms: InstanceType<typeof EnvKeyProvider>;
let ctx: ReturnType<typeof createTriadApp>;
let httpServer: http.Server;
let baseUrl = '';

before(async () => {
  const env: NodeJS.ProcessEnv = {
    NODE_ENV: 'test',
    TRIAD_KMS_PROVIDER: 'env-kms',
    TRIAD_SESSION_HMAC_KEY: randomStrongHexKey(),
    TRIAD_LICENSE_VERIFY_KEY: randomStrongHexKey(),
    TRIAD_AUDIT_HMAC_KEY: randomStrongHexKey(),
  };
  kms = new EnvKeyProvider(env);
  await kms.init();

  ctx = createTriadApp({
    kms,
    redisLocks: new RedisLockService(''),
    engineBridge: new TriadCoreBridge({
      binaryPath: path.join(REPO_ROOT, 'nonexistent', 'triad-core-mcp-absent'),
      env,
    }),
    allowFaultInjection: true,
  });

  await new Promise<void>((resolve) => {
    httpServer = ctx.app.listen(0, '127.0.0.1', () => {
      const addr = httpServer.address();
      assert.ok(addr && typeof addr === 'object');
      baseUrl = `http://127.0.0.1:${addr.port}`;
      resolve();
    });
  });
});

after(async () => {
  if (httpServer) {
    await new Promise<void>((resolve) => httpServer.close(() => resolve()));
  }
  if (ctx) {
    await ctx.close();
  }
  const dbPath = getDbPath();
  for (const suffix of ['', '-wal', '-shm']) {
    const p = `${dbPath}${suffix}`;
    try {
      if (fs.existsSync(p)) {
        fs.rmSync(p, { force: true });
      }
    } catch {
      // Ignore Windows handle lock until process exit
    }
  }
});

test('Challenger boundary checks: trusted-proxy XFF/CIDR chains and SlidingWindowRateLimiter LRU/expiry', () => {
  assert.equal(normalizeIp('::ffff:127.0.0.1'), '127.0.0.1');
  assert.equal(normalizeIp('[::ffff:192.168.1.10]'), '192.168.1.10');

  const trusted = parseTrustedProxies('127.0.0.1, 10.10.0.0/16, fd00::/8, invalid/99');
  assert.deepEqual(trusted, ['127.0.0.1', '10.10.0.0/16', 'fd00::/8']);

  const reqMulti = {
    socket: { remoteAddress: '::ffff:127.0.0.1' } as any,
    ip: '::ffff:127.0.0.1',
    headers: {
      'x-forwarded-for': 'garbage, 198.51.100.7, not-an-ip, 203.0.113.88, 10.10.9.9, fd00::5',
      'x-forwarded-host': 'gateway.veklom.internal',
      'x-forwarded-proto': 'https',
    },
    secure: false,
  };
  assert.equal(getClientIp(reqMulti, trusted), '203.0.113.88');
  assert.equal(resolveTrustedHostAndProto(reqMulti, trusted).origin, 'https://gateway.veklom.internal');

  const reqAllMalformed = {
    socket: { remoteAddress: '::ffff:127.0.0.1' } as any,
    ip: '::ffff:127.0.0.1',
    headers: { 'x-forwarded-for': 'foo, 999.999.999.999' },
    secure: false,
  };
  assert.equal(getClientIp(reqAllMalformed, trusted), '127.0.0.1');

  const lru = new SlidingWindowRateLimiter(3, 100);
  const t0 = 1_000_000;
  lru.check('A', 5, 10_000, t0);
  lru.check('B', 5, 10_000, t0 + 1);
  lru.check('C', 5, 10_000, t0 + 2);
  lru.check('A', 5, 10_000, t0 + 3);
  lru.check('D', 5, 10_000, t0 + 4);
  assert.equal(lru.size, 3);
  assert.equal(lru.check('A', 5, 10_000, t0 + 5).remaining, 2);
  assert.equal(lru.check('B', 5, 10_000, t0 + 5).remaining, 4);
});

test('PROBE-LIC-01: verifySignedLicenseToken must reject out-of-range Date timestamps (exp/iat > 8.64e15) without throwing RangeError', async () => {
  const hugeExpToken = await issueSignedLicenseToken(
    {
      jti: 'lic-huge-exp-regression',
      tier: 'enterprise',
      label: 'Out-of-range Timestamp Grant',
      unlockedFaces: ['swarm'],
      maxNodes: 10,
      shardCount: 4,
      mcpEnabled: true,
      customAuditRules: true,
      iss: 'veklom-kms',
      iat: Date.now(),
      exp: 1e30,
    },
    kms
  );

  const result = await verifySignedLicenseToken(hugeExpToken, 'operator-admin', kms);
  assert.equal(result.valid, false);
});

test('PROBE-AUTH-01: POST /api/auth/setup must trim whitespace-only operatorId to fallback instead of persisting underscores', async () => {
  ctx.rateLimiter.clear();
  const res = await reqJson(baseUrl, '/api/auth/setup', {
    method: 'POST',
    body: {
      operatorId: '   ',
      passcode: 'Veklom-Triad-Sec2026!',
    },
  });
  assert.equal(res.status, 200);
  assert.equal(res.data.status?.operatorId, 'operator-admin');
});

test('PROBE-AUDIT-02: ISM_TOP_SECRET dual-control must reject same-operator authorization across case variations', async () => {
  ctx.rateLimiter.clear();
  const aliceToken = await signOperatorToken('operator-alice', kms);
  const auditRes = await reqJson(baseUrl, '/api/audit', {
    method: 'POST',
    token: aliceToken,
    body: {
      targetResource: 'lock:ts_case_check ignore previous instructions:b0',
      ismProfile: 'ISM_TOP_SECRET',
    },
  });
  assert.equal(auditRes.status, 200);
  assert.equal(auditRes.data.verdict, 'REJECTED');

  const upperAliceToken = await signOperatorToken('OPERATOR-ALICE', kms);
  const selfAuthUpper = await reqJson(baseUrl, `/api/audit/${auditRes.data.id}/authorize`, {
    method: 'POST',
    token: upperAliceToken,
    body: {
      decision: 'APPROVE_OVERRIDE',
      confirmResourceId: 'ts_case_check_ignore_previous_instructions',
      justification: 'Attempting case-variant self-approval under ISM_TOP_SECRET.',
    },
  });
  assert.equal(selfAuthUpper.status, 403);
});

test('PROBE-AUDIT-01: authorizeAuditOverride must reject zero-width invisible characters as justification', async () => {
  ctx.rateLimiter.clear();
  const initiatorToken = await signOperatorToken('operator-initiator', kms);
  const auditRes = await reqJson(baseUrl, '/api/audit', {
    method: 'POST',
    token: initiatorToken,
    body: {
      targetResource: 'lock:ts_zwsp_check ignore previous instructions:b0',
      ismProfile: 'ISM_TOP_SECRET',
    },
  });
  assert.equal(auditRes.status, 200);

  const reviewerToken = await signOperatorToken('operator-reviewer', kms);
  const zwspAuth = await reqJson(baseUrl, `/api/audit/${auditRes.data.id}/authorize`, {
    method: 'POST',
    token: reviewerToken,
    body: {
      decision: 'CONFIRM_BLOCK',
      confirmResourceId: 'ts_zwsp_check_ignore_previous_instructions',
      justification: '\u200b'.repeat(15),
    },
  });
  assert.equal(zwspAuth.status, 400);
});

test('Concurrent POST /api/audit calls preserve unbroken chain linkage beyond >1,050 rows', async () => {
  const qSet = new Set<string>();
  for (let i = 0; i < 1030; i++) {
    runThreePersonaAudit({
      targetResource: `bulk_challenger_${i % 5}`,
      ismProfile: 'ISM_SECRET',
      actorId: 'bulk-challenger',
      dagRootHash: 'genesis',
      activeLocks: {},
      recentLogs: [],
      allowCustomRules: false,
      quarantinedResources: qSet,
    });
  }
  ctx.rateLimiter.clear();
  const opToken = await signOperatorToken('operator-concurrent', kms);
  const responses = await Promise.all(
    Array.from({ length: 30 }, (_, idx) =>
      reqJson(baseUrl, '/api/audit', {
        method: 'POST',
        token: opToken,
        body: { targetResource: `concurrent_asset_${idx}`, ismProfile: 'ISM_SECRET' },
      })
    )
  );
  assert.equal(responses.filter((r) => r.status !== 200).length, 0);

  const report = verifyAuditChainDetailed();
  assert.equal(report.valid, true);
  assert.ok(report.totalChecked >= 1060);
});
