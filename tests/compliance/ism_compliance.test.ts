import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..', '..');

const TEST_DB_NAME = `test_compliance_${process.pid}_${Date.now()}.db`;
process.env.TRIAD_DB_FILENAME = TEST_DB_NAME;
delete process.env.REDIS_URL;
process.env.TRIAD_CORE_BIN = path.join(REPO_ROOT, 'nonexistent', 'triad-core-mcp-absent');

const ismMod = await import('../../server/ismCompliance.js');
const kmsMod = await import('../../server/kms.js');
const dbMod = await import('../../server/db.js');
const redisMod = await import('../../server/redisLocks.js');
const bridgeMod = await import('../../server/engineBridge.js');
const serverMod = await import('../../server.js');

const {
  EXPECTED_SECRET_CONTROL_COUNT,
  EXPECTED_TOP_SECRET_CONTROL_COUNT,
  SECRET_OSCAL_REL_PATH,
  TOP_SECRET_OSCAL_REL_PATH,
  getComplianceStatus,
  getDecember2026DeltaControls,
  loadIsmBaselines,
  parseOscalProfileYaml,
} = ismMod;
const { EnvKeyProvider } = kmsMod;
const { getDbPath } = dbMod;
const { RedisLockService } = redisMod;
const { TriadCoreBridge } = bridgeMod;
const { createTriadApp } = serverMod;

const EXPECTED_2026_12_DELTA_IDS = [
  'ISM-2169',
  'ISM-1559',
  'ISM-1873',
  'ISM-1874',
  'ISM-1870',
  'ISM-1871',
  'ISM-1807',
  'ISM-2170',
  'ISM-2205',
] as const;

const EXPECTED_SECRET_ONLY = [
  'ism-1636',
  'ism-0027',
  'ism-1793',
  'ism-1570',
  'ism-1718',
  'ism-1112',
  'ism-0187',
  'ism-1720',
  'ism-1098',
  'ism-1450',
  'ism-1728',
  'ism-0840',
  'ism-1560',
  'ism-1557',
  'ism-1761',
  'ism-1763',
  'ism-1767',
  'ism-1769',
  'ism-0100',
];

const EXPECTED_TOP_SECRET_ONLY = [
  'ism-1967',
  'ism-1968',
  'ism-1971',
  'ism-1972',
  'ism-1719',
  'ism-1821',
  'ism-0195',
  'ism-0194',
  'ism-0201',
  'ism-1133',
  'ism-1122',
  'ism-1721',
  'ism-0218',
  'ism-1100',
  'ism-0216',
  'ism-0217',
  'ism-1116',
  'ism-0198',
  'ism-1123',
  'ism-0835',
  'ism-1729',
  'ism-1561',
  'ism-0422',
  'ism-1762',
  'ism-1764',
  'ism-1768',
  'ism-1770',
  'ism-2019',
];

let ctx: ReturnType<typeof createTriadApp>;
let httpServer: http.Server;
let baseUrl = '';
let kms: InstanceType<typeof EnvKeyProvider>;

before(async () => {
  const env: NodeJS.ProcessEnv = {
    NODE_ENV: 'test',
    TRIAD_KMS_PROVIDER: 'env-kms',
    TRIAD_SESSION_HMAC_KEY: crypto.randomBytes(32).toString('hex'),
    TRIAD_LICENSE_VERIFY_KEY: crypto.randomBytes(32).toString('hex'),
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
    try {
      const p = `${dbPath}${suffix}`;
      if (fs.existsSync(p)) fs.rmSync(p, { force: true });
    } catch {
      // ignore Windows handle release delay
    }
  }
});

test('OSCAL YAML baselines parse 1,141 SECRET and 1,150 TOP SECRET controls with exact 19 vs 28 delta', () => {
  const secret = parseOscalProfileYaml(
    path.join(REPO_ROOT, SECRET_OSCAL_REL_PATH),
    'ISM_SECRET',
    EXPECTED_SECRET_CONTROL_COUNT
  );
  const topSecret = parseOscalProfileYaml(
    path.join(REPO_ROOT, TOP_SECRET_OSCAL_REL_PATH),
    'ISM_TOP_SECRET',
    EXPECTED_TOP_SECRET_CONTROL_COUNT
  );

  assert.equal(secret.summary.totalControls, 1141);
  assert.equal(secret.summary.principleCount, 49);
  assert.equal(secret.summary.numberedCount, 1092);

  assert.equal(topSecret.summary.totalControls, 1150);
  assert.equal(topSecret.summary.principleCount, 49);
  assert.equal(topSecret.summary.numberedCount, 1101);

  const loaded = loadIsmBaselines(REPO_ROOT);
  assert.equal(loaded.secretOnlyControls.length, 19);
  assert.equal(loaded.topSecretOnlyControls.length, 28);
  assert.deepEqual(
    [...loaded.secretOnlyControls].sort(),
    [...EXPECTED_SECRET_ONLY].sort()
  );
  assert.deepEqual(
    [...loaded.topSecretOnlyControls].sort(),
    [...EXPECTED_TOP_SECRET_ONLY].sort()
  );

  const unionControls = new Set([...secret.controls, ...topSecret.controls]);
  assert.equal(unionControls.size, 1169);
});

test('getComplianceStatus() and GET /api/compliance/status expose OSCAL summaries and all 9 ISM 2026-12 delta controls', async () => {
  const direct = getComplianceStatus('ISM_TOP_SECRET', kms.health(), false, false, true);
  assert.equal(direct.activeProfile, 'ISM_TOP_SECRET');
  assert.match(direct.baselineLabel, /2026-12/);
  assert.equal(direct.oscalSecret.totalControls, 1141);
  assert.equal(direct.oscalTopSecret.totalControls, 1150);
  assert.equal(direct.profileDelta.secretOnlyCount, 19);
  assert.equal(direct.profileDelta.topSecretOnlyCount, 28);

  const deltaDirectIds = getDecember2026DeltaControls().map((d) => d.controlId);
  for (const id of EXPECTED_2026_12_DELTA_IDS) {
    assert.ok(deltaDirectIds.includes(id), `Missing ISM 2026-12 delta control ${id} in getDecember2026DeltaControls()`);
  }

  const res = await fetch(`${baseUrl}/api/compliance/status?profile=ISM_SECRET`);
  assert.equal(res.status, 200);
  const body = (await res.json()) as ReturnType<typeof getComplianceStatus>;
  assert.equal(body.activeProfile, 'ISM_SECRET');
  assert.equal(body.oscalSecret.totalControls, 1141);
  assert.equal(body.oscalTopSecret.totalControls, 1150);
  assert.equal(body.profileDelta.secretOnlyCount, 19);
  assert.equal(body.profileDelta.topSecretOnlyCount, 28);

  const httpDeltaIds = body.december2026Delta.map((d) => d.controlId);
  for (const id of EXPECTED_2026_12_DELTA_IDS) {
    assert.ok(httpDeltaIds.includes(id), `Missing ISM 2026-12 delta control ${id} in GET /api/compliance/status`);
  }
});

test('Compliance and audit deliverables exist and map 100% of 1,169 OSCAL controls + 9 ISM 2026-12 delta controls', () => {
  const matrixPath = path.join(REPO_ROOT, 'docs', 'ISM_2026_12_COMPLIANCE_MATRIX.md');
  const auditPath = path.join(REPO_ROOT, 'docs', 'QUARANTINE_AND_SECURITY_AUDIT.md');
  const onboardingPath = path.join(REPO_ROOT, 'docs', 'ONBOARDING.md');

  assert.equal(fs.existsSync(matrixPath), true, 'Missing docs/ISM_2026_12_COMPLIANCE_MATRIX.md');
  assert.equal(fs.existsSync(auditPath), true, 'Missing docs/QUARANTINE_AND_SECURITY_AUDIT.md');
  assert.equal(fs.existsSync(onboardingPath), true, 'Missing docs/ONBOARDING.md');

  const matrixContent = fs.readFileSync(matrixPath, 'utf8');
  const loaded = loadIsmBaselines(REPO_ROOT);
  const allUniqueControls = new Set([...loaded.secret.controls, ...loaded.topSecret.controls]);
  assert.equal(allUniqueControls.size, 1169);

  const missingOscal: string[] = [];
  for (const controlId of allUniqueControls) {
    if (!matrixContent.includes(controlId)) {
      missingOscal.push(controlId);
    }
  }
  assert.deepEqual(
    missingOscal,
    [],
    `docs/ISM_2026_12_COMPLIANCE_MATRIX.md is missing ${missingOscal.length} OSCAL controls (first 10: ${missingOscal.slice(0, 10).join(', ')})`
  );

  for (const deltaId of EXPECTED_2026_12_DELTA_IDS) {
    assert.ok(
      matrixContent.toUpperCase().includes(deltaId.toUpperCase()),
      `docs/ISM_2026_12_COMPLIANCE_MATRIX.md must include 2026-12 delta control ${deltaId}`
    );
  }
});
