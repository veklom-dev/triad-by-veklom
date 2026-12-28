import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import { execFile, spawn, type ChildProcess } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

const execFileAsync = promisify(execFile);

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..', '..');

const TEST_DB_NAME = `test_integration_${process.pid}_${Date.now()}.db`;
process.env.TRIAD_DB_FILENAME = TEST_DB_NAME;

import { runSeked100kMatrixVerification } from '../../src/engine/sekedKernel.js';

const kmsMod = await import('../../server/kms.js');
const authMod = await import('../../server/auth.js');
const dbMod = await import('../../server/db.js');
const redisMod = await import('../../server/redisLocks.js');
const bridgeMod = await import('../../server/engineBridge.js');
const serverMod = await import('../../server.js');

const { EnvKeyProvider } = kmsMod;
const { issueSignedLicenseToken } = authMod;
const { getDbPath } = dbMod;
const { RedisLockService } = redisMod;
const { TriadCoreBridge, resolveTriadCoreBinaryPath } = bridgeMod;
const { createTriadApp } = serverMod;

function resolveTriaddBinaryPath(): string | null {
  const explicit = (process.env.TRIADD_BIN || '').trim();
  const exe = process.platform === 'win32' ? '.exe' : '';
  const candidates = [
    ...(explicit ? [path.resolve(explicit)] : []),
    path.resolve(REPO_ROOT, 'bin', `triadd${exe}`),
    path.resolve(REPO_ROOT, 'triadd', `triadd${exe}`),
  ];
  for (const c of candidates) {
    if (fs.existsSync(c) && fs.statSync(c).isFile()) {
      return c;
    }
  }
  return null;
}

function assertLiveInfraProvisioned(): {
  redisUrl: string;
  coreBin: string;
  triaddBin: string;
} {
  const missing: string[] = [];
  const redisUrl = (process.env.REDIS_URL || '').trim();
  if (!redisUrl) {
    missing.push('REDIS_URL (must point to a live Redis >= 6.2.0 server, e.g. redis://:pass@127.0.0.1:6379)');
  }
  const coreBin = resolveTriadCoreBinaryPath();
  if (!coreBin) {
    missing.push(
      'triad-core-mcp binary (compile with `cargo build --release --manifest-path triad-core/Cargo.toml` or set TRIAD_CORE_BIN)'
    );
  }
  const triaddBin = resolveTriaddBinaryPath();
  if (!triaddBin) {
    missing.push(
      'triadd binary (compile with `cd triadd && go build -o ../bin/triadd ./cmd/triadd` or set TRIADD_BIN)'
    );
  }

  if (missing.length > 0) {
    throw new Error(
      `[FAIL-CLOSED INTEGRATION SUITE] Missing required live infrastructure/binaries (zero mocks permitted):\n - ${missing.join('\n - ')}`
    );
  }

  return {
    redisUrl,
    coreBin: coreBin!,
    triaddBin: triaddBin!,
  };
}

async function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      if (!addr || typeof addr !== 'object') {
        srv.close(() => reject(new Error('Failed to allocate ephemeral port')));
        return;
      }
      const port = addr.port;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

let infra!: { redisUrl: string; coreBin: string; triaddBin: string };
let kmsEnv!: NodeJS.ProcessEnv;
let kms!: InstanceType<typeof EnvKeyProvider>;
let redisLocks!: InstanceType<typeof RedisLockService>;
let engineBridge!: InstanceType<typeof TriadCoreBridge>;
let ctx!: ReturnType<typeof createTriadApp>;
let httpServer!: http.Server;
let baseUrl = '';
let triaddProc: ChildProcess | null = null;
let triaddUrl = '';

before(async () => {
  // Fail closed immediately if REDIS_URL, triad-core-mcp, or triadd are absent
  infra = assertLiveInfraProvisioned();

  const sessionKey = crypto.randomBytes(32).toString('hex');
  const licenseKey = crypto.randomBytes(32).toString('hex');
  kmsEnv = {
    ...process.env,
    NODE_ENV: 'test',
    TRIAD_KMS_PROVIDER: 'env-kms',
    TRIAD_SESSION_HMAC_KEY: sessionKey,
    TRIAD_LICENSE_VERIFY_KEY: licenseKey,
    TRIAD_CORE_BIN: infra.coreBin,
    REDIS_URL: infra.redisUrl,
  };

  kms = new EnvKeyProvider(kmsEnv);
  await kms.init();

  redisLocks = new RedisLockService(infra.redisUrl);
  const pingOk = await redisLocks.connectAndPing();
  assert.equal(pingOk, true, `Redis PING failed against ${infra.redisUrl} (fail-closed)`);

  engineBridge = new TriadCoreBridge({ binaryPath: infra.coreBin, env: kmsEnv });
  const coreOk = await engineBridge.init();
  assert.equal(coreOk, true, `triad-core-mcp failed to initialize from ${infra.coreBin}`);

  ctx = createTriadApp({ kms, redisLocks, engineBridge, allowFaultInjection: true });
  await new Promise<void>((resolve) => {
    httpServer = ctx.app.listen(0, '127.0.0.1', () => {
      const addr = httpServer.address();
      assert.ok(addr && typeof addr === 'object');
      baseUrl = `http://127.0.0.1:${addr.port}`;
      resolve();
    });
  });

  // Start live Go triadd daemon against same Redis, triad-core-mcp, KMS keys, and SQLite DB
  const triaddPort = await getFreePort();
  const triaddListen = `127.0.0.1:${triaddPort}`;
  triaddUrl = `http://${triaddListen}`;
  triaddProc = spawn(
    infra.triaddBin,
    [
      '--listen',
      triaddListen,
      '--redis-url',
      infra.redisUrl,
      '--core-bin',
      infra.coreBin,
      '--kms-mode',
      'env-kms',
      '--db-path',
      getDbPath(),
    ],
    {
      cwd: REPO_ROOT,
      env: kmsEnv,
      stdio: ['ignore', 'pipe', 'pipe'],
    }
  );

  // Wait up to 5s for triadd /api/health to respond 200
  const deadline = Date.now() + 5000;
  let triaddReady = false;
  while (Date.now() < deadline) {
    try {
      const r = await fetch(`${triaddUrl}/api/health`);
      if (r.ok) {
        triaddReady = true;
        break;
      }
    } catch {
      // retry until deadline
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  assert.equal(triaddReady, true, `triadd daemon did not become healthy at ${triaddUrl}`);
});

after(async () => {
  if (triaddProc && !triaddProc.killed) {
    triaddProc.kill();
  }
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

test('Live Redis sharded SET NX PX mutual exclusion, Lua renew/release, and SCAN listing', async () => {
  const resId = `e2e_lock_${Date.now()}`;
  const acq1 = await redisLocks.acquire({
    resourceId: resId,
    strategy: 'SHARDED_TRIAD',
    shardCount: 8,
    ttlMs: 5000,
    actor: 'e2e-worker-1',
  });
  assert.equal(acq1.acquired, true);
  assert.ok(acq1.key.startsWith(`lock:${resId}:b`));

  // Concurrent second acquisition for same resourceId must hit deterministic same shard and fail fast
  const acq2 = await redisLocks.acquire({
    resourceId: resId,
    strategy: 'SHARDED_TRIAD',
    shardCount: 8,
    ttlMs: 5000,
    actor: 'e2e-worker-2',
  });
  assert.equal(acq2.acquired, false);
  assert.equal(acq2.key, acq1.key);
  assert.equal(acq2.heldBy, acq1.clientId);

  // Wrong owner cannot renew or release
  const badRenew = await redisLocks.renew({
    key: acq1.key,
    clientId: 'client:impostor:000',
    ttlMs: 8000,
  });
  assert.equal(badRenew.renewed, false);

  const goodRenew = await redisLocks.renew({
    key: acq1.key,
    clientId: acq1.clientId,
    ttlMs: 8000,
  });
  assert.equal(goodRenew.renewed, true);

  const active = await redisLocks.listActiveLocks();
  assert.ok(active[acq1.key], 'Expected active lock returned by Redis SCAN');
  assert.equal(active[acq1.key].clientId, acq1.clientId);

  const badRelease = await redisLocks.release({
    key: acq1.key,
    clientId: 'client:impostor:000',
  });
  assert.equal(badRelease.released, false);

  const goodRelease = await redisLocks.release({
    key: acq1.key,
    clientId: acq1.clientId,
  });
  assert.equal(goodRelease.released, true);

  const afterStatus = await redisLocks.statusOf(acq1.key);
  assert.equal(afterStatus.held, false);
});

test('Live triad-core-mcp Kelvin-Voigt (0.8mm/15mm/400ms/24-slot), BLAKE3 Merkle DAG, and SEKED parity', async () => {
  // 1. Initialize node-a and verify 0.8mm deadband suppression on <= 0.8mm delta
  const initStep = await engineBridge.stepTelemetry({
    dtSec: 0.05,
    nodes: [{ nodeId: 'kv-node-a', pReal: [1.0, 1.0, 1.0], isImpulse: false, signalAgeMs: 10 }],
  });
  assert.match(initStep.dagRootHash, /^[0-9a-f]{64}$/i);

  const subDeadbandStep = await engineBridge.stepTelemetry({
    dtSec: 0.05,
    nodes: [{ nodeId: 'kv-node-a', pReal: [1.004, 1.0, 1.0], isImpulse: false, signalAgeMs: 12 }],
  });
  const nodeA1 = subDeadbandStep.nodes.find((n) => n.id === 'kv-node-a');
  assert.ok(nodeA1);
  assert.equal(nodeA1.deadbandSuppressed, true);
  assert.ok(subDeadbandStep.metrics.hashesSkipped >= 1);

  // 2. 15.0mm drift reset (0.25 units = 25mm > 15.0mm)
  const driftStep = await engineBridge.stepTelemetry({
    dtSec: 0.05,
    nodes: [{ nodeId: 'kv-node-a', pReal: [1.25, 1.0, 1.0], isImpulse: true, signalAgeMs: 12 }],
  });
  const nodeA2 = driftStep.nodes.find((n) => n.id === 'kv-node-a');
  assert.ok(nodeA2);
  assert.equal(nodeA2.resetToRealTriggered, true);

  // 3. 400ms confidence-decay gate
  const decayStep = await engineBridge.stepTelemetry({
    dtSec: 0.05,
    nodes: [{ nodeId: 'kv-node-a', pReal: [1.25, 1.0, 1.0], isImpulse: false, signalAgeMs: 550 }],
  });
  const nodeA3 = decayStep.nodes.find((n) => n.id === 'kv-node-a');
  assert.ok(nodeA3);
  assert.equal(nodeA3.confidenceDecayActive, true);
  assert.ok(nodeA3.confidence < 1.0);

  // 4. 24-slot priority dropper under 30 simultaneous dirty nodes (>0.8mm delta after initial registration)
  const burstInit = Array.from({ length: 30 }, (_, idx) => ({
    nodeId: `burst-${String(idx + 1).padStart(2, '0')}`,
    pReal: [2.0 + idx * 0.5, 1.0, 0.0] as [number, number, number],
    isImpulse: false,
    signalAgeMs: 10,
  }));
  await engineBridge.stepTelemetry({ dtSec: 0.05, nodes: burstInit });

  const burstNodes = Array.from({ length: 30 }, (_, idx) => ({
    nodeId: `burst-${String(idx + 1).padStart(2, '0')}`,
    pReal: [2.03 + idx * 0.5, 1.0, 0.0] as [number, number, number], // +3.0mm > 0.8mm deadband
    isImpulse: idx < 5,
    signalAgeMs: 10,
  }));
  const burstStep = await engineBridge.stepTelemetry({ dtSec: 0.05, nodes: burstNodes });
  assert.equal(burstStep.ringBuffer.length, 24);
  assert.ok(burstStep.metrics.droppedAmbientCount >= 6);

  // 5. BLAKE3 DAG root via MCP
  const dag = await engineBridge.getDagRoot();
  assert.ok(
    dag.hashAlgorithm.toUpperCase().includes('BLAKE3'),
    `Expected BLAKE3 hashAlgorithm, got '${dag.hashAlgorithm}'`
  );
  assert.match(dag.dagRootHash, /^[0-9a-f]{64}$/i);

  // 6. SEKED 100k CRC32C parity between Rust triad-core-mcp and TypeScript sekedKernel.ts
  const rust100k = await engineBridge.sekedVerify100k('triad_runtime');
  const ts100k = runSeked100kMatrixVerification('triad_runtime');
  assert.equal(rust100k.totalStatesEvaluated, 100_000);
  assert.equal(rust100k.zeroSingularities, true);
  assert.equal(rust100k.crc32cHex, ts100k.crc32cHex);
  assert.deepEqual(rust100k.distribution, ts100k.distribution);
});

test('Full HTTP + CLI + triadd E2E lifecycle against live Redis and triad-core-mcp', async () => {
  // Check triadd Go daemon /api/health
  const triaddHealth = await fetch(`${triaddUrl}/api/health`);
  assert.equal(triaddHealth.status, 200);

  const tsxCli = path.join(REPO_ROOT, 'node_modules', 'tsx', 'dist', 'cli.mjs');
  const cliScript = path.join(REPO_ROOT, 'cli', 'triad.ts');

  const runCli = async (args: string[], token?: string) => {
    const res = await execFileAsync(
      process.execPath,
      [tsxCli, cliScript, ...args, '--endpoint', baseUrl],
      {
        cwd: REPO_ROOT,
        timeout: 15_000,
        env: { ...kmsEnv, ...(token ? { TRIAD_TOKEN: token } : {}) },
      }
    );
    return JSON.parse(res.stdout);
  };

  // 1. Onboard preflight
  const preflight = await runCli(['onboard', 'preflight']);
  assert.equal(preflight.ready, true);
  assert.equal(preflight.redis.ready, true);
  assert.equal(preflight.coreEngine.ready, true);

  // 2. Claim & login
  const passcode = 'Veklom-E2E-Live-2026!';
  const claim = await runCli(['auth', 'claim', '--operator', 'e2e-admin', '--passcode', passcode, '--json']);
  assert.ok(claim.token);
  const login = await runCli(['auth', 'login', '--operator', 'e2e-admin', '--passcode', passcode, '--json']);
  const token = login.token as string;

  // 3. Activate KMS-signed license token
  const signedLicense = await issueSignedLicenseToken(
    {
      jti: 'lic-e2e-live-01',
      tier: 'enterprise',
      label: 'E2E Live Infrastructure Grant',
      unlockedFaces: ['swarm', 'fintech', 'spatial', 'audit', 'ingest'],
      maxNodes: 256,
      shardCount: 16,
      mcpEnabled: true,
      customAuditRules: true,
      iss: 'veklom-e2e-kms',
      iat: Date.now() - 1000,
      exp: Date.now() + 3600_000,
    },
    kms
  );
  const actRes = await runCli(['onboard', 'activate', '--license-token', signedLicense], token);
  assert.equal(actRes.valid, true);

  // 4. Locks acquire -> renew -> status -> release
  const resName = `e2e_cli_res_${Date.now()}`;
  const acq = await runCli(['locks', 'acquire', '--resource', resName, '--shards', '4', '--ttl', '8000'], token);
  assert.equal(acq.acquired, true);

  const renew = await runCli(['locks', 'renew', '--key', acq.key, '--owner', acq.clientId, '--ttl', '9000'], token);
  assert.equal(renew.renewed, true);

  const st = await runCli(['locks', 'status', '--key', acq.key], token);
  assert.equal(st.held, true);
  assert.equal(st.owner, acq.clientId);

  const rel = await runCli(['locks', 'release', '--key', acq.key, '--owner', acq.clientId], token);
  assert.equal(rel.released, true);

  // 5. Telemetry step
  const step = await runCli(['telemetry', 'step', '--node', 'e2e-agv-1', '--x', '1.5', '--y', '0.8', '--z', '-0.3'], token);
  assert.equal(step.status, 'ok');
  assert.match(step.dagRootHash, /^[0-9a-f]{64}$/i);

  // 6. Audit run (drift fault -> quarantine 423) -> Human authorize -> verify-chain
  const auditQuarantine = await runCli(
    ['audit', 'run', '--resource', resName, '--profile', 'ISM_SECRET', '--drift-fault'],
    token
  );
  assert.equal(auditQuarantine.verdict, 'QUARANTINED');

  const blockedResp = await fetch(`${baseUrl}/api/locks/acquire`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${token}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ resourceId: resName }),
  });
  assert.equal(blockedResp.status, 423);

  const authOut = await runCli(
    [
      'audit',
      'authorize',
      '--id',
      auditQuarantine.id,
      '--decision',
      'APPROVE_OVERRIDE',
      '--note',
      'E2E verified clear after telemetry recalibration.',
    ],
    token
  );
  assert.equal(authOut.auditChainValid, true);
  assert.equal(authOut.quarantinedResources.includes(resName), false);

  const chainCheck = await runCli(['audit', 'verify-chain'], token);
  assert.equal(chainCheck.valid, true);

  // 7. SEKED eval/verify-100k + MCP + SSE stream + logout
  const sekedEval = await runCli(['seked', 'eval', '--e', '8', '--r', '1', '--c', '9', '--d', '7', '--s', '8', '--json'], token);
  assert.equal(sekedEval.evaluation.directive, 'EXECUTE');

  const seked100k = await runCli(['seked', 'verify-100k'], token);
  assert.equal(seked100k.report.zeroSingularities, true);

  const mcpDag = await runCli(['mcp', 'call', 'triad_get_dag_root'], token);
  assert.ok(mcpDag.result?.data?.dag_root_hash);

  const streamFrames = await execFileAsync(
    process.execPath,
    [tsxCli, cliScript, 'stream', '--limit', '1', '--json', '--endpoint', baseUrl],
    { cwd: REPO_ROOT, timeout: 10_000, env: kmsEnv }
  );
  assert.equal(JSON.parse(streamFrames.stdout.trim()).eventType, 'triad_frame');

  const logoutOut = await runCli(['auth', 'logout', '--json'], token);
  assert.equal(logoutOut.authenticated, false);
});
