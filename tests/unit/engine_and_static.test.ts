import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

import { SlidingWindowRateLimiter } from '../../server/rateLimit.js';
import {
  SEKED_DIRECTIVES,
  SEKED_FACE_DOMAIN_LABELS,
  computeCrc32c,
  computeSekedRatios,
  encodeSekedWireFrame,
  evaluateSekedDirective,
  evaluateSekedState,
  formatCrc32cHex,
  runSeked100kMatrixVerification,
} from '../../src/engine/sekedKernel.js';
import {
  CONFIDENCE_DECAY_MS,
  DEADBAND_MM,
  DRIFT_RESET_MM,
  RING_BUFFER_CAPACITY,
  buildTelemetryStepInputs,
  computeOctreeCell,
  distMm,
} from '../../src/engine/triadCore.js';
import {
  InvalidLockInputError,
  RedisLockService,
  RedisUnavailableError,
  buildLockKeys,
  computeDeterministicShardId,
  fnv1a32,
  generateLockOwnershipToken,
} from '../../server/redisLocks.js';
import {
  CoreUnavailableError,
  TriadCoreBridge,
  resolveTriadCoreBinaryPath,
} from '../../server/engineBridge.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..', '..');

function walkFiles(dirPath: string, excludeDirs = new Set(['node_modules', 'target', 'bin', '.git'])): string[] {
  if (!fs.existsSync(dirPath)) return [];
  const stat = fs.statSync(dirPath);
  if (stat.isFile()) return [dirPath];
  const results: string[] = [];
  for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
    if (excludeDirs.has(entry.name)) continue;
    const full = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      results.push(...walkFiles(full, excludeDirs));
    } else if (entry.isFile()) {
      results.push(full);
    }
  }
  return results;
}

function isTextScannable(filePath: string): boolean {
  const ext = path.extname(filePath).toLowerCase();
  return [
    '.ts',
    '.tsx',
    '.js',
    '.mjs',
    '.cjs',
    '.rs',
    '.go',
    '.py',
    '.html',
    '.css',
    '.json',
    '.yml',
    '.yaml',
    '.toml',
    '.mod',
    '.lua',
    '.example',
    '.md',
  ].includes(ext) || path.basename(filePath) === '.env.example';
}

test('Static Security & Zero-Simulation Scan across source, config, and dist', () => {
  // 1. Prototype & Studio artifact directories/files must be completely absent
  assert.equal(
    fs.existsSync(path.join(REPO_ROOT, '.aistudio')),
    false,
    '.aistudio/ prototype directory must be removed'
  );
  assert.equal(
    fs.existsSync(path.join(REPO_ROOT, 'public', 'assets', 'aistudio')),
    false,
    'public/assets/aistudio/ prototype directory must be removed'
  );

  const allRepoFiles = walkFiles(REPO_ROOT, new Set(['node_modules', 'target', 'bin', '.git', 'data']));
  const pasteArtifacts = allRepoFiles.filter((f) => path.basename(f).startsWith('Paste_'));
  assert.deepEqual(pasteArtifacts, [], `Found leftover Paste_* prototype artifacts: ${pasteArtifacts.join(', ')}`);

  // 2. Scan production source trees
  const scanRoots = [
    'server.ts',
    'server',
    'src',
    'cli',
    'triad-core',
    'triadd',
    'redis-lock-module',
    'index.html',
    'package.json',
    'metadata.json',
    '.env.example',
  ];

  const sourceFiles = scanRoots.flatMap((rel) => walkFiles(path.join(REPO_ROOT, rel))).filter(isTextScannable);
  assert.ok(sourceFiles.length > 20, 'Expected >20 scannable production files');

  for (const file of sourceFiles) {
    const rel = path.relative(REPO_ROOT, file).replace(/\\/g, '/');
    const content = fs.readFileSync(file, 'utf8');

    assert.equal(
      /\bLICENSE_CATALOG\b/.test(content),
      false,
      `Hardcoded LICENSE_CATALOG found in ${rel}`
    );
    assert.equal(
      /\bSESSION_SIGNING_SECRET\b/.test(content),
      false,
      `Hardcoded/fallback SESSION_SIGNING_SECRET found in ${rel}`
    );
    assert.equal(
      /Math\.random\s*\(/.test(content),
      false,
      `Forbidden Math.random() found in ${rel}`
    );
    assert.equal(
      /["']math\/rand["']/.test(content),
      false,
      `Forbidden Go math/rand found in ${rel}`
    );
    assert.equal(
      /^\s*import\s+random\b/m.test(content),
      false,
      `Forbidden Python 'import random' found in ${rel}`
    );
    assert.equal(
      /\bseedInitialState\b|\bseedBaselineHistory\b|\binitNodeSnapshots\b/.test(content),
      false,
      `Synthetic state seeding function found in ${rel}`
    );
    assert.equal(
      /storm-ambient|Telemetry fallback active/i.test(content),
      false,
      `Synthetic telemetry fallback marker found in ${rel}`
    );

    // Zero simulation setInterval in backend, engine, or native workers
    if (
      rel === 'server.ts' ||
      rel.startsWith('server/') ||
      rel.startsWith('src/engine/') ||
      rel.startsWith('cli/') ||
      rel.startsWith('redis-lock-module/')
    ) {
      assert.equal(
        /\bsetInterval\s*\(/.test(content),
        false,
        `Forbidden setInterval simulation loop found in ${rel}`
      );
    }

    // Zero @google/genai or GEMINI_API_KEY in runtime code or config (excluding historical remediation note in ismCompliance.ts)
    if (rel !== 'server/ismCompliance.ts') {
      assert.equal(
        /@google\/genai/.test(content),
        false,
        `Forbidden @google/genai reference found in ${rel}`
      );
      assert.equal(
        /\bGEMINI_API_KEY\b/.test(content),
        false,
        `Forbidden GEMINI_API_KEY reference found in ${rel}`
      );
    }
  }

  // 3. index.html, package.json, metadata.json, .env.example specific assertions
  const indexHtml = fs.readFileSync(path.join(REPO_ROOT, 'index.html'), 'utf8');
  assert.equal(/fonts\.googleapis\.com|fonts\.gstatic\.com/i.test(indexHtml), false, 'index.html must not link Google Fonts CDN');

  const pkgJson = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8')) as {
    dependencies?: Record<string, string>;
    devDependencies?: Record<string, string>;
  };
  assert.equal(pkgJson.dependencies?.['@google/genai'], undefined, '@google/genai must be absent from package.json');
  assert.ok(pkgJson.dependencies?.['ioredis'], 'ioredis must be present in package.json');

  const metadataJson = fs.readFileSync(path.join(REPO_ROOT, 'metadata.json'), 'utf8');
  assert.equal(/GEMINI_API|aistudio/i.test(metadataJson), false, 'metadata.json must be clean of AI Studio / Gemini capabilities');

  const envExample = fs.readFileSync(path.join(REPO_ROOT, '.env.example'), 'utf8');
  assert.ok(envExample.includes('REDIS_URL='), '.env.example must document REDIS_URL');
  assert.ok(envExample.includes('TRIAD_KMS_PROVIDER='), '.env.example must document TRIAD_KMS_PROVIDER');
  assert.ok(envExample.includes('TRIAD_CORE_BIN='), '.env.example must document TRIAD_CORE_BIN');

  // 4. Scan dist/ when built
  const distDir = path.join(REPO_ROOT, 'dist');
  if (fs.existsSync(distDir)) {
    const distFiles = walkFiles(distDir, new Set());
    const badDist = distFiles.filter((f) => {
      const n = f.replace(/\\/g, '/');
      return n.includes('aistudio') || path.basename(f).startsWith('Paste_');
    });
    assert.deepEqual(badDist, [], `dist/ must not contain prototype artifacts: ${badDist.join(', ')}`);

    const distHtmlPath = path.join(distDir, 'index.html');
    if (fs.existsSync(distHtmlPath)) {
      const distHtml = fs.readFileSync(distHtmlPath, 'utf8');
      assert.equal(/fonts\.googleapis\.com|fonts\.gstatic\.com/i.test(distHtml), false, 'dist/index.html must not contain Google Fonts CDN');
    }

    const distServerPath = path.join(distDir, 'server.cjs');
    if (fs.existsSync(distServerPath)) {
      const distServer = fs.readFileSync(distServerPath, 'utf8');
      assert.equal(/\bLICENSE_CATALOG\b/.test(distServer), false, 'dist/server.cjs must not contain LICENSE_CATALOG');
      assert.equal(/\bSESSION_SIGNING_SECRET\b/.test(distServer), false, 'dist/server.cjs must not contain SESSION_SIGNING_SECRET');
    }
  }
});

test('SlidingWindowRateLimiter enforces maxBuckets under 25,000 distinct IPs and purges expired buckets', () => {
  const maxBuckets = 10_000;
  const limiter = new SlidingWindowRateLimiter(maxBuckets, 128);
  const t0 = 1_700_000_000_000;

  for (let i = 0; i < 25_000; i++) {
    const a = (i >>> 8) & 0xff;
    const b = i & 0xff;
    const res = limiter.check(`api:10.0.${a}.${b}`, 5, 1000, t0);
    assert.equal(res.allowed, true);
    assert.ok(limiter.size <= maxBuckets, `Bucket map exceeded maxBuckets (${limiter.size} > ${maxBuckets})`);
  }
  assert.equal(limiter.size, maxBuckets);

  // Verify sliding window limit enforcement on a single key
  const k = 'auth:198.51.100.77';
  assert.equal(limiter.check(k, 2, 1000, t0).allowed, true);
  assert.equal(limiter.check(k, 2, 1000, t0 + 100).allowed, true);
  const blocked = limiter.check(k, 2, 1000, t0 + 200);
  assert.equal(blocked.allowed, false);
  assert.ok(blocked.retryAfterSec >= 1);
  assert.equal(blocked.remaining, 0);

  // Advance past expiry window and insert new keys -> expired buckets are purged cleanly
  const afterExpiry = t0 + 2000;
  for (let i = 0; i < 200; i++) {
    const res = limiter.check(`api:192.0.2.${i}`, 5, 1000, afterExpiry);
    assert.equal(res.allowed, true);
  }
  assert.ok(limiter.size <= 200, `Expected expired buckets purged after window, got size=${limiter.size}`);
  // Previously blocked key should be allowed again after expiry
  assert.equal(limiter.check(k, 2, 1000, afterExpiry).allowed, true);
});

test('sekedKernel computes exact ratios, 1-of-9 directives, 23-byte Int16 wire frame, CRC32C bit-flip rejection, and 100k sweep', () => {
  // 1. Ratios & directives
  const r0 = computeSekedRatios({ e: 0, r: 0, c: 0, d: 0, s: 0 });
  assert.equal(r0.sigma, 0);
  assert.equal(r0.ci, 0);
  assert.equal(r0.si, 0);

  const executeEval = evaluateSekedState({
    primitives: { e: 8, r: 1, c: 9, d: 7, s: 8 },
    profile: 'triad_runtime',
    face: 'swarm',
    deltaMm: { dx: 0.42, dy: -0.15, dz: 0.31, deadbandSuppressed: true },
  });
  assert.equal(executeEval.directive, 'EXECUTE');
  assert.equal(executeEval.directiveIndex, SEKED_DIRECTIVES.indexOf('EXECUTE'));
  assert.equal(executeEval.wireFrame.frameBytes, 23);
  assert.equal(executeEval.wireFrame.frameHex.length, 46);

  const expandEval = evaluateSekedState({
    primitives: { e: 5, r: 0, c: 5, d: 5, s: 9 },
    profile: 'triad_runtime',
    face: 'swarm',
  });
  assert.equal(expandEval.directive, 'EXPAND');

  // Verify 23-byte Big-Endian Int16 wire frame layout & CRC32C
  const frameBytes = Buffer.from(executeEval.wireFrame.frameHex, 'hex');
  assert.equal(frameBytes.length, 23);
  assert.equal(frameBytes[0], 0x53); // 'S'
  assert.equal(frameBytes[1], 0x4b); // 'K'
  assert.equal(frameBytes[2], (1 << 4) | 0); // triad_runtime (1), swarm (0)
  assert.equal(frameBytes[3], (8 << 4) | 1); // E=8, R=1
  assert.equal(frameBytes[4], (9 << 4) | 7); // C=9, D=7
  assert.equal(frameBytes[5], (8 << 4) | executeEval.directiveIndex);
  assert.equal(frameBytes.readInt16BE(6), Math.round(executeEval.ratios.sigma * 1000));
  assert.equal(frameBytes.readInt16BE(8), Math.round(executeEval.ratios.ci * 1000));
  assert.equal(frameBytes.readInt16BE(10), Math.round(executeEval.ratios.si * 1000));
  assert.equal(frameBytes.readInt16BE(12), 42);
  assert.equal(frameBytes.readInt16BE(14), -15);
  assert.equal(frameBytes.readInt16BE(16), 31);
  assert.equal(frameBytes[18] & 0x01, 1);

  const expectedCrc = computeCrc32c(frameBytes.subarray(0, 19));
  assert.equal(frameBytes.readUInt32BE(19), expectedCrc);
  assert.equal(formatCrc32cHex(expectedCrc), executeEval.wireFrame.crc32cHex);

  // Single bit-flip in payload must fail CRC32C verification
  const tampered = Uint8Array.from(frameBytes);
  tampered[13] ^= 0x01;
  const tamperedCrc = computeCrc32c(tampered.subarray(0, 19));
  assert.notEqual(tamperedCrc, expectedCrc);

  // SHA-256 frame digest determinism
  const digest1 = crypto.createHash('sha256').update(frameBytes).digest('hex');
  const reEncoded = encodeSekedWireFrame(
    executeEval.primitives,
    executeEval.ratios,
    executeEval.directive,
    'triad_runtime',
    'swarm',
    { dx: 0.42, dy: -0.15, dz: 0.31, deadbandSuppressed: true }
  );
  const digest2 = crypto.createHash('sha256').update(Buffer.from(reEncoded.frameHex, 'hex')).digest('hex');
  assert.equal(digest1, digest2);

  // Verify HALT directive on high friction + low clarity
  const haltRatios = computeSekedRatios({ e: 5, r: 9, c: 1, d: 4, s: 5 });
  assert.equal(evaluateSekedDirective({ e: 5, r: 9, c: 1, d: 4, s: 5 }, haltRatios, 'triad_runtime'), 'HALT');

  // 2. Exhaustive 100,000-state sweep for both profiles
  for (const profile of ['triad_runtime', 'seked_v1'] as const) {
    const report = runSeked100kMatrixVerification(profile);
    assert.equal(report.totalStatesEvaluated, 100_000);
    assert.equal(report.zeroSingularities, true);
    assert.equal(report.nanCount, 0);
    assert.equal(report.infCount, 0);
    assert.equal(report.divZeroCount, 0);
    assert.match(report.crc32cHex, /^[0-9A-F]{8}$/);
    const totalDistributed = Object.values(report.distribution).reduce((a, b) => a + b, 0);
    assert.equal(totalDistributed, 100_000);
  }
});

test('server/redisLocks provides deterministic FNV-1a/SHA-256 sharding, CSPRNG tokens, and fail-closed RedisUnavailableError', async () => {
  // Deterministic shard computation
  const shardA1 = computeDeterministicShardId('inventory_sku_993', 16, { shardAlgo: 'fnv1a' });
  const shardA2 = computeDeterministicShardId('lock:inventory_sku_993:b2', 16, { shardAlgo: 'fnv1a' });
  assert.equal(shardA1, shardA2);
  assert.equal(shardA1, fnv1a32('inventory_sku_993') % 16);

  const shaShard1 = computeDeterministicShardId('payment_charge:115', 8, { shardAlgo: 'sha256' });
  const shaShard2 = computeDeterministicShardId('payment_charge:115', 8, { shardAlgo: 'sha256' });
  assert.equal(shaShard1, shaShard2);
  assert.ok(shaShard1 >= 0 && shaShard1 < 8);

  assert.throws(
    () => computeDeterministicShardId('res', 4, { shardId: 4 }),
    InvalidLockInputError
  );

  // Key builders
  const keys = buildLockKeys('lock:inventory_sku_993:b2', 3);
  assert.deepEqual(keys, {
    lockKey: 'lock:inventory_sku_993:b3',
    metaKey: 'lockmeta:inventory_sku_993:b3',
    shardLabel: 'b3',
  });

  // CSPRNG ownership tokens
  const tokens = new Set<string>();
  for (let i = 0; i < 200; i++) {
    const tok = generateLockOwnershipToken('op-test');
    assert.match(tok, /^client:op-test:[0-9a-f-]{36}$/i);
    tokens.add(tok);
  }
  assert.equal(tokens.size, 200);

  // Fail-closed when REDIS_URL is unset
  const service = new RedisLockService('');
  assert.equal(service.status().configured, false);
  assert.equal(service.status().ready, false);
  assert.equal(await service.connectAndPing(), false);

  await assert.rejects(
    () => service.acquire({ resourceId: 'inventory_sku_993' }),
    (err: unknown) => err instanceof RedisUnavailableError && err.httpStatus === 503 && err.mcpCode === -32005
  );
  await assert.rejects(
    () => service.renew({ key: 'lock:inventory_sku_993:b0', clientId: 'client:1' }),
    RedisUnavailableError
  );
  await assert.rejects(
    () => service.release({ key: 'lock:inventory_sku_993:b0', clientId: 'client:1' }),
    RedisUnavailableError
  );
  await assert.rejects(() => service.listActiveLocks(), RedisUnavailableError);
  await service.close();
});

test('server/engineBridge fails closed with CoreUnavailableError when triad-core-mcp binary is absent', async () => {
  const missingBin = path.join(REPO_ROOT, 'nonexistent', 'triad-core-mcp-missing.exe');
  assert.equal(resolveTriadCoreBinaryPath(missingBin), null);

  const bridge = new TriadCoreBridge({
    binaryPath: missingBin,
    env: { ...process.env, TRIAD_CORE_BIN: missingBin },
  });

  const ok = await bridge.init();
  assert.equal(ok, false);
  assert.equal(bridge.status().ready, false);

  await assert.rejects(
    () => bridge.getDagRoot(),
    (err: unknown) => err instanceof CoreUnavailableError && err.httpStatus === 503 && err.mcpCode === -32005
  );
  await assert.rejects(
    () =>
      bridge.stepTelemetry({
        nodes: [{ nodeId: 'node-01', pReal: [1, 1, 1] }],
      }),
    CoreUnavailableError
  );
  await assert.rejects(
    () => bridge.sekedEvaluate({ e: 7, r: 2, c: 8, d: 6, s: 8 }),
    CoreUnavailableError
  );
  await assert.rejects(() => bridge.sekedVerify100k('triad_runtime'), CoreUnavailableError);
  await bridge.close();
});

test('src/engine/triadCore exports exact physical constants and deterministic buildTelemetryStepInputs', () => {
  assert.equal(DEADBAND_MM, 0.8);
  assert.equal(DRIFT_RESET_MM, 15.0);
  assert.equal(CONFIDENCE_DECAY_MS, 400);
  assert.equal(RING_BUFFER_CAPACITY, 24);

  // 1 unit = 100mm -> 0.008 units = 0.8mm
  assert.ok(Math.abs(distMm({ x: 0, y: 0, z: 0 }, { x: 0.008, y: 0, z: 0 }) - 0.8) < 1e-9);
  assert.equal(computeOctreeCell({ x: 1, y: 1.5, z: -0.2 }), 'OCT-110');

  const first = buildTelemetryStepInputs([], { count: 6, driftNodeId: 'node-02', signalAgeMs: 15 });
  const second = buildTelemetryStepInputs([], { count: 6, driftNodeId: 'node-02', signalAgeMs: 15 });
  assert.deepEqual(first, second);
  assert.equal(first.length, 6);
  assert.equal(first[1].nodeId, 'node-02');
  assert.equal(first[1].isImpulse, true);
  assert.equal(first[1].signalAgeMs, 15);
  assert.equal(first[0].isImpulse, false);
});

test('TriadCoreBridge normalizes Rust RingBufferSlot.kineticEnergy -> energy and enriches SekedWireFrame/SekedEvaluation without simulated fallback', async () => {
  const missingBin = path.join(REPO_ROOT, 'nonexistent', 'triad-core-mcp-missing.exe');
  const unbackedBridge = new TriadCoreBridge({
    binaryPath: missingBin,
    env: { ...process.env, TRIAD_CORE_BIN: missingBin },
  });
  await assert.rejects(
    () =>
      unbackedBridge.stepTelemetry({
        nodes: [{ nodeId: 'node-01', pReal: [1.0, 0.5, 0.0] }],
      }),
    CoreUnavailableError
  );
  await unbackedBridge.close();

  const adapterBridge = new TriadCoreBridge({
    binaryPath: missingBin,
    env: { ...process.env, TRIAD_CORE_BIN: missingBin },
  });

  // Exercise TriadCoreBridge's real response-normalization layer against exact triad-core/src/mcp.rs JSON payloads
  (adapterBridge as unknown as { callTool: (name: string) => Promise<unknown> }).callTool = async (
    toolName: string
  ) => {
    if (toolName === 'triad_step_telemetry') {
      return {
        nodes: [
          {
            id: 'node-01',
            label: 'node-01',
            pReal: [1.25, 0.75, -0.4],
            pPred: [1.0, 0.75, -0.4],
            vel: [0.5, 0.0, 0.0],
            deviationMm: 25.0,
            driftMm: 25.0,
            kineticEnergy: 4.75,
            signalAgeMs: 12,
            deadbandSuppressed: false,
            resetToReal: true,
            confidenceDecayActive: false,
            confidence: 0.99,
            dirty: true,
            octreeCell: 'OCT-100',
            lastTxMs: 1700000000000,
          },
        ],
        ringBuffer: [
          {
            slotIndex: 0,
            nodeId: 'node-01',
            kineticEnergy: 4.75,
            deviationMm: 25.0,
            isImpulse: true,
            accepted: true,
            timestampMs: 1700000000000,
          },
        ],
        merkle: {
          dagRootHash: 'b'.repeat(64),
          leafHashes: { 'node-01': 'c'.repeat(64) },
        },
        metrics: {
          dagRootHash: 'b'.repeat(64),
          totalHashEvaluations: 1,
          hashesExecuted: 1,
          hashesSkipped: 0,
          hashSkipPct: 0,
          bandwidthReductionPct: 0,
          packetsSuppressed: 0,
          packetsTransmitted: 1,
          droppedAmbientCount: 0,
          resetEventsCount: 1,
          decayLockoutCount: 0,
          ringBufferCapacity: 24,
          ringBufferUsed: 1,
        },
      };
    }

    if (toolName === 'triad_seked_evaluate') {
      return {
        profile: 'triad_runtime',
        face: 'audit',
        primitives: { e: 7, r: 2, c: 8, d: 6, s: 8 },
        ratios: { sigma: 4.3333, ci: 2.6667, si: 1.2308 },
        directive: 'EXECUTE',
        directiveIndex: 6,
        actionGuidance:
          'Nominal forward commit — signal clarity and motive force satisfy operational guardrails.',
        wireFrame: {
          frameBytes: 23,
          frameHex: '534b1372868610ed0a6b04ce0018fff500120c12345678',
          crc32cHex: '12345678',
          sha256Digest: 'a'.repeat(64),
        },
      };
    }

    throw new Error(`Unexpected tool ${toolName}`);
  };

  const stepped = await adapterBridge.stepTelemetry(
    {
      nodes: [{ nodeId: 'node-01', sector: 'beta', pReal: [1.25, 0.75, -0.4], isImpulse: true }],
    },
    { shardedAvgLatencyMs: 0.14, evalshaAvgLatencyMs: 1.92 }
  );

  assert.equal(stepped.ringBuffer.length, 1);
  assert.equal(stepped.ringBuffer[0].nodeId, 'node-01');
  assert.equal(stepped.ringBuffer[0].energy, 4.75);
  assert.equal(stepped.ringBuffer[0].deviationMm, 25.0);
  assert.equal(stepped.ringBuffer[0].isImpulse, true);
  assert.equal(stepped.ringBuffer[0].accepted, true);
  assert.equal(stepped.nodes[0].sector, 'beta');
  assert.equal(stepped.metrics.shardedAvgLatencyMs, 0.14);
  assert.equal(stepped.metrics.evalshaAvgLatencyMs, 1.92);

  const seked = await adapterBridge.sekedEvaluate({
    e: 7,
    r: 2,
    c: 8,
    d: 6,
    s: 8,
    profile: 'triad_runtime',
    face: 'audit',
  });
  assert.deepEqual(seked.domainLabels, SEKED_FACE_DOMAIN_LABELS.audit);
  assert.equal(typeof seked.evaluatedAt, 'string');
  assert.ok(Number.isFinite(Date.parse(seked.evaluatedAt)));
  assert.equal(seked.wireFrame.frameBytes, 23);
  assert.equal(seked.wireFrame.nibbleBytes, 64);
  assert.ok(
    typeof seked.wireFrame.baselineJsonBytes === 'number' && seked.wireFrame.baselineJsonBytes > 0
  );
  assert.ok(
    typeof seked.wireFrame.compressionRatio === 'number' && seked.wireFrame.compressionRatio > 0
  );

  await adapterBridge.close();
});
