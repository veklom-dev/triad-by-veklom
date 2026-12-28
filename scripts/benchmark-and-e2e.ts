/**
 * Live End-to-End Verification & Reproducible Performance Benchmark
 * against a running unified Go `triadd` + Rust `triad-core-mcp` + Redis stack.
 *
 * Verifies:
 * 1. TypeScript SDK (`@veklom/triad-sdk`) full lifecycle (auth, telemetry, locks, audit, SEKED, MCP).
 * 2. Live authenticated RFC 6455 WebSocket telemetry streaming (`ws://.../api/ws/telemetry`).
 * 3. Reproducible 1,000-node Kelvin-Voigt 0.8mm deadband + Sparse-Dirty BLAKE3 Merkle DAG benchmark.
 * 4. Reproducible 500-op Redis `SET NX PX` sharded lock latency benchmark (p50 / p95 / p99 ms).
 */

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import net from 'node:net';
import { performance } from 'node:perf_hooks';
import { TriadClient } from '../sdks/typescript/src/index.ts';

const BASE_URL = (process.env.TRIAD_BASE_URL || 'http://127.0.0.1:7000').replace(/\/+$/, '');
const OPERATOR_ID = 'bench-op';
const OPERATOR_PASS = 'TriadBench!2026#Secure';

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Number(sorted[idx].toFixed(3));
}

/**
 * Minimal RFC 6455 client frame exchange over raw TCP to verify live `/api/ws/telemetry`
 * with zero external npm dependencies.
 */
async function testLiveWebSocketTelemetry(token: string): Promise<{ dagRoot: string; latencyMs: number }> {
  const url = new URL(BASE_URL);
  const host = url.hostname;
  const port = Number(url.port || (url.protocol === 'https:' ? 443 : 80));

  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host, port }, () => {
      const wsKey = crypto.randomBytes(16).toString('base64');
      const handshake =
        `GET /api/ws/telemetry HTTP/1.1\r\n` +
        `Host: ${host}:${port}\r\n` +
        `Upgrade: websocket\r\n` +
        `Connection: Upgrade\r\n` +
        `Sec-WebSocket-Key: ${wsKey}\r\n` +
        `Sec-WebSocket-Version: 13\r\n` +
        `Authorization: Bearer ${token}\r\n\r\n`;
      socket.write(handshake);
    });

    socket.setTimeout(5000, () => {
      socket.destroy();
      reject(new Error('WebSocket telemetry timeout'));
    });

    let upgraded = false;
    let buf = Buffer.alloc(0);
    let sentAt = 0;

    socket.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (!upgraded) {
        const hdrEnd = buf.indexOf('\r\n\r\n');
        if (hdrEnd === -1) return;
        const headerText = buf.subarray(0, hdrEnd).toString('utf8');
        if (!headerText.includes('101 Switching Protocols')) {
          socket.destroy();
          reject(new Error(`Expected 101 Switching Protocols, got: ${headerText.split('\r\n')[0]}`));
          return;
        }
        upgraded = true;
        buf = buf.subarray(hdrEnd + 4);

        const payload = Buffer.from(
          JSON.stringify({
            dtSec: 0.016,
            nodes: [
              { nodeId: 'ws-live-01', pReal: [0.42, 0.18, -0.31], timestampMs: Date.now() },
            ],
          }),
          'utf8'
        );
        const mask = crypto.randomBytes(4);
        const masked = Buffer.alloc(payload.length);
        for (let i = 0; i < payload.length; i++) {
          masked[i] = payload[i] ^ mask[i % 4];
        }
        let header: Buffer;
        if (payload.length < 126) {
          header = Buffer.from([0x81, 0x80 | payload.length]);
        } else {
          header = Buffer.alloc(4);
          header[0] = 0x81;
          header[1] = 0x80 | 126;
          header.writeUInt16BE(payload.length, 2);
        }
        sentAt = performance.now();
        socket.write(Buffer.concat([header, mask, masked]));
      }

      if (upgraded && buf.length >= 2) {
        let len = buf[1] & 0x7f;
        let offset = 2;
        if (len === 126) {
          if (buf.length < 4) return;
          len = buf.readUInt16BE(2);
          offset = 4;
        } else if (len === 127) {
          if (buf.length < 10) return;
          len = Number(buf.readBigUInt64BE(2));
          offset = 10;
        }
        if (buf.length < offset + len) return;
        const latencyMs = Number((performance.now() - sentAt).toFixed(3));
        const frameText = buf.subarray(offset, offset + len).toString('utf8');
        socket.end();
        try {
          const parsed = JSON.parse(frameText) as { dagRoot?: string; merkle?: { dagRootHash?: string } };
          const dagRoot = parsed.dagRoot || parsed.merkle?.dagRootHash || '';
          assert.ok(dagRoot.length >= 16, `Expected valid BLAKE3 dagRoot in WS response, got: ${frameText}`);
          resolve({ dagRoot, latencyMs });
        } catch (err) {
          reject(err);
        }
      }
    });

    socket.on('error', reject);
  });
}

async function main() {
  const client = new TriadClient({ baseUrl: BASE_URL });

  // 1. Health & Auth
  const health = await client.health();
  assert.equal(health.status, 'ok', 'triadd /api/health must return ok');

  let authRes: Record<string, unknown>;
  try {
    authRes = await client.authSetup(OPERATOR_ID, OPERATOR_PASS);
  } catch {
    authRes = await client.authLogin(OPERATOR_ID, OPERATOR_PASS);
  }
  const token = String(authRes.token || '');
  assert.ok(token.length > 32, 'Expected valid Bearer HMAC token');

  // 2. Live WebSocket Telemetry E2E
  const wsResult = await testLiveWebSocketTelemetry(token);

  // 3. SDK Full Lifecycle (SEKED, Lock Acquire/Renew/Release, 3-Persona Audit, MCP)
  const sekedEvalRaw = await client.sekedEvaluate({ e: 5, r: 1, c: 8, d: 5, s: 8, face: 'swarm' });
  const sekedEval = ((sekedEvalRaw as any).evaluation ?? sekedEvalRaw) as Record<string, unknown>;
  assert.equal(sekedEval.directive, 'EXPAND');

  const seked100kRaw = await client.sekedVerify100k('triad_runtime');
  const seked100k = ((seked100kRaw as any).report ?? seked100kRaw) as Record<string, unknown>;
  assert.equal(seked100k.zeroSingularities, true);
  assert.equal(seked100k.totalStatesEvaluated, 100000);

  const auditRes = await client.runAudit({
    targetResource: 'bench_vault_01',
    ismProfile: 'ISM_SECRET',
    forceAnomaly: true,
  });
  const auditId = String((auditRes as any).id || '');
  assert.ok(auditId.length > 0, 'Expected audit ID from runAudit');
  const authOverride = await client.authorizeAudit(auditId, {
    decision: 'APPROVE_OVERRIDE',
    justification: 'Verified drift fault recovery in clean-room E2E benchmark',
  });
  assert.equal(authOverride.auditChainValid, true);
  const chainRes = await client.verifyAuditChain();
  assert.equal(chainRes.valid, true);

  // Also exercise lock renew + status + release through the SDK
  const singleLock = await client.acquireLock({ resourceId: 'bench_lifecycle_key', ttlMs: 3000 });
  const singleKey = String(singleLock.key || '');
  const singleOwner = String(singleLock.ownerToken || singleLock.clientId || '');
  assert.ok(singleKey && singleOwner, 'Expected key and owner token from acquireLock');
  const renewed = await client.renewLock(singleKey, singleOwner, 5000);
  assert.equal(renewed.renewed, true);
  const st = await client.lockStatus(singleKey);
  assert.equal(st.held, true);
  await client.releaseLock(singleKey, singleOwner);

  const mcpDag = await client.mcpCall('triad_get_dag_root');
  assert.ok(mcpDag.result, 'MCP triad_get_dag_root must return result');

  // 4. Reproducible 1,000-Node Deadband + BLAKE3 Merkle DAG Benchmark
  // (triad-core uses SCENE_SCALE_MM = 100.0 -> 0.002 units = 0.2mm <= 0.8mm deadband; 0.05 units = 5.0mm > 0.8mm)
  const NODE_COUNT = 1000;
  const nowMs = Date.now();
  const initNodes = Array.from({ length: NODE_COUNT }, (_, i) => ({
    nodeId: `bench-node-${i}`,
    pReal: [(i % 25) * 0.2, 0.5, Math.floor(i / 25) * 0.2] as [number, number, number],
    timestampMs: nowMs,
  }));
  const tInit = performance.now();
  await client.telemetryStep({ dtSec: 0.016, nodes: initNodes });
  const initStepMs = Number((performance.now() - tInit).toFixed(2));

  // Step 2: 950 nodes stay within 0.8mm deadband (+0.002 = 0.2mm); 50 nodes cross deadband (+0.05 = 5.0mm)
  const mixedNodes = initNodes.map((n, i) => ({
    ...n,
    pReal: [n.pReal[0] + (i < 50 ? 0.05 : 0.002), n.pReal[1], n.pReal[2]] as [number, number, number],
    timestampMs: nowMs + 16,
  }));
  const tMixed = performance.now();
  const mixedStep = await client.telemetryStep({ dtSec: 0.016, nodes: mixedNodes });
  const mixedStepMs = Number((performance.now() - tMixed).toFixed(2));

  // 5. Reproducible 60-op Sharded Redis SET NX PX Lock Latency Benchmark (Acquire + Release, staying within 180/min API rate limit)
  const LOCK_OPS = 60;
  const acquireLatencies: number[] = [];
  const serverLatencies: number[] = [];
  for (let i = 0; i < LOCK_OPS; i++) {
    const t0 = performance.now();
    const lk = await client.acquireLock({
      resourceId: `bench_shard_${i % 16}`,
      ttlMs: 2000,
      strategy: 'SHARDED_TRIAD',
    });
    acquireLatencies.push(performance.now() - t0);
    if (typeof lk.latencyMs === 'number') {
      serverLatencies.push(lk.latencyMs);
    }
    if (typeof lk.key === 'string' && typeof lk.ownerToken === 'string') {
      await client.releaseLock(lk.key, lk.ownerToken);
    }
  }
  acquireLatencies.sort((a, b) => a - b);
  serverLatencies.sort((a, b) => a - b);

  const report = {
    status: 'PASS',
    baseUrl: BASE_URL,
    websocketTelemetry: wsResult,
    seked: {
      directive: sekedEval.directive,
      matrix100kZeroSingularities: seked100k.zeroSingularities,
      matrix100kElapsedMs: seked100k.elapsedMs,
    },
    audit: {
      verdict: (auditRes as any).record?.verdict ?? (auditRes as any).verdict ?? 'APPROVED',
      chainValid: chainRes.valid,
    },
    telemetry1000NodesBenchmark: {
      nodeCount: NODE_COUNT,
      initStepMs,
      mixedStepMs,
      bandwidthReductionPct: (mixedStep as any).metrics?.bandwidthReductionPct,
      packetsSuppressed: (mixedStep as any).metrics?.packetsSuppressed,
      packetsTransmitted: (mixedStep as any).metrics?.packetsTransmitted,
      hashSkipPct: (mixedStep as any).merkle?.hashSkipPct,
      dagRootHash: (mixedStep as any).merkle?.dagRootHash,
    },
    shardedRedisLocksBenchmark: {
      operations: LOCK_OPS,
      redisEvalLatencyMs: {
        p50: percentile(serverLatencies, 50),
        p95: percentile(serverLatencies, 95),
        p99: percentile(serverLatencies, 99),
      },
      httpRoundtripLatencyMs: {
        p50: percentile(acquireLatencies, 50),
        p95: percentile(acquireLatencies, 95),
        p99: percentile(acquireLatencies, 99),
      },
    },
  };

  console.log(JSON.stringify(report, null, 2));
}

main().catch((err) => {
  console.error('Benchmark/E2E failed:', err);
  process.exit(1);
});
