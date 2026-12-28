/**
 * Triad by Veklom — Live Bare-Metal Chaos, Falsification & Speed Stress Harness
 *
 * Throws 5 real environmental perturbations at live compiled Rust (`triad-core-mcp`),
 * live Redis 8.12.1 (`SET NX PX` sharded locks), and live HTTP server (`dist/server.cjs`):
 *
 *  1. Sustained 100-node × 100-frame (10,000 node-steps) direct Rust IPC throughput & p50/p95/p99 latency
 *  2. 100-node simultaneous impulse storm -> 24-slot kinetic priority dropper under load
 *  3. Mid-flight sensor drift spike (+25mm reset-to-real) + 550ms comms blackout lockout + recovery
 *  4. 500-op Redis sharded SET NX PX lock storm + 20-way simultaneous contention race (0 double-acquires)
 *  5. Live quarantine fault injection (HTTP 423 lockout -> human override -> unbroken SHA-256 chain & uptime)
 */

import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';
import { TriadCoreBridge } from '../server/engineBridge.ts';
import { RedisLockService } from '../server/redisLocks.ts';
import { TriadClient } from '../sdks/typescript/src/index.ts';

const BASE_URL = (process.env.TRIAD_BASE_URL || 'http://127.0.0.1:7000').replace(/\/+$/, '');
const CORE_BIN = process.env.TRIAD_CORE_BIN || 'c:\\Users\\veklom\\Downloads\\triaidnewzip\\bin\\triad-core-mcp.exe';

function pct(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Number(sorted[idx].toFixed(3));
}

async function main() {
  const core = new TriadCoreBridge({ binaryPath: CORE_BIN });
  await core.init();

  const redis = new RedisLockService();
  await redis.connectAndPing();

  const client = new TriadClient({ baseUrl: BASE_URL });

  try {
    // --- SCENARIO 1: Sustained 100-node × 100-frame (10,000 node-steps) Rust Core Throughput ---
    const N = 100;
    const FRAMES = 100;
    const baseNodes = Array.from({ length: N }, (_, i) => ({
      nodeId: `stress-uav-${i}`,
      pReal: [(i % 10) * 0.5, 1.0, Math.floor(i / 10) * 0.5] as [number, number, number],
      timestampMs: Date.now(),
    }));
    await core.stepTelemetry({ dtSec: 1 / 60, nodes: baseNodes });

    const frameTimes: number[] = [];
    let lastStep: any = null;
    const tStart1 = performance.now();
    for (let f = 1; f <= FRAMES; f++) {
      const ts = Date.now() + f * 16;
      // 90% ambient micro-jitter (0.15mm <= 0.8mm deadband), 10% active maneuver (3.0mm > 0.8mm)
      const frameNodes = baseNodes.map((n, i) => ({
        ...n,
        pReal: [
          n.pReal[0] + (i < 10 ? 0.03 * Math.sin(f * 0.25) : 0.0015 * Math.sin(f * 0.5)),
          n.pReal[1],
          n.pReal[2],
        ] as [number, number, number],
        timestampMs: ts,
      }));
      const t0 = performance.now();
      lastStep = await core.stepTelemetry({ dtSec: 1 / 60, nodes: frameNodes });
      frameTimes.push(performance.now() - t0);
    }
    const total1Ms = performance.now() - tStart1;
    frameTimes.sort((a, b) => a - b);

    // --- SCENARIO 2: 100-Node Simultaneous Impulse Storm (24-Slot Priority Dropper) ---
    const stormNodes = baseNodes.map((n, i) => ({
      ...n,
      pReal: [n.pReal[0] + 0.05 + i * 0.0005, n.pReal[1] + 0.04, n.pReal[2]] as [number, number, number],
      isImpulse: true,
      timestampMs: Date.now() + 2000,
    }));
    const tStorm0 = performance.now();
    const stormStep = await core.stepTelemetry({ dtSec: 1 / 60, nodes: stormNodes });
    const stormMs = Number((performance.now() - tStorm0).toFixed(3));
    assert.equal(stormStep.ringBuffer.length, 24, '24-slot priority dropper must cap storm at 24 slots');
    assert.ok(stormStep.metrics.droppedAmbientCount >= 76, `Expected >=76 dropped ambient packets, got ${stormStep.metrics.droppedAmbientCount}`);

    // --- SCENARIO 3: 25mm Drift Spike + 550ms Comms Blackout Lockout + Live Recovery ---
    const driftNodes = [
      { nodeId: 'stress-uav-0', pReal: [baseNodes[0].pReal[0] + 0.25, 1.0, baseNodes[0].pReal[2]] as [number, number, number], timestampMs: Date.now() + 3000 },
    ];
    const tDrift0 = performance.now();
    const driftStep = await core.stepTelemetry({ dtSec: 1 / 60, nodes: driftNodes });
    const driftMs = Number((performance.now() - tDrift0).toFixed(3));
    const uav0Drift = driftStep.nodes.find((n: any) => n.id === 'stress-uav-0');
    const resetTriggered = Boolean(uav0Drift?.resetToRealTriggered ?? uav0Drift?.resetToReal);
    assert.equal(resetTriggered, true, '25mm spike must trigger Reset-to-Real');

    const blackoutNodes = [
      { nodeId: 'stress-uav-0', pReal: driftNodes[0].pReal, signalAgeMs: 550, timestampMs: Date.now() + 3550 },
    ];
    const blackoutStep = await core.stepTelemetry({ dtSec: 1 / 60, nodes: blackoutNodes });
    const uav0Blackout = blackoutStep.nodes.find((n: any) => n.id === 'stress-uav-0');
    assert.equal(uav0Blackout?.confidenceDecayActive, true, '550ms blackout must activate Confidence-Decay Gate');
    assert.ok(blackoutStep.metrics.decayLockoutCount >= 1, '550ms blackout must increment decayLockoutCount');

    const recoveryStep = await core.stepTelemetry({
      dtSec: 1 / 60,
      nodes: [{ nodeId: 'stress-uav-0', pReal: driftNodes[0].pReal, signalAgeMs: 16, timestampMs: Date.now() + 3600 }],
    });
    const uav0Recovered = recoveryStep.nodes.find((n: any) => n.id === 'stress-uav-0');
    assert.equal(uav0Recovered?.confidenceDecayActive, false, 'Restored signal (16ms) must unlock actuation cleanly');

    // --- SCENARIO 4: 500-Op Live Redis Sharded Lock Storm + 20-Way Contention Race ---
    const LOCK_OPS = 500;
    const shardedLat: number[] = [];
    const tLock0 = performance.now();
    for (let i = 0; i < LOCK_OPS; i++) {
      const res = await redis.acquire({
        resourceId: `chaos_shard_${i % 32}`,
        shardCount: 8,
        ttlMs: 3000,
        strategy: 'SHARDED_TRIAD',
      });
      shardedLat.push(res.latencyMs);
      if (res.acquired && res.key && res.clientId) {
        await redis.release({ key: res.key, clientId: res.clientId });
      }
    }
    const lockTotalMs = performance.now() - tLock0;
    shardedLat.sort((a, b) => a - b);

    // 20-way simultaneous race on the EXACT SAME resource (must have strictly 1 winner, 19 blocked)
    const raceKey = `chaos_race_${Date.now()}`;
    const raceResults = await Promise.all(
      Array.from({ length: 20 }, () =>
        redis.acquire({ resourceId: raceKey, shardCount: 4, ttlMs: 5000, strategy: 'SHARDED_TRIAD' })
      )
    );
    const winners = raceResults.filter((r) => r.acquired);
    assert.equal(winners.length, 1, `Mutual exclusion violation: expected 1 winner, got ${winners.length}`);
    await redis.release({ key: winners[0].key, clientId: winners[0].clientId });

    // --- SCENARIO 5: Live HTTP Quarantine Fault Injection -> 423 Lockout -> Override -> Health ---
    const opId = process.env.TRIAD_OPERATOR_ID || 'chaos-op';
    const opPass = process.env.TRIAD_OPERATOR_PASSCODE || 'TriadChaos!2026#Pass';
    try {
      await client.authSetup(opId, opPass);
    } catch {
      await client.authLogin(opId, opPass);
    }
    const qAudit = await client.runAudit({
      targetResource: 'chaos_reactor_valve',
      ismProfile: 'ISM_SECRET',
      forceAnomaly: true,
    });
    assert.equal(qAudit.verdict, 'QUARANTINED');

    let blocked423 = false;
    try {
      await client.acquireLock({ resourceId: 'chaos_reactor_valve', ttlMs: 3000 });
    } catch (err: any) {
      if (err?.status === 423) blocked423 = true;
    }
    assert.equal(blocked423, true, 'Quarantined resource MUST fail closed with HTTP 423');

    const override = await client.authorizeAudit(String(qAudit.id), {
      decision: 'APPROVE_OVERRIDE',
      justification: 'Chaos harness verified valve stability and cleared fault',
    });
    assert.equal(override.auditChainValid, true);

    const postUnlock = await client.acquireLock({ resourceId: 'chaos_reactor_valve', ttlMs: 3000 });
    assert.equal(postUnlock.acquired, true, 'Resource must acquire cleanly after signed human override');
    await client.releaseLock(String(postUnlock.key), String(postUnlock.ownerToken || postUnlock.clientId));

    const finalHealth = await client.health();
    assert.equal(finalHealth.status, 'ok');

    console.log(
      JSON.stringify(
        {
          status: 'ALL_5_CHAOS_SCENARIOS_PASSED',
          scenario1_sustained10kNodeSteps: {
            nodesPerFrame: N,
            frames: FRAMES,
            totalNodeSteps: N * FRAMES,
            totalElapsedMs: Number(total1Ms.toFixed(2)),
            throughputNodeStepsPerSec: Math.round((N * FRAMES) / (total1Ms / 1000)),
            frameLatencyMs: { p50: pct(frameTimes, 50), p95: pct(frameTimes, 95), p99: pct(frameTimes, 99) },
            bandwidthReductionPct: lastStep?.metrics?.bandwidthReductionPct,
            merkleHashSkipPct: lastStep?.merkle?.hashSkipPct,
          },
          scenario2_100NodeImpulseStorm: {
            stormStepMs: stormMs,
            ringBufferKept: stormStep.ringBuffer.length,
            ambientPacketsDropped: stormStep.metrics.droppedAmbientCount,
          },
          scenario3_driftAndBlackoutRecovery: {
            drift25mmResetMs: driftMs,
            resetToRealTriggered: resetTriggered,
            blackout550msLockedActuation: uav0Blackout?.confidenceDecayActive === true && blackoutStep.metrics.decayLockoutCount >= 1,
            recoveredOnSignalRestore: uav0Recovered?.confidenceDecayActive === false,
          },
          scenario4_redis500OpsAnd20WayRace: {
            totalLockAcquireReleaseOps: LOCK_OPS,
            totalElapsedMs: Number(lockTotalMs.toFixed(2)),
            opsPerSec: Math.round((LOCK_OPS * 2) / (lockTotalMs / 1000)),
            shardedAcquireLatencyMs: { p50: pct(shardedLat, 50), p95: pct(shardedLat, 95), p99: pct(shardedLat, 99) },
            twentyWayContentionWinners: winners.length,
            doubleAcquires: winners.length - 1,
          },
          scenario5_quarantineFaultAndRecovery: {
            quarantineEnforcedHttp423: blocked423,
            humanOverrideChainValid: override.auditChainValid,
            postOverrideAcquireOk: postUnlock.acquired,
            serverHealthAfterStorm: finalHealth.status,
          },
        },
        null,
        2
      )
    );
  } finally {
    await redis.close();
    await core.close();
  }
}

main().catch((err) => {
  console.error('CHAOS HARNESS FAILED:', err);
  process.exit(1);
});
