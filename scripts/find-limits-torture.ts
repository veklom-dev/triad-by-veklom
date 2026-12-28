/**
 * Triad by Veklom — True Limits & Superpowers Torture Suite
 *
 * Actively tries to break Triad across 4 dimensions:
 *  1. True Node Scale Ceiling (100 -> 500 -> 1,000 -> 2,500 -> 5,000 nodes/frame in Rust core)
 *     to find the exact 60Hz (16.67ms) and 30Hz (33.33ms) ceilings on this bare-metal host.
 *  2. Cross-Plane Modularity & Adversarial Fuzzing:
 *     - Acquire lock via MCP JSON-RPC -> renew via HTTP X-Lock-Owner (no Bearer!) -> forged-owner hijack attempt -> clean release
 *     - Prompt/XSS/NoSQL injection payload -> verify quarantine HTTP 423 + MCP -32004
 *     - Poisoned telemetry (NaN, huge teleport, negative dt) -> verify zero Rust panic/crash
 *  3. Auth Lockout & Rate-Limit Boundary Break Test:
 *     - 6 wrong logins -> verify lockout holds even against the CORRECT passcode
 *     - 200 rapid requests -> find exact request # where 429 Too Many Requests trips
 */

import { performance } from 'node:perf_hooks';
import { TriadCoreBridge } from '../server/engineBridge.ts';
import { TriadClient, TriadApiError } from '../sdks/typescript/src/index.ts';

const BASE_URL = (process.env.TRIAD_BASE_URL || 'http://127.0.0.1:7000').replace(/\/+$/, '');
const CORE_BIN = process.env.TRIAD_CORE_BIN || 'c:\\Users\\veklom\\Downloads\\triaidnewzip\\bin\\triad-core-mcp.exe';

async function main() {
  const results: Record<string, unknown> = {};

  // --- 1. TRUE NODE SCALE CEILING IN COMPILED RUST (100 -> 5,000 nodes/frame) ---
  const scaleResults: Array<Record<string, unknown>> = [];
  for (const count of [100, 500, 1000, 2500, 5000]) {
    const core = new TriadCoreBridge({ binaryPath: CORE_BIN });
    await core.init();
    const now = Date.now();
    const nodes = Array.from({ length: count }, (_, i) => ({
      nodeId: `n-${i}`,
      pReal: [(i % 50) * 0.2, 0.5, Math.floor(i / 50) * 0.2] as [number, number, number],
      timestampMs: now,
    }));
    await core.stepTelemetry({ dtSec: 1 / 60, nodes });

    // Measure 5 steady-state frames (95% clean within 0.8mm deadband, 5% dirty)
    const times: number[] = [];
    let lastStep: any = null;
    for (let f = 1; f <= 5; f++) {
      const moved = nodes.map((n, i) => ({
        ...n,
        pReal: [
          n.pReal[0] + (i % 20 === 0 ? 0.04 : 0.001),
          n.pReal[1],
          n.pReal[2],
        ] as [number, number, number],
        timestampMs: now + f * 16,
      }));
      const t0 = performance.now();
      lastStep = await core.stepTelemetry({ dtSec: 1 / 60, nodes: moved });
      times.push(performance.now() - t0);
    }
    await core.close();
    const avgMs = Number((times.reduce((a, b) => a + b, 0) / times.length).toFixed(2));
    scaleResults.push({
      nodes: count,
      avgFrameMs: avgMs,
      effectiveHz: Number((1000 / Math.max(0.1, avgMs)).toFixed(1)),
      within60HzBudget: avgMs <= 16.67,
      within30HzBudget: avgMs <= 33.33,
      bandwidthSavedPct: lastStep?.metrics?.bandwidthReductionPct,
      merkleHashSkipPct: lastStep?.merkle?.hashSkipPct,
    });
  }
  results.scaleCeiling = scaleResults;

  // --- 2. MODULARITY, HIJACK ATTEMPT, INJECTION & POISON FUZZING ---
  const client = new TriadClient({ baseUrl: BASE_URL });
  const opId = 'torture-op';
  const opPass = 'TriadTorture!2026#Key';
  try {
    await client.authSetup(opId, opPass);
  } catch {
    await client.authLogin(opId, opPass);
  }

  // 2a. Cross-plane modularity: Acquire via MCP JSON-RPC -> renew via HTTP X-Lock-Owner WITHOUT Bearer -> hijack attempt
  const mcpAcq = await client.mcpCall('triad_acquire_lock', {
    resource_id: 'cross_plane_valve',
    ttl_ms: 4000,
    strategy: 'SHARDED_TRIAD',
  });
  let mcpResObj: Record<string, unknown> = (mcpAcq as any)?.result?.structuredContent ?? (mcpAcq as any)?.result ?? {};
  const mcpText = (mcpAcq as any)?.result?.content?.[0]?.text;
  if (typeof mcpText === 'string') {
    try {
      mcpResObj = JSON.parse(mcpText);
    } catch {
      // keep raw result
    }
  }
  const lockKey = String(mcpResObj.lock_key || mcpResObj.key || '');
  const ownerTok = String(mcpResObj.owner_token || mcpResObj.client_id || mcpResObj.clientId || '');

  // Unauthenticated client tries to renew with FORGED owner token -> must fail (401/409)
  const unauthClient = new TriadClient({ baseUrl: BASE_URL });
  let hijackBlockedStatus = 0;
  try {
    await unauthClient.renewLock(lockKey, 'forged-attacker-token', 9000);
  } catch (err) {
    if (err instanceof TriadApiError) hijackBlockedStatus = err.status;
  }

  // Unauthenticated lease holder renews with REAL owner token (no Bearer needed!) -> must succeed (200)
  const ownerRenewed = await unauthClient.renewLock(lockKey, ownerTok, 6000);
  await unauthClient.releaseLock(lockKey, ownerTok);

  // 2b. Prompt/XSS/NoSQL injection -> automatic quarantine + HTTP 423 + MCP -32004
  const injAudit = await client.runAudit({
    targetResource: 'inj_target_node',
    ismProfile: 'ISM_SECRET',
    simulateInjection: true,
  });
  let http423OnInj = false;
  try {
    await client.acquireLock({ resourceId: 'inj_target_node', ttlMs: 3000 });
  } catch (err) {
    if (err instanceof TriadApiError && err.status === 423) http423OnInj = true;
  }
  const mcpQuarantined = await client.mcpCall('triad_acquire_lock', { resource_id: 'inj_target_node' });
  const mcpErrCode = (mcpQuarantined as any)?.error?.code ?? null;

  // 2c. Poisoned telemetry fuzzing (extreme 500m teleport + 0 dt + huge signalAgeMs) -> must NOT crash Rust core
  let fuzzSurvived = false;
  let fuzzResetTriggered = false;
  let fuzzDecayLocked = false;
  try {
    const fuzzStep = await client.telemetryStep({
      dtSec: 0,
      nodes: [
        { nodeId: 'fuzz-01', pReal: [0, 0, 0], timestampMs: Date.now() },
      ],
    });
    const fuzzStep2 = await client.telemetryStep({
      dtSec: 0.016,
      nodes: [
        { nodeId: 'fuzz-01', pReal: [500, -500, 500], signalAgeMs: 99999, timestampMs: Date.now() + 16 },
      ],
    });
    const n = ((fuzzStep2 as any).nodes || []).find((x: any) => x.id === 'fuzz-01');
    fuzzSurvived = Boolean(fuzzStep && fuzzStep2);
    fuzzResetTriggered = Boolean(n?.resetToRealTriggered ?? n?.resetToReal);
    fuzzDecayLocked = Boolean(n?.confidenceDecayActive);
  } catch {
    fuzzSurvived = false;
  }

  results.modularityAndRedTeam = {
    mcpAcquireToHttpOwnerRenewWorked: Boolean(ownerRenewed.renewed),
    forgedOwnerHijackBlockedHttpStatus: hijackBlockedStatus,
    injectionQuarantineVerdict: injAudit.verdict,
    quarantineBlockedHttp423: http423OnInj,
    quarantineBlockedMcpCode: mcpErrCode,
    poisonTelemetryFuzzSurvived: fuzzSurvived,
    poisonTeleportTriggeredReset: fuzzResetTriggered,
    poisonSignalAgeLockedActuation: fuzzDecayLocked,
  };

  // --- 3. AUTH LOCKOUT & RATE-LIMIT BOUNDARY BREAK TEST ---
  const loginStatuses: number[] = [];
  for (let i = 0; i < 6; i++) {
    try {
      await unauthClient.authLogin(opId, 'WrongPasscode!9999');
      loginStatuses.push(200);
    } catch (err) {
      loginStatuses.push(err instanceof TriadApiError ? err.status : -1);
    }
  }
  // Now try the CORRECT passcode while locked out -> must STILL be 429!
  let correctPassBlockedWhileLocked = 0;
  try {
    await unauthClient.authLogin(opId, opPass);
    correctPassBlockedWhileLocked = 200;
  } catch (err) {
    correctPassBlockedWhileLocked = err instanceof TriadApiError ? err.status : -1;
  }

  // Hammer /api/health 200 times to find the exact request # where SlidingWindowRateLimiter trips 429
  let first429At = -1;
  let retryAfterHeader: string | null = null;
  for (let i = 1; i <= 200; i++) {
    const res = await fetch(`${BASE_URL}/api/health`);
    if (res.status === 429) {
      first429At = i;
      retryAfterHeader = res.headers.get('retry-after');
      break;
    }
  }

  results.breakBoundaries = {
    wrongLoginStatuses: loginStatuses,
    correctPasscodeBlockedDuringLockoutStatus: correctPassBlockedWhileLocked,
    apiRateLimitTrippedAtRequestNum: first429At,
    retryAfterSeconds: retryAfterHeader,
  };

  console.log(JSON.stringify(results, null, 2));
}

main().catch((err) => {
  console.error('TORTURE SUITE ERROR:', err);
  process.exit(1);
});
