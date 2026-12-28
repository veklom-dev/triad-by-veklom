#!/usr/bin/env tsx
/**
 * Triad by Veklom — Unified CLI (`triad`)
 * Mirrors every lifecycle surface of the Triad HTTP & MCP API family:
 *   triad onboard    preflight | activate --token <signedToken>
 *   triad auth       status | claim | login | logout
 *   triad get        health | compliance | db-health | discovery | spec | telemetry | locks | audits | dag-root | seked
 *   triad locks      acquire | renew | status | release | ingest | flush
 *   triad telemetry  step --node <id> --x <m> --y <m> --z <m> [--age-ms N] [--impulse]
 *   triad audit      run | verify-chain | authorize
 *   triad seked      eval | verify-100k
 *   triad mcp        initialize | list | call <toolName>
 *   triad stream     [--limit N]
 */

import * as crypto from 'node:crypto';

interface ParsedArgs {
  positional: string[];
  flags: Record<string, string | boolean>;
}

function generateCliMfaPasscode(): string {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const letters = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
  const digits = '23456789';
  const chars = Array.from({ length: 16 }, () => alphabet[crypto.randomInt(alphabet.length)]);
  if (!/[A-Z]/.test(chars.join(''))) {
    chars[0] = letters[crypto.randomInt(letters.length)];
    chars[5] = letters[crypto.randomInt(letters.length)];
  }
  if (!/[0-9]/.test(chars.join(''))) {
    chars[3] = digits[crypto.randomInt(digits.length)];
    chars[12] = digits[crypto.randomInt(digits.length)];
  }
  return [
    chars.slice(0, 4).join(''),
    chars.slice(4, 8).join(''),
    chars.slice(8, 12).join(''),
    chars.slice(12, 16).join(''),
  ].join('-');
}

function parseCliArgs(argv: string[]): ParsedArgs {
  const positional: string[] = [];
  const flags: Record<string, string | boolean> = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg.startsWith('--')) {
      const eqIdx = arg.indexOf('=');
      if (eqIdx !== -1) {
        flags[arg.slice(2, eqIdx)] = arg.slice(eqIdx + 1);
      } else {
        const key = arg.slice(2);
        const next = argv[i + 1];
        if (next && !next.startsWith('--')) {
          flags[key] = next;
          i++;
        } else {
          flags[key] = true;
        }
      }
    } else {
      positional.push(arg);
    }
  }
  return { positional, flags };
}

function resolveEndpoint(
  urlFlag: string | boolean | undefined,
  endpointFlag: string | boolean | undefined
): string {
  const raw =
    typeof urlFlag === 'string' && urlFlag.trim()
      ? urlFlag.trim()
      : typeof endpointFlag === 'string' && endpointFlag.trim()
        ? endpointFlag.trim()
        : process.env.TRIAD_ENDPOINT || 'http://127.0.0.1:7000';
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error(`Invalid endpoint URL: ${raw}`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported protocol '${parsed.protocol}'. Use http:// or https://.`);
  }
  return parsed.origin;
}

function resolveToken(flagVal: string | boolean | undefined): string | undefined {
  if (typeof flagVal === 'string' && flagVal.trim()) return flagVal.trim();
  const envTok = (process.env.TRIAD_TOKEN || '').trim();
  return envTok || undefined;
}

function printHelp(): void {
  const helpText = `
Triad by Veklom CLI (triad)

Usage:
  npm run cli -- <group> <action> [flags]

Groups & Commands:
  onboard preflight
  onboard activate --token <signedToken> [--bearer <operatorBearer>]

  auth status
  auth claim       (--auto | --passcode <pw>) [--operator <id>]
  auth login       --passcode <pw> [--operator <id>]
  auth logout      [--token <bearer>]

  get health
  get compliance   [--profile STANDARD|ISM_SECRET|ISM_TOP_SECRET]
  get db-health
  get discovery
  get spec         [--stage auth|get|locks|audit|mcp_stream]
  get telemetry
  get locks
  get audits       [--cursor <seq>] [--limit <n>]
  get dag-root
  get seked        [--face swarm|fintech|spatial|audit|ingest] [--profile triad_runtime|seked_v1]

  locks acquire    --resource <id> [--strategy SHARDED_TRIAD|SET_NX_PX|EVALSHA] [--shards N] [--ttl ms]
  locks renew      --key <lockKey> [--owner <clientId>] [--ttl ms]
  locks status     --key <lockKey>
  locks release    --key <lockKey> [--owner <clientId>] [--token <bearer>]
  locks ingest     --key <lockKey> [--latency ms] [--ttl ms] [--type info|success|failed|warn]
  locks flush      [--token <bearer>]

  telemetry step   --node <id> --x <m> --y <m> --z <m> [--age-ms N] [--impulse]

  audit run        --resource <key> [--profile STANDARD|ISM_SECRET|ISM_TOP_SECRET]
  audit verify-chain
  audit authorize  --id <auditId> --decision <APPROVE_OVERRIDE|CONFIRM_BLOCK> [--confirm-resource <id>] --note "<text>" [--token <bearer>]

  seked eval       --e <0-9> --r <0-9> --c <0-9> --d <0-9> --s <0-9> [--profile triad_runtime|seked_v1] [--face <face>]
  seked verify-100k [--profile triad_runtime|seked_v1]

  mcp initialize
  mcp list
  mcp call         <toolName> [--json '<argumentsJson>'] [--token <bearer>]

  stream           [--limit N]

Global Flags:
  --url <url>        Target daemon origin (alias for --endpoint)
  --endpoint <url>   Target daemon origin (default: $TRIAD_ENDPOINT or http://127.0.0.1:7000)
  --token <bearer>   Operator Bearer token (default: $TRIAD_TOKEN)
  --json             Emit raw JSON output
`.trim();
  console.log(helpText);
}

async function requestJson(
  endpoint: string,
  path: string,
  options: {
    method?: 'GET' | 'POST' | 'DELETE';
    token?: string;
    body?: unknown;
    extraHeaders?: Record<string, string>;
  } = {}
): Promise<{ status: number; ok: boolean; durationMs: number; data: any }> {
  const started = performance.now();
  const headers: Record<string, string> = {
    Accept: 'application/json',
    ...(options.extraHeaders || {}),
  };
  if (options.token) {
    headers.Authorization = `Bearer ${options.token}`;
  }
  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }

  const res = await fetch(`${endpoint}${path}`, {
    method: options.method || 'GET',
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });

  const durationMs = parseFloat((performance.now() - started).toFixed(2));
  const text = await res.text();
  let data: any = null;
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = { raw: text };
  }
  return { status: res.status, ok: res.ok, durationMs, data };
}

async function runStream(endpoint: string, limit: number, asJson: boolean): Promise<void> {
  const controller = new AbortController();
  const res = await fetch(`${endpoint}/api/stream`, {
    headers: { Accept: 'text/event-stream' },
    signal: controller.signal,
  });
  if (!res.ok || !res.body) {
    throw new Error(`Stream connection failed with HTTP ${res.status}`);
  }

  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  let received = 0;

  while (received < limit) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    const chunks = buffer.split('\n\n');
    buffer = chunks.pop() || '';
    for (const chunk of chunks) {
      const dataLine = chunk
        .split('\n')
        .find((line) => line.startsWith('data: '));
      if (!dataLine) continue;
      const jsonStr = dataLine.slice(6);
      if (asJson) {
        console.log(jsonStr);
      } else {
        const parsed = JSON.parse(jsonStr);
        console.log(`[${parsed.timestamp}] ${parsed.eventType} :: ${parsed.summary}`);
      }
      received++;
      if (received >= limit) {
        controller.abort();
        break;
      }
    }
  }
}

async function main(): Promise<void> {
  const { positional, flags } = parseCliArgs(process.argv.slice(2));
  if (positional.length === 0 || flags.help || positional[0] === 'help') {
    printHelp();
    return;
  }

  const endpoint = resolveEndpoint(flags.url, flags.endpoint);
  const token = resolveToken(flags.token);
  const asJson = Boolean(flags.json);

  const [group, action, arg3] = positional;

  if (group === 'onboard') {
    if (action === 'preflight') {
      const res = await requestJson(endpoint, '/api/onboard/preflight', { token });
      console.log(JSON.stringify(res.data, null, 2));
      process.exitCode = res.ok && res.data?.ready !== false ? 0 : 1;
      return;
    }
    if (action === 'activate') {
      const hasExplicitLicenseFlag = typeof flags['license-token'] === 'string';
      const signedToken = hasExplicitLicenseFlag
        ? String(flags['license-token']).trim()
        : arg3 || (typeof flags.token === 'string' ? flags.token.trim() : '');
      if (!signedToken) {
        throw new Error("Missing --token <signedToken> for 'triad onboard activate'.");
      }
      const bearerToken = hasExplicitLicenseFlag
        ? token
        : resolveToken(flags.bearer);
      const res = await requestJson(endpoint, '/api/license/validate', {
        method: 'POST',
        token: bearerToken,
        body: { signedToken },
      });
      console.log(JSON.stringify(res.data, null, 2));
      process.exitCode = res.ok && res.data?.valid ? 0 : 1;
      return;
    }
  }

  if (group === 'auth') {
    if (action === 'status') {
      const res = await requestJson(endpoint, '/api/auth/status', { token });
      console.log(
        asJson
          ? JSON.stringify(res.data, null, 2)
          : `Auth status (${res.durationMs}ms): configured=${res.data.configured}, authenticated=${res.data.authenticated}, operator=${res.data.operatorId || 'none'}`
      );
      process.exitCode = res.ok ? 0 : 1;
      return;
    }
    if (action === 'claim' || action === 'login') {
      const autoGenerate = action === 'claim' && Boolean(flags.auto);
      let passcode = typeof flags.passcode === 'string' ? flags.passcode : '';
      if (autoGenerate && !passcode) {
        passcode = generateCliMfaPasscode();
      }
      const operatorId = typeof flags.operator === 'string' ? flags.operator : 'operator-cli';
      if (!passcode) {
        throw new Error(`Missing --passcode${action === 'claim' ? ' or --auto' : ''} for 'triad auth ${action}'.`);
      }
      const path = action === 'claim' ? '/api/auth/setup' : '/api/auth/login';
      const res = await requestJson(endpoint, path, {
        method: 'POST',
        body: { operatorId, passcode },
      });
      if (asJson) {
        console.log(
          JSON.stringify(
            autoGenerate && res.ok ? { generatedPasscode: passcode, ...res.data } : res.data,
            null,
            2
          )
        );
      } else if (res.ok && res.data.token) {
        console.log(`Authenticated as '${res.data.status?.operatorId}' (${res.durationMs}ms).`);
        if (autoGenerate) {
          console.log(`Generated Enrollment Key (save securely): ${passcode}`);
        }
        console.log(`Export in shell: export TRIAD_TOKEN="${res.data.token}"`);
      } else {
        console.error(`HTTP ${res.status}: ${res.data.error || 'Authentication failed'}`);
      }
      process.exitCode = res.ok ? 0 : 1;
      return;
    }
    if (action === 'logout') {
      const res = await requestJson(endpoint, '/api/auth/logout', { method: 'POST', token });
      console.log(asJson ? JSON.stringify(res.data, null, 2) : `Session revoked (${res.durationMs}ms).`);
      process.exitCode = res.ok ? 0 : 1;
      return;
    }
  }

  if (group === 'get') {
    if (action === 'health') {
      const res = await requestJson(endpoint, '/api/health', { token });
      console.log(JSON.stringify(res.data, null, 2));
      process.exitCode = res.ok ? 0 : 1;
      return;
    }
    if (action === 'compliance') {
      const q = typeof flags.profile === 'string' ? `?profile=${encodeURIComponent(flags.profile)}` : '';
      const res = await requestJson(endpoint, `/api/compliance/status${q}`, { token });
      console.log(JSON.stringify(res.data, null, 2));
      process.exitCode = res.ok ? 0 : 1;
      return;
    }
    if (action === 'db-health') {
      const res = await requestJson(endpoint, '/api/db/verify', { token });
      console.log(JSON.stringify(res.data, null, 2));
      process.exitCode = res.ok ? 0 : 1;
      return;
    }
    if (action === 'discovery') {
      const res = await requestJson(endpoint, '/api/discovery', { token });
      console.log(JSON.stringify(res.data, null, 2));
      process.exitCode = res.ok ? 0 : 1;
      return;
    }
    if (action === 'spec') {
      const stageFilter = typeof flags.stage === 'string' ? `?stage=${encodeURIComponent(flags.stage)}` : '';
      const res = await requestJson(endpoint, `/api/spec${stageFilter}`, { token });
      if (asJson) {
        console.log(JSON.stringify(res.data, null, 2));
      } else {
        const ops = Array.isArray(res.data.operations) ? res.data.operations : [];
        console.log(`Triad Engine API + CLI Family (${ops.length} operations, ${res.durationMs}ms):`);
        for (const op of ops) {
          console.log(`  [${op.stage}] ${op.method.padEnd(6)} ${op.path.padEnd(34)} <-> ${op.cliCommand}`);
        }
      }
      process.exitCode = res.ok ? 0 : 1;
      return;
    }
    if (action === 'seked') {
      const params = new URLSearchParams();
      if (typeof flags.face === 'string') params.set('face', flags.face);
      if (typeof flags.profile === 'string') params.set('profile', flags.profile);
      const q = params.toString() ? `?${params.toString()}` : '';
      const res = await requestJson(endpoint, `/api/seked${q}`, { token });
      if (asJson) {
        console.log(JSON.stringify(res.data, null, 2));
      } else if (res.ok && res.data?.evaluation) {
        const ev = res.data.evaluation;
        console.log(
          `SEKED (${ev.profile} · ${ev.face}, ${res.durationMs}ms): [${ev.primitives.e},${ev.primitives.r},${ev.primitives.c},${ev.primitives.d},${ev.primitives.s}] -> σ=${ev.ratios.sigma} CI=${ev.ratios.ci} SI=${ev.ratios.si} => ${ev.directive}`
        );
        console.log(`Wire (${ev.wireFrame.frameBytes}B · CRC32C ${ev.wireFrame.crc32cHex}): ${ev.wireFrame.frameHex}`);
      } else {
        console.error(JSON.stringify(res.data, null, 2));
      }
      process.exitCode = res.ok ? 0 : 1;
      return;
    }
    if (action === 'dag-root') {
      const res = await requestJson(endpoint, '/api/mcp', {
        method: 'POST',
        token,
        body: { jsonrpc: '2.0', method: 'tools/call', params: { name: 'triad_get_dag_root', arguments: {} }, id: 1 },
      });
      console.log(JSON.stringify(res.data, null, 2));
      process.exitCode = res.ok && !res.data?.error ? 0 : 1;
      return;
    }
    if (action === 'telemetry' || action === 'locks' || action === 'audits') {
      const params = new URLSearchParams();
      if (action === 'locks') params.set('view', 'locks');
      if (action === 'audits') {
        params.set('view', 'audits');
        if (typeof flags.cursor === 'string') params.set('cursor', flags.cursor);
        if (typeof flags.limit === 'string') params.set('limit', flags.limit);
      }
      const q = params.toString() ? `?${params.toString()}` : '';
      const res = await requestJson(endpoint, `/api/logs${q}`, { token });
      if (!res.ok) {
        console.error(JSON.stringify(res.data, null, 2));
        process.exitCode = 1;
        return;
      }
      if (action === 'locks') {
        const locks = Object.values(res.data.activeLocks || {});
        if (asJson) {
          console.log(JSON.stringify(locks, null, 2));
        } else {
          console.log(`Active Locks (${locks.length}, ${res.durationMs}ms):`);
          for (const l of locks as any[]) {
            const remSec = Math.max(0, (l.expiresAt - Date.now()) / 1000).toFixed(1);
            console.log(`  ${l.key} · ${l.strategy} · ${l.latencyMs}ms · TTL ${remSec}s · owner ${l.clientId}`);
          }
        }
        return;
      }
      if (action === 'audits') {
        const audits = res.data.audits || [];
        if (asJson) {
          console.log(JSON.stringify({ auditChainValid: res.data.auditChainValid, audits }, null, 2));
        } else {
          console.log(`Audit Ledger (chainValid=${res.data.auditChainValid}, count=${audits.length}, ${res.durationMs}ms):`);
          for (const a of audits.slice(0, 8)) {
            console.log(`  ${a.id} · ${a.verdict} (${a.consensusScore}%) · ${a.ismProfile} · ${a.groundTruthSha256.slice(0, 16)}...`);
          }
        }
        return;
      }
      if (asJson) {
        console.log(JSON.stringify(res.data, null, 2));
      } else {
        console.log(
          `Telemetry (${res.durationMs}ms): locks=${Object.keys(res.data.activeLocks || {}).length}, audits=${(res.data.audits || []).length}, chainValid=${res.data.auditChainValid}, dagRoot=${String(res.data.dagRootHash || '').slice(0, 16)}...`
        );
      }
      return;
    }
  }

  if (group === 'locks') {
    if (action === 'acquire') {
      const resourceId = typeof flags.resource === 'string' ? flags.resource : 'inventory_sku_993';
      const strategy = typeof flags.strategy === 'string' ? flags.strategy : 'SHARDED_TRIAD';
      const shardCount = typeof flags.shards === 'string' ? parseInt(flags.shards, 10) : 4;
      const ttlMs = typeof flags.ttl === 'string' ? parseInt(flags.ttl, 10) : 12000;
      const body: Record<string, unknown> = { resourceId, strategy, shardCount, ttlMs };
      if (typeof flags.client === 'string' && flags.client.trim()) {
        body.clientId = flags.client.trim();
      }
      const res = await requestJson(endpoint, '/api/locks/acquire', {
        method: 'POST',
        token,
        body,
      });
      console.log(JSON.stringify(res.data, null, 2));
      process.exitCode = res.ok ? 0 : 1;
      return;
    }
    if (action === 'renew') {
      const key = typeof flags.key === 'string' ? flags.key : arg3 || '';
      if (!key) throw new Error("Missing --key for 'triad locks renew'.");
      const clientId = typeof flags.owner === 'string' ? flags.owner.trim() : undefined;
      const ttlMs = typeof flags.ttl === 'string' ? parseInt(flags.ttl, 10) : 12000;
      const extraHeaders: Record<string, string> = {};
      if (clientId) extraHeaders['X-Lock-Owner'] = clientId;
      const res = await requestJson(endpoint, '/api/locks/renew', {
        method: 'POST',
        token,
        extraHeaders,
        body: { key, clientId, ttlMs },
      });
      console.log(JSON.stringify(res.data, null, 2));
      process.exitCode = res.ok ? 0 : 1;
      return;
    }
    if (action === 'status') {
      const key = typeof flags.key === 'string' ? flags.key : arg3 || '';
      if (!key) throw new Error("Missing --key for 'triad locks status'.");
      const res = await requestJson(endpoint, `/api/locks/status/${encodeURIComponent(key)}`, { token });
      console.log(JSON.stringify(res.data, null, 2));
      process.exitCode = res.ok ? 0 : 1;
      return;
    }
    if (action === 'ingest') {
      const key = typeof flags.key === 'string' ? flags.key : 'lock:payment_charge:115:b1';
      const latency = typeof flags.latency === 'string' ? parseFloat(flags.latency) : 0.12;
      const duration = typeof flags.ttl === 'string' ? parseInt(flags.ttl, 10) : 12000;
      const type = typeof flags.type === 'string' ? flags.type : 'info';
      const message = typeof flags.message === 'string' ? flags.message : `Telemetry checkpoint for ${key}`;
      const res = await requestJson(endpoint, '/api/logs', {
        method: 'POST',
        token,
        body: { key, operation: 'TELEMETRY_PING', type, latency, duration, message },
      });
      console.log(JSON.stringify(res.data, null, 2));
      process.exitCode = res.ok ? 0 : 1;
      return;
    }
    if (action === 'release') {
      const key = typeof flags.key === 'string' ? flags.key : arg3 || '';
      if (!key) throw new Error("Missing --key for 'triad locks release'.");
      const clientId = typeof flags.owner === 'string' ? flags.owner.trim() : undefined;
      const extraHeaders: Record<string, string> = {};
      if (clientId) extraHeaders['X-Lock-Owner'] = clientId;
      const res = await requestJson(endpoint, '/api/locks/release', {
        method: 'POST',
        token,
        extraHeaders,
        body: { key, ...(clientId ? { clientId } : {}) },
      });
      console.log(JSON.stringify(res.data, null, 2));
      process.exitCode = res.ok ? 0 : 1;
      return;
    }
    if (action === 'flush') {
      const res = await requestJson(endpoint, '/api/logs', { method: 'DELETE', token });
      console.log(JSON.stringify(res.data, null, 2));
      process.exitCode = res.ok ? 0 : 1;
      return;
    }
  }

  if (group === 'telemetry' && action === 'step') {
    const nodeId = typeof flags.node === 'string' ? flags.node : 'node-01';
    const x = typeof flags.x === 'string' ? parseFloat(flags.x) : 1.25;
    const y = typeof flags.y === 'string' ? parseFloat(flags.y) : 0.75;
    const z = typeof flags.z === 'string' ? parseFloat(flags.z) : -0.4;
    if (!Number.isFinite(x) || !Number.isFinite(y) || !Number.isFinite(z)) {
      throw new Error("Flags --x, --y, --z must be finite numbers for 'triad telemetry step'.");
    }
    const signalAgeMs = typeof flags['age-ms'] === 'string' ? parseInt(flags['age-ms'], 10) || 12 : 12;
    const dtSec = typeof flags.dt === 'string' ? parseFloat(flags.dt) || 0.05 : 0.05;
    const isImpulse = Boolean(flags.impulse);
    const res = await requestJson(endpoint, '/api/telemetry/step', {
      method: 'POST',
      token,
      body: {
        dtSec,
        deadbandEnabled: !Boolean(flags['no-deadband']),
        priorityDropperEnabled: !Boolean(flags['no-dropper']),
        nodes: [
          {
            nodeId,
            pReal: [x, y, z],
            isImpulse,
            signalAgeMs,
          },
        ],
      },
    });
    console.log(JSON.stringify(res.data, null, 2));
    process.exitCode = res.ok ? 0 : 1;
    return;
  }

  if (group === 'audit') {
    if (action === 'run') {
      const targetResource = typeof flags.resource === 'string' ? flags.resource.trim() : '';
      if (!targetResource) {
        console.error('audit run requires --resource <key>.');
        process.exitCode = 2;
        return;
      }
      const ismProfile = typeof flags.profile === 'string' ? flags.profile : 'ISM_SECRET';
      const forceAnomaly = Boolean(flags['drift-fault'] || flags['force-anomaly']);
      const res = await requestJson(endpoint, '/api/audit', {
        method: 'POST',
        token,
        body: {
          targetResource,
          ismProfile,
          ...(forceAnomaly ? { forceAnomaly: true } : {}),
        },
      });
      console.log(JSON.stringify(res.data, null, 2));
      process.exitCode = res.ok ? 0 : 1;
      return;
    }
    if (action === 'verify-chain') {
      const res = await requestJson(endpoint, '/api/audit/verify-chain', { token });
      console.log(JSON.stringify(res.data, null, 2));
      process.exitCode = res.ok && res.data?.valid === true ? 0 : 1;
      return;
    }
    if (action === 'authorize') {
      const auditId = typeof flags.id === 'string' ? flags.id : '';
      const decision = typeof flags.decision === 'string' ? flags.decision : '';
      const justification = typeof flags.note === 'string' ? flags.note : '';
      const confirmResourceId =
        typeof flags['confirm-resource'] === 'string' ? flags['confirm-resource'] : undefined;
      if (!auditId || !decision || !justification) {
        throw new Error("Missing required flags: --id, --decision, and --note for 'triad audit authorize'.");
      }
      const res = await requestJson(endpoint, `/api/audit/${encodeURIComponent(auditId)}/authorize`, {
        method: 'POST',
        token,
        body: {
          decision,
          justification,
          ...(confirmResourceId ? { confirmResourceId } : {}),
        },
      });
      console.log(JSON.stringify(res.data, null, 2));
      process.exitCode = res.ok ? 0 : 1;
      return;
    }
  }

  if (group === 'seked') {
    if (action === 'eval') {
      const body = {
        e: typeof flags.e === 'string' ? Number(flags.e) : 7,
        r: typeof flags.r === 'string' ? Number(flags.r) : 2,
        c: typeof flags.c === 'string' ? Number(flags.c) : 8,
        d: typeof flags.d === 'string' ? Number(flags.d) : 6,
        s: typeof flags.s === 'string' ? Number(flags.s) : 8,
        profile: typeof flags.profile === 'string' ? flags.profile : 'triad_runtime',
        face: typeof flags.face === 'string' ? flags.face : 'swarm',
      };
      const res = await requestJson(endpoint, '/api/seked/evaluate', {
        method: 'POST',
        token,
        body,
      });
      if (asJson) {
        console.log(JSON.stringify(res.data, null, 2));
      } else if (res.ok && res.data?.evaluation) {
        const ev = res.data.evaluation;
        console.log(
          `SEKED Eval (${ev.profile}, ${res.durationMs}ms): [${ev.primitives.e},${ev.primitives.r},${ev.primitives.c},${ev.primitives.d},${ev.primitives.s}] -> σ=${ev.ratios.sigma} CI=${ev.ratios.ci} SI=${ev.ratios.si} => ${ev.directive}`
        );
        console.log(`Wire (${ev.wireFrame.frameBytes}B · CRC32C ${ev.wireFrame.crc32cHex}): ${ev.wireFrame.frameHex}`);
        console.log(`SHA-256: ${res.data.sha256Digest}`);
      } else {
        console.error(JSON.stringify(res.data, null, 2));
      }
      process.exitCode = res.ok ? 0 : 1;
      return;
    }
    if (action === 'verify-100k') {
      const profile = typeof flags.profile === 'string' ? flags.profile : 'triad_runtime';
      const res = await requestJson(endpoint, '/api/seked/verify-100k', {
        method: 'POST',
        token,
        body: { profile },
      });
      console.log(JSON.stringify(res.data, null, 2));
      process.exitCode = res.ok ? 0 : 1;
      return;
    }
  }

  if (group === 'mcp') {
    if (action === 'initialize' || action === 'list') {
      const method = action === 'initialize' ? 'initialize' : 'tools/list';
      const res = await requestJson(endpoint, '/api/mcp', {
        method: 'POST',
        token,
        body: { jsonrpc: '2.0', method, params: {}, id: 1 },
      });
      console.log(JSON.stringify(res.data, null, 2));
      process.exitCode = res.ok && !res.data?.error ? 0 : 1;
      return;
    }
    if (action === 'call') {
      const toolName = arg3 || (typeof flags.tool === 'string' ? flags.tool : '');
      if (!toolName) throw new Error("Specify an MCP tool name, e.g. 'triad mcp call triad_read_telemetry'.");
      let parsedArgs: Record<string, unknown> = {};
      if (typeof flags.json === 'string' && flags.json.trim()) {
        parsedArgs = JSON.parse(flags.json);
      }
      const res = await requestJson(endpoint, '/api/mcp', {
        method: 'POST',
        token,
        body: {
          jsonrpc: '2.0',
          method: 'tools/call',
          params: { name: toolName, arguments: parsedArgs },
          id: 2,
        },
      });
      console.log(JSON.stringify(res.data, null, 2));
      process.exitCode = res.ok && !res.data?.error ? 0 : 1;
      return;
    }
  }

  if (group === 'stream') {
    const limit = typeof flags.limit === 'string' ? Math.max(1, Math.min(50, parseInt(flags.limit, 10) || 5)) : 5;
    await runStream(endpoint, limit, asJson);
    return;
  }

  printHelp();
  process.exitCode = 1;
}

main().catch((err) => {
  console.error(`triad cli error: ${err instanceof Error ? err.message : String(err)}`);
  process.exitCode = 1;
});
