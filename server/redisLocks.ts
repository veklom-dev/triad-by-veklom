import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import Redis from 'ioredis';
import type { ActiveLock, LockStatusResponse } from '../src/types/triad.js';

export type LockStrategy = 'SHARDED_TRIAD' | 'SET_NX_PX' | 'EVALSHA';
export type ShardAlgorithm = 'fnv1a' | 'sha256';

export interface RedisLockBackendStatus {
  configured: boolean;
  ready: boolean;
  error?: string;
}

export interface AcquireLockParams {
  resourceId: string;
  strategy?: LockStrategy;
  shardCount?: number;
  shardId?: number;
  shardAlgo?: ShardAlgorithm;
  ttlMs?: number;
  actor?: string;
  ownerToken?: string;
}

export interface AcquireLockResult {
  acquired: boolean;
  key: string;
  resourceId: string;
  shardId: string;
  strategy: LockStrategy;
  clientId: string;
  latencyMs: number;
  ttlMs: number;
  lock?: ActiveLock;
  heldBy?: string;
}

export interface RenewLockParams {
  key: string;
  clientId: string;
  ttlMs?: number;
}

export interface RenewLockResult {
  renewed: boolean;
  key: string;
  ttlMs: number;
  latencyMs: number;
}

export interface ReleaseLockParams {
  key: string;
  clientId?: string;
  forceAdmin?: boolean;
}

export interface ReleaseLockResult {
  released: boolean;
  key: string;
  latencyMs: number;
}

export class RedisUnavailableError extends Error {
  public readonly code = 'REDIS_UNAVAILABLE';
  public readonly httpStatus = 503;
  public readonly mcpCode = -32005;

  constructor(message = 'Redis lock backend unavailable (fail-closed).') {
    super(message);
    this.name = 'RedisUnavailableError';
  }
}

export class InvalidLockInputError extends Error {
  public readonly code = 'INVALID_LOCK_INPUT';
  public readonly httpStatus = 400;

  constructor(message: string) {
    super(message);
    this.name = 'InvalidLockInputError';
  }
}

const ALLOWED_STRATEGIES = new Set<LockStrategy>(['SHARDED_TRIAD', 'SET_NX_PX', 'EVALSHA']);

export function normalizeLockResourceId(raw: string): string {
  return raw.trim().replace(/^lock:/, '').replace(/:b\d+$/, '');
}

export function fnv1a32(input: string): number {
  let hash = 0x811c9dc5;
  const bytes = Buffer.from(input, 'utf8');
  for (let i = 0; i < bytes.length; i++) {
    hash ^= bytes[i];
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash >>> 0;
}

export function computeDeterministicShardId(
  resourceId: string,
  shardCount: number,
  options?: { shardId?: number; shardAlgo?: ShardAlgorithm }
): number {
  const safeCount = Math.max(1, Math.floor(shardCount));
  if (options?.shardId !== undefined) {
    if (
      !Number.isInteger(options.shardId) ||
      options.shardId < 0 ||
      options.shardId >= safeCount
    ) {
      throw new InvalidLockInputError(
        `Explicit shardId '${options.shardId}' out of bounds [0..${safeCount - 1}].`
      );
    }
    return options.shardId;
  }
  if (safeCount <= 1) return 0;

  const normalized = normalizeLockResourceId(resourceId);
  if (options?.shardAlgo === 'sha256') {
    const digest = crypto.createHash('sha256').update(normalized, 'utf8').digest();
    return digest.readUInt32BE(0) % safeCount;
  }
  return fnv1a32(normalized) % safeCount;
}

export function buildLockKeys(
  resourceId: string,
  shardIdx: number
): { lockKey: string; metaKey: string; shardLabel: string } {
  const norm = normalizeLockResourceId(resourceId);
  const shardLabel = `b${shardIdx}`;
  return {
    lockKey: `lock:${norm}:${shardLabel}`,
    metaKey: `lockmeta:${norm}:${shardLabel}`,
    shardLabel,
  };
}

export function metaKeyFromLockKey(lockKey: string): string {
  return lockKey.startsWith('lock:')
    ? `lockmeta:${lockKey.slice(5)}`
    : `lockmeta:${lockKey}`;
}

export function generateLockOwnershipToken(actor = 'worker'): string {
  const cleanActor =
    actor
      .trim()
      .replace(/[^a-zA-Z0-9_-]/g, '_')
      .slice(0, 32) || 'worker';
  return `client:${cleanActor}:${crypto.randomUUID()}`;
}

function measureLatencyMs(startNs: bigint): number {
  const elapsedNs = Number(process.hrtime.bigint() - startNs);
  return Number(Math.max(0.01, elapsedNs / 1_000_000).toFixed(2));
}

function loadLuaScript(scriptName: string): string {
  const candidates = [
    path.resolve(process.cwd(), 'redis-lock-module', 'scripts', scriptName),
    path.resolve(process.cwd(), '..', 'redis-lock-module', 'scripts', scriptName),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return fs.readFileSync(candidate, 'utf8');
    }
  }
  throw new Error(`Required Redis Lua script '${scriptName}' not found under redis-lock-module/scripts.`);
}

export class RedisLockService {
  private client: Redis | null = null;
  private configured = false;
  private ready = false;
  private lastError: string | undefined;
  private readonly redisUrl: string;

  private readonly acquireLua: string;
  private readonly renewLua: string;
  private readonly releaseLua: string;
  private readonly statusLua: string;
  private readonly scriptShas = new Map<string, string>();

  constructor(redisUrl: string | undefined = process.env.REDIS_URL) {
    this.redisUrl = (redisUrl || '').trim();
    this.acquireLua = loadLuaScript('acquire.lua');
    this.renewLua = loadLuaScript('renew.lua');
    this.releaseLua = loadLuaScript('release.lua');
    this.statusLua = loadLuaScript('status.lua');

    if (!this.redisUrl) {
      this.configured = false;
      this.ready = false;
      this.lastError = 'REDIS_URL is not configured (fail-closed).';
      return;
    }

    let parsed: URL;
    try {
      parsed = new URL(this.redisUrl);
    } catch {
      this.configured = false;
      this.ready = false;
      this.lastError = 'REDIS_URL is malformed (fail-closed).';
      return;
    }

    if (parsed.protocol !== 'redis:' && parsed.protocol !== 'rediss:') {
      this.configured = false;
      this.ready = false;
      this.lastError = `Unsupported REDIS_URL protocol '${parsed.protocol}' (expected redis:// or rediss://).`;
      return;
    }

    this.configured = true;
    const isTls = parsed.protocol === 'rediss:';
    this.client = new Redis(this.redisUrl, {
      lazyConnect: true,
      enableOfflineQueue: false,
      maxRetriesPerRequest: 1,
      connectTimeout: 2000,
      commandTimeout: 2000,
      retryStrategy: (times) => Math.min(times * 250, 5000),
      ...(isTls
        ? {
            tls: {
              rejectUnauthorized: process.env.REDIS_TLS_REJECT_UNAUTHORIZED !== 'false',
            },
          }
        : {}),
    });

    this.client.on('ready', () => {
      this.ready = true;
      this.lastError = undefined;
      this.scriptShas.clear();
    });
    this.client.on('close', () => {
      this.ready = false;
    });
    this.client.on('end', () => {
      this.ready = false;
    });
    this.client.on('error', (err: Error) => {
      this.ready = false;
      this.lastError = err.message || 'Redis connection error';
    });
  }

  status(): RedisLockBackendStatus {
    return {
      configured: this.configured,
      ready: this.configured && this.ready && this.client?.status === 'ready',
      ...(this.lastError ? { error: this.lastError } : {}),
    };
  }

  async connectAndPing(): Promise<boolean> {
    if (!this.configured || !this.client) {
      this.ready = false;
      return false;
    }
    try {
      if (this.client.status === 'wait') {
        await this.client.connect();
      }
      const pong = await this.client.ping();
      const ok = pong === 'PONG';
      this.ready = ok;
      if (ok) {
        this.lastError = undefined;
      }
      return ok;
    } catch (err) {
      this.ready = false;
      this.lastError = (err as Error).message || 'Redis PING failed';
      return false;
    }
  }

  async close(): Promise<void> {
    this.ready = false;
    this.scriptShas.clear();
    if (this.client) {
      try {
        await this.client.quit();
      } catch {
        this.client.disconnect();
      }
      this.client = null;
    }
  }

  private async ensureClient(): Promise<Redis> {
    if (!this.configured || !this.client) {
      throw new RedisUnavailableError(this.lastError || 'REDIS_URL is not configured (fail-closed).');
    }
    if (this.client.status === 'wait') {
      try {
        await this.client.connect();
      } catch (err) {
        this.ready = false;
        this.lastError = (err as Error).message;
        throw new RedisUnavailableError(`Redis connection failed: ${this.lastError}`);
      }
    }
    if (this.client.status !== 'ready') {
      try {
        const pong = await this.client.ping();
        if (pong !== 'PONG') {
          throw new Error(`Unexpected PING response '${pong}'`);
        }
        this.ready = true;
        this.lastError = undefined;
      } catch (err) {
        this.ready = false;
        this.lastError = (err as Error).message || 'Redis connection unavailable';
        throw new RedisUnavailableError(`Redis lock backend unavailable: ${this.lastError}`);
      }
    }
    return this.client;
  }

  private async evalLuaScript(
    client: Redis,
    name: string,
    luaSource: string,
    keys: string[],
    args: Array<string | number>
  ): Promise<unknown> {
    let sha = this.scriptShas.get(name);
    if (!sha) {
      const loaded = await client.script('LOAD', luaSource);
      sha = String(loaded);
      this.scriptShas.set(name, sha);
    }

    try {
      return await client.evalsha(sha, keys.length, ...keys, ...args.map(String));
    } catch (err) {
      const msg = (err as Error).message || '';
      if (msg.includes('NOSCRIPT')) {
        const reloaded = await client.script('LOAD', luaSource);
        sha = String(reloaded);
        this.scriptShas.set(name, sha);
        return await client.evalsha(sha, keys.length, ...keys, ...args.map(String));
      }
      throw err;
    }
  }

  async acquire(params: AcquireLockParams): Promise<AcquireLockResult> {
    const resourceId = normalizeLockResourceId(params.resourceId || '');
    if (!resourceId) {
      throw new InvalidLockInputError('resourceId cannot be empty.');
    }

    const strategy: LockStrategy =
      params.strategy && ALLOWED_STRATEGIES.has(params.strategy)
        ? params.strategy
        : 'SHARDED_TRIAD';

    const shardCount =
      params.shardCount !== undefined ? Math.floor(params.shardCount) : 4;
    if (!Number.isFinite(shardCount) || shardCount < 1 || shardCount > 256) {
      throw new InvalidLockInputError('shardCount must be an integer between 1 and 256.');
    }

    const ttlMs = params.ttlMs !== undefined ? Math.floor(params.ttlMs) : 12000;
    if (!Number.isFinite(ttlMs) || ttlMs < 50 || ttlMs > 600000) {
      throw new InvalidLockInputError('ttlMs must be an integer between 50 and 600000.');
    }

    const shardIdx = computeDeterministicShardId(resourceId, shardCount, {
      shardId: params.shardId,
      shardAlgo: params.shardAlgo,
    });
    const { lockKey, metaKey, shardLabel } = buildLockKeys(resourceId, shardIdx);
    const token =
      params.ownerToken && params.ownerToken.trim()
        ? params.ownerToken.trim()
        : generateLockOwnershipToken(params.actor);

    const client = await this.ensureClient();
    const startNs = process.hrtime.bigint();
    let acquired = false;

    try {
      if (strategy === 'EVALSHA') {
        const res = await this.evalLuaScript(client, 'acquire.lua', this.acquireLua, [lockKey], [
          token,
          ttlMs,
        ]);
        acquired = Number(res) === 1;
      } else {
        const setResult = await client.set(lockKey, token, 'PX', ttlMs, 'NX');
        acquired = setResult === 'OK';
      }
    } catch (err) {
      this.ready = false;
      this.lastError = (err as Error).message;
      throw new RedisUnavailableError(`Redis acquire failed: ${this.lastError}`);
    }

    const latencyMs = measureLatencyMs(startNs);

    if (acquired) {
      const nowMs = Date.now();
      const lockObj: ActiveLock = {
        key: lockKey,
        resourceId,
        shardId: shardLabel,
        strategy,
        clientId: token,
        acquiredAt: nowMs,
        expiresAt: nowMs + ttlMs,
        durationMax: ttlMs,
        latencyMs,
      };
      try {
        await client.set(metaKey, JSON.stringify(lockObj), 'PX', ttlMs);
      } catch (err) {
        this.ready = false;
        this.lastError = (err as Error).message;
        throw new RedisUnavailableError(`Redis lockmeta write failed: ${this.lastError}`);
      }
      return {
        acquired: true,
        key: lockKey,
        resourceId,
        shardId: shardLabel,
        strategy,
        clientId: token,
        latencyMs,
        ttlMs,
        lock: lockObj,
      };
    }

    let heldBy: string | undefined;
    try {
      const currentOwner = await client.get(lockKey);
      if (currentOwner) {
        heldBy = currentOwner;
      }
    } catch {
      // Ignore read miss on contention diagnostics
    }

    return {
      acquired: false,
      key: lockKey,
      resourceId,
      shardId: shardLabel,
      strategy,
      clientId: token,
      latencyMs,
      ttlMs,
      ...(heldBy ? { heldBy } : {}),
    };
  }

  async renew(params: RenewLockParams): Promise<RenewLockResult> {
    const key = (params.key || '').trim();
    const clientId = (params.clientId || '').trim();
    if (!key || !clientId) {
      throw new InvalidLockInputError('key and clientId are required to renew a lock.');
    }
    const ttlMs = params.ttlMs !== undefined ? Math.floor(params.ttlMs) : 12000;
    if (!Number.isFinite(ttlMs) || ttlMs < 50 || ttlMs > 600000) {
      throw new InvalidLockInputError('ttlMs must be an integer between 50 and 600000.');
    }

    const client = await this.ensureClient();
    const startNs = process.hrtime.bigint();
    let res: unknown;
    try {
      res = await this.evalLuaScript(client, 'renew.lua', this.renewLua, [key], [
        clientId,
        ttlMs,
      ]);
    } catch (err) {
      this.ready = false;
      this.lastError = (err as Error).message;
      throw new RedisUnavailableError(`Redis renew failed: ${this.lastError}`);
    }
    const latencyMs = measureLatencyMs(startNs);
    const renewed = Number(res) === 1;

    if (renewed) {
      const metaKey = metaKeyFromLockKey(key);
      try {
        const rawMeta = await client.get(metaKey);
        const nowMs = Date.now();
        let metaObj: ActiveLock;
        if (rawMeta) {
          metaObj = JSON.parse(rawMeta) as ActiveLock;
          metaObj.expiresAt = nowMs + ttlMs;
          metaObj.durationMax = ttlMs;
          metaObj.latencyMs = latencyMs;
        } else {
          const shardMatch = key.match(/:(b\d+)$/);
          metaObj = {
            key,
            resourceId: normalizeLockResourceId(key),
            shardId: shardMatch ? shardMatch[1] : 'b0',
            strategy: 'SHARDED_TRIAD',
            clientId,
            acquiredAt: nowMs,
            expiresAt: nowMs + ttlMs,
            durationMax: ttlMs,
            latencyMs,
          };
        }
        await client.set(metaKey, JSON.stringify(metaObj), 'PX', ttlMs);
      } catch (err) {
        this.ready = false;
        this.lastError = (err as Error).message;
        throw new RedisUnavailableError(`Redis lockmeta renew failed: ${this.lastError}`);
      }
    }

    return { renewed, key, ttlMs, latencyMs };
  }

  async statusOf(keyInput: string): Promise<LockStatusResponse & { latencyMs: number }> {
    const key = (keyInput || '').trim();
    if (!key) {
      throw new InvalidLockInputError('Lock key is required.');
    }
    const client = await this.ensureClient();
    const startNs = process.hrtime.bigint();
    let res: unknown;
    try {
      res = await this.evalLuaScript(client, 'status.lua', this.statusLua, [key], []);
    } catch (err) {
      this.ready = false;
      this.lastError = (err as Error).message;
      throw new RedisUnavailableError(`Redis status failed: ${this.lastError}`);
    }
    const latencyMs = measureLatencyMs(startNs);

    const arr = Array.isArray(res) ? res : [];
    const ownerRaw = typeof arr[0] === 'string' && arr[0].length > 0 ? arr[0] : undefined;
    const ttlRaw = typeof arr[1] === 'number' ? arr[1] : Number(arr[1] ?? -2);
    const held = Boolean(ownerRaw);

    let lock: ActiveLock | undefined;
    if (held) {
      try {
        const rawMeta = await client.get(metaKeyFromLockKey(key));
        if (rawMeta) {
          const parsed = JSON.parse(rawMeta) as ActiveLock;
          if (ttlRaw > 0) {
            parsed.expiresAt = Date.now() + ttlRaw;
          }
          lock = parsed;
        }
      } catch {
        // Reconstruct minimal metadata below if lockmeta missing
      }
      if (!lock && ownerRaw) {
        const shardMatch = key.match(/:(b\d+)$/);
        const nowMs = Date.now();
        const rem = ttlRaw > 0 ? ttlRaw : 0;
        lock = {
          key,
          resourceId: normalizeLockResourceId(key),
          shardId: shardMatch ? shardMatch[1] : 'b0',
          strategy: 'SHARDED_TRIAD',
          clientId: ownerRaw,
          acquiredAt: nowMs,
          expiresAt: nowMs + rem,
          durationMax: rem,
          latencyMs,
        };
      }
    }

    return {
      key,
      held,
      ...(ownerRaw ? { owner: ownerRaw } : {}),
      ttlMsRemaining: Number.isFinite(ttlRaw) ? ttlRaw : -2,
      ...(lock ? { lock } : {}),
      latencyMs,
    };
  }

  async release(params: ReleaseLockParams): Promise<ReleaseLockResult> {
    const key = (params.key || '').trim();
    if (!key) {
      throw new InvalidLockInputError('Lock key is required.');
    }
    const clientId = (params.clientId || '').trim();
    const forceAdmin = Boolean(params.forceAdmin);
    if (!forceAdmin && !clientId) {
      throw new InvalidLockInputError('clientId is required when forceAdmin is false.');
    }

    const client = await this.ensureClient();
    const metaKey = metaKeyFromLockKey(key);
    const startNs = process.hrtime.bigint();
    let released = false;

    try {
      if (forceAdmin && !clientId) {
        const deleted = await client.del(key, metaKey);
        released = deleted > 0;
      } else {
        const res = await this.evalLuaScript(client, 'release.lua', this.releaseLua, [key], [
          clientId,
        ]);
        released = Number(res) === 1;
        if (released) {
          await client.del(metaKey);
        }
      }
    } catch (err) {
      this.ready = false;
      this.lastError = (err as Error).message;
      throw new RedisUnavailableError(`Redis release failed: ${this.lastError}`);
    }

    const latencyMs = measureLatencyMs(startNs);
    return { released, key, latencyMs };
  }

  async listActiveLocks(): Promise<Record<string, ActiveLock>> {
    const client = await this.ensureClient();
    const keys: string[] = [];
    let cursor = '0';

    try {
      do {
        const [nextCursor, batch] = await client.scan(cursor, 'MATCH', 'lock:*', 'COUNT', 100);
        cursor = nextCursor;
        for (const k of batch) {
          keys.push(k);
        }
      } while (cursor !== '0');
    } catch (err) {
      this.ready = false;
      this.lastError = (err as Error).message;
      throw new RedisUnavailableError(`Redis SCAN failed: ${this.lastError}`);
    }

    if (keys.length === 0) {
      return {};
    }

    const pipeline = client.pipeline();
    for (const k of keys) {
      pipeline.get(k);
      pipeline.pttl(k);
      pipeline.get(metaKeyFromLockKey(k));
    }

    let results: Array<[Error | null, unknown]> | null;
    try {
      results = await pipeline.exec();
    } catch (err) {
      this.ready = false;
      this.lastError = (err as Error).message;
      throw new RedisUnavailableError(`Redis pipeline read failed: ${this.lastError}`);
    }

    if (!results) {
      return {};
    }

    const out: Record<string, ActiveLock> = {};
    const nowMs = Date.now();

    for (let i = 0; i < keys.length; i++) {
      const key = keys[i];
      const baseIdx = i * 3;
      const [ownerErr, ownerVal] = results[baseIdx] || [null, null];
      const [ttlErr, ttlVal] = results[baseIdx + 1] || [null, -2];
      const [metaErr, metaVal] = results[baseIdx + 2] || [null, null];

      if (ownerErr || typeof ownerVal !== 'string' || !ownerVal) continue;
      const ttlMs = !ttlErr && typeof ttlVal === 'number' ? ttlVal : -2;
      if (ttlMs === -2) continue;

      if (!metaErr && typeof metaVal === 'string' && metaVal) {
        try {
          const parsed = JSON.parse(metaVal) as ActiveLock;
          if (ttlMs > 0) {
            parsed.expiresAt = nowMs + ttlMs;
          }
          out[key] = parsed;
          continue;
        } catch {
          // fall through to reconstruction
        }
      }

      const shardMatch = key.match(/:(b\d+)$/);
      const rem = ttlMs > 0 ? ttlMs : 0;
      out[key] = {
        key,
        resourceId: normalizeLockResourceId(key),
        shardId: shardMatch ? shardMatch[1] : 'b0',
        strategy: 'SHARDED_TRIAD',
        clientId: ownerVal,
        acquiredAt: nowMs,
        expiresAt: nowMs + rem,
        durationMax: rem,
        latencyMs: 0,
      };
    }

    return out;
  }
}
