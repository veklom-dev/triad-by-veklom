/**
 * Hardened Node.js Redis Lua Distributed Lock Module (Fail-Closed, Deterministic Sharding)
 * Library wrapper for ioredis v5.
 */
import Redis from 'ioredis';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export class RedisUnavailableError extends Error {
  constructor(message = 'Redis lock backend unavailable (fail-closed).') {
    super(message);
    this.name = 'RedisUnavailableError';
    this.code = 'REDIS_UNAVAILABLE';
  }
}

function loadScript(scriptName) {
  const candidates = [
    path.join(__dirname, '../../scripts', scriptName),
    path.join(__dirname, 'scripts', scriptName),
    path.join(process.cwd(), 'scripts', scriptName),
  ];
  for (const p of candidates) {
    if (fs.existsSync(p)) {
      return fs.readFileSync(p, 'utf8');
    }
  }
  throw new Error(`Required Lua script '${scriptName}' not found.`);
}

export function normalizeResourceId(resourceId) {
  return String(resourceId || '').trim().replace(/^lock:/, '').replace(/:b\d+$/, '');
}

export function fnv1a32(input) {
  let hash = 0x811c9dc5;
  const buf = Buffer.from(input, 'utf8');
  for (let i = 0; i < buf.length; i++) {
    hash ^= buf[i];
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash >>> 0;
}

export function deterministicShardKey(resourceId, shardCount = 4) {
  const norm = normalizeResourceId(resourceId);
  const count = Math.max(1, Math.floor(shardCount));
  const shardIdx = count <= 1 ? 0 : fnv1a32(norm) % count;
  return `lock:${norm}:b${shardIdx}`;
}

export function generateClientToken(actor = 'node') {
  const clean = String(actor).replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 24) || 'node';
  return `client:${clean}:${crypto.randomUUID()}`;
}

export class RedisLockManager {
  /**
   * @param {string} redisUrl Redis connection URL (redis:// or rediss://). Required (fail-closed).
   */
  constructor(redisUrl = process.env.REDIS_URL) {
    const trimmed = (redisUrl || '').trim();
    if (!trimmed) {
      throw new RedisUnavailableError('REDIS_URL is required (fail-closed, zero simulation fallback).');
    }
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'redis:' && parsed.protocol !== 'rediss:') {
      throw new RedisUnavailableError(`Unsupported Redis protocol '${parsed.protocol}'.`);
    }

    this.redis = new Redis(trimmed, {
      enableOfflineQueue: false,
      maxRetriesPerRequest: 1,
      connectTimeout: 2000,
      commandTimeout: 2000,
      ...(parsed.protocol === 'rediss:'
        ? { tls: { rejectUnauthorized: process.env.REDIS_TLS_REJECT_UNAUTHORIZED !== 'false' } }
        : {}),
    });
    this.redis.on('error', (err) => {
      console.error('[RedisLock] Connection error:', err.message);
    });
    this.registerLockCommands();
  }

  registerLockCommands() {
    this.redis.defineCommand('luaAcquire', {
      numberOfKeys: 1,
      lua: loadScript('acquire.lua'),
    });
    this.redis.defineCommand('luaRenew', {
      numberOfKeys: 1,
      lua: loadScript('renew.lua'),
    });
    this.redis.defineCommand('luaRelease', {
      numberOfKeys: 1,
      lua: loadScript('release.lua'),
    });
    this.redis.defineCommand('luaStatus', {
      numberOfKeys: 1,
      lua: loadScript('status.lua'),
    });
  }

  async ping() {
    try {
      const pong = await this.redis.ping();
      return pong === 'PONG';
    } catch {
      return false;
    }
  }

  async acquireLock(key, owner, ttlMs) {
    try {
      const res = await this.redis.luaAcquire(key, owner, ttlMs);
      return Number(res) === 1;
    } catch (err) {
      throw new RedisUnavailableError(`acquireLock failed: ${err.message}`);
    }
  }

  async renewLock(key, owner, ttlMs) {
    try {
      const res = await this.redis.luaRenew(key, owner, ttlMs);
      return Number(res) === 1;
    } catch (err) {
      throw new RedisUnavailableError(`renewLock failed: ${err.message}`);
    }
  }

  async releaseLock(key, owner) {
    try {
      const res = await this.redis.luaRelease(key, owner);
      return Number(res) === 1;
    } catch (err) {
      throw new RedisUnavailableError(`releaseLock failed: ${err.message}`);
    }
  }

  async getLockStatus(key) {
    try {
      const [owner, ttl] = await this.redis.luaStatus(key);
      const isLocked = Boolean(owner);
      return {
        isLocked,
        owner: isLocked ? owner : null,
        ttlRemainingMs: typeof ttl === 'number' ? ttl : Number(ttl ?? -2),
      };
    } catch (err) {
      throw new RedisUnavailableError(`getLockStatus failed: ${err.message}`);
    }
  }

  async disconnect() {
    await this.redis.quit();
  }
}
