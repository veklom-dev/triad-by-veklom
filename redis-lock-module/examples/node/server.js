/**
 * Hardened Node.js Express server demonstrating fail-closed distributed Redis locking
 * with deterministic sharding, CSPRNG ownership tokens, and authenticated telemetry.
 */
import crypto from 'node:crypto';
import express from 'express';
import axios from 'axios';
import {
  RedisLockManager,
  RedisUnavailableError,
  deterministicShardKey,
  generateClientToken,
} from './redisLock.js';

const app = express();
const PORT = Number(process.env.NODE_PORT || 3005);
const REDIS_URL = (process.env.REDIS_URL || '').trim();
const TELEMETRY_URL = process.env.TELEMETRY_URL || 'http://127.0.0.1:3000/api/logs';
const TRIAD_API_TOKEN = (process.env.TRIAD_API_TOKEN || '').trim();
const EXAMPLE_AUTH_TOKEN = (process.env.EXAMPLE_AUTH_TOKEN || TRIAD_API_TOKEN).trim();

app.disable('x-powered-by');
app.use(express.json({ limit: '64kb' }));

let lockManager = null;
if (REDIS_URL) {
  try {
    lockManager = new RedisLockManager(REDIS_URL);
  } catch (err) {
    console.error(`[NodeServer] Redis initialization failed (fail-closed): ${err.message}`);
    lockManager = null;
  }
} else {
  console.error('[NodeServer] REDIS_URL is unset. Lock endpoints will fail closed with HTTP 503.');
}

function constantTimeTokenMatch(a, b) {
  const ha = crypto.createHash('sha256').update(a).digest();
  const hb = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(ha, hb);
}

function requireBearerAuth(req, res) {
  if (!EXAMPLE_AUTH_TOKEN) {
    res.status(503).json({
      error: 'EXAMPLE_AUTH_TOKEN / TRIAD_API_TOKEN not configured (fail-closed).',
    });
    return null;
  }
  const header = req.headers.authorization || '';
  if (!header.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Bearer authentication required.' });
    return null;
  }
  const token = header.slice(7).trim();
  if (!token || !constantTimeTokenMatch(token, EXAMPLE_AUTH_TOKEN)) {
    res.status(401).json({ error: 'Invalid Bearer token.' });
    return null;
  }
  return token;
}

async function reportTelemetry(key, type, latencyMs, clientToken, message, callerBearer) {
  const bearer = TRIAD_API_TOKEN || callerBearer;
  if (!bearer) return;
  try {
    await axios.post(
      TELEMETRY_URL,
      {
        key,
        operation: 'EVALSHA',
        type,
        latency: Number(latencyMs.toFixed(2)),
        clientId: clientToken,
        message: `[Node/Express Module] ${message}`,
      },
      {
        timeout: 800,
        headers: { Authorization: `Bearer ${bearer}` },
      }
    );
  } catch {
    // Telemetry sink unreachable; primary Redis lock correctness unaffected
  }
}

app.post('/api/checkout', async (req, res) => {
  const callerBearer = requireBearerAuth(req, res);
  if (!callerBearer) return;

  if (!lockManager || !(await lockManager.ping())) {
    return res.status(503).json({
      success: false,
      code: 'REDIS_UNAVAILABLE',
      error: 'Redis distributed lock backend unavailable (fail-closed).',
    });
  }

  const { userId, sku, amount, shardCount = 4 } = req.body || {};
  if (!userId || !sku) {
    return res.status(400).json({ error: 'Missing userId or sku.' });
  }

  const lockKey = deterministicShardKey(`checkout_tx:${userId}:${sku}`, Number(shardCount) || 4);
  const clientToken = generateClientToken('node');
  const lockTtlMs = 15000;
  const startNs = process.hrtime.bigint();

  let isAcquired;
  try {
    isAcquired = await lockManager.acquireLock(lockKey, clientToken, lockTtlMs);
  } catch (err) {
    if (err instanceof RedisUnavailableError) {
      return res.status(503).json({ success: false, code: err.code, error: err.message });
    }
    return res.status(500).json({ success: false, error: err.message });
  }

  const elapsedMs = Number(process.hrtime.bigint() - startNs) / 1_000_000;
  if (!isAcquired) {
    const failMessage = `Checkout collision prevented for user '${userId}' on '${lockKey}'.`;
    await reportTelemetry(lockKey, 'failed', elapsedMs, clientToken, failMessage, callerBearer);
    return res.status(409).json({
      success: false,
      collision: true,
      resourceKey: lockKey,
      message: failMessage,
    });
  }

  await reportTelemetry(
    lockKey,
    'success',
    elapsedMs,
    clientToken,
    `Exclusive checkout lock held by '${clientToken}'.`,
    callerBearer
  );

  try {
    const renewed = await lockManager.renewLock(lockKey, clientToken, 10000);
    const txId = `tx_${crypto.randomUUID()}`;
    return res.json({
      success: true,
      transactionId: txId,
      chargedAmount: Number(amount) || 49.99,
      lockKey,
      lockOwner: clientToken,
      renewed,
    });
  } catch (err) {
    if (err instanceof RedisUnavailableError) {
      return res.status(503).json({ success: false, code: err.code, error: err.message });
    }
    return res.status(500).json({ success: false, error: err.message });
  } finally {
    const totalMs = Number(process.hrtime.bigint() - startNs) / 1_000_000;
    try {
      const released = await lockManager.releaseLock(lockKey, clientToken);
      if (released) {
        await reportTelemetry(
          lockKey,
          'expired',
          totalMs,
          clientToken,
          `Lock released cleanly by owner '${clientToken}'.`,
          callerBearer
        );
      }
    } catch {
      // Lock TTL remains bounded by lockTtlMs
    }
  }
});

app.get('/api/lock-status', async (req, res) => {
  const { key } = req.query;
  if (typeof key !== 'string' || !key.trim()) {
    return res.status(400).json({ error: 'Missing key parameter.' });
  }
  if (!lockManager || !(await lockManager.ping())) {
    return res.status(503).json({
      code: 'REDIS_UNAVAILABLE',
      error: 'Redis lock backend unavailable (fail-closed).',
    });
  }
  try {
    const status = await lockManager.getLockStatus(key.trim());
    return res.json(status);
  } catch (err) {
    if (err instanceof RedisUnavailableError) {
      return res.status(503).json({ code: err.code, error: err.message });
    }
    return res.status(500).json({ error: err.message });
  }
});

app.listen(PORT, '127.0.0.1', () => {
  console.log(`[NodeExample] Listening on http://127.0.0.1:${PORT}`);
});
