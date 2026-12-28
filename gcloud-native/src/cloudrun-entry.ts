/**
 * Google Cloud Run Native Entrypoint for Triad by Veklom.
 *
 * - Binds 0.0.0.0:$PORT (Cloud Run injects PORT=8080 by default).
 * - Trusts Google Front End (GFE) proxy headers so HTTPS origin & rate-limiting work accurately.
 * - Exposes Cloud Run startup/liveness probes (/healthz, /readyz) without bypassing Triad's
 *   fail-closed /api/health checks.
 */

import http from 'node:http';
import path from 'node:path';
import express from 'express';
import { createTriadApp } from '../../server.js';

async function main(): Promise<void> {
  process.env.NODE_ENV = process.env.NODE_ENV || 'production';
  process.env.TRIAD_TRUSTED_PROXIES =
    process.env.TRIAD_TRUSTED_PROXIES || '127.0.0.1/32,::1/128,10.0.0.0/8,169.254.0.0/16';

  const port = Number(process.env.PORT || '8080');
  const ctx = createTriadApp();
  void ctx.redisLocks.connect();
  void ctx.engineBridge.init();

  // Lightweight Cloud Run liveness probe
  ctx.app.get('/healthz', (_req, res) => {
    res.status(200).json({ status: 'alive', platform: 'google-cloud-run', region: process.env.CLOUD_RUN_REGION || 'northamerica-northeast1' });
  });

  // Cloud Run readiness probe (mirrors Redis + Rust core readiness)
  ctx.app.get('/readyz', (_req, res) => {
    const ready = ctx.redisLocks.status().ready && ctx.engineBridge.status().ready;
    res.status(ready ? 200 : 503).json({
      ready,
      redis: ctx.redisLocks.status().ready,
      core: ctx.engineBridge.status().ready,
    });
  });

  const distPath = path.resolve(process.cwd(), 'dist');
  ctx.app.use(express.static(distPath));
  ctx.app.get('*', (_req, res) => {
    res.sendFile(path.join(distPath, 'index.html'));
  });

  const server = http.createServer(ctx.app);
  server.listen(port, '0.0.0.0', () => {
    console.log(`Triad by Veklom (Google Cloud Run) listening on 0.0.0.0:${port}`);
  });

  const shutdown = async () => {
    server.close();
    await ctx.close();
    process.exit(0);
  };
  process.on('SIGINT', () => void shutdown());
  process.on('SIGTERM', () => void shutdown());
}

void main();
