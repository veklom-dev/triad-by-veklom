import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';
import dotenv from 'dotenv';
import express from 'express';
import { createServer as createViteServer } from 'vite';
import type {
  ActiveLock,
  AuditRecord,
  CustomAuditThresholds,
  IsmBaselineProfile,
  LicenseState,
  LogEntry,
  McpTraceEntry,
  OnboardingPreflightStatus,
  ProductFace,
  RingBufferSlot,
  SekedMatrixVerificationReport,
  SekedRuleProfile,
  SimulationTick,
  SpatialNodeState,
  StreamEventFrame,
  TelemetryStepRequest,
  TelemetryStepResponse,
  TriadMetricsSnapshot,
} from './src/types/triad.js';
import {
  ISM_BASELINE_LABEL,
  LIFECYCLE_STAGES,
  TRIAD_OPERATION_CATALOG,
} from './src/lib/triadApiCliSpec.js';
import {
  deriveSekedPrimitivesFromTelemetry,
  sanitizeSekedPrimitives,
} from './src/engine/sekedKernel.js';
import type { KeyProvider } from './server/types.js';
import { getGlobalKeyProvider, initGlobalKeyProvider } from './server/kms.js';
import { SlidingWindowRateLimiter } from './server/rateLimit.js';
import {
  UNPROVISIONED_LICENSE_STATE,
  authenticateOperator,
  claimInitialOperator,
  constantTimeStringEqual,
  getAuthenticatedOperator,
  getClientIp,
  getEnvAdminPasscode,
  isAllowedOrigin,
  isAuthConfigured,
  licenseGrantToState,
  licenseStateToStatus,
  parseTrustedProxies,
  requireOperatorAuth,
  resolveTrustedHostAndProto,
  revokeOperatorToken,
  signOperatorToken,
  issueSignedLicenseToken,
  verifySignedLicenseToken,
} from './server/auth.js';
import {
  ALLOWED_ISM_PROFILES,
  authorizeAuditOverride,
  clampNumber,
  detectInjectionPayload,
  normalizeResourceName,
  runThreePersonaAudit,
  sanitizeKey,
  sanitizeText,
  sha256Hex,
  verifyAuditChain,
  verifyAuditChainDetailed,
} from './server/auditLedger.js';
import { getComplianceStatus } from './server/ismCompliance.js';
import {
  AUDIT_GENESIS_HASH,
  appendLogToDb,
  flushTransientDbTables,
  getAuditsPaginatedFromDb,
  getLicenseGrantFromDb,
  getWorkspaceState,
  loadLatestSeked100kReportFromDb,
  loadLogsFromDb,
  loadMcpTracesFromDb,
  loadQuarantinedFromDb,
  saveLicenseGrantToDb,
  saveMcpTraceToDb,
  saveSeked100kReportToDb,
  saveWorkspaceState,
  verifyDatabaseHealth,
} from './server/db.js';
import {
  attachDiscoveryHeaders,
  registerDiscoveryRoutes,
} from './server/discovery.js';
import {
  InvalidLockInputError,
  RedisLockService,
  RedisUnavailableError,
  type LockStrategy,
} from './server/redisLocks.js';
import {
  CoreInvalidRequestError,
  CoreUnavailableError,
  TriadCoreBridge,
} from './server/engineBridge.js';

const MAX_SSE_CLIENTS = 50;
const ALLOWED_LOG_TYPES = new Set<LogEntry['type']>([
  'info',
  'success',
  'failed',
  'expired',
  'system',
  'warn',
]);
const ALLOWED_FACES = new Set<ProductFace>(['swarm', 'fintech', 'spatial', 'audit', 'ingest']);

export interface TriadAppOptions {
  kms?: KeyProvider;
  redisLocks?: RedisLockService;
  engineBridge?: TriadCoreBridge;
  initialLicenseState?: LicenseState;
  /** Test-harness-only opt-in for audit fault injection; always false in production. */
  allowFaultInjection?: boolean;
}

export interface TriadAppContext {
  app: express.Express;
  redisLocks: RedisLockService;
  engineBridge: TriadCoreBridge;
  rateLimiter: SlidingWindowRateLimiter;
  close: () => Promise<void>;
}

export function parseServerPort(rawPort: string | undefined = process.env.PORT): number {
  if (rawPort === undefined || rawPort.trim() === '') {
    return 7000;
  }
  const trimmed = rawPort.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(`Invalid PORT '${rawPort}': expected integer in 1..65535.`);
  }
  const parsed = Number(trimmed);
  if (!Number.isInteger(parsed) || parsed < 1 || parsed > 65535) {
    throw new Error(`Invalid PORT '${rawPort}': must be within 1..65535.`);
  }
  return parsed;
}

function nowIso(): string {
  return new Date().toISOString();
}

function hydrateInitialLicenseState(override?: LicenseState): LicenseState {
  if (override) return override;
  const grant = getLicenseGrantFromDb();
  if (grant) {
    const expMs = Date.parse(grant.expiresAt);
    if (Number.isFinite(expMs) && expMs > Date.now()) {
      return licenseGrantToState(grant);
    }
  }
  return UNPROVISIONED_LICENSE_STATE;
}

export function createTriadApp(options: TriadAppOptions = {}): TriadAppContext {
  const resolveKms = (): KeyProvider => options.kms || getGlobalKeyProvider();
  const redisLocks = options.redisLocks || new RedisLockService(process.env.REDIS_URL);
  const engineBridge = options.engineBridge || new TriadCoreBridge();
  const rateLimiter = new SlidingWindowRateLimiter(10_000, 128);
  const trustedProxies = parseTrustedProxies();

  // Hydrate persisted state cleanly with ZERO fake/simulated seed data
  const persistedWorkspace = getWorkspaceState();
  let serverLicenseState: LicenseState = hydrateInitialLicenseState(options.initialLicenseState);
  let serverDagRoot = persistedWorkspace?.dagRootHash || AUDIT_GENESIS_HASH;
  let cumulativeAcquires = persistedWorkspace?.cumulativeAcquires ?? 0;
  let cumulativeSuccesses = persistedWorkspace?.cumulativeSuccesses ?? 0;
  let cumulativeFailures = persistedWorkspace?.cumulativeFailures ?? 0;
  let cumulativeExpirations = persistedWorkspace?.cumulativeExpirations ?? 0;

  let serverLogs: LogEntry[] = loadLogsFromDb(300);
  let serverHistory: SimulationTick[] = [];
  let serverMcpTraces: McpTraceEntry[] = loadMcpTracesFromDb(20);
  let lastSeked100kReport: SekedMatrixVerificationReport | null = loadLatestSeked100kReportFromDb();
  let serverNodeSnapshots: SpatialNodeState[] = [];
  let serverRingBuffer: RingBufferSlot[] = [];
  let serverMetrics: TriadMetricsSnapshot = {
    dagRootHash: serverDagRoot,
    totalHashEvaluations: 0,
    hashesExecuted: 0,
    hashesSkipped: 0,
    hashSkipPct: 100,
    bandwidthReductionPct: 0,
    packetsSuppressed: 0,
    packetsTransmitted: 0,
    droppedAmbientCount: 0,
    resetEventsCount: 0,
    decayLockoutCount: 0,
    ringBufferCapacity: 24,
    ringBufferUsed: 0,
    shardedAvgLatencyMs: 0,
    evalshaAvgLatencyMs: 0,
  };

  const quarantinedResources = new Set<string>(loadQuarantinedFromDb());
  const sseClients = new Set<express.Response>();

  function persistWorkspace(): void {
    saveWorkspaceState({
      licenseKey: serverLicenseState.licenseKey,
      dagRootHash: serverDagRoot,
      cumulativeAcquires,
      cumulativeSuccesses,
      cumulativeFailures,
      cumulativeExpirations,
    });
  }

  function pushServerLog(entry: LogEntry): void {
    serverLogs.push(entry);
    if (serverLogs.length > 300) {
      serverLogs.shift();
    }
    appendLogToDb(entry);
  }

  function broadcastSseEvent(
    eventType: StreamEventFrame['eventType'],
    summary: string,
    payload: Record<string, unknown>
  ): void {
    if (sseClients.size === 0) return;
    const frame: StreamEventFrame = {
      id: `sse-${crypto.randomUUID()}`,
      timestamp: nowIso(),
      eventType,
      dagRootHash: serverDagRoot,
      summary,
      payload,
    };
    const dataStr = `event: ${eventType}\ndata: ${JSON.stringify(frame)}\n\n`;
    for (const client of sseClients) {
      try {
        client.write(dataStr);
      } catch {
        sseClients.delete(client);
      }
    }
  }

  function recordHistoryLatencySample(
    latencyNum: number,
    strategy: NonNullable<LogEntry['strategy']>,
    outcome: 'success' | 'failed' | 'other'
  ): void {
    const timeLabelStr = new Date().toLocaleTimeString([], { hour12: false });
    let activeTick = serverHistory.find((t) => t.timeLabel === timeLabelStr);
    if (!activeTick) {
      activeTick = {
        timeLabel: timeLabelStr,
        successes: 0,
        failures: 0,
        avgLatency: latencyNum,
        minLatency: latencyNum,
        maxLatency: latencyNum,
        totalRequests: 0,
        p95Latency: latencyNum,
        shardedLatency: strategy === 'EVALSHA' ? serverMetrics.shardedAvgLatencyMs : latencyNum,
        evalshaLatency: strategy === 'EVALSHA' ? latencyNum : serverMetrics.evalshaAvgLatencyMs,
        hashSkipRate: serverMetrics.hashSkipPct,
        bandwidthReductionPct: serverMetrics.bandwidthReductionPct,
      };
      serverHistory.push(activeTick);
      if (serverHistory.length > 40) {
        serverHistory.shift();
      }
    }

    activeTick.totalRequests++;
    if (outcome === 'success') activeTick.successes++;
    if (outcome === 'failed') activeTick.failures++;

    const currentTotal = activeTick.totalRequests;
    if (currentTotal === 1) {
      activeTick.avgLatency = latencyNum;
      activeTick.minLatency = latencyNum;
      activeTick.maxLatency = latencyNum;
      activeTick.p95Latency = latencyNum;
    } else {
      activeTick.avgLatency = parseFloat(
        ((activeTick.avgLatency * (currentTotal - 1) + latencyNum) / currentTotal).toFixed(2)
      );
      activeTick.minLatency = parseFloat(Math.min(activeTick.minLatency, latencyNum).toFixed(2));
      activeTick.maxLatency = parseFloat(Math.max(activeTick.maxLatency, latencyNum).toFixed(2));
      activeTick.p95Latency = parseFloat(
        Math.max(activeTick.p95Latency, latencyNum).toFixed(2)
      );
    }

    if (strategy === 'EVALSHA') {
      activeTick.evalshaLatency = latencyNum;
      serverMetrics.evalshaAvgLatencyMs = latencyNum;
    } else if (strategy === 'SHARDED_TRIAD' || strategy === 'SET_NX_PX') {
      activeTick.shardedLatency = latencyNum;
      serverMetrics.shardedAvgLatencyMs = latencyNum;
    }
  }

  const app = express();
  app.disable('x-powered-by');

  // Security headers, strict CSP (zero 'unsafe-inline' scripts in prod, zero external font CDNs), trusted-proxy CORS
  app.use((req, res, next) => {
    const origin = req.headers.origin;
    const { host, proto } = resolveTrustedHostAndProto(req, trustedProxies);
    const isProd = process.env.NODE_ENV === 'production';

    const isAgentBox = req.path.startsWith('/agent-box') || req.path === '/triad-live-demo.html';
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', isAgentBox ? 'SAMEORIGIN' : 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    res.setHeader(
      'Content-Security-Policy',
      isAgentBox
        ? "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' https://cdnjs.cloudflare.com https://cdn.jsdelivr.net https://unpkg.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data: blob:; frame-src 'self' blob: data:; connect-src 'self' ws: wss: https://sepolia.base.org; object-src 'none'; base-uri 'self'; form-action 'self'"
        : isProd
          ? "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data: blob:; frame-src 'self'; connect-src 'self' ws: wss: https://sepolia.base.org; object-src 'none'; base-uri 'self'; form-action 'self'"
          : "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data: blob:; frame-src 'self'; connect-src 'self' ws: wss: https://sepolia.base.org; object-src 'none'; base-uri 'self'; form-action 'self'"
    );
    if (proto === 'https') {
      res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    }
    res.setHeader('Vary', 'Origin');

    if (origin && isAllowedOrigin(origin, host)) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader(
        'Access-Control-Allow-Headers',
        'Origin, X-Requested-With, Content-Type, Accept, Authorization, X-Lock-Owner'
      );
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');
    } else if (origin && req.method !== 'GET' && req.method !== 'HEAD') {
      res.status(403).json({ error: 'Origin not permitted for state-changing request.' });
      return;
    }

    if (req.method === 'OPTIONS') {
      res.sendStatus(204);
      return;
    }
    next();
  });

  app.use(express.json({ limit: '256kb' }));
  app.use(
    (err: unknown, _req: express.Request, res: express.Response, next: express.NextFunction) => {
      if (err instanceof SyntaxError) {
        res.status(400).json({ error: 'Malformed JSON request payload.' });
        return;
      }
      next(err);
    }
  );

  // One-way M2M & Crawler Discovery Billboards (strictly GET/HEAD, zero secrets)
  app.use(attachDiscoveryHeaders);
  registerDiscoveryRoutes(app);

  // Bounded sliding-window rate limiter on /api using trusted-proxy-hardened getClientIp
  app.use('/api', (req, res, next) => {
    const ip = getClientIp(req, trustedProxies);
    const decision = rateLimiter.check(`api:${ip}`, 180, 60_000);
    if (!decision.allowed) {
      res.setHeader('Retry-After', String(decision.retryAfterSec));
      res.status(429).json({ error: 'API rate limit exceeded. Try again shortly.' });
      return;
    }
    next();
  });

  // --- ONBOARDING PREFLIGHT ---
  app.get('/api/onboard/preflight', async (_req, res) => {
    let kmsHealth;
    try {
      kmsHealth = resolveKms().health();
    } catch {
      kmsHealth = {
        provider: 'env-kms' as const,
        ready: false,
        fipsOrHsmBacked: false,
        keyIds: {
          session_hmac: 'unconfigured',
          license_verify: 'unconfigured',
          audit_hmac: 'unconfigured',
        },
      };
    }

    const redisOk = await redisLocks.connectAndPing();
    const redisSt = redisLocks.status();
    const dbHealth = verifyDatabaseHealth();
    let coreOk = engineBridge.status().ready;
    if (!coreOk) {
      coreOk = await engineBridge.init();
    } else {
      try {
        await engineBridge.health();
      } catch {
        coreOk = false;
      }
    }
    const coreSt = engineBridge.status();

    const ready =
      kmsHealth.ready &&
      redisOk &&
      dbHealth.status === 'ok' &&
      coreOk;

    const payload: OnboardingPreflightStatus = {
      ready,
      kms: {
        provider: kmsHealth.provider,
        ready: kmsHealth.ready,
        fipsOrHsmBacked: kmsHealth.fipsOrHsmBacked,
        keyIds: kmsHealth.keyIds,
      },
      redis: {
        ready: redisSt.ready,
        configured: redisSt.configured,
        ...(redisSt.error ? { error: redisSt.error } : {}),
      },
      sqlite: {
        ready: dbHealth.status === 'ok',
        journalMode: dbHealth.journalMode,
        schemaVersion: dbHealth.schemaVersion,
        integrityCheck: dbHealth.integrityCheck,
      },
      coreEngine: {
        ready: coreSt.ready,
        ...(coreSt.binaryPath ? { binaryPath: coreSt.binaryPath } : {}),
        ...(coreSt.protocolVersion ? { protocolVersion: coreSt.protocolVersion } : {}),
        ...(coreSt.error ? { error: coreSt.error } : {}),
      },
      operatorAuthConfigured: isAuthConfigured(),
      envManagedAuth: getEnvAdminPasscode().length > 0,
      licenseProvisioned: serverLicenseState.tier !== 'unprovisioned',
      licenseTier: serverLicenseState.tier,
      checkedAt: nowIso(),
    };

    return res.status(ready ? 200 : 503).json(payload);
  });

  // --- OPERATOR AUTHENTICATION ENDPOINTS (scrypt + KMS HMAC-SHA256 Bearer) ---
  app.get('/api/auth/status', async (req, res) => {
    let claims = null;
    try {
      claims = await getAuthenticatedOperator(req, resolveKms());
    } catch {
      claims = null;
    }
    return res.json({
      configured: isAuthConfigured(),
      envManaged: getEnvAdminPasscode().length > 0,
      authenticated: claims !== null,
      operatorId: claims?.sub || null,
    });
  });

  app.post('/api/auth/setup', async (req, res) => {
    const ip = getClientIp(req, trustedProxies);
    const limit = rateLimiter.check(`auth:${ip}`, 8, 60_000);
    if (!limit.allowed) {
      res.setHeader('Retry-After', String(limit.retryAfterSec));
      return res
        .status(429)
        .json({ error: 'Too many authentication attempts. Wait before retrying.' });
    }

    const passcode = typeof req.body?.passcode === 'string' ? req.body.passcode : '';
    const operatorId = sanitizeKey(req.body?.operatorId, 'operator-admin', 48);

    const claimResult = await claimInitialOperator(operatorId, passcode);
    if (!claimResult.ok) {
      return res.status(claimResult.status).json({ error: claimResult.error });
    }

    const kms = resolveKms();
    const token = await signOperatorToken(operatorId, kms);
    pushServerLog({
      id: `auth-claim-${crypto.randomUUID()}`,
      timestamp: nowIso(),
      type: 'system',
      operation: 'AUTH-CLAIM',
      key: operatorId,
      strategy: 'SYSTEM',
      message: `Initial operator credential claimed by '${operatorId}' (scrypt salted hash persisted server-side).`,
    });

    return res.json({
      token,
      status: {
        configured: true,
        envManaged: false,
        authenticated: true,
        operatorId,
      },
    });
  });

  app.post('/api/auth/login', async (req, res) => {
    const ip = getClientIp(req, trustedProxies);
    const limit = rateLimiter.check(`auth:${ip}`, 8, 60_000);
    if (!limit.allowed) {
      res.setHeader('Retry-After', String(limit.retryAfterSec));
      return res
        .status(429)
        .json({ error: 'Too many sign-in attempts. Wait before retrying.' });
    }

    const passcode = typeof req.body?.passcode === 'string' ? req.body.passcode : '';
    const operatorId = sanitizeKey(req.body?.operatorId, 'operator-admin', 48);
    const kms = resolveKms();
    const authRes = await authenticateOperator(operatorId, passcode, kms);

    if (!authRes.ok) {
      if (authRes.retryAfterSec) {
        res.setHeader('Retry-After', String(authRes.retryAfterSec));
      }
      pushServerLog({
        id: `auth-fail-${crypto.randomUUID()}`,
        timestamp: nowIso(),
        type: 'warn',
        operation: 'AUTH-DENY',
        key: operatorId,
        strategy: 'SYSTEM',
        message: `Rejected operator sign-in attempt for '${operatorId}' (status ${authRes.status}).`,
      });
      return res.status(authRes.status).json({ error: authRes.error });
    }

    pushServerLog({
      id: `auth-ok-${crypto.randomUUID()}`,
      timestamp: nowIso(),
      type: 'system',
      operation: 'AUTH-OK',
      key: authRes.operatorId,
      strategy: 'SYSTEM',
      message: `Operator '${authRes.operatorId}' authenticated via KMS-signed Bearer session.`,
    });

    return res.json({
      token: authRes.token,
      status: {
        configured: true,
        envManaged: authRes.envManaged,
        authenticated: true,
        operatorId: authRes.operatorId,
      },
    });
  });

  app.post('/api/auth/logout', async (req, res) => {
    const kms = resolveKms();
    const claims = await requireOperatorAuth(req, res, kms);
    if (!claims) return;

    revokeOperatorToken(claims);
    pushServerLog({
      id: `auth-rev-${crypto.randomUUID()}`,
      timestamp: nowIso(),
      type: 'system',
      operation: 'AUTH-REVOKE',
      key: claims.sub,
      strategy: 'SYSTEM',
      message: `Operator session revoked for '${claims.sub}' (jti=${claims.jti}).`,
    });

    return res.json({ authenticated: false, revokedJti: claims.jti });
  });

  // --- KMS-SIGNED LICENSE VALIDATION ENDPOINTS (Zero Hardcoded Catalog) ---
  app.get('/api/license/status', (_req, res) => {
    return res.json({
      ...licenseStateToStatus(serverLicenseState),
      license: serverLicenseState,
    });
  });

  app.post('/api/license/validate', async (req, res) => {
    try {
      const kms = resolveKms();
      let activatedBy = 'initial-onboarding';

      if (isAuthConfigured()) {
        const claims = await requireOperatorAuth(req, res, kms);
        if (!claims) return;
        activatedBy = claims.sub;
      }

      const rawToken = sanitizeText(
        req.body?.signedToken ?? req.body?.token ?? req.body?.licenseKey,
        '',
        4096
      );
      if (!rawToken) {
        return res.status(400).json({
          valid: false,
          error: 'A KMS-signed license entitlement token is required.',
        });
      }

      const verified = await verifySignedLicenseToken(rawToken, activatedBy, kms);
      if (!verified.valid) {
        return res.status(400).json({
          valid: false,
          error: verified.error,
        });
      }

      saveLicenseGrantToDb(verified.grant);
      serverLicenseState = verified.licenseState;
      persistWorkspace();

      pushServerLog({
        id: `license-act-${crypto.randomUUID()}`,
        timestamp: nowIso(),
        type: 'system',
        operation: 'LICENSE-ACTIVATE',
        key: verified.grant.tokenId,
        strategy: 'SYSTEM',
        message: `Activated KMS-signed license '${verified.grant.tier}' (${verified.grant.tokenId}) by '${activatedBy}'.`,
      });

      return res.json({
        valid: true,
        license: serverLicenseState,
        status: licenseStateToStatus(serverLicenseState),
      });
    } catch (err) {
      return res.status(400).json({
        valid: false,
        error: `Invalid or malformed license entitlement request: ${(err as Error).message}`,
      });
    }
  });

  // 1-Click Free Sandbox Provisioning (developer_free tier only; zero privilege escalation)
  app.post('/api/onboard/sandbox', async (_req, res) => {
    try {
      if (serverLicenseState.tier !== 'unprovisioned' && serverLicenseState.tier !== 'developer_free') {
        return res.json({
          valid: true,
          alreadyProvisioned: true,
          license: serverLicenseState,
          status: licenseStateToStatus(serverLicenseState),
        });
      }
      const kms = resolveKms();
      const nowSec = Math.floor(Date.now() / 1000);
      const token = await issueSignedLicenseToken(
        {
          jti: `sandbox-${crypto.randomUUID()}`,
          tier: 'developer_free',
          label: 'VEKLOM Sovereign Free Sandbox',
          unlockedFaces: ['swarm', 'fintech', 'spatial', 'audit', 'ingest'],
          maxNodes: 24,
          shardCount: 4,
          mcpEnabled: false,
          customAuditRules: false,
          iss: 'triad-sandbox-onboard',
          iat: nowSec,
          exp: nowSec + 7 * 24 * 3600,
        },
        kms
      );
      const verified = await verifySignedLicenseToken(token, 'sandbox-1click', kms);
      if (!verified.valid) {
        return res.status(500).json({ valid: false, error: verified.error });
      }
      saveLicenseGrantToDb(verified.grant);
      serverLicenseState = verified.licenseState;
      persistWorkspace();
      pushServerLog({
        id: `sandbox-act-${crypto.randomUUID()}`,
        timestamp: nowIso(),
        type: 'system',
        operation: 'SANDBOX-ACTIVATE',
        key: verified.grant.tokenId,
        strategy: 'SYSTEM',
        message: `Activated 1-click Free Sandbox (${verified.grant.tokenId}, 24 nodes, 4 shards).`,
      });
      return res.json({
        valid: true,
        license: serverLicenseState,
        status: licenseStateToStatus(serverLicenseState),
      });
    } catch (err) {
      return res.status(500).json({
        valid: false,
        error: `Sandbox provisioning failed: ${(err as Error).message}`,
      });
    }
  });

  // --- LIVE SERVER-SENT EVENTS (SSE) STREAM ---
  app.get('/api/stream', async (req, res) => {
    if (sseClients.size >= MAX_SSE_CLIENTS) {
      return res.status(503).json({ error: 'Maximum concurrent SSE stream capacity reached.' });
    }
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders?.();

    sseClients.add(res);

    let activeLocksCount = 0;
    try {
      if (redisLocks.status().ready) {
        activeLocksCount = Object.keys(await redisLocks.listActiveLocks()).length;
      }
    } catch {
      activeLocksCount = 0;
    }

    const initialFrame: StreamEventFrame = {
      id: `sse-init-${crypto.randomUUID()}`,
      timestamp: nowIso(),
      eventType: 'triad_frame',
      dagRootHash: serverDagRoot,
      summary: `Connected to Triad SSE bus · ${activeLocksCount} active Redis leases`,
      payload: {
        activeLocksCount,
        cumulativeAcquires,
        shardedAvgMs: serverMetrics.shardedAvgLatencyMs,
        hashSkipPct: serverMetrics.hashSkipPct,
        nodesSampled: serverNodeSnapshots.length,
      },
    };
    res.write(`event: triad_frame\ndata: ${JSON.stringify(initialFrame)}\n\n`);

    req.on('close', () => {
      sseClients.delete(res);
    });
    return;
  });

  // --- STRIPE BILLING STATUS, CHECKOUT & SIGNED WEBHOOK (ENV-CONFIGURED) ---
  app.get('/api/billing/status', (_req, res) => {
    const stripeKeySet = Boolean((process.env.STRIPE_SECRET_KEY || '').trim());
    const webhookSet = Boolean((process.env.STRIPE_WEBHOOK_SECRET || '').trim());
    const proSeat = (process.env.STRIPE_PRICE_PRO_SEAT || process.env.STRIPE_PRICE_PRO || '').trim();
    const proTeam = (process.env.STRIPE_PRICE_PRO_TEAM || process.env.STRIPE_PRICE_SCALE || '').trim();
    const enterprise = (process.env.STRIPE_PRICE_ENTERPRISE || '').trim();
    res.json({
      schema: 'veklom.triad-billing-status.v1',
      mode: (process.env.STRIPE_SECRET_KEY || '').startsWith('sk_live_') ? 'live' : 'test',
      stripeConfigured: stripeKeySet,
      webhookConfigured: webhookSet,
      tiers: [
        { id: 'free', name: 'VEKLOM Sovereign Free', priceId: (process.env.STRIPE_PRICE_FREE || '').trim() || null, configured: true },
        { id: 'pro_seat', name: 'VEKLOM Pro Team (Seat)', priceId: proSeat || null, configured: Boolean(proSeat) },
        { id: 'pro_team', name: 'VEKLOM Pro Team (Bundle)', priceId: proTeam || null, configured: Boolean(proTeam) },
        { id: 'enterprise', name: 'VEKLOM Sovereign Enterprise', priceId: enterprise || null, configured: Boolean(enterprise) },
      ],
      webhookPaths: ['/api/stripe/webhook', '/api/billing/webhook'],
    });
  });

  app.post('/api/billing/checkout', async (req, res) => {
    const stripeKey = (process.env.STRIPE_SECRET_KEY || '').trim();
    if (!stripeKey) {
      return res.status(503).json({
        error: 'Stripe billing not yet configured on this node (set STRIPE_SECRET_KEY and STRIPE_PRICE_* in .env).',
      });
    }
    const tier = String(req.body?.tier || 'pro_seat').toLowerCase();
    const priceMap: Record<string, string | undefined> = {
      pro: process.env.STRIPE_PRICE_PRO_SEAT || process.env.STRIPE_PRICE_PRO,
      pro_seat: process.env.STRIPE_PRICE_PRO_SEAT || process.env.STRIPE_PRICE_PRO,
      scale: process.env.STRIPE_PRICE_PRO_TEAM || process.env.STRIPE_PRICE_SCALE,
      pro_team: process.env.STRIPE_PRICE_PRO_TEAM || process.env.STRIPE_PRICE_SCALE,
      enterprise: process.env.STRIPE_PRICE_ENTERPRISE,
    };
    const priceId = (priceMap[tier] || '').trim();
    if (!priceId) {
      return res.status(400).json({ error: `Stripe Price ID not configured for tier '${tier}'.` });
    }
    const successUrl = (process.env.STRIPE_SUCCESS_URL || 'https://triad.veklom.com/landing?checkout=success').trim();
    const cancelUrl = (process.env.STRIPE_CANCEL_URL || 'https://triad.veklom.com/landing?checkout=cancel').trim();
    const form = new URLSearchParams({
      mode: 'subscription',
      'line_items[0][price]': priceId,
      'line_items[0][quantity]': '1',
      allow_promotion_codes: 'true',
      success_url: successUrl,
      cancel_url: cancelUrl,
      'metadata[product]': 'triad-by-veklom',
      'metadata[tier]': tier,
    });
    try {
      const upstream = await fetch('https://api.stripe.com/v1/checkout/sessions', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${stripeKey}`,
          'Content-Type': 'application/x-www-form-urlencoded',
        },
        body: form.toString(),
      });
      const data = await upstream.json();
      if (!upstream.ok) {
        return res.status(upstream.status).json({ error: data?.error?.message || 'Stripe checkout session creation failed.' });
      }
      return res.json({ url: data.url, sessionId: data.id, tier });
    } catch (err) {
      return res.status(502).json({ error: err instanceof Error ? err.message : 'Stripe upstream unreachable.' });
    }
  });

  const handleStripeWebhook = (req: express.Request, res: express.Response) => {
    const secret = (process.env.STRIPE_WEBHOOK_SECRET || '').trim();
    if (!secret) {
      return res.status(503).json({ error: 'STRIPE_WEBHOOK_SECRET not configured (fail-closed).' });
    }
    const sigHeader = String(req.headers['stripe-signature'] || '');
    if (!sigHeader) {
      return res.status(400).json({ error: 'Missing Stripe-Signature header.' });
    }
    const parts = Object.fromEntries(sigHeader.split(',').map((kv) => kv.split('=')));
    const timestamp = parts['t'];
    const v1 = parts['v1'];
    if (!timestamp || !v1) {
      return res.status(400).json({ error: 'Malformed Stripe-Signature header.' });
    }
    const payload = typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {});
    const expected = crypto.createHmac('sha256', secret).update(`${timestamp}.${payload}`).digest('hex');
    const a = Buffer.from(v1, 'utf8');
    const b = Buffer.from(expected, 'utf8');
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return res.status(401).json({ error: 'Invalid Stripe-Signature HMAC.' });
    }
    const eventType = String((req.body as { type?: string })?.type || 'unknown');
    return res.json({ received: true, eventType, verified: true });
  };
  app.post('/api/stripe/webhook', handleStripeWebhook);
  app.post('/api/billing/webhook', handleStripeWebhook);

  // --- RCPT-1428 LIVE KERNEL MEMORY & JOB OBJECT TELEMETRY ---
  app.get('/api/kernel/memory', (_req, res) => {
    const totalBytes = os.totalmem();
    const freeBytes = os.freemem();
    const usedBytes = totalBytes - freeBytes;
    const usedPct = totalBytes > 0 ? Number(((usedBytes / totalBytes) * 100).toFixed(2)) : 0;
    const procMem = process.memoryUsage();
    const capMb = Number(process.env.TRIAD_MEMORY_CAP_MB || 256);
    res.json({
      schema: 'veklom.triad-kernel-memory.v1',
      rcpt: 'RCPT-1428',
      timestampUtc: new Date().toISOString(),
      host: {
        platform: process.platform,
        arch: process.arch,
        totalRamMb: Math.round(totalBytes / (1024 * 1024)),
        usedRamMb: Math.round(usedBytes / (1024 * 1024)),
        freeRamMb: Math.round(freeBytes / (1024 * 1024)),
        usedRamPct: usedPct,
      },
      process: {
        pid: process.pid,
        rssMb: Number((procMem.rss / (1024 * 1024)).toFixed(2)),
        heapUsedMb: Number((procMem.heapUsed / (1024 * 1024)).toFixed(2)),
        heapTotalMb: Number((procMem.heapTotal / (1024 * 1024)).toFixed(2)),
      },
      enforcement: {
        memoryCapMb: capMb,
        win32JobObjectModule: 'triad-core/src/win32_job_object.rs',
        sortedRangePolicyIndex: 'O(log R) binary search (12.63x verified speedup)',
        pagePinnedShm: 'CreateFileMappingW + VirtualLock (0.100us p50 / 0.200us p99)',
        daemonSelfAttach: true,
      },
    });
  });

  // --- ENGINE HEALTH, COMPLIANCE, DB & SPEC ---
  app.get('/health', (_req, res) => {
    const kmsHealth = resolveKms().health();
    const database = verifyDatabaseHealth();
    const redisStatus = redisLocks.status();
    const coreStatus = engineBridge.status();
    const ok = database.status === 'ok';
    return res.status(ok ? 200 : 503).json({
      ok,
      status: ok ? 'ok' : 'degraded',
      name: 'triad-engine',
      uptimeSec: Math.round(process.uptime()),
      database: database.status,
      kmsReady: kmsHealth.ready,
      redisReady: redisStatus.ready,
      coreReady: coreStatus.ready,
      detailEndpoint: '/api/health',
    });
  });

  app.get('/api/health', async (req, res) => {
    const kms = resolveKms();
    const kmsHealth = kms.health();
    const claims = await getAuthenticatedOperator(req, kms);
    const database = verifyDatabaseHealth();
    const redisReady = await redisLocks.connectAndPing();
    const redisStatus = redisLocks.status();
    let coreReady = engineBridge.status().ready;
    if (!coreReady) {
      coreReady = await engineBridge.init();
    }
    const coreStatus = engineBridge.status();

    let activeLocksCount = 0;
    if (redisReady) {
      try {
        activeLocksCount = Object.keys(await redisLocks.listActiveLocks()).length;
      } catch {
        activeLocksCount = 0;
      }
    }

    const auditChainValid = verifyAuditChain();
    const healthy =
      database.status === 'ok' &&
      kmsHealth.ready &&
      redisStatus.ready &&
      coreStatus.ready;

    return res.status(healthy ? 200 : 503).json({
      status: healthy ? 'ok' : 'degraded',
      engine: 'triad-engine',
      uptimeSec: Math.round(process.uptime()),
      dagRootHash: serverDagRoot,
      auditChainValid,
      activeLocksCount,
      quarantinedCount: quarantinedResources.size,
      sseClientsConnected: sseClients.size,
      kms: kmsHealth,
      redis: redisStatus,
      coreEngine: coreStatus,
      database,
      workspaceProfile: {
        tier: serverLicenseState.tier,
        label: serverLicenseState.label,
        maxNodes: serverLicenseState.maxNodes,
        shardCount: serverLicenseState.shardCount,
        mcpEnabled: serverLicenseState.mcpEnabled,
        customAuditRules: serverLicenseState.customAuditRules,
      },
      operatorAuthenticated: claims !== null,
    });
  });

  app.get('/api/compliance/status', async (req, res) => {
    const rawProfile = sanitizeText(req.query?.profile, 'ISM_SECRET', 24).toUpperCase() as IsmBaselineProfile;
    const profile: IsmBaselineProfile = ALLOWED_ISM_PROFILES.has(rawProfile)
      ? rawProfile
      : 'ISM_SECRET';
    const kmsHealth = resolveKms().health();
    const redisReady = redisLocks.status().ready || (await redisLocks.connectAndPing());
    const coreReady = engineBridge.status().ready;
    const report = getComplianceStatus(
      profile,
      kmsHealth,
      redisReady,
      coreReady,
      verifyAuditChain()
    );
    return res.json(report);
  });

  app.get('/api/db/verify', (_req, res) => {
    const dbHealth = verifyDatabaseHealth();
    const chainReport = verifyAuditChainDetailed();
    return res.status(dbHealth.status === 'ok' ? 200 : 503).json({
      ...dbHealth,
      auditChainValid: chainReport.valid,
      chainReport,
      verifiedAt: nowIso(),
    });
  });

  app.get('/api/spec', (req, res) => {
    const rawStage = sanitizeText(req.query?.stage, '', 24);
    const validStage = LIFECYCLE_STAGES.some((s) => s.id === rawStage) ? rawStage : null;
    const operations = validStage
      ? TRIAD_OPERATION_CATALOG.filter((op) => op.stage === validStage)
      : TRIAD_OPERATION_CATALOG;
    return res.json({
      engine: 'Triad by Veklom',
      baseline: ISM_BASELINE_LABEL,
      protocol: 'HTTP/REST + SSE + MCP JSON-RPC 2.0 + triad CLI',
      cliEntrypoint: 'npm run cli -- <group> <action>',
      stages: LIFECYCLE_STAGES,
      operations,
    });
  });

  // --- SEKED UNIVERSAL GOVERNANCE KERNEL ENDPOINTS (Fail-Closed triad-core-mcp) ---
  app.get('/api/seked', async (req, res) => {
    const rawFace = sanitizeText(req.query?.face, 'swarm', 16).toLowerCase() as ProductFace;
    const safeFace: ProductFace = ALLOWED_FACES.has(rawFace) ? rawFace : 'swarm';
    const rawProfile = sanitizeText(req.query?.profile, 'triad_runtime', 24).toLowerCase();
    const safeProfile: SekedRuleProfile = rawProfile === 'seked_v1' ? 'seked_v1' : 'triad_runtime';

    let activeLocksCount = 0;
    if (redisLocks.status().ready) {
      try {
        activeLocksCount = Object.keys(await redisLocks.listActiveLocks()).length;
      } catch {
        activeLocksCount = 0;
      }
    }

    const latestAudit = getAuditsPaginatedFromDb(undefined, 1).audits[0];
    const nodeCount = Math.max(1, serverNodeSnapshots.length);
    const dirtyNodeCount = serverNodeSnapshots.filter((n) => n.dirty).length;
    const avgDeviationMm =
      serverNodeSnapshots.length > 0
        ? serverNodeSnapshots.reduce((acc, n) => acc + n.deviationMm, 0) / nodeCount
        : 0;
    const avgConfidence =
      serverNodeSnapshots.length > 0
        ? serverNodeSnapshots.reduce((acc, n) => acc + n.confidence, 0) / nodeCount
        : 1.0;

    const primitives = deriveSekedPrimitivesFromTelemetry({
      face: safeFace,
      profile: safeProfile,
      contentionLevel: activeLocksCount > 8 ? 'high' : 'medium',
      activeLocksCount,
      shardCount: serverLicenseState.shardCount,
      quarantinedCount: quarantinedResources.size,
      auditChainValid: verifyAuditChain(),
      latestAuditVerdict: latestAudit?.verdict,
      shardedAvgLatencyMs: serverMetrics.shardedAvgLatencyMs,
      evalshaAvgLatencyMs: serverMetrics.evalshaAvgLatencyMs,
      hashSkipPct: serverMetrics.hashSkipPct,
      bandwidthReductionPct: serverMetrics.bandwidthReductionPct,
      ringBufferUsed: serverMetrics.ringBufferUsed,
      ringBufferCapacity: serverMetrics.ringBufferCapacity,
      droppedAmbientCount: serverMetrics.droppedAmbientCount,
      nodeCount,
      dirtyNodeCount,
      avgDeviationMm,
      avgConfidence,
      ismProfile: latestAudit?.ismProfile || 'ISM_SECRET',
    });

    try {
      const evaluation = await engineBridge.sekedEvaluate({
        ...primitives,
        profile: safeProfile,
        face: safeFace,
        deltaMm: {
          dx: serverNodeSnapshots[0]?.vel.x ?? 0,
          dy: serverNodeSnapshots[0]?.vel.y ?? 0,
          dz: serverNodeSnapshots[0]?.vel.z ?? 0,
          deadbandSuppressed: dirtyNodeCount === 0,
        },
      });
      const sha256Digest = sha256Hex(
        `${evaluation.profile}|${evaluation.face}|${evaluation.wireFrame.frameHex}|${evaluation.wireFrame.crc32cHex}|${evaluation.directive}`
      );
      return res.json({
        status: 'ok',
        evaluation,
        sha256Digest,
        last100kReport: lastSeked100kReport,
      });
    } catch (err) {
      if (err instanceof CoreUnavailableError) {
        return res.status(503).json({ error: err.message, code: err.code });
      }
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  app.post('/api/seked/evaluate', async (req, res) => {
    const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
    const rawFace = sanitizeText(body.face, 'swarm', 16).toLowerCase() as ProductFace;
    const safeFace: ProductFace = ALLOWED_FACES.has(rawFace) ? rawFace : 'swarm';
    const rawProfile = sanitizeText(body.profile, 'triad_runtime', 24).toLowerCase();
    const safeProfile: SekedRuleProfile = rawProfile === 'seked_v1' ? 'seked_v1' : 'triad_runtime';

    const primitives = sanitizeSekedPrimitives({
      e: body.e as number | undefined,
      r: body.r as number | undefined,
      c: body.c as number | undefined,
      d: body.d as number | undefined,
      s: body.s as number | undefined,
    });

    try {
      const evaluation = await engineBridge.sekedEvaluate({
        ...primitives,
        profile: safeProfile,
        face: safeFace,
      });
      const sha256Digest = sha256Hex(
        `${evaluation.profile}|${evaluation.face}|${evaluation.wireFrame.frameHex}|${evaluation.wireFrame.crc32cHex}|${evaluation.directive}`
      );
      return res.json({
        status: 'ok',
        evaluation,
        sha256Digest,
      });
    } catch (err) {
      if (err instanceof CoreUnavailableError) {
        return res.status(503).json({ error: err.message, code: err.code });
      }
      if (err instanceof CoreInvalidRequestError) {
        return res.status(400).json({ error: err.message, code: err.code });
      }
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  app.post('/api/seked/verify-100k', async (req, res) => {
    const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
    const rawProfile = sanitizeText(body.profile, 'triad_runtime', 24).toLowerCase();
    const safeProfile: SekedRuleProfile = rawProfile === 'seked_v1' ? 'seked_v1' : 'triad_runtime';

    try {
      const baseReport = await engineBridge.sekedVerify100k(safeProfile);
      const sha256Digest = sha256Hex(
        JSON.stringify({
          profile: baseReport.profile,
          totalStatesEvaluated: baseReport.totalStatesEvaluated,
          distribution: baseReport.distribution,
          crc32cHex: baseReport.crc32cHex,
          zeroSingularities: baseReport.zeroSingularities,
        })
      );

      const report: SekedMatrixVerificationReport = {
        ...baseReport,
        sha256Digest,
      };
      lastSeked100kReport = report;
      saveSeked100kReportToDb(report);

      pushServerLog({
        id: `seked-100k-${crypto.randomUUID()}`,
        timestamp: nowIso(),
        type: report.zeroSingularities ? 'system' : 'warn',
        operation: 'SEKED-100K',
        key: `matrix:${safeProfile}`,
        latency: report.elapsedMs,
        strategy: 'SYSTEM',
        message: `SEKED 100k matrix gate (${safeProfile}) verified ${report.totalStatesEvaluated} states in ${report.elapsedMs}ms · CRC32C ${report.crc32cHex}.`,
      });

      broadcastSseEvent('audit_event', `SEKED 100k gate (${safeProfile}) verified in ${report.elapsedMs}ms`, {
        profile: safeProfile,
        crc32cHex: report.crc32cHex,
        sha256Digest: sha256Digest.slice(0, 16),
        zeroSingularities: report.zeroSingularities,
      });

      return res.json({ status: 'ok', report });
    } catch (err) {
      if (err instanceof CoreUnavailableError) {
        return res.status(503).json({ error: err.message, code: err.code });
      }
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  // --- TELEMETRY, LOCKS & PHYSICS STEP ---
  app.get('/api/logs', async (req, res) => {
    const view = sanitizeText(req.query?.view, '', 16).toLowerCase();

    if (view === 'locks') {
      try {
        const activeLocks = await redisLocks.listActiveLocks();
        return res.json({
          status: 'ok',
          activeLocks,
          shardCount: serverLicenseState.shardCount,
          quarantinedResources: Array.from(quarantinedResources),
        });
      } catch (err) {
        if (err instanceof RedisUnavailableError) {
          return res.status(503).json({
            error: err.message,
            code: err.code,
          });
        }
        return res.status(500).json({ error: (err as Error).message });
      }
    }

    if (view === 'audits') {
      const cursorRaw = req.query?.cursor;
      const cursorNum =
        typeof cursorRaw === 'string' && /^\d+$/.test(cursorRaw.trim())
          ? Number(cursorRaw.trim())
          : undefined;
      const limitRaw = req.query?.limit;
      const limitNum =
        typeof limitRaw === 'string' && /^\d+$/.test(limitRaw.trim())
          ? Math.min(200, Math.max(1, Number(limitRaw.trim())))
          : 50;

      const page = getAuditsPaginatedFromDb(cursorNum, limitNum);
      return res.json({
        status: 'ok',
        audits: page.audits,
        nextCursor: page.nextCursor,
        hasMore: page.hasMore,
        auditChainValid: verifyAuditChain(),
        quarantinedResources: Array.from(quarantinedResources),
        dagRootHash: serverDagRoot,
      });
    }

    let activeLocks: Record<string, ActiveLock> = {};
    let redisAvailable = false;
    let redisError: string | undefined;
    try {
      activeLocks = await redisLocks.listActiveLocks();
      redisAvailable = true;
    } catch (err) {
      redisAvailable = false;
      redisError = (err as Error).message;
    }

    const recentAudits = getAuditsPaginatedFromDb(undefined, 50).audits;

    return res.json({
      status: 'ok',
      logs: serverLogs,
      history: serverHistory,
      activeLocks,
      redisAvailable,
      ...(redisError ? { redisError } : {}),
      audits: recentAudits,
      mcpTraces: serverMcpTraces,
      dagRootHash: serverDagRoot,
      auditChainValid: verifyAuditChain(),
      quarantinedResources: Array.from(quarantinedResources),
      serverLicense: serverLicenseState,
      licenseStatus: licenseStateToStatus(serverLicenseState),
      nodes: serverNodeSnapshots,
      ringBuffer: serverRingBuffer,
      metrics: serverMetrics,
      stats: {
        cumulativeAcquires,
        cumulativeSuccesses,
        cumulativeFailures,
        cumulativeExpirations,
        runningTicks: serverHistory.length,
      },
    });
  });

  // POST /api/logs — Authenticated telemetry ingestion ONLY (CANNOT create, overwrite, or delete locks)
  app.post('/api/logs', async (req, res) => {
    const kms = resolveKms();
    const claims = await requireOperatorAuth(req, res, kms);
    if (!claims) return;

    const body = req.body;
    if (!body || typeof body !== 'object') {
      return res.status(400).json({ error: 'Missing or invalid telemetry request payload.' });
    }

    const rawEvents: unknown[] = Array.isArray(body) ? body : [body];
    if (rawEvents.length === 0 || rawEvents.length > 100) {
      return res
        .status(400)
        .json({ error: 'Telemetry batch must contain between 1 and 100 events.' });
    }

    // Validate every event against injection BEFORE mutating any state (SEC-02)
    for (const rawEvt of rawEvents) {
      if (!rawEvt || typeof rawEvt !== 'object') {
        return res.status(400).json({ error: 'Every telemetry entry must be a JSON object.' });
      }
      const evt = rawEvt as Record<string, unknown>;
      const inspectionFields = [evt.key, evt.message, evt.resourceId, evt.operation, evt.clientId]
        .filter((v): v is string => typeof v === 'string')
        .join(' ');
      if (detectInjectionPayload(inspectionFields)) {
        const suspectTarget = sanitizeKey(
          evt.resourceId ?? evt.key ?? 'telemetry_ingest',
          'telemetry_ingest',
          64
        );
        const securityAudit = runThreePersonaAudit({
          targetResource: suspectTarget,
          ismProfile: 'ISM_SECRET',
          simulateInjection: true,
          actorId: claims.sub,
          dagRootHash: serverDagRoot,
          activeLocks: {},
          recentLogs: serverLogs,
          allowCustomRules: serverLicenseState.customAuditRules,
          quarantinedResources,
        });
        pushServerLog({
          id: `sec-ingest-${crypto.randomUUID()}`,
          timestamp: nowIso(),
          type: 'warn',
          operation: 'SEC-BLOCK',
          key: suspectTarget,
          strategy: 'SYSTEM',
          message: `Blocked injection payload in POST /api/logs from '${claims.sub}' (audit=${securityAudit.id}).`,
        });
        return res.status(403).json({
          error: 'Telemetry payload rejected by ACSC ISM input boundary policy.',
          auditId: securityAudit.id,
        });
      }
    }

    const timestampStr = nowIso();
    for (const rawEvt of rawEvents) {
      const evt = rawEvt as Record<string, unknown>;
      const rawType = sanitizeText(evt.type, 'info', 16).toLowerCase() as LogEntry['type'];
      const lockType: LogEntry['type'] = ALLOWED_LOG_TYPES.has(rawType) ? rawType : 'info';
      const keyStr = sanitizeKey(evt.key, 'telemetry:generic', 96);
      const latencyNum = clampNumber(evt.latency, 0.12, 0.001, 60_000);
      const operationStr = sanitizeText(evt.operation, 'TELEMETRY', 24).toUpperCase();
      const rawStrategy = sanitizeText(evt.strategy, 'SYSTEM', 24).toUpperCase();
      const strategy = (
        rawStrategy === 'EVALSHA' ||
        rawStrategy === 'SET_NX_PX' ||
        rawStrategy === 'SHARDED_TRIAD' ||
        rawStrategy === 'SYSTEM'
          ? rawStrategy
          : 'SYSTEM'
      ) as NonNullable<LogEntry['strategy']>;
      const shardMatch = keyStr.match(/:(b\d+)$/);
      const shardId = sanitizeKey(evt.shardId, shardMatch ? shardMatch[1] : 'b0', 12);
      const messageStr = sanitizeText(
        evt.message,
        `${lockType.toUpperCase()} - Telemetry event '${keyStr}' recorded.`,
        240
      );

      const logItem: LogEntry = {
        id: sanitizeKey(evt.id, `ingest-${crypto.randomUUID()}`, 64),
        timestamp: sanitizeText(evt.timestamp, timestampStr, 40),
        type: lockType,
        message: messageStr,
        latency: latencyNum,
        operation: operationStr,
        key: keyStr,
        strategy,
        shardId,
      };

      pushServerLog(logItem);
      recordHistoryLatencySample(
        latencyNum,
        strategy,
        lockType === 'success' ? 'success' : lockType === 'failed' ? 'failed' : 'other'
      );
    }

    persistWorkspace();
    broadcastSseEvent('lock_event', `Ingested ${rawEvents.length} telemetry event(s)`, {
      ingestedCount: rawEvents.length,
      cumulativeAcquires,
    });

    return res.json({
      status: 'success',
      ingestedCount: rawEvents.length,
      cumulativeAcquires,
      dagRootHash: serverDagRoot,
    });
  });

  // DELETE /api/logs — Flush transient telemetry logs only (preserves audit_ledger & quarantined_resources)
  app.delete('/api/logs', async (req, res) => {
    const kms = resolveKms();
    const claims = await requireOperatorAuth(req, res, kms);
    if (!claims) return;

    const flushLog: LogEntry = {
      id: `flush-${crypto.randomUUID()}`,
      timestamp: nowIso(),
      type: 'system',
      operation: 'FLUSH_TRANSIENT',
      key: 'global',
      strategy: 'SYSTEM',
      message: `Transient telemetry buffer flushed by authenticated operator '${claims.sub}'. Immutable SHA-256 audit ledger and quarantine registry preserved.`,
    };
    serverLogs = [flushLog];
    serverHistory = [];
    cumulativeAcquires = 0;
    cumulativeSuccesses = 0;
    cumulativeFailures = 0;
    cumulativeExpirations = 0;

    flushTransientDbTables(flushLog, {
      licenseKey: serverLicenseState.licenseKey,
      dagRootHash: serverDagRoot,
      cumulativeAcquires: 0,
      cumulativeSuccesses: 0,
      cumulativeFailures: 0,
      cumulativeExpirations: 0,
    });

    return res.json({ status: 'cleared', actor: claims.sub, auditChainPreserved: true });
  });

  // --- REAL SHARDED ATOMIC REDIS LOCK ENDPOINTS (Fail-Closed 503, Quarantine 423, Auth 401) ---
  app.post('/api/locks/acquire', async (req, res) => {
    const kms = resolveKms();
    const claims = await requireOperatorAuth(req, res, kms);
    if (!claims) return;

    const rawResInput = typeof req.body?.resourceId === 'string' ? req.body.resourceId : '';
    if (detectInjectionPayload(rawResInput)) {
      const secAudit = runThreePersonaAudit({
        targetResource: 'lock_acquire_injection',
        ismProfile: 'ISM_SECRET',
        simulateInjection: true,
        actorId: claims.sub,
        dagRootHash: serverDagRoot,
        activeLocks: {},
        recentLogs: serverLogs,
        allowCustomRules: serverLicenseState.customAuditRules,
        quarantinedResources,
      });
      return res.status(403).json({
        acquired: false,
        error: 'Blocked by ACSC ISM input validation policy.',
        auditId: secAudit.id,
      });
    }

    const resourceId = sanitizeKey(
      normalizeResourceName(rawResInput),
      '',
      64
    );
    if (!resourceId) {
      return res.status(400).json({ acquired: false, error: 'resourceId is required.' });
    }

    if (quarantinedResources.has(resourceId)) {
      return res.status(423).json({
        acquired: false,
        quarantined: true,
        resourceId,
        error: `Resource '${resourceId}' is quarantined pending human operator authorization.`,
      });
    }

    const rawStrategy = sanitizeText(req.body?.strategy, 'SHARDED_TRIAD', 24).toUpperCase();
    const strategy: LockStrategy =
      rawStrategy === 'EVALSHA' || rawStrategy === 'SET_NX_PX' || rawStrategy === 'SHARDED_TRIAD'
        ? rawStrategy
        : 'SHARDED_TRIAD';

    const maxAllowedShards = Math.max(1, serverLicenseState.shardCount || 16);
    const shardCount = Math.round(
      clampNumber(req.body?.shardCount, maxAllowedShards, 1, maxAllowedShards)
    );
    const explicitShardId =
      req.body?.shardId !== undefined ? Number(req.body.shardId) : undefined;
    const shardAlgo = req.body?.shardAlgo === 'sha256' ? 'sha256' : 'fnv1a';
    const ttlMs = Math.round(clampNumber(req.body?.ttlMs, 12000, 50, 600000));
    const ownerToken =
      typeof req.body?.clientId === 'string' && req.body.clientId.trim()
        ? sanitizeKey(req.body.clientId, '', 80)
        : undefined;

    try {
      const result = await redisLocks.acquire({
        resourceId,
        strategy,
        shardCount,
        shardId: explicitShardId,
        shardAlgo,
        ttlMs,
        actor: claims.sub,
        ownerToken,
      });

      cumulativeAcquires++;
      if (result.acquired) {
        cumulativeSuccesses++;
      } else {
        cumulativeFailures++;
      }

      const logEntry: LogEntry = {
        id: `${result.acquired ? 'acq' : 'fail'}-${crypto.randomUUID()}`,
        timestamp: nowIso(),
        type: result.acquired ? 'success' : 'failed',
        operation: strategy === 'EVALSHA' ? 'EVALSHA' : 'SET NX PX',
        key: result.key,
        latency: result.latencyMs,
        strategy,
        shardId: result.shardId,
        message: result.acquired
          ? `${strategy} acquired ${result.key} in ${result.latencyMs}ms (TTL ${ttlMs}ms). Owner: ${result.clientId}`
          : `Fast-fail contention (${result.latencyMs}ms) on ${result.key}. Held by ${result.heldBy || 'unknown'}`,
      };
      pushServerLog(logEntry);
      recordHistoryLatencySample(
        result.latencyMs,
        strategy,
        result.acquired ? 'success' : 'failed'
      );
      persistWorkspace();
      broadcastSseEvent(
        'lock_event',
        result.acquired
          ? `${strategy} acquired ${result.key} (${result.latencyMs}ms)`
          : `Fast-fail contention on ${result.key} (${result.latencyMs}ms)`,
        {
          acquired: result.acquired,
          key: result.key,
          shardId: result.shardId,
          latencyMs: result.latencyMs,
          strategy,
          ...(result.heldBy ? { heldBy: result.heldBy } : {}),
        }
      );

      return res.json({
        acquired: result.acquired,
        ...(result.lock ? { lock: result.lock } : {}),
        key: result.key,
        resourceId: result.resourceId,
        shardId: result.shardId,
        clientId: result.clientId,
        latencyMs: result.latencyMs,
        ...(result.heldBy ? { heldBy: result.heldBy } : {}),
        log: logEntry,
      });
    } catch (err) {
      if (err instanceof RedisUnavailableError) {
        return res.status(503).json({
          acquired: false,
          error: err.message,
          code: err.code,
        });
      }
      if (err instanceof InvalidLockInputError) {
        return res.status(400).json({ acquired: false, error: err.message });
      }
      return res.status(500).json({ acquired: false, error: (err as Error).message });
    }
  });

  app.post('/api/locks/renew', async (req, res) => {
    const kms = resolveKms();
    const claims = await getAuthenticatedOperator(req, kms);
    const key = sanitizeKey(req.body?.key, '', 120);
    const suppliedOwner = sanitizeKey(
      req.body?.clientId ?? req.body?.ownerToken ?? req.headers['x-lock-owner'],
      '',
      96
    );

    if (!claims && !suppliedOwner) {
      return res.status(401).json({
        error: 'Operator authentication or verified lock ownership token required to renew locks.',
        authRequired: true,
      });
    }
    if (!key) {
      return res.status(400).json({ error: 'Lock key is required.' });
    }

    const ttlMs = Math.round(clampNumber(req.body?.ttlMs, 12000, 50, 600000));

    try {
      let effectiveClientId = suppliedOwner;
      if (!claims) {
        const st = await redisLocks.statusOf(key);
        if (!st.held || !st.owner || !constantTimeStringEqual(suppliedOwner, st.owner)) {
          return res.status(401).json({
            error: 'Lock ownership token mismatch.',
            authRequired: true,
          });
        }
      } else if (!effectiveClientId) {
        const st = await redisLocks.statusOf(key);
        if (!st.held || !st.owner) {
          return res.status(404).json({ renewed: false, error: 'Lock key is not currently held.' });
        }
        effectiveClientId = st.owner;
      }

      const result = await redisLocks.renew({
        key,
        clientId: effectiveClientId,
        ttlMs,
      });

      if (!result.renewed) {
        return res.status(409).json({
          renewed: false,
          key,
          latencyMs: result.latencyMs,
          error: 'Lock does not exist or ownership token mismatch.',
        });
      }

      pushServerLog({
        id: `renew-${crypto.randomUUID()}`,
        timestamp: nowIso(),
        type: 'info',
        operation: 'RENEW',
        key,
        latency: result.latencyMs,
        strategy: 'SHARDED_TRIAD',
        message: `Renewed lease on ${key} (+${ttlMs}ms) in ${result.latencyMs}ms.`,
      });

      return res.json({
        renewed: true,
        key: result.key,
        ttlMs: result.ttlMs,
        latencyMs: result.latencyMs,
      });
    } catch (err) {
      if (err instanceof RedisUnavailableError) {
        return res.status(503).json({ error: err.message, code: err.code });
      }
      if (err instanceof InvalidLockInputError) {
        return res.status(400).json({ error: err.message });
      }
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  app.get('/api/locks/status/:key', async (req, res) => {
    const key = sanitizeKey(req.params.key, '', 120);
    if (!key) {
      return res.status(400).json({ error: 'Invalid lock key.' });
    }
    try {
      const status = await redisLocks.statusOf(key);
      return res.json(status);
    } catch (err) {
      if (err instanceof RedisUnavailableError) {
        return res.status(503).json({ error: err.message, code: err.code });
      }
      if (err instanceof InvalidLockInputError) {
        return res.status(400).json({ error: err.message });
      }
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  async function handleLockReleaseShared(
    req: express.Request,
    res: express.Response,
    rawKey: string,
    rawOwner: string
  ) {
    const kms = resolveKms();
    const key = sanitizeKey(rawKey, '', 120);
    const ownerToken = sanitizeKey(rawOwner, '', 96);
    const claims = await getAuthenticatedOperator(req, kms);

    if (!claims && !ownerToken) {
      return res.status(401).json({
        error: 'Operator authentication or matching lock ownership token required to release active leases.',
        authRequired: true,
      });
    }
    if (!key) {
      return res.status(400).json({ error: 'Invalid lock key.' });
    }

    try {
      if (!claims) {
        const st = await redisLocks.statusOf(key);
        if (!st.held || !st.owner || !constantTimeStringEqual(ownerToken, st.owner)) {
          return res.status(401).json({
            error: 'Lock ownership token mismatch.',
            authRequired: true,
          });
        }
      }

      const result = await redisLocks.release({
        key,
        clientId: ownerToken || undefined,
        forceAdmin: claims !== null,
      });

      if (!result.released) {
        return res.status(404).json({
          released: false,
          key,
          latencyMs: result.latencyMs,
          error: 'Lock key not currently leased or owner mismatch.',
        });
      }

      const actor = claims ? claims.sub : `owner:${ownerToken}`;
      cumulativeExpirations++;
      pushServerLog({
        id: `release-${crypto.randomUUID()}`,
        timestamp: nowIso(),
        type: 'expired',
        operation: 'DEL',
        key,
        latency: result.latencyMs,
        strategy: 'SYSTEM',
        message: `RELEASED by ${actor} - Lock key '${key}' released in ${result.latencyMs}ms.`,
      });
      persistWorkspace();
      broadcastSseEvent('lock_event', `Released lock ${key} by ${actor}`, {
        released: true,
        key,
        latencyMs: result.latencyMs,
        actor,
      });

      return res.json({
        status: 'success',
        released: true,
        key,
        latencyMs: result.latencyMs,
        message: `Locked target ${key} released by ${actor}.`,
      });
    } catch (err) {
      if (err instanceof RedisUnavailableError) {
        return res.status(503).json({ error: err.message, code: err.code });
      }
      if (err instanceof InvalidLockInputError) {
        return res.status(400).json({ error: err.message });
      }
      return res.status(500).json({ error: (err as Error).message });
    }
  }

  app.post('/api/locks/release', async (req, res) => {
    const rawKey = String(req.body?.key || '');
    const rawOwner = String(
      req.body?.clientId ?? req.body?.ownerToken ?? req.headers['x-lock-owner'] ?? ''
    );
    return handleLockReleaseShared(req, res, rawKey, rawOwner);
  });

  app.delete('/api/logs/lock/:key', async (req, res) => {
    const rawKey = String(req.params.key || '');
    const rawOwner = String(req.headers['x-lock-owner'] ?? '');
    return handleLockReleaseShared(req, res, rawKey, rawOwner);
  });

  // --- REAL TELEMETRY PHYSICS & MERKLE STEP (triad-core-mcp, Fail-Closed 503) ---
  app.post('/api/telemetry/step', async (req, res) => {
    const kms = resolveKms();
    const claims = await requireOperatorAuth(req, res, kms);
    if (!claims) return;

    const body = req.body as TelemetryStepRequest | undefined;
    if (!body || !Array.isArray(body.nodes) || body.nodes.length === 0) {
      return res.status(400).json({ error: 'Telemetry step requires a non-empty nodes array.' });
    }

    try {
      const stepped = await engineBridge.stepTelemetry(body, {
        shardedAvgLatencyMs: serverMetrics.shardedAvgLatencyMs,
        evalshaAvgLatencyMs: serverMetrics.evalshaAvgLatencyMs,
      });

      serverNodeSnapshots = stepped.nodes;
      serverRingBuffer = stepped.ringBuffer;
      serverMetrics = stepped.metrics;
      serverDagRoot = stepped.dagRootHash || serverDagRoot;
      persistWorkspace();

      const resp: TelemetryStepResponse = {
        status: 'ok',
        dagRootHash: serverDagRoot,
        nodes: stepped.nodes,
        ringBuffer: stepped.ringBuffer,
        metrics: stepped.metrics,
        steppedAt: nowIso(),
      };

      const suppressedNodes = stepped.nodes.filter((n) => n.deadbandSuppressed).length;
      broadcastSseEvent(
        'triad_frame',
        `DAG ${serverDagRoot.slice(0, 12)} · ${suppressedNodes}/${stepped.nodes.length} deadband-quiet · stepped by ${claims.sub}`,
        {
          dagRootHash: serverDagRoot,
          suppressedNodes,
          totalNodes: stepped.nodes.length,
          hashSkipPct: stepped.metrics.hashSkipPct,
          bandwidthReductionPct: stepped.metrics.bandwidthReductionPct,
        }
      );

      return res.json(resp);
    } catch (err) {
      if (err instanceof CoreUnavailableError) {
        return res.status(503).json({ error: err.message, code: err.code });
      }
      if (err instanceof CoreInvalidRequestError) {
        return res.status(400).json({ error: err.message, code: err.code });
      }
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  // --- 3-PERSONA AUDIT CONSENSUS + FULL CHAIN + HUMAN GATE ---
  app.post('/api/audit', async (req, res) => {
    const kms = resolveKms();
    const claims = await requireOperatorAuth(req, res, kms);
    if (!claims) return;

    const rawResource = sanitizeText(req.body?.targetResource, '', 96);
    if (!rawResource) return res.status(400).json({ error: 'targetResource is required.' });
    // Fault injection belongs in the test harness; production audits only use observed inputs.
    const allowFaultInjection = options.allowFaultInjection === true;
    const forceAnomaly = allowFaultInjection && Boolean(req.body?.forceAnomaly);
    const simulateInjection = allowFaultInjection && Boolean(req.body?.simulateInjection);
    const requestedProfile = sanitizeText(req.body?.ismProfile, 'ISM_SECRET', 24).toUpperCase() as IsmBaselineProfile;
    const thresholds = req.body?.thresholds as Partial<CustomAuditThresholds> | undefined;

    let activeLocks: Record<string, ActiveLock> = {};
    if (redisLocks.status().ready) {
      try {
        activeLocks = await redisLocks.listActiveLocks();
      } catch {
        activeLocks = {};
      }
    }

    let sekedDirective: string | undefined;
    let sekedSummary: string | undefined;
    if (engineBridge.status().ready) {
      try {
        const evalRes = await engineBridge.sekedEvaluate({
          e: 7,
          r: forceAnomaly ? 7 : 2,
          c: simulateInjection ? 1 : 8,
          d: 6,
          s: forceAnomaly ? 3 : 8,
          profile: 'triad_runtime',
          face: 'audit',
        });
        sekedDirective = evalRes.directive;
        sekedSummary = `SEKED=${evalRes.directive} (σ=${evalRes.ratios.sigma.toFixed(2)}, CI=${evalRes.ratios.ci.toFixed(2)}, SI=${evalRes.ratios.si.toFixed(2)})`;
      } catch {
        // Core telemetry enrichment optional for audit consensus
      }
    }

    const record = runThreePersonaAudit({
      targetResource: rawResource,
      forceAnomaly,
      thresholds,
      ismProfile: requestedProfile,
      simulateInjection,
      actorId: claims.sub,
      dagRootHash: serverDagRoot,
      activeLocks,
      recentLogs: serverLogs,
      allowCustomRules: serverLicenseState.customAuditRules,
      sekedDirective,
      sekedSummary,
      quarantinedResources,
    });

    persistWorkspace();
    pushServerLog({
      id: `audit-log-${crypto.randomUUID()}`,
      timestamp: nowIso(),
      type: record.verdict === 'APPROVED' ? 'info' : 'warn',
      operation: 'AUDIT-3P',
      key: sanitizeKey(rawResource, 'lock:inventory_sku_993:b2', 96),
      latency: record.opinions[0]?.latencyBudgetMs,
      strategy: 'SYSTEM',
      message: `3-Persona Audit ${record.verdict} (${record.consensusScore}%) [${record.ismProfile}] — SHA-256: ${record.groundTruthSha256.slice(0, 16)}...`,
    });

    broadcastSseEvent('audit_event', `3-Persona Audit ${record.verdict} (${record.consensusScore}%) · ${record.ismProfile}`, {
      targetResource: record.targetResource,
      verdict: record.verdict,
      consensusScore: record.consensusScore,
      ismProfile: record.ismProfile,
      groundTruthSha256: record.groundTruthSha256.slice(0, 16),
    });

    return res.json(record);
  });

  app.get('/api/audit/verify-chain', (_req, res) => {
    const report = verifyAuditChainDetailed();
    return res.json({
      ...report,
      auditChainValid: report.valid,
    });
  });

  app.post('/api/audit/:id/authorize', async (req, res) => {
    const kms = resolveKms();
    const claims = await requireOperatorAuth(req, res, kms);
    if (!claims) return;

    const decision =
      req.body?.decision === 'APPROVE_OVERRIDE'
        ? 'APPROVE_OVERRIDE'
        : req.body?.decision === 'CONFIRM_BLOCK'
          ? 'CONFIRM_BLOCK'
          : null;
    if (!decision) {
      return res.status(400).json({ error: 'Decision must be APPROVE_OVERRIDE or CONFIRM_BLOCK.' });
    }

    const result = await authorizeAuditOverride(
      {
        auditId: req.params.id,
        decision,
        operatorId: claims.sub,
        justification: typeof req.body?.justification === 'string' ? req.body.justification : '',
        confirmResourceId:
          typeof req.body?.confirmResourceId === 'string'
            ? req.body.confirmResourceId
            : undefined,
        quarantinedResources,
      },
      kms
    );

    if (result.status !== 200 || !result.audit) {
      return res.status(result.status).json({ error: result.error || 'Authorization rejected.' });
    }

    pushServerLog({
      id: `human-auth-${crypto.randomUUID()}`,
      timestamp: nowIso(),
      type: decision === 'APPROVE_OVERRIDE' ? 'system' : 'warn',
      operation: 'HUMAN-GATE',
      key: result.audit.targetResource,
      strategy: 'SYSTEM',
      message: `Operator '${claims.sub}' signed ${decision} on ${result.audit.id} (${result.audit.humanAuthorization?.authorizationSha256.slice(0, 14)}...)`,
    });

    broadcastSseEvent('audit_event', `Human Gate ${decision} by ${claims.sub}`, {
      auditId: result.audit.id,
      decision,
      quarantinedCount: quarantinedResources.size,
    });

    return res.json({
      audit: result.audit,
      quarantinedResources: result.quarantinedResources,
      auditChainValid: result.chainReport?.valid ?? true,
      chainReport: result.chainReport,
    });
  });

  // --- MCP JSON-RPC 2.0 ENDPOINT ---
  app.post('/api/mcp', async (req, res) => {
    const rpcStartNs = process.hrtime.bigint();
    const body = req.body;
    if (!body || typeof body !== 'object') {
      return res.status(400).json({
        jsonrpc: '2.0',
        id: null,
        error: { code: -32600, message: 'Invalid JSON-RPC request' },
      });
    }
    const { jsonrpc = '2.0', method, params = {}, id = 1 } = body as {
      jsonrpc?: string;
      method?: string;
      params?: Record<string, unknown>;
      id?: unknown;
    };
    if (jsonrpc !== '2.0' || typeof method !== 'string') {
      return res.status(400).json({
        jsonrpc: '2.0',
        id,
        error: { code: -32600, message: 'Invalid JSON-RPC 2.0 envelope' },
      });
    }

    if (method === 'initialize') {
      return res.json({
        jsonrpc,
        id,
        result: {
          protocolVersion: '2024-11-05',
          serverInfo: { name: 'triadd-mcp-server', version: '2.0.0' },
          capabilities: { tools: {} },
        },
      });
    }

    if (method === 'tools/list') {
      return res.json({
        jsonrpc,
        id,
        result: {
          tools: [
            {
              name: 'triad_health',
              description: 'Reports triad-core readiness, physics constants, and Merkle DAG summary.',
              executionBehavior: 'NON_BLOCKING',
              requiresOperatorAuth: false,
              inputSchema: { type: 'object', properties: {} },
            },
            {
              name: 'triad_read_telemetry',
              description: 'Returns latest live Kelvin-Voigt node positions and deadband status.',
              executionBehavior: 'NON_BLOCKING',
              requiresOperatorAuth: false,
              inputSchema: {
                type: 'object',
                properties: { node_id: { type: 'string' } },
              },
            },
            {
              name: 'triad_step_telemetry',
              description: 'Advances Kelvin-Voigt twin & BLAKE3 Merkle DAG via triad-core-mcp (requires operator session).',
              executionBehavior: 'BLOCKING',
              requiresOperatorAuth: true,
              inputSchema: {
                type: 'object',
                properties: {
                  nodes: { type: 'array' },
                  dtSec: { type: 'number' },
                },
                required: ['nodes'],
              },
            },
            {
              name: 'triad_acquire_lock',
              description: 'Executes sub-millisecond sharded Redis SET NX PX lock acquisition (BLOCKING gate; requires operator session).',
              executionBehavior: 'BLOCKING',
              requiresOperatorAuth: true,
              inputSchema: {
                type: 'object',
                properties: {
                  resource_id: { type: 'string' },
                  ttl_ms: { type: 'number' },
                  shards: { type: 'number' },
                },
                required: ['resource_id'],
              },
            },
            {
              name: 'triad_audit_transaction',
              description: `Runs 3-Persona consensus audit against ${ISM_BASELINE_LABEL} controls (BLOCKING gate; requires operator session).`,
              executionBehavior: 'BLOCKING',
              requiresOperatorAuth: true,
              inputSchema: {
                type: 'object',
                properties: {
                  resource_id: { type: 'string' },
                  ism_profile: { type: 'string' },
                },
              },
            },
            {
              name: 'triad_get_dag_root',
              description: 'Retrieves the current Sparse-Dirty BLAKE3 Merkle DAG root from triad-core-mcp.',
              executionBehavior: 'NON_BLOCKING',
              requiresOperatorAuth: false,
              inputSchema: { type: 'object', properties: {} },
            },
            {
              name: 'triad_eval_seked',
              description: 'Evaluates deterministic SEKED vector (E,R,C,D,S) via triad-core-mcp.',
              executionBehavior: 'NON_BLOCKING',
              requiresOperatorAuth: false,
              inputSchema: {
                type: 'object',
                properties: {
                  e: { type: 'number' },
                  r: { type: 'number' },
                  c: { type: 'number' },
                  d: { type: 'number' },
                  s: { type: 'number' },
                  profile: { type: 'string' },
                  face: { type: 'string' },
                },
              },
            },
            {
              name: 'triad_seked_verify_100k',
              description: 'Executes exhaustive 100,000-state SEKED matrix verification via triad-core-mcp.',
              executionBehavior: 'NON_BLOCKING',
              requiresOperatorAuth: false,
              inputSchema: {
                type: 'object',
                properties: { profile: { type: 'string' } },
              },
            },
          ],
        },
      });
    }

    if (method === 'tools/call') {
      const kms = resolveKms();
      const toolName = sanitizeText(params?.name, '', 64);
      const args = (
        params?.arguments && typeof params.arguments === 'object' ? params.arguments : {}
      ) as Record<string, unknown>;

      let resultPayload: unknown = null;
      let status: 'ok' | 'error' = 'ok';
      let errorCode = -32602;
      let httpStatus = 200;

      if (serverLicenseState.tier !== 'unprovisioned' && !serverLicenseState.mcpEnabled) {
        status = 'error';
        errorCode = -32003;
        httpStatus = 403;
        resultPayload = { error: 'MCP interface is disabled under the active license tier.' };
      } else if (toolName === 'triad_health') {
        try {
          resultPayload = await engineBridge.health();
        } catch (err) {
          status = 'error';
          errorCode = -32005;
          httpStatus = 503;
          resultPayload = { error: (err as Error).message };
        }
      } else if (toolName === 'triad_read_telemetry') {
        const nodeId = typeof args.node_id === 'string' ? sanitizeKey(args.node_id, '', 64) : undefined;
        const nodes = nodeId
          ? serverNodeSnapshots.filter((n) => n.id === nodeId)
          : serverNodeSnapshots.slice(0, 6);
        resultPayload = {
          coordinateSystem: 'normalized_yx_0_1000_and_metric_xyz',
          deadbandThresholdMm: 0.8,
          driftResetThresholdMm: 15.0,
          confidenceDecayGateMs: 400,
          ringBufferCapacity: 24,
          nodes: nodes.map((n) => {
            const yNorm = Math.max(0, Math.min(1000, Math.round(((n.pReal.z + 6) / 12) * 1000)));
            const xNorm = Math.max(0, Math.min(1000, Math.round(((n.pReal.x + 6) / 12) * 1000)));
            return {
              ...n,
              normalizedCoord: [yNorm, xNorm],
            };
          }),
        };
      } else if (toolName === 'triad_step_telemetry') {
        const claims = await getAuthenticatedOperator(req, kms);
        if (!claims) {
          status = 'error';
          errorCode = -32001;
          httpStatus = 401;
          resultPayload = { error: "Operator Bearer authentication required to invoke MCP tool 'triad_step_telemetry'." };
        } else {
          try {
            const stepped = await engineBridge.stepTelemetry(args as unknown as TelemetryStepRequest, {
              shardedAvgLatencyMs: serverMetrics.shardedAvgLatencyMs,
              evalshaAvgLatencyMs: serverMetrics.evalshaAvgLatencyMs,
            });
            serverNodeSnapshots = stepped.nodes;
            serverRingBuffer = stepped.ringBuffer;
            serverMetrics = stepped.metrics;
            serverDagRoot = stepped.dagRootHash || serverDagRoot;
            persistWorkspace();
            resultPayload = stepped;
          } catch (err) {
            status = 'error';
            errorCode = err instanceof CoreInvalidRequestError ? -32602 : -32005;
            httpStatus = err instanceof CoreInvalidRequestError ? 400 : 503;
            resultPayload = { error: (err as Error).message };
          }
        }
      } else if (toolName === 'triad_acquire_lock') {
        const claims = await getAuthenticatedOperator(req, kms);
        if (!claims) {
          status = 'error';
          errorCode = -32001;
          httpStatus = 401;
          resultPayload = {
            error: "Operator Bearer authentication required to invoke state-changing MCP tool 'triad_acquire_lock'.",
          };
        } else {
          const rawRes = typeof args.resource_id === 'string' ? args.resource_id : '';
          if (detectInjectionPayload(rawRes)) {
            status = 'error';
            errorCode = -32002;
            resultPayload = { error: `Blocked by ${ISM_BASELINE_LABEL} AI input boundary policy.` };
          } else {
            const resourceId = normalizeResourceName(sanitizeKey(rawRes, '', 64));
            if (!resourceId) {
              status = 'error';
              errorCode = -32602;
              resultPayload = { error: 'resource_id is required.' };
            } else if (quarantinedResources.has(resourceId)) {
              status = 'error';
              errorCode = -32004;
              resultPayload = { error: `Resource '${resourceId}' is quarantined pending human approval.` };
            } else {
              const maxAllowedShards = Math.max(1, serverLicenseState.shardCount || 16);
              const shards = Math.round(clampNumber(args.shards, maxAllowedShards, 1, maxAllowedShards));
              const ttlMs = Math.round(clampNumber(args.ttl_ms, 500, 50, 600000));
              try {
                const acq = await redisLocks.acquire({
                  resourceId,
                  strategy: 'SHARDED_TRIAD',
                  shardCount: shards,
                  ttlMs,
                  actor: `mcp:${claims.sub}`,
                });
                cumulativeAcquires++;
                if (acq.acquired) cumulativeSuccesses++;
                else cumulativeFailures++;

                pushServerLog({
                  id: `mcp-lock-${crypto.randomUUID()}`,
                  timestamp: nowIso(),
                  type: acq.acquired ? 'success' : 'failed',
                  operation: 'MCP:SET_NX',
                  key: acq.key,
                  latency: acq.latencyMs,
                  strategy: 'SHARDED_TRIAD',
                  shardId: acq.shardId,
                  message: `MCP tool triad_acquire_lock (${claims.sub}) -> ${acq.acquired ? 'ACQUIRED' : 'FAST-FAIL BUSY'} ${acq.key} (${acq.latencyMs}ms)`,
                });
                persistWorkspace();
                resultPayload = {
                  acquired: acq.acquired,
                  lock_key: acq.key,
                  shard_id: acq.shardId,
                  client_id: acq.clientId,
                  latency_ms: acq.latencyMs,
                  ttl_ms: ttlMs,
                };
              } catch (err) {
                status = 'error';
                errorCode = -32005;
                httpStatus = 503;
                resultPayload = { error: (err as Error).message };
              }
            }
          }
        }
      } else if (toolName === 'triad_audit_transaction') {
        const claims = await getAuthenticatedOperator(req, kms);
        if (!claims) {
          status = 'error';
          errorCode = -32001;
          httpStatus = 401;
          resultPayload = {
            error: "Operator Bearer authentication required to invoke MCP tool 'triad_audit_transaction'.",
          };
        } else {
          const target = sanitizeText(args.resource_id, '', 96);
          if (!target) {
            return res.status(400).json({ error: 'resource_id is required.' });
          }
          const anomaly = false;
          const prof = sanitizeText(args.ism_profile, 'ISM_SECRET', 24).toUpperCase() as IsmBaselineProfile;
          resultPayload = runThreePersonaAudit({
            targetResource: target,
            forceAnomaly: anomaly,
            ismProfile: prof,
            actorId: `mcp:${claims.sub}`,
            dagRootHash: serverDagRoot,
            activeLocks: {},
            recentLogs: serverLogs,
            allowCustomRules: serverLicenseState.customAuditRules,
            quarantinedResources,
          });
          persistWorkspace();
        }
      } else if (toolName === 'triad_get_dag_root') {
        try {
          const dag = await engineBridge.getDagRoot();
          serverDagRoot = dag.dagRootHash || serverDagRoot;
          resultPayload = {
            dag_root_hash: dag.dagRootHash,
            hash_algorithm: dag.hashAlgorithm,
            leaf_count: dag.leafCount,
            hashes_executed: dag.hashesExecuted,
            hashes_skipped: dag.hashesSkipped,
            hashes_skipped_pct: dag.hashSkipPct,
            audit_chain_verified: verifyAuditChain(),
          };
        } catch (err) {
          status = 'error';
          errorCode = -32005;
          httpStatus = 503;
          resultPayload = { error: (err as Error).message };
        }
      } else if (toolName === 'triad_eval_seked' || toolName === 'triad_seked_evaluate') {
        const rawFace = sanitizeText(args.face, 'swarm', 16).toLowerCase() as ProductFace;
        const safeFace: ProductFace = ALLOWED_FACES.has(rawFace) ? rawFace : 'swarm';
        const rawProfile = sanitizeText(args.profile, 'triad_runtime', 24).toLowerCase();
        const safeProfile: SekedRuleProfile = rawProfile === 'seked_v1' ? 'seked_v1' : 'triad_runtime';
        const primitives = sanitizeSekedPrimitives({
          e: args.e as number | undefined,
          r: args.r as number | undefined,
          c: args.c as number | undefined,
          d: args.d as number | undefined,
          s: args.s as number | undefined,
        });
        try {
          resultPayload = await engineBridge.sekedEvaluate({
            ...primitives,
            profile: safeProfile,
            face: safeFace,
          });
        } catch (err) {
          status = 'error';
          errorCode = -32005;
          httpStatus = 503;
          resultPayload = { error: (err as Error).message };
        }
      } else if (toolName === 'triad_seked_verify_100k') {
        const rawProfile = sanitizeText(args.profile, 'triad_runtime', 24).toLowerCase();
        const safeProfile: SekedRuleProfile = rawProfile === 'seked_v1' ? 'seked_v1' : 'triad_runtime';
        try {
          resultPayload = await engineBridge.sekedVerify100k(safeProfile);
        } catch (err) {
          status = 'error';
          errorCode = -32005;
          httpStatus = 503;
          resultPayload = { error: (err as Error).message };
        }
      } else {
        status = 'error';
        errorCode = -32601;
        httpStatus = 400;
        resultPayload = { error: `Unknown MCP tool: ${toolName}` };
      }

      const elapsedMs = Number(
        Math.max(0.01, Number(process.hrtime.bigint() - rpcStartNs) / 1_000_000).toFixed(2)
      );
      const rpcResponse =
        status === 'ok'
          ? {
              jsonrpc,
              id,
              result: {
                content: [{ type: 'text', text: JSON.stringify(resultPayload, null, 2) }],
                data: resultPayload,
              },
            }
          : {
              jsonrpc,
              id,
              error: {
                code: errorCode,
                message: String(
                  (resultPayload as { error?: string })?.error || `Tool error: ${toolName}`
                ),
              },
            };

      const traceEntry: McpTraceEntry = {
        id: `mcp-${crypto.randomUUID()}`,
        timestamp: nowIso(),
        toolName,
        requestPayload: JSON.stringify(req.body, null, 2),
        responsePayload: JSON.stringify(rpcResponse, null, 2),
        executionMs: elapsedMs,
        status,
      };
      serverMcpTraces.unshift(traceEntry);
      if (serverMcpTraces.length > 20) serverMcpTraces.pop();
      saveMcpTraceToDb(traceEntry);
      broadcastSseEvent('mcp_event', `MCP ${toolName} -> ${status} (${elapsedMs}ms)`, {
        toolName,
        executionMs: elapsedMs,
        status,
      });

      return res.status(httpStatus).json(rpcResponse);
    }

    return res.status(400).json({
      jsonrpc,
      id,
      error: { code: -32601, message: `Unsupported JSON-RPC method: ${method}` },
    });
  });

  const close = async (): Promise<void> => {
    for (const client of sseClients) {
      try {
        client.end();
      } catch {
        // ignore
      }
    }
    sseClients.clear();
    await Promise.allSettled([engineBridge.close(), redisLocks.close()]);
  };

  return { app, redisLocks, engineBridge, rateLimiter, close };
}

export async function bootstrap(): Promise<void> {
  dotenv.config();

  // Fail-closed KMS startup BEFORE binding HTTP port
  try {
    await initGlobalKeyProvider(process.env);
  } catch (err) {
    console.error('[Triad] KMS fail-closed startup failure:', (err as Error).message);
    process.exit(1);
  }

  let port: number;
  try {
    port = parseServerPort(process.env.PORT);
  } catch (err) {
    console.error('[Triad] Port configuration error:', (err as Error).message);
    process.exit(1);
  }

  const ctx = createTriadApp();

  // Connect Redis & triad-core-mcp non-blockingly so /api/onboard/preflight & /api/health
  // accurately report readiness (503/ready:false) while lock & engine endpoints fail closed.
  void ctx.redisLocks.connectAndPing();
  void ctx.engineBridge.init();

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    ctx.app.use(vite.middlewares);
  } else {
    const agentBoxDir =
      process.env.TRIAD_AGENT_BOX_DIR ||
      path.resolve(process.cwd(), '..', 'agent-in-a-box', 'dist');
    if (fs.existsSync(agentBoxDir)) {
      ctx.app.use('/agent-box', express.static(agentBoxDir));
    }
    const distPath = path.join(process.cwd(), 'dist');
    ctx.app.use(express.static(distPath));
    if (fs.existsSync(agentBoxDir)) {
      ctx.app.use('/assets', express.static(path.join(agentBoxDir, 'assets')));
    }
    ctx.app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  const server = ctx.app.listen(port, '127.0.0.1', () => {
    console.log(`Triad by Veklom server listening on http://127.0.0.1:${port}`);
  });

  const shutdown = async () => {
    server.close();
    await ctx.close();
    process.exit(0);
  };
  process.on('SIGINT', () => void shutdown());
  process.on('SIGTERM', () => void shutdown());
}

const isEntrypoint = (() => {
  try {
    if (typeof require !== 'undefined' && typeof module !== 'undefined' && require.main === module) {
      return true;
    }
  } catch {
    // ESM runtime
  }
  try {
    if (typeof import.meta !== 'undefined' && import.meta.url && process.argv[1]) {
      const resolvedArg = path.resolve(process.argv[1]);
      const realArg = fs.existsSync(resolvedArg) ? fs.realpathSync(resolvedArg) : resolvedArg;
      return pathToFileURL(realArg).href === import.meta.url;
    }
  } catch {
    // ignore
  }
  return false;
})();

if (isEntrypoint) {
  bootstrap().catch((err) => {
    console.error('[Triad] Fatal server bootstrap error:', err);
    process.exit(1);
  });
}
