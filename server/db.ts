import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import type {
  ActiveLock,
  AiGuardrailAssessment,
  AuditFlowLogNode,
  AuditRecord,
  CustomAuditThresholds,
  HumanAuthorizationRecord,
  IsmBaselineProfile,
  LicenseTier,
  LogEntry,
  McpTraceEntry,
  PersonaOpinion,
  ProductFace,
  SekedMatrixVerificationReport,
} from '../src/types/triad.js';
import type {
  AuthLockoutRecord,
  PersistedAuditAuthorization,
  PersistedAuditRow,
  PersistedLicenseGrant,
  PersistedOperatorCredential,
  PersistedWorkspaceState,
} from './types.js';

export type {
  AuthLockoutRecord,
  PersistedAuditAuthorization,
  PersistedAuditRow,
  PersistedLicenseGrant,
  PersistedOperatorCredential,
  PersistedWorkspaceState,
};

export const AUDIT_GENESIS_HASH = crypto
  .createHash('sha256')
  .update('triad-veklom-audit-genesis-2026-09-4')
  .digest('hex');

export function computeChainedAuditDigest(params: {
  id: string;
  prevAuditSha256: string;
  targetResource: string;
  ismProfile: IsmBaselineProfile;
  dagRootHash: string;
  logChainPreimage: string;
  actorId: string;
  verdict: AuditRecord['verdict'];
}): string {
  return crypto
    .createHash('sha256')
    .update(
      `${params.id}|${params.prevAuditSha256}|${params.targetResource}|${params.ismProfile}|${params.dagRootHash}|${params.logChainPreimage}|${params.actorId}|${params.verdict}`
    )
    .digest('hex');
}

export class AuditAuthorizationConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AuditAuthorizationConflictError';
  }
}

export interface DbHealthSummary {
  engine: 'sqlite-wal';
  status: 'ok' | 'degraded';
  integrityCheck: string;
  foreignKeyViolations: number;
  journalMode: string;
  schemaVersion: number;
  tables: {
    operatorCredentials: number;
    revokedTokens: number;
    telemetryLogs: number;
    activeLocks: number;
    quarantinedResources: number;
    auditLedger: number;
    auditAuthorizations: number;
    licenseGrants: number;
    authLockout: number;
    sekedVerifications: number;
    mcpTraces: number;
  };
}

function resolveSafeDbPath(): string {
  const dataDir = path.resolve(process.cwd(), 'data');
  fs.mkdirSync(dataDir, { recursive: true });
  const rawName = (process.env.TRIAD_DB_FILENAME || 'triad_engine.db').trim();
  const safeName = rawName.replace(/[^a-zA-Z0-9._-]/g, '_') || 'triad_engine.db';
  const resolved = path.resolve(dataDir, safeName);
  if (!resolved.startsWith(dataDir + path.sep)) {
    throw new Error('Database path escaped confined data directory.');
  }
  return resolved;
}

const DB_PATH = resolveSafeDbPath();
const db = new DatabaseSync(DB_PATH);

db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA synchronous = NORMAL;
  PRAGMA foreign_keys = ON;
  PRAGMA busy_timeout = 5000;
`);

const SCHEMA_V1_SQL = `
  CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    checksum_sha256 TEXT NOT NULL,
    applied_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS operator_credentials (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    operator_id TEXT NOT NULL,
    salt_hex TEXT NOT NULL,
    hash_hex TEXT NOT NULL,
    claimed_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS revoked_tokens (
    jti TEXT PRIMARY KEY,
    revoked_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_revoked_tokens_exp ON revoked_tokens(expires_at);

  CREATE TABLE IF NOT EXISTS workspace_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    license_key TEXT NOT NULL,
    dag_root_hash TEXT NOT NULL,
    cumulative_acquires INTEGER NOT NULL DEFAULT 0,
    cumulative_successes INTEGER NOT NULL DEFAULT 0,
    cumulative_failures INTEGER NOT NULL DEFAULT 0,
    cumulative_expirations INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS telemetry_logs (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    timestamp TEXT NOT NULL,
    type TEXT NOT NULL CHECK (type IN ('info', 'success', 'failed', 'expired', 'system', 'warn')),
    operation TEXT NOT NULL,
    key TEXT NOT NULL,
    latency REAL,
    strategy TEXT,
    shard_id TEXT,
    message TEXT NOT NULL,
    created_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_telemetry_logs_key ON telemetry_logs(key);
  CREATE INDEX IF NOT EXISTS idx_telemetry_logs_created ON telemetry_logs(created_at);

  CREATE TABLE IF NOT EXISTS active_locks (
    key TEXT PRIMARY KEY,
    resource_id TEXT NOT NULL,
    shard_id TEXT NOT NULL,
    strategy TEXT NOT NULL CHECK (strategy IN ('EVALSHA', 'SET_NX_PX', 'SHARDED_TRIAD')),
    client_id TEXT NOT NULL,
    acquired_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    duration_max INTEGER NOT NULL,
    latency_ms REAL NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_active_locks_exp ON active_locks(expires_at);
  CREATE INDEX IF NOT EXISTS idx_active_locks_res ON active_locks(resource_id);

  CREATE TABLE IF NOT EXISTS quarantined_resources (
    resource_id TEXT PRIMARY KEY,
    reason TEXT NOT NULL,
    audit_id TEXT,
    quarantined_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS audit_ledger (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    timestamp TEXT NOT NULL,
    target_resource TEXT NOT NULL,
    dag_root_hash TEXT NOT NULL,
    prev_audit_sha256 TEXT NOT NULL,
    ground_truth_sha256 TEXT NOT NULL UNIQUE,
    verdict TEXT NOT NULL CHECK (verdict IN ('APPROVED', 'QUARANTINED', 'REJECTED')),
    consensus_score REAL NOT NULL,
    ism_profile TEXT NOT NULL CHECK (ism_profile IN ('STANDARD', 'ISM_SECRET', 'ISM_TOP_SECRET')),
    actor_id TEXT NOT NULL,
    opinions_json TEXT NOT NULL,
    applied_thresholds_json TEXT NOT NULL,
    audit_flow_logs_json TEXT NOT NULL,
    ai_guardrails_json TEXT NOT NULL,
    human_authorization_json TEXT,
    created_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_audit_ledger_res ON audit_ledger(target_resource);

  CREATE TABLE IF NOT EXISTS seked_verifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    profile TEXT NOT NULL CHECK (profile IN ('triad_runtime', 'seked_v1')),
    total_states INTEGER NOT NULL CHECK (total_states = 100000),
    zero_singularities INTEGER NOT NULL CHECK (zero_singularities IN (0, 1)),
    elapsed_ms REAL NOT NULL,
    us_per_state REAL NOT NULL,
    crc32c_hex TEXT NOT NULL,
    sha256_digest TEXT NOT NULL,
    report_json TEXT NOT NULL,
    verified_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS mcp_traces (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    timestamp TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    request_payload TEXT NOT NULL,
    response_payload TEXT NOT NULL,
    execution_ms REAL NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('ok', 'error')),
    created_at INTEGER NOT NULL
  );
`;

const SCHEMA_V2_SQL = `
  CREATE TABLE IF NOT EXISTS license_grants (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    token_id TEXT NOT NULL UNIQUE,
    tier TEXT NOT NULL CHECK (tier IN ('unprovisioned', 'developer_free', 'modular_pro', 'all_access_scale', 'enterprise')),
    label TEXT NOT NULL,
    unlocked_faces_json TEXT NOT NULL,
    max_nodes INTEGER NOT NULL,
    shard_count INTEGER NOT NULL,
    mcp_enabled INTEGER NOT NULL CHECK (mcp_enabled IN (0, 1)),
    custom_audit_rules INTEGER NOT NULL CHECK (custom_audit_rules IN (0, 1)),
    issuer TEXT NOT NULL,
    issued_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    signature_hex TEXT NOT NULL,
    raw_token TEXT NOT NULL,
    activated_by TEXT NOT NULL,
    activated_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS audit_authorizations (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    audit_id TEXT NOT NULL UNIQUE,
    decision TEXT NOT NULL CHECK (decision IN ('APPROVE_OVERRIDE', 'CONFIRM_BLOCK')),
    operator_id TEXT NOT NULL,
    justification TEXT NOT NULL,
    confirm_resource_id TEXT,
    authorized_at TEXT NOT NULL,
    authorization_sha256 TEXT NOT NULL UNIQUE,
    kms_hmac_hex TEXT,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (audit_id) REFERENCES audit_ledger(id)
  );

  CREATE TABLE IF NOT EXISTS auth_lockout (
    operator_id TEXT PRIMARY KEY,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until_ms INTEGER NOT NULL DEFAULT 0,
    last_failed_at_ms INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
  );

  CREATE UNIQUE INDEX IF NOT EXISTS idx_audit_prev_sha ON audit_ledger(prev_audit_sha256);
`;

function initSchema(): void {
  db.exec(SCHEMA_V1_SQL);
  const checksumV1 = crypto.createHash('sha256').update(SCHEMA_V1_SQL).digest('hex');
  const existingV1 = db
    .prepare('SELECT version FROM schema_migrations WHERE version = 1')
    .get() as { version: number } | undefined;
  if (!existingV1) {
    db.prepare(
      'INSERT INTO schema_migrations (version, name, checksum_sha256, applied_at) VALUES (?, ?, ?, ?)'
    ).run(1, 'triad_core_v1_wal', checksumV1, new Date().toISOString());
  }

  db.exec(SCHEMA_V2_SQL);
  const checksumV2 = crypto.createHash('sha256').update(SCHEMA_V2_SQL).digest('hex');
  const existingV2 = db
    .prepare('SELECT version FROM schema_migrations WHERE version = 2')
    .get() as { version: number } | undefined;
  if (!existingV2) {
    db.prepare(
      'INSERT INTO schema_migrations (version, name, checksum_sha256, applied_at) VALUES (?, ?, ?, ?)'
    ).run(2, 'triad_core_v2_ism_security', checksumV2, new Date().toISOString());
  }
}

initSchema();

// Prepared statements (100% parameterized)
const stmtGetOperator = db.prepare(
  'SELECT operator_id, salt_hex, hash_hex, claimed_at FROM operator_credentials WHERE id = 1'
);
const stmtClaimOperatorAtomic = db.prepare(`
  INSERT INTO operator_credentials (id, operator_id, salt_hex, hash_hex, claimed_at)
  VALUES (1, ?, ?, ?, ?)
  ON CONFLICT(id) DO NOTHING
`);
const stmtSetOperator = db.prepare(`
  INSERT INTO operator_credentials (id, operator_id, salt_hex, hash_hex, claimed_at)
  VALUES (1, ?, ?, ?, ?)
  ON CONFLICT(id) DO UPDATE SET
    operator_id = excluded.operator_id,
    salt_hex = excluded.salt_hex,
    hash_hex = excluded.hash_hex,
    claimed_at = excluded.claimed_at
`);

const stmtInsertRevoked = db.prepare(
  'INSERT OR REPLACE INTO revoked_tokens (jti, revoked_at, expires_at) VALUES (?, ?, ?)'
);
const stmtHasRevoked = db.prepare(
  'SELECT 1 AS found FROM revoked_tokens WHERE jti = ? AND expires_at > ?'
);
const stmtPruneRevoked = db.prepare('DELETE FROM revoked_tokens WHERE expires_at <= ?');

const stmtGetAuthLockout = db.prepare(
  'SELECT operator_id, failed_attempts, locked_until_ms, last_failed_at_ms FROM auth_lockout WHERE operator_id = ?'
);
const stmtUpsertAuthLockout = db.prepare(`
  INSERT INTO auth_lockout (operator_id, failed_attempts, locked_until_ms, last_failed_at_ms, updated_at)
  VALUES (?, ?, ?, ?, ?)
  ON CONFLICT(operator_id) DO UPDATE SET
    failed_attempts = excluded.failed_attempts,
    locked_until_ms = excluded.locked_until_ms,
    last_failed_at_ms = excluded.last_failed_at_ms,
    updated_at = excluded.updated_at
`);
const stmtDeleteAuthLockout = db.prepare('DELETE FROM auth_lockout WHERE operator_id = ?');

const stmtGetLicenseGrant = db.prepare(`
  SELECT token_id, tier, label, unlocked_faces_json, max_nodes, shard_count, mcp_enabled,
         custom_audit_rules, issuer, issued_at, expires_at, signature_hex, raw_token, activated_by, activated_at
  FROM license_grants
  WHERE id = 1
`);
const stmtUpsertLicenseGrant = db.prepare(`
  INSERT INTO license_grants (
    id, token_id, tier, label, unlocked_faces_json, max_nodes, shard_count, mcp_enabled,
    custom_audit_rules, issuer, issued_at, expires_at, signature_hex, raw_token, activated_by, activated_at
  ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  ON CONFLICT(id) DO UPDATE SET
    token_id = excluded.token_id,
    tier = excluded.tier,
    label = excluded.label,
    unlocked_faces_json = excluded.unlocked_faces_json,
    max_nodes = excluded.max_nodes,
    shard_count = excluded.shard_count,
    mcp_enabled = excluded.mcp_enabled,
    custom_audit_rules = excluded.custom_audit_rules,
    issuer = excluded.issuer,
    issued_at = excluded.issued_at,
    expires_at = excluded.expires_at,
    signature_hex = excluded.signature_hex,
    raw_token = excluded.raw_token,
    activated_by = excluded.activated_by,
    activated_at = excluded.activated_at
`);

const stmtGetWorkspace = db.prepare(
  'SELECT license_key, dag_root_hash, cumulative_acquires, cumulative_successes, cumulative_failures, cumulative_expirations FROM workspace_state WHERE id = 1'
);
const stmtUpsertWorkspace = db.prepare(`
  INSERT INTO workspace_state (
    id, license_key, dag_root_hash, cumulative_acquires, cumulative_successes, cumulative_failures, cumulative_expirations, updated_at
  )
  VALUES (1, ?, ?, ?, ?, ?, ?, ?)
  ON CONFLICT(id) DO UPDATE SET
    license_key = excluded.license_key,
    dag_root_hash = excluded.dag_root_hash,
    cumulative_acquires = excluded.cumulative_acquires,
    cumulative_successes = excluded.cumulative_successes,
    cumulative_failures = excluded.cumulative_failures,
    cumulative_expirations = excluded.cumulative_expirations,
    updated_at = excluded.updated_at
`);

const stmtInsertLog = db.prepare(`
  INSERT OR IGNORE INTO telemetry_logs (
    id, timestamp, type, operation, key, latency, strategy, shard_id, message, created_at
  ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`);
const stmtSelectLogs = db.prepare(`
  SELECT id, timestamp, type, operation, key, latency, strategy, shard_id, message
  FROM (
    SELECT seq, id, timestamp, type, operation, key, latency, strategy, shard_id, message
    FROM telemetry_logs
    ORDER BY seq DESC
    LIMIT ?
  )
  ORDER BY seq ASC
`);
const stmtPruneOldLogs = db.prepare(`
  DELETE FROM telemetry_logs
  WHERE seq NOT IN (SELECT seq FROM telemetry_logs ORDER BY seq DESC LIMIT 400)
`);
const stmtClearLogs = db.prepare('DELETE FROM telemetry_logs');

const stmtUpsertLock = db.prepare(`
  INSERT INTO active_locks (key, resource_id, shard_id, strategy, client_id, acquired_at, expires_at, duration_max, latency_ms)
  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  ON CONFLICT(key) DO UPDATE SET
    resource_id = excluded.resource_id,
    shard_id = excluded.shard_id,
    strategy = excluded.strategy,
    client_id = excluded.client_id,
    acquired_at = excluded.acquired_at,
    expires_at = excluded.expires_at,
    duration_max = excluded.duration_max,
    latency_ms = excluded.latency_ms
`);
const stmtDeleteLock = db.prepare('DELETE FROM active_locks WHERE key = ?');
const stmtClearLocks = db.prepare('DELETE FROM active_locks');
const stmtSelectActiveLocks = db.prepare(
  'SELECT key, resource_id, shard_id, strategy, client_id, acquired_at, expires_at, duration_max, latency_ms FROM active_locks'
);

const stmtUpsertQuarantine = db.prepare(`
  INSERT INTO quarantined_resources (resource_id, reason, audit_id, quarantined_at)
  VALUES (?, ?, ?, ?)
  ON CONFLICT(resource_id) DO UPDATE SET
    reason = excluded.reason,
    audit_id = excluded.audit_id,
    quarantined_at = excluded.quarantined_at
`);
const stmtDeleteQuarantine = db.prepare('DELETE FROM quarantined_resources WHERE resource_id = ?');
const stmtSelectQuarantined = db.prepare('SELECT resource_id FROM quarantined_resources');

const stmtSelectLatestAuditHash = db.prepare(
  'SELECT ground_truth_sha256 FROM audit_ledger ORDER BY seq DESC LIMIT 1'
);
const stmtInsertAudit = db.prepare(`
  INSERT INTO audit_ledger (
    id, timestamp, target_resource, dag_root_hash, prev_audit_sha256, ground_truth_sha256,
    verdict, consensus_score, ism_profile, actor_id, opinions_json, applied_thresholds_json,
    audit_flow_logs_json, ai_guardrails_json, human_authorization_json, created_at
  ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`);
const stmtSelectAuditById = db.prepare(`
  SELECT seq, id, timestamp, target_resource, dag_root_hash, prev_audit_sha256, ground_truth_sha256,
         verdict, consensus_score, ism_profile, actor_id, opinions_json, applied_thresholds_json,
         audit_flow_logs_json, ai_guardrails_json, human_authorization_json
  FROM audit_ledger
  WHERE id = ?
`);
const stmtUpdateAuditHumanAuthIfEmpty = db.prepare(
  'UPDATE audit_ledger SET human_authorization_json = ? WHERE id = ? AND human_authorization_json IS NULL'
);
const stmtSelectAudits = db.prepare(`
  SELECT seq, id, timestamp, target_resource, dag_root_hash, prev_audit_sha256, ground_truth_sha256,
         verdict, consensus_score, ism_profile, actor_id, opinions_json, applied_thresholds_json,
         audit_flow_logs_json, ai_guardrails_json, human_authorization_json
  FROM audit_ledger
  ORDER BY seq DESC
  LIMIT ?
`);
const stmtSelectAuditsBeforeSeq = db.prepare(`
  SELECT seq, id, timestamp, target_resource, dag_root_hash, prev_audit_sha256, ground_truth_sha256,
         verdict, consensus_score, ism_profile, actor_id, opinions_json, applied_thresholds_json,
         audit_flow_logs_json, ai_guardrails_json, human_authorization_json
  FROM audit_ledger
  WHERE seq < ?
  ORDER BY seq DESC
  LIMIT ?
`);
const stmtStreamAuditsAsc = db.prepare(`
  SELECT seq, id, timestamp, target_resource, dag_root_hash, prev_audit_sha256, ground_truth_sha256,
         verdict, consensus_score, ism_profile, actor_id, opinions_json, applied_thresholds_json,
         audit_flow_logs_json, ai_guardrails_json, human_authorization_json
  FROM audit_ledger
  WHERE seq > ?
  ORDER BY seq ASC
  LIMIT ?
`);
const stmtInsertAuditAuthorization = db.prepare(`
  INSERT INTO audit_authorizations (
    audit_id, decision, operator_id, justification, confirm_resource_id,
    authorized_at, authorization_sha256, kms_hmac_hex, created_at
  ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
`);
const stmtSelectAuditAuthorizationByAuditId = db.prepare(`
  SELECT seq, audit_id, decision, operator_id, justification, confirm_resource_id,
         authorized_at, authorization_sha256, kms_hmac_hex, created_at
  FROM audit_authorizations
  WHERE audit_id = ?
`);

const stmtInsertSeked100k = db.prepare(`
  INSERT INTO seked_verifications (
    profile, total_states, zero_singularities, elapsed_ms, us_per_state,
    crc32c_hex, sha256_digest, report_json, verified_at
  ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
`);
const stmtSelectLatestSeked100k = db.prepare(
  'SELECT report_json FROM seked_verifications ORDER BY id DESC LIMIT 1'
);

const stmtInsertMcpTrace = db.prepare(`
  INSERT OR IGNORE INTO mcp_traces (
    id, timestamp, tool_name, request_payload, response_payload, execution_ms, status, created_at
  ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
`);
const stmtSelectMcpTraces = db.prepare(`
  SELECT id, timestamp, tool_name, request_payload, response_payload, execution_ms, status
  FROM mcp_traces
  ORDER BY seq DESC
  LIMIT ?
`);

interface RawAuditRow {
  seq: number;
  id: string;
  timestamp: string;
  target_resource: string;
  dag_root_hash: string;
  prev_audit_sha256: string;
  ground_truth_sha256: string;
  verdict: AuditRecord['verdict'];
  consensus_score: number;
  ism_profile: IsmBaselineProfile;
  actor_id: string;
  opinions_json: string;
  applied_thresholds_json: string;
  audit_flow_logs_json: string;
  ai_guardrails_json: string;
  human_authorization_json: string | null;
}

function mapRawAuditRow(r: RawAuditRow): AuditRecord {
  return {
    id: r.id,
    timestamp: r.timestamp,
    targetResource: r.target_resource,
    dagRootHash: r.dag_root_hash,
    prevAuditSha256: r.prev_audit_sha256,
    groundTruthSha256: r.ground_truth_sha256,
    verdict: r.verdict,
    consensusScore: r.consensus_score,
    ismProfile: r.ism_profile,
    actorId: r.actor_id,
    chainVerified: true,
    opinions: JSON.parse(r.opinions_json) as PersonaOpinion[],
    appliedThresholds: JSON.parse(r.applied_thresholds_json) as CustomAuditThresholds,
    auditFlowLogs: JSON.parse(r.audit_flow_logs_json) as AuditFlowLogNode[],
    aiGuardrails: JSON.parse(r.ai_guardrails_json) as AiGuardrailAssessment,
    humanAuthorization: r.human_authorization_json
      ? (JSON.parse(r.human_authorization_json) as HumanAuthorizationRecord)
      : undefined,
  };
}

export function getDbPath(): string {
  return DB_PATH;
}

export function getPersistedOperatorCredential(): PersistedOperatorCredential | null {
  const row = stmtGetOperator.get() as
    | { operator_id: string; salt_hex: string; hash_hex: string; claimed_at: string }
    | undefined;
  if (!row) return null;
  return {
    operatorId: row.operator_id,
    saltHex: row.salt_hex,
    hashHex: row.hash_hex,
    claimedAt: row.claimed_at,
  };
}

export function claimInitialOperatorCredentialInDb(cred: PersistedOperatorCredential): boolean {
  const result = stmtClaimOperatorAtomic.run(
    cred.operatorId,
    cred.saltHex,
    cred.hashHex,
    cred.claimedAt
  );
  return Number(result.changes) === 1;
}

export function savePersistedOperatorCredential(cred: PersistedOperatorCredential): void {
  stmtSetOperator.run(cred.operatorId, cred.saltHex, cred.hashHex, cred.claimedAt);
}

export function persistRevokedToken(jti: string, expiresAtMs: number): void {
  const now = Date.now();
  stmtInsertRevoked.run(jti, now, expiresAtMs);
  stmtPruneRevoked.run(now);
}

export function isTokenRevokedInDb(jti: string): boolean {
  const row = stmtHasRevoked.get(jti, Date.now()) as { found: number } | undefined;
  return Boolean(row && row.found === 1);
}

export function getAuthLockoutFromDb(operatorId: string): AuthLockoutRecord | null {
  const row = stmtGetAuthLockout.get(operatorId) as
    | {
        operator_id: string;
        failed_attempts: number;
        locked_until_ms: number;
        last_failed_at_ms: number;
      }
    | undefined;
  if (!row) return null;
  return {
    operatorId: row.operator_id,
    failedAttempts: row.failed_attempts,
    lockedUntilMs: row.locked_until_ms,
    lastFailedAtMs: row.last_failed_at_ms,
  };
}

export function recordAuthFailureInDb(
  operatorId: string,
  maxAttempts = 5,
  lockoutDurationMs = 15 * 60 * 1000,
  nowMs = Date.now()
): AuthLockoutRecord {
  db.exec('BEGIN IMMEDIATE');
  try {
    const existing = getAuthLockoutFromDb(operatorId);
    let nextAttempts = 1;
    let nextLockedUntil = 0;

    if (existing) {
      // Reset counter if a previous lockout already expired cleanly
      if (existing.lockedUntilMs > 0 && nowMs >= existing.lockedUntilMs) {
        nextAttempts = 1;
      } else {
        nextAttempts = existing.failedAttempts + 1;
      }
    }

    if (nextAttempts >= maxAttempts) {
      const exponent = Math.min(4, Math.max(0, nextAttempts - maxAttempts));
      nextLockedUntil = nowMs + lockoutDurationMs * Math.pow(2, exponent);
    }

    stmtUpsertAuthLockout.run(
      operatorId,
      nextAttempts,
      nextLockedUntil,
      nowMs,
      new Date(nowMs).toISOString()
    );
    db.exec('COMMIT');

    return {
      operatorId,
      failedAttempts: nextAttempts,
      lockedUntilMs: nextLockedUntil,
      lastFailedAtMs: nowMs,
    };
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
}

export function clearAuthLockoutInDb(operatorId: string): void {
  stmtDeleteAuthLockout.run(operatorId);
}

export function getLicenseGrantFromDb(): PersistedLicenseGrant | null {
  const row = stmtGetLicenseGrant.get() as
    | {
        token_id: string;
        tier: LicenseTier;
        label: string;
        unlocked_faces_json: string;
        max_nodes: number;
        shard_count: number;
        mcp_enabled: number;
        custom_audit_rules: number;
        issuer: string;
        issued_at: string;
        expires_at: string;
        signature_hex: string;
        raw_token: string;
        activated_by: string;
        activated_at: string;
      }
    | undefined;
  if (!row) return null;
  return {
    tokenId: row.token_id,
    tier: row.tier,
    label: row.label,
    unlockedFaces: JSON.parse(row.unlocked_faces_json) as ProductFace[],
    maxNodes: row.max_nodes,
    shardCount: row.shard_count,
    mcpEnabled: row.mcp_enabled === 1,
    customAuditRules: row.custom_audit_rules === 1,
    issuer: row.issuer,
    issuedAt: row.issued_at,
    expiresAt: row.expires_at,
    signatureHex: row.signature_hex,
    rawToken: row.raw_token,
    activatedBy: row.activated_by,
    activatedAt: row.activated_at,
  };
}

export function saveLicenseGrantToDb(grant: PersistedLicenseGrant): void {
  stmtUpsertLicenseGrant.run(
    grant.tokenId,
    grant.tier,
    grant.label,
    JSON.stringify(grant.unlockedFaces),
    grant.maxNodes,
    grant.shardCount,
    grant.mcpEnabled ? 1 : 0,
    grant.customAuditRules ? 1 : 0,
    grant.issuer,
    grant.issuedAt,
    grant.expiresAt,
    grant.signatureHex,
    grant.rawToken,
    grant.activatedBy,
    grant.activatedAt
  );
}

export function getWorkspaceState(): PersistedWorkspaceState | null {
  const row = stmtGetWorkspace.get() as
    | {
        license_key: string;
        dag_root_hash: string;
        cumulative_acquires: number;
        cumulative_successes: number;
        cumulative_failures: number;
        cumulative_expirations: number;
      }
    | undefined;
  if (!row) return null;
  return {
    licenseKey: row.license_key,
    dagRootHash: row.dag_root_hash,
    cumulativeAcquires: row.cumulative_acquires,
    cumulativeSuccesses: row.cumulative_successes,
    cumulativeFailures: row.cumulative_failures,
    cumulativeExpirations: row.cumulative_expirations,
  };
}

export function saveWorkspaceState(state: PersistedWorkspaceState): void {
  stmtUpsertWorkspace.run(
    state.licenseKey,
    state.dagRootHash,
    state.cumulativeAcquires,
    state.cumulativeSuccesses,
    state.cumulativeFailures,
    state.cumulativeExpirations,
    new Date().toISOString()
  );
}

export function appendLogToDb(entry: LogEntry): void {
  stmtInsertLog.run(
    entry.id,
    entry.timestamp,
    entry.type,
    entry.operation,
    entry.key,
    entry.latency ?? null,
    entry.strategy ?? null,
    entry.shardId ?? null,
    entry.message,
    Date.now()
  );
  stmtPruneOldLogs.run();
}

export function loadLogsFromDb(limit = 300): LogEntry[] {
  const rows = stmtSelectLogs.all(limit) as Array<{
    id: string;
    timestamp: string;
    type: LogEntry['type'];
    operation: string;
    key: string;
    latency: number | null;
    strategy: LogEntry['strategy'] | null;
    shard_id: string | null;
    message: string;
  }>;
  return rows.map((r) => ({
    id: r.id,
    timestamp: r.timestamp,
    type: r.type,
    operation: r.operation,
    key: r.key,
    latency: r.latency ?? undefined,
    strategy: r.strategy ?? undefined,
    shardId: r.shard_id ?? undefined,
    message: r.message,
  }));
}

export function upsertLockToDb(lock: ActiveLock): void {
  stmtUpsertLock.run(
    lock.key,
    lock.resourceId,
    lock.shardId,
    lock.strategy,
    lock.clientId,
    lock.acquiredAt,
    lock.expiresAt,
    lock.durationMax,
    lock.latencyMs
  );
}

export function deleteLockFromDb(key: string): void {
  stmtDeleteLock.run(key);
}

export function loadActiveLocksFromDb(): Record<string, ActiveLock> {
  const now = Date.now();
  const rows = stmtSelectActiveLocks.all() as Array<{
    key: string;
    resource_id: string;
    shard_id: string;
    strategy: ActiveLock['strategy'];
    client_id: string;
    acquired_at: number;
    expires_at: number;
    duration_max: number;
    latency_ms: number;
  }>;
  const out: Record<string, ActiveLock> = {};
  for (const r of rows) {
    if (r.expires_at > now) {
      out[r.key] = {
        key: r.key,
        resourceId: r.resource_id,
        shardId: r.shard_id,
        strategy: r.strategy,
        clientId: r.client_id,
        acquiredAt: r.acquired_at,
        expiresAt: r.expires_at,
        durationMax: r.duration_max,
        latencyMs: r.latency_ms,
      };
    } else {
      stmtDeleteLock.run(r.key);
    }
  }
  return out;
}

export function setQuarantineInDb(
  resourceId: string,
  quarantined: boolean,
  auditId?: string,
  reason = 'Audit Gate'
): void {
  if (quarantined) {
    stmtUpsertQuarantine.run(resourceId, reason, auditId || null, new Date().toISOString());
  } else {
    stmtDeleteQuarantine.run(resourceId);
  }
}

export function loadQuarantinedFromDb(): string[] {
  const rows = stmtSelectQuarantined.all() as Array<{ resource_id: string }>;
  return rows.map((r) => r.resource_id);
}

export function insertAuditToDb(
  recordOrBuilder: AuditRecord | ((prevAuditSha256: string) => AuditRecord)
): AuditRecord {
  db.exec('BEGIN IMMEDIATE');
  try {
    const prevRow = stmtSelectLatestAuditHash.get() as
      | { ground_truth_sha256: string }
      | undefined;
    const prevAuditSha256 = prevRow?.ground_truth_sha256 || AUDIT_GENESIS_HASH;

    const record =
      typeof recordOrBuilder === 'function' ? recordOrBuilder(prevAuditSha256) : recordOrBuilder;

    const ismProfile = record.ismProfile || 'ISM_SECRET';
    const actorId = record.actorId || 'system-daemon';
    const logChainPreimage = (record.auditFlowLogs || []).map((l) => l.entrySha256).join(':');

    const groundTruthSha256 = computeChainedAuditDigest({
      id: record.id,
      prevAuditSha256,
      targetResource: record.targetResource,
      ismProfile,
      dagRootHash: record.dagRootHash,
      logChainPreimage,
      actorId,
      verdict: record.verdict,
    });

    record.prevAuditSha256 = prevAuditSha256;
    record.groundTruthSha256 = groundTruthSha256;

    stmtInsertAudit.run(
      record.id,
      record.timestamp,
      record.targetResource,
      record.dagRootHash,
      prevAuditSha256,
      groundTruthSha256,
      record.verdict,
      record.consensusScore,
      ismProfile,
      actorId,
      JSON.stringify(record.opinions),
      JSON.stringify(record.appliedThresholds || {}),
      JSON.stringify(record.auditFlowLogs || []),
      JSON.stringify(record.aiGuardrails || {}),
      record.humanAuthorization ? JSON.stringify(record.humanAuthorization) : null,
      Date.now()
    );
    db.exec('COMMIT');
    return record;
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
}

export function insertAuditAuthorizationToDb(auth: PersistedAuditAuthorization): void {
  db.exec('BEGIN IMMEDIATE');
  try {
    const auditRow = stmtSelectAuditById.get(auth.auditId) as RawAuditRow | undefined;
    if (!auditRow) {
      throw new Error(`Audit record '${auth.auditId}' does not exist.`);
    }
    const existingAuthRow = stmtSelectAuditAuthorizationByAuditId.get(auth.auditId) as
      | { seq: number }
      | undefined;
    if (auditRow.human_authorization_json !== null || existingAuthRow) {
      throw new AuditAuthorizationConflictError(
        `Human authorization for audit '${auth.auditId}' is immutable and already recorded.`
      );
    }

    const humanRecord: HumanAuthorizationRecord = {
      decision: auth.decision,
      operatorId: auth.operatorId,
      justification: auth.justification,
      authorizedAt: auth.authorizedAt,
      authorizationSha256: auth.authorizationSha256,
      ...(auth.confirmResourceId ? { confirmResourceId: auth.confirmResourceId } : {}),
      ...(auth.kmsHmacHex ? { kmsHmacHex: auth.kmsHmacHex } : {}),
    };

    stmtInsertAuditAuthorization.run(
      auth.auditId,
      auth.decision,
      auth.operatorId,
      auth.justification,
      auth.confirmResourceId ?? null,
      auth.authorizedAt,
      auth.authorizationSha256,
      auth.kmsHmacHex ?? null,
      auth.createdAt ?? Date.now()
    );

    const upd = stmtUpdateAuditHumanAuthIfEmpty.run(JSON.stringify(humanRecord), auth.auditId);
    if (Number(upd.changes) !== 1) {
      throw new AuditAuthorizationConflictError(
        `Human authorization for audit '${auth.auditId}' could not be applied (already present).`
      );
    }

    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
}

export function getAuditAuthorizationByAuditIdFromDb(
  auditId: string
): PersistedAuditAuthorization | null {
  const row = stmtSelectAuditAuthorizationByAuditId.get(auditId) as
    | {
        seq: number;
        audit_id: string;
        decision: 'APPROVE_OVERRIDE' | 'CONFIRM_BLOCK';
        operator_id: string;
        justification: string;
        confirm_resource_id: string | null;
        authorized_at: string;
        authorization_sha256: string;
        kms_hmac_hex: string | null;
        created_at: number;
      }
    | undefined;
  if (!row) return null;
  return {
    seq: row.seq,
    auditId: row.audit_id,
    decision: row.decision,
    operatorId: row.operator_id,
    justification: row.justification,
    confirmResourceId: row.confirm_resource_id ?? undefined,
    authorizedAt: row.authorized_at,
    authorizationSha256: row.authorization_sha256,
    kmsHmacHex: row.kms_hmac_hex ?? undefined,
    createdAt: row.created_at,
  };
}

export function updateAuditHumanAuthInDb(auditId: string, auth: HumanAuthorizationRecord): void {
  insertAuditAuthorizationToDb({
    auditId,
    decision: auth.decision,
    operatorId: auth.operatorId,
    justification: auth.justification,
    confirmResourceId: auth.confirmResourceId,
    authorizedAt: auth.authorizedAt,
    authorizationSha256: auth.authorizationSha256,
    kmsHmacHex: auth.kmsHmacHex,
  });
}

export function getAuditByIdFromDb(id: string): AuditRecord | null {
  const row = stmtSelectAuditById.get(id) as RawAuditRow | undefined;
  if (!row) return null;
  return mapRawAuditRow(row);
}

export function getAuditsPaginatedFromDb(
  cursorSeq?: number,
  limit = 50
): { audits: AuditRecord[]; nextCursor: number | null; hasMore: boolean } {
  const safeLimit = Math.min(200, Math.max(1, Math.floor(limit)));
  const rows = (
    cursorSeq !== undefined && Number.isFinite(cursorSeq) && cursorSeq > 0
      ? stmtSelectAuditsBeforeSeq.all(Math.floor(cursorSeq), safeLimit + 1)
      : stmtSelectAudits.all(safeLimit + 1)
  ) as unknown as RawAuditRow[];

  const hasMore = rows.length > safeLimit;
  const pageRows = hasMore ? rows.slice(0, safeLimit) : rows;
  const nextCursor = hasMore && pageRows.length > 0 ? pageRows[pageRows.length - 1].seq : null;

  return {
    audits: pageRows.map(mapRawAuditRow),
    nextCursor,
    hasMore,
  };
}

export function streamAuditsForVerifyFromDb(
  afterSeq = 0,
  batchSize = 500
): PersistedAuditRow[] {
  const safeBatch = Math.min(2000, Math.max(1, Math.floor(batchSize)));
  const rows = stmtStreamAuditsAsc.all(Math.max(0, Math.floor(afterSeq)), safeBatch) as unknown as RawAuditRow[];
  return rows.map((r) => ({
    seq: r.seq,
    record: mapRawAuditRow(r),
  }));
}

export function loadAuditsFromDb(limit = 50): AuditRecord[] {
  const rows = stmtSelectAudits.all(limit) as unknown as RawAuditRow[];
  return rows.map(mapRawAuditRow);
}

export function saveSeked100kReportToDb(report: SekedMatrixVerificationReport): void {
  stmtInsertSeked100k.run(
    report.profile,
    report.totalStatesEvaluated,
    report.zeroSingularities ? 1 : 0,
    report.elapsedMs,
    report.usPerState,
    report.crc32cHex,
    report.sha256Digest,
    JSON.stringify(report),
    report.verifiedAt
  );
}

export function loadLatestSeked100kReportFromDb(): SekedMatrixVerificationReport | null {
  const row = stmtSelectLatestSeked100k.get() as { report_json: string } | undefined;
  if (!row) return null;
  try {
    return JSON.parse(row.report_json) as SekedMatrixVerificationReport;
  } catch {
    return null;
  }
}

export function saveMcpTraceToDb(trace: McpTraceEntry): void {
  stmtInsertMcpTrace.run(
    trace.id,
    trace.timestamp,
    trace.toolName,
    trace.requestPayload,
    trace.responsePayload,
    trace.executionMs,
    trace.status,
    Date.now()
  );
}

export function loadMcpTracesFromDb(limit = 20): McpTraceEntry[] {
  const rows = stmtSelectMcpTraces.all(limit) as Array<{
    id: string;
    timestamp: string;
    tool_name: string;
    request_payload: string;
    response_payload: string;
    execution_ms: number;
    status: McpTraceEntry['status'];
  }>;
  return rows.map((r) => ({
    id: r.id,
    timestamp: r.timestamp,
    toolName: r.tool_name,
    requestPayload: r.request_payload,
    responsePayload: r.response_payload,
    executionMs: r.execution_ms,
    status: r.status,
  }));
}

export function flushTransientDbTables(
  resetLog: LogEntry,
  nextWorkspace: PersistedWorkspaceState
): void {
  db.exec('BEGIN IMMEDIATE');
  try {
    stmtClearLogs.run();
    stmtClearLocks.run();
    stmtInsertLog.run(
      resetLog.id,
      resetLog.timestamp,
      resetLog.type,
      resetLog.operation,
      resetLog.key,
      resetLog.latency ?? null,
      resetLog.strategy ?? null,
      resetLog.shardId ?? null,
      resetLog.message,
      Date.now()
    );
    saveWorkspaceState(nextWorkspace);
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
}

export function verifyDatabaseHealth(): DbHealthSummary {
  const integrityRow = db.prepare('PRAGMA integrity_check(10)').get() as
    | Record<string, string>
    | undefined;
  const integrityCheck = integrityRow ? Object.values(integrityRow)[0] || 'unknown' : 'unknown';
  const fkViolations = db.prepare('PRAGMA foreign_key_check').all();
  const journalRow = db.prepare('PRAGMA journal_mode').get() as
    | { journal_mode?: string }
    | undefined;
  const versionRow = db.prepare('SELECT MAX(version) AS v FROM schema_migrations').get() as
    | { v: number | null }
    | undefined;

  const count = (table: string): number => {
    const row = db.prepare(`SELECT COUNT(*) AS c FROM ${table}`).get() as { c: number } | undefined;
    return row?.c ?? 0;
  };

  return {
    engine: 'sqlite-wal',
    status: integrityCheck === 'ok' && fkViolations.length === 0 ? 'ok' : 'degraded',
    integrityCheck,
    foreignKeyViolations: fkViolations.length,
    journalMode: journalRow?.journal_mode || 'wal',
    schemaVersion: versionRow?.v ?? 0,
    tables: {
      operatorCredentials: count('operator_credentials'),
      revokedTokens: count('revoked_tokens'),
      telemetryLogs: count('telemetry_logs'),
      activeLocks: count('active_locks'),
      quarantinedResources: count('quarantined_resources'),
      auditLedger: count('audit_ledger'),
      auditAuthorizations: count('audit_authorizations'),
      licenseGrants: count('license_grants'),
      authLockout: count('auth_lockout'),
      sekedVerifications: count('seked_verifications'),
      mcpTraces: count('mcp_traces'),
    },
  };
}
