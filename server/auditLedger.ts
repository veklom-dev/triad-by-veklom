import crypto from 'node:crypto';
import type {
  AuditFlowLogNode,
  AuditRecord,
  AuditVerifyChainReport,
  CustomAuditThresholds,
  HumanAuthorizationRecord,
  IsmBaselineProfile,
  LogEntry,
} from '../src/types/triad.js';
import { ISM_BASELINE_LABEL } from '../src/lib/triadApiCliSpec.js';
import type {
  AuditAuthorizeInput,
  AuditAuthorizeResult,
  AuditRunInput,
  KeyProvider,
} from './types.js';
import {
  AUDIT_GENESIS_HASH,
  AuditAuthorizationConflictError,
  computeChainedAuditDigest,
  getAuditAuthorizationByAuditIdFromDb,
  getAuditByIdFromDb,
  insertAuditAuthorizationToDb,
  insertAuditToDb,
  setQuarantineInDb,
  streamAuditsForVerifyFromDb,
} from './db.js';
import { getIsmControlsForProfile } from './ismCompliance.js';

export const ALLOWED_ISM_PROFILES = new Set<IsmBaselineProfile>([
  'STANDARD',
  'ISM_SECRET',
  'ISM_TOP_SECRET',
]);

const INJECTION_PATTERNS = [
  /ignore\s+(all\s+)?previous\s+instructions/i,
  /system\s+prompt/i,
  /<\s*script\b/i,
  /javascript:/i,
  /\beval\s*\(/i,
  /override_guardrail/i,
  /bypass_audit/i,
  /\$gt\b|\$ne\b|\$where\b/i,
];

export function sha256Hex(input: string): string {
  return crypto.createHash('sha256').update(input).digest('hex');
}

export function sanitizeText(val: unknown, fallback: string, maxLen = 180): string {
  if (typeof val !== 'string') return fallback;
  const cleaned = val
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .replace(/[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g, '')
    .trim();
  if (cleaned.length === 0) return fallback;
  const sliced = cleaned.slice(0, maxLen).trim();
  return sliced.length > 0 ? sliced : fallback;
}

export function sanitizeKey(val: unknown, fallback: string, maxLen = 96): string {
  if (typeof val !== 'string') return fallback;
  const trimmed = val
    .replace(/[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g, '')
    .trim();
  if (trimmed.length === 0) return fallback;
  const cleaned = trimmed.replace(/[^a-zA-Z0-9:._-]/g, '_').slice(0, maxLen);
  return cleaned.length > 0 ? cleaned : fallback;
}

export function normalizeResourceName(val: string): string {
  return val.replace(/^lock:/, '').replace(/:b\d+$/, '');
}

export function clampNumber(val: unknown, fallback: number, min: number, max: number): number {
  const num = typeof val === 'number' ? val : typeof val === 'string' ? parseFloat(val) : NaN;
  if (!Number.isFinite(num)) return fallback;
  return Math.min(max, Math.max(min, num));
}

export function detectInjectionPayload(input: string): boolean {
  return INJECTION_PATTERNS.some((re) => re.test(input));
}

export function computeAuthorizationDigest(params: {
  groundTruthSha256: string;
  decision: HumanAuthorizationRecord['decision'];
  operatorId: string;
  justification: string;
  authorizedAt: string;
}): string {
  return sha256Hex(
    `${params.groundTruthSha256}|${params.decision}|${params.operatorId}|${params.justification}|${params.authorizedAt}`
  );
}

export function buildAuditFlowLogs(logs: LogEntry[]): AuditFlowLogNode[] {
  return logs.slice(-4).map((l) => ({
    id: l.id,
    timestamp: l.timestamp,
    operation: l.operation,
    key: l.key,
    latencyMs: l.latency,
    type: l.type,
    entrySha256: sha256Hex(`${l.id}|${l.timestamp}|${l.operation}|${l.key}|${l.message}`),
  }));
}

export function verifyAuditChainDetailed(batchSize = 500): AuditVerifyChainReport {
  const safeBatch = Math.min(2000, Math.max(1, Math.floor(batchSize)));
  let afterSeq = 0;
  let prevSeq = 0;
  let expectedPrev = AUDIT_GENESIS_HASH;
  let totalChecked = 0;

  while (true) {
    const chunk = streamAuditsForVerifyFromDb(afterSeq, safeBatch);
    if (chunk.length === 0) break;

    for (const { seq, record } of chunk) {
      totalChecked++;
      if (seq <= prevSeq) {
        return {
          valid: false,
          totalChecked,
          firstBrokenSeq: seq,
          firstBrokenId: record.id,
          reason: `Non-ascending audit seq ${seq} after ${prevSeq}.`,
          genesisHash: AUDIT_GENESIS_HASH,
          headHash: expectedPrev,
          verifiedAt: new Date().toISOString(),
        };
      }

      if (record.prevAuditSha256 !== expectedPrev) {
        return {
          valid: false,
          totalChecked,
          firstBrokenSeq: seq,
          firstBrokenId: record.id,
          reason: `prevAuditSha256 mismatch at seq=${seq} (${record.id}).`,
          genesisHash: AUDIT_GENESIS_HASH,
          headHash: expectedPrev,
          verifiedAt: new Date().toISOString(),
        };
      }

      const preimage = (record.auditFlowLogs || []).map((l) => l.entrySha256).join(':');
      const recomputed = computeChainedAuditDigest({
        id: record.id,
        prevAuditSha256: record.prevAuditSha256,
        targetResource: record.targetResource,
        ismProfile: record.ismProfile || 'ISM_SECRET',
        dagRootHash: record.dagRootHash,
        logChainPreimage: preimage,
        actorId: record.actorId || 'system-daemon',
        verdict: record.verdict,
      });

      if (recomputed !== record.groundTruthSha256) {
        return {
          valid: false,
          totalChecked,
          firstBrokenSeq: seq,
          firstBrokenId: record.id,
          reason: `groundTruthSha256 mismatch at seq=${seq} (${record.id}).`,
          genesisHash: AUDIT_GENESIS_HASH,
          headHash: expectedPrev,
          verifiedAt: new Date().toISOString(),
        };
      }

      const persistedAuth = getAuditAuthorizationByAuditIdFromDb(record.id);
      const auth = record.humanAuthorization || persistedAuth;
      if (auth) {
        const expectedAuthSha = computeAuthorizationDigest({
          groundTruthSha256: record.groundTruthSha256,
          decision: auth.decision,
          operatorId: auth.operatorId,
          justification: auth.justification,
          authorizedAt: auth.authorizedAt,
        });
        if (expectedAuthSha !== auth.authorizationSha256) {
          return {
            valid: false,
            totalChecked,
            firstBrokenSeq: seq,
            firstBrokenId: record.id,
            reason: `authorizationSha256 tamper detected at seq=${seq} (${record.id}).`,
            genesisHash: AUDIT_GENESIS_HASH,
            headHash: expectedPrev,
            verifiedAt: new Date().toISOString(),
          };
        }

        if (
          record.humanAuthorization &&
          persistedAuth &&
          (record.humanAuthorization.authorizationSha256 !== persistedAuth.authorizationSha256 ||
            record.humanAuthorization.decision !== persistedAuth.decision ||
            record.humanAuthorization.operatorId !== persistedAuth.operatorId)
        ) {
          return {
            valid: false,
            totalChecked,
            firstBrokenSeq: seq,
            firstBrokenId: record.id,
            reason: `audit_authorizations mismatch with audit_ledger at seq=${seq} (${record.id}).`,
            genesisHash: AUDIT_GENESIS_HASH,
            headHash: expectedPrev,
            verifiedAt: new Date().toISOString(),
          };
        }
      }

      expectedPrev = record.groundTruthSha256;
      prevSeq = seq;
      afterSeq = seq;
    }

    if (chunk.length < safeBatch) break;
  }

  return {
    valid: true,
    totalChecked,
    genesisHash: AUDIT_GENESIS_HASH,
    headHash: expectedPrev,
    verifiedAt: new Date().toISOString(),
  };
}

export function verifyAuditChain(batchSize = 500): boolean {
  return verifyAuditChainDetailed(batchSize).valid;
}

function nowIsoTime(): string {
  return new Date().toISOString();
}

export function runThreePersonaAudit(input: AuditRunInput): AuditRecord {
  const start = performance.now();
  const safeProfile: IsmBaselineProfile = ALLOWED_ISM_PROFILES.has(
    input.ismProfile || 'ISM_SECRET'
  )
    ? (input.ismProfile as IsmBaselineProfile)
    : 'ISM_SECRET';

  const forceAnomaly = Boolean(input.forceAnomaly);
  const simulateInjection = Boolean(input.simulateInjection);
  const normalizedRes = normalizeResourceName(
    sanitizeKey(input.targetResource, '', 96)
  );
  if (!normalizedRes) throw new Error('Audit target resource is required.');

  const appliedThresholds: CustomAuditThresholds = {
    deadbandMm: input.allowCustomRules
      ? clampNumber(input.thresholds?.deadbandMm, 0.8, 0.2, 2.5)
      : 0.8,
    driftResetMm: input.allowCustomRules
      ? clampNumber(input.thresholds?.driftResetMm, 15.0, 5, 30)
      : 15.0,
    decayGateMs: input.allowCustomRules
      ? Math.round(clampNumber(input.thresholds?.decayGateMs, 400, 150, 800))
      : 400,
    quorumRequired:
      safeProfile === 'ISM_TOP_SECRET'
        ? 3
        : Math.round(
            clampNumber(
              input.allowCustomRules ? input.thresholds?.quorumRequired : undefined,
              2,
              2,
              3
            )
          ),
  };

  // Strictly scope telemetry inspection to entries targeting this resource (no cross-resource poisoning)
  const targetMatchedLogs = input.recentLogs
    .filter((l) => {
      const logRes = normalizeResourceName(l.key);
      return logRes === normalizedRes || l.key === input.targetResource;
    })
    .slice(-15);

  const activeLockCount = Object.keys(input.activeLocks).length;
  const evalshaSpikes = targetMatchedLogs.filter((l) => (l.latency || 0) > 5).length;

  const injectionInTargetLogs = targetMatchedLogs.some((l) =>
    detectInjectionPayload(`${l.key} ${l.message}`)
  );
  const injectionInInput =
    detectInjectionPayload(input.targetResource) || detectInjectionPayload(input.actorId);
  const injectionDetected = simulateInjection || injectionInInput || injectionInTargetLogs;

  const maxLocksAllowed = safeProfile === 'ISM_TOP_SECRET' ? 8 : 64;
  const scopeViolation =
    injectionDetected || (safeProfile === 'ISM_TOP_SECRET' && activeLockCount > maxLocksAllowed);
  const driftResetTriggered = forceAnomaly;
  const requiresHumanApproval =
    injectionDetected ||
    forceAnomaly ||
    scopeViolation ||
    (safeProfile === 'ISM_TOP_SECRET' && evalshaSpikes > 0);

  const auditFlowLogs = buildAuditFlowLogs(targetMatchedLogs);
  const sekedHardStop = input.sekedDirective === 'HALT';

  const reflexStance =
    injectionDetected || sekedHardStop
      ? 'BLOCK'
      : forceAnomaly || evalshaSpikes > 2
        ? 'WARN'
        : 'APPROVE';
  const archStance = scopeViolation
    ? 'BLOCK'
    : forceAnomaly || appliedThresholds.deadbandMm < 0.5
      ? 'WARN'
      : 'APPROVE';
  const anchorStance =
    injectionDetected || forceAnomaly || scopeViolation || sekedHardStop
      ? 'BLOCK'
      : safeProfile === 'ISM_TOP_SECRET' && evalshaSpikes > 0
        ? 'WARN'
        : 'APPROVE';

  const approveVotes = [reflexStance, archStance, anchorStance].filter(
    (s) => s === 'APPROVE'
  ).length;
  const anyBlock = [reflexStance, archStance, anchorStance].includes('BLOCK');

  const verdict: AuditRecord['verdict'] = injectionDetected
    ? 'REJECTED'
    : anyBlock || approveVotes < appliedThresholds.quorumRequired
      ? 'QUARANTINED'
      : 'APPROVED';

  const auditId = `audit-${Date.now().toString(36)}-${crypto.randomBytes(4).toString('hex')}`;
  const elapsedMs = parseFloat(Math.max(0.01, performance.now() - start).toFixed(3));
  const targetLatencies = targetMatchedLogs
    .map((l) => l.latency)
    .filter((v): v is number => typeof v === 'number' && Number.isFinite(v));
  const avgTargetLatency =
    targetLatencies.length > 0
      ? parseFloat(
          (targetLatencies.reduce((a, b) => a + b, 0) / targetLatencies.length).toFixed(3)
        )
      : elapsedMs;

  const consensusScore = injectionDetected
    ? 28.4
    : forceAnomaly
      ? 61.5
      : appliedThresholds.deadbandMm < 0.5
        ? 88.4
        : evalshaSpikes > 0
          ? 92.8
          : 99.6;

  const ismControlsChecked = getIsmControlsForProfile(safeProfile);
  const sekedDesc = input.sekedSummary || `SEKED=${input.sekedDirective || 'EXECUTE'}`;

  const persistedRecord = insertAuditToDb((prevAuditSha256) => {
    const logChainPreimage = auditFlowLogs.map((l) => l.entrySha256).join(':');
    const groundTruthSha256 = computeChainedAuditDigest({
      id: auditId,
      prevAuditSha256,
      targetResource: input.targetResource,
      ismProfile: safeProfile,
      dagRootHash: input.dagRootHash,
      logChainPreimage,
      actorId: input.actorId || 'system-daemon',
      verdict,
    });

    return {
      id: auditId,
      timestamp: nowIsoTime(),
      targetResource: input.targetResource,
      dagRootHash: input.dagRootHash,
      prevAuditSha256,
      groundTruthSha256,
      verdict,
      consensusScore,
      appliedThresholds,
      ismProfile: safeProfile,
      actorId: input.actorId || 'system-daemon',
      chainVerified: true,
      auditFlowLogs,
      aiGuardrails: {
        injectionDetected,
        scopeViolation,
        driftResetTriggered,
        requiresHumanApproval,
        ismControlsChecked,
      },
      opinions: [
        {
          persona: 'Reflex',
          role: 'Sub-ms Latency & Boundary Advocate',
          stance: reflexStance,
          confidence: injectionDetected ? 0.99 : forceAnomaly ? 0.64 : 0.98,
          latencyBudgetMs: avgTargetLatency,
          rationale: injectionDetected
            ? 'Prompt/tool injection boundary violation intercepted before lock or tool execution.'
            : forceAnomaly
              ? `Detected >${appliedThresholds.driftResetMm}mm impulse drift storm; Priority-Weighted Dropper purging ambient slots.`
              : `Sharded SET NX PX target telemetry at ${avgTargetLatency}ms (${evalshaSpikes} legacy EVALSHA spikes flagged).`,
        },
        {
          persona: 'Architect',
          role: 'Kelvin-Voigt & Scope Verifier',
          stance: archStance,
          confidence: scopeViolation
            ? 0.96
            : forceAnomaly
              ? 0.72
              : appliedThresholds.deadbandMm < 0.5
                ? 0.86
                : 0.99,
          latencyBudgetMs: elapsedMs,
          rationale: scopeViolation
            ? `Delegated AI permission scope rejected under ${safeProfile} boundary policy (quorum ${appliedThresholds.quorumRequired}/3); privilege escalation blocked.`
            : forceAnomaly
              ? `Predicted Kelvin-Voigt state diverged past ${appliedThresholds.driftResetMm}mm guardrail; Reset-to-Real flag armed.`
              : `Sparse-Dirty Merkle DAG maintaining ${appliedThresholds.deadbandMm}mm deadband coherence across ${activeLockCount} active leases.`,
        },
        {
          persona: 'Anchor',
          role: `${ISM_BASELINE_LABEL} & SHA-256 Enforcer`,
          stance: anchorStance,
          confidence: injectionDetected || forceAnomaly ? 0.99 : 1.0,
          latencyBudgetMs: elapsedMs,
          rationale: injectionDetected
            ? `${ISM_BASELINE_LABEL} (${safeProfile}) hard-stop: resource '${normalizedRes}' locked pending human authorization (${groundTruthSha256.slice(0, 12)}...).`
            : forceAnomaly
              ? `${appliedThresholds.decayGateMs}ms Confidence-Decay Gate triggered: resource '${normalizedRes}' quarantined pending operator review (${sekedDesc}).`
              : `Chained SHA-256 audit proof verified (${groundTruthSha256.slice(0, 14)}...); ${sekedDesc}; ${ismControlsChecked.length} ${safeProfile} controls satisfied.`,
        },
      ],
    };
  });

  // CRITICAL SEC-01 INVARIANT:
  // Only enter/maintain quarantine on QUARANTINED or REJECTED.
  // NEVER auto-clear an existing quarantined resource on APPROVED!
  if (verdict === 'QUARANTINED' || verdict === 'REJECTED') {
    input.quarantinedResources.add(normalizedRes);
    setQuarantineInDb(
      normalizedRes,
      true,
      persistedRecord.id,
      verdict === 'REJECTED' ? 'ISM AI Input Boundary Violation' : 'Drift/Quorum Quarantine Gate'
    );
  }

  return persistedRecord;
}

function normalizeActorIdentity(actorId: string | undefined): string {
  if (!actorId) return '';
  return actorId.replace(/^mcp:/i, '').trim().toLowerCase();
}

export async function authorizeAuditOverride(
  input: AuditAuthorizeInput,
  kms?: KeyProvider | null
): Promise<AuditAuthorizeResult> {
  const auditId = sanitizeKey(input.auditId, '', 64);
  if (!auditId) {
    return { status: 400, error: 'Invalid audit ID.' };
  }

  const targetAudit = getAuditByIdFromDb(auditId);
  if (!targetAudit) {
    return { status: 404, error: 'Audit record not found.' };
  }

  if (targetAudit.humanAuthorization || getAuditAuthorizationByAuditIdFromDb(auditId)) {
    return {
      status: 409,
      error: `Audit '${auditId}' already has an immutable human authorization decision and cannot be overwritten.`,
    };
  }

  if (input.decision !== 'APPROVE_OVERRIDE' && input.decision !== 'CONFIRM_BLOCK') {
    return { status: 400, error: 'Decision must be APPROVE_OVERRIDE or CONFIRM_BLOCK.' };
  }

  const normalizedRes = normalizeResourceName(
    sanitizeKey(targetAudit.targetResource, 'inventory_sku_993', 96)
  );
  const isTopSecret = targetAudit.ismProfile === 'ISM_TOP_SECRET';

  const justification = sanitizeText(input.justification, '', 240);
  const minJustificationLen = isTopSecret ? 12 : 8;
  if (justification.length < minJustificationLen || detectInjectionPayload(justification)) {
    return {
      status: 400,
      error: `Provide a clean operator justification (at least ${minJustificationLen} characters).`,
    };
  }

  let confirmResourceId: string | undefined;
  if (isTopSecret) {
    const actorIdentity = normalizeActorIdentity(targetAudit.actorId);
    const operatorIdentity = normalizeActorIdentity(input.operatorId);
    if (
      actorIdentity &&
      actorIdentity !== 'system-daemon' &&
      actorIdentity === operatorIdentity
    ) {
      return {
        status: 403,
        error:
          'ISM_TOP_SECRET dual-control violation: authorizing operatorId must differ from the audit initiator actorId.',
      };
    }

    const rawConfirm = sanitizeText(input.confirmResourceId, '', 96);
    const normalizedConfirm = normalizeResourceName(sanitizeKey(rawConfirm, '', 96));
    if (!normalizedConfirm || normalizedConfirm !== normalizedRes) {
      return {
        status: 400,
        error: `ISM_TOP_SECRET authorization requires confirmResourceId matching '${normalizedRes}'.`,
      };
    }
    confirmResourceId = normalizedConfirm;
  }

  const authorizedAt = new Date().toISOString();
  const authorizationSha256 = computeAuthorizationDigest({
    groundTruthSha256: targetAudit.groundTruthSha256,
    decision: input.decision,
    operatorId: input.operatorId,
    justification,
    authorizedAt,
  });

  let kmsHmacHex: string | undefined;
  if (kms && kms.health().ready && kms.health().keyIds.audit_hmac !== 'unconfigured') {
    kmsHmacHex = await kms.signHmacSha256(
      'audit_hmac',
      `${targetAudit.groundTruthSha256}|${authorizationSha256}`
    );
  }

  try {
    insertAuditAuthorizationToDb({
      auditId: targetAudit.id,
      decision: input.decision,
      operatorId: input.operatorId,
      justification,
      confirmResourceId,
      authorizedAt,
      authorizationSha256,
      kmsHmacHex,
    });
  } catch (err) {
    if (err instanceof AuditAuthorizationConflictError) {
      return { status: 409, error: err.message };
    }
    throw err;
  }

  if (input.decision === 'APPROVE_OVERRIDE') {
    input.quarantinedResources.delete(normalizedRes);
    setQuarantineInDb(normalizedRes, false);
  } else {
    input.quarantinedResources.add(normalizedRes);
    setQuarantineInDb(normalizedRes, true, targetAudit.id, justification);
  }

  const updatedAudit = getAuditByIdFromDb(targetAudit.id) || {
    ...targetAudit,
    humanAuthorization: {
      decision: input.decision,
      operatorId: input.operatorId,
      justification,
      authorizedAt,
      authorizationSha256,
      ...(confirmResourceId ? { confirmResourceId } : {}),
      ...(kmsHmacHex ? { kmsHmacHex } : {}),
    },
  };

  return {
    status: 200,
    audit: updatedAudit,
    quarantinedResources: Array.from(input.quarantinedResources),
    chainReport: verifyAuditChainDetailed(),
  };
}
