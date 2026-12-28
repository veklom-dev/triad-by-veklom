export type ProductFace =
  | 'swarm'
  | 'fintech'
  | 'spatial'
  | 'audit'
  | 'ingest';

export type LicenseTier =
  | 'unprovisioned'
  | 'developer_free'
  | 'modular_pro'
  | 'all_access_scale'
  | 'enterprise';

export type IsmBaselineProfile = 'STANDARD' | 'ISM_SECRET' | 'ISM_TOP_SECRET';

export interface OperatorAuthStatus {
  configured: boolean;
  envManaged: boolean;
  authenticated: boolean;
  operatorId: string | null;
}

export interface LicenseState {
  tier: LicenseTier;
  licenseKey: string;
  label: string;
  unlockedFaces: ProductFace[];
  maxNodes: number;
  shardCount: number;
  mcpEnabled: boolean;
  customAuditRules: boolean;
  tokenId?: string;
  issuedAt?: string;
  expiresAt?: string;
  issuer?: string;
}

export interface LicenseStatus {
  provisioned: boolean;
  tier: LicenseTier;
  label: string;
  unlockedFaces: ProductFace[];
  maxNodes: number;
  shardCount: number;
  mcpEnabled: boolean;
  customAuditRules: boolean;
  tokenId?: string;
  issuedAt?: string;
  expiresAt?: string;
  issuer?: string;
}

export interface OnboardingPreflightStatus {
  ready: boolean;
  kms: {
    provider: 'env-kms' | 'http-kms' | 'pkcs11-hsm';
    ready: boolean;
    fipsOrHsmBacked: boolean;
    keyIds: Record<'session_hmac' | 'license_verify' | 'audit_hmac', string>;
  };
  redis: {
    ready: boolean;
    configured: boolean;
    error?: string;
  };
  sqlite: {
    ready: boolean;
    journalMode: string;
    schemaVersion: number;
    integrityCheck: string;
  };
  coreEngine: {
    ready: boolean;
    binaryPath?: string;
    protocolVersion?: string;
    error?: string;
  };
  operatorAuthConfigured: boolean;
  envManagedAuth: boolean;
  licenseProvisioned: boolean;
  licenseTier: LicenseTier;
  checkedAt: string;
}

export interface IsmBaselineSummary {
  profileName: 'ISM_SECRET' | 'ISM_TOP_SECRET';
  title: string;
  version: string;
  oscalVersion: string;
  published: string;
  totalControls: number;
  principleCount: number;
  numberedCount: number;
  fileSha256: string;
}

export interface IsmDeltaControlStatus {
  controlId: string;
  status: 'ENFORCED' | 'RESCINDED_SUPERSEDED' | 'OPERATIONAL_PREREQ';
  summary: string;
  evidence: string;
}

export interface ComplianceStatusReport {
  activeProfile: IsmBaselineProfile;
  baselineLabel: string;
  oscalSecret: IsmBaselineSummary;
  oscalTopSecret: IsmBaselineSummary;
  profileDelta: {
    secretOnlyCount: number;
    topSecretOnlyCount: number;
    secretOnlyControls: string[];
    topSecretOnlyControls: string[];
  };
  december2026Delta: IsmDeltaControlStatus[];
  readiness: {
    kmsReady: boolean;
    fipsOrHsmBacked: boolean;
    redisReady: boolean;
    coreReady: boolean;
    auditChainValid: boolean;
  };
  evaluatedAt: string;
}

export interface AuditVerifyChainReport {
  valid: boolean;
  totalChecked: number;
  firstBrokenSeq?: number;
  firstBrokenId?: string;
  reason?: string;
  genesisHash: string;
  headHash: string;
  verifiedAt: string;
}

export interface TelemetryStepNodeInput {
  nodeId: string;
  label?: string;
  sector?: string;
  pReal: [number, number, number];
  isImpulse?: boolean;
  signalAgeMs?: number;
}

export interface TelemetryStepRequest {
  nodes: TelemetryStepNodeInput[];
  dtSec?: number;
  deadbandEnabled?: boolean;
  priorityDropperEnabled?: boolean;
  deadbandMm?: number;
  driftResetMm?: number;
  decayGateMs?: number;
}

export interface TelemetryStepResponse {
  status: 'ok';
  dagRootHash: string;
  nodes: SpatialNodeState[];
  ringBuffer: RingBufferSlot[];
  metrics: TriadMetricsSnapshot;
  steppedAt: string;
}

export interface LockRenewRequest {
  key: string;
  clientId?: string;
  ttlMs?: number;
}

export interface LockReleaseRequest {
  key: string;
  clientId?: string;
}

export interface LockStatusResponse {
  key: string;
  held: boolean;
  owner?: string;
  ttlMsRemaining: number;
  lock?: ActiveLock;
}

export interface Vec3 {
  x: number;
  y: number;
  z: number;
}

export interface SpatialNodeState {
  id: string;
  label: string;
  sector: string;
  pReal: Vec3;
  pPred: Vec3;
  vel: Vec3;
  deviationMm: number;
  driftMm: number;
  kineticEnergy: number;
  signalAgeMs: number;
  deadbandSuppressed: boolean;
  resetToRealTriggered: boolean;
  confidenceDecayActive: boolean;
  confidence: number; // 0..1
  dirty: boolean;
  hash: string;
  octreeCell: string;
  lastTxMs: number;
}

export interface RingBufferSlot {
  slotIndex: number;
  nodeId: string;
  energy: number;
  deviationMm: number;
  isImpulse: boolean;
  accepted: boolean;
  timestampMs: number;
}

export interface LogEntry {
  id: string;
  timestamp: string;
  type: 'info' | 'success' | 'failed' | 'expired' | 'system' | 'warn';
  message: string;
  latency?: number;
  operation: string;
  key: string;
  strategy?: 'EVALSHA' | 'SET_NX_PX' | 'SHARDED_TRIAD' | 'SYSTEM';
  shardId?: string;
}

export interface SimulationTick {
  timeLabel: string;
  successes: number;
  failures: number;
  avgLatency: number;
  minLatency: number;
  maxLatency: number;
  totalRequests: number;
  p95Latency: number;
  shardedLatency: number;
  evalshaLatency: number;
  hashSkipRate: number;
  bandwidthReductionPct: number;
}

export interface ActiveLock {
  key: string;
  resourceId: string;
  shardId: string;
  strategy: 'EVALSHA' | 'SET_NX_PX' | 'SHARDED_TRIAD';
  clientId: string;
  expiresAt: number;
  durationMax: number;
  acquiredAt: number;
  latencyMs: number;
}

export interface PersonaOpinion {
  persona: 'Reflex' | 'Architect' | 'Anchor';
  role: string;
  stance: 'APPROVE' | 'WARN' | 'BLOCK';
  confidence: number;
  latencyBudgetMs: number;
  rationale: string;
}

export interface CustomAuditThresholds {
  deadbandMm: number;
  driftResetMm: number;
  decayGateMs: number;
  quorumRequired: number;
}

export interface AuditFlowLogNode {
  id: string;
  timestamp: string;
  operation: string;
  key: string;
  latencyMs?: number;
  type: LogEntry['type'];
  entrySha256: string;
}

export interface AiGuardrailAssessment {
  injectionDetected: boolean;
  scopeViolation: boolean;
  driftResetTriggered: boolean;
  requiresHumanApproval: boolean;
  ismControlsChecked: string[];
}

export interface HumanAuthorizationRecord {
  decision: 'APPROVE_OVERRIDE' | 'CONFIRM_BLOCK';
  operatorId: string;
  justification: string;
  authorizedAt: string;
  authorizationSha256: string;
  confirmResourceId?: string;
  kmsHmacHex?: string;
}

export interface AuditRecord {
  id: string;
  timestamp: string;
  targetResource: string;
  dagRootHash: string;
  prevAuditSha256?: string;
  groundTruthSha256: string;
  verdict: 'APPROVED' | 'QUARANTINED' | 'REJECTED';
  consensusScore: number;
  opinions: PersonaOpinion[];
  appliedThresholds?: CustomAuditThresholds;
  ismProfile?: IsmBaselineProfile;
  actorId?: string;
  chainVerified?: boolean;
  auditFlowLogs?: AuditFlowLogNode[];
  aiGuardrails?: AiGuardrailAssessment;
  humanAuthorization?: HumanAuthorizationRecord;
}

export interface McpTraceEntry {
  id: string;
  timestamp: string;
  toolName: string;
  requestPayload: string;
  responsePayload: string;
  executionMs: number;
  status: 'ok' | 'error';
}

export interface StreamEventFrame {
  id: string;
  timestamp: string;
  eventType: 'triad_frame' | 'lock_event' | 'audit_event' | 'mcp_event';
  dagRootHash: string;
  summary: string;
  payload: Record<string, unknown>;
}

export interface EdgeRoutingConfig {
  deadbandFilterEnabled: boolean;
  priorityDropperEnabled: boolean;
  mcpPort: number;
}

export interface TriadMetricsSnapshot {
  dagRootHash: string;
  totalHashEvaluations: number;
  hashesExecuted: number;
  hashesSkipped: number;
  hashSkipPct: number;
  bandwidthReductionPct: number;
  packetsSuppressed: number;
  packetsTransmitted: number;
  droppedAmbientCount: number;
  resetEventsCount: number;
  decayLockoutCount: number;
  ringBufferCapacity: number;
  ringBufferUsed: number;
  shardedAvgLatencyMs: number;
  evalshaAvgLatencyMs: number;
}

export type SekedDirective =
  | 'HALT'
  | 'WAIT'
  | 'STABILIZE'
  | 'GRIND'
  | 'CLARIFY'
  | 'FORTIFY'
  | 'EXECUTE'
  | 'SCALE BACK'
  | 'EXPAND';

export type SekedRuleProfile = 'triad_runtime' | 'seked_v1';

export interface SekedPrimitives {
  e: number; // 0..9
  r: number; // 0..9
  c: number; // 0..9
  d: number; // 0..9
  s: number; // 0..9
}

export interface SekedRatios {
  sigma: number; // (E + D) / (R + 1)
  ci: number;    // C / (R + 1)
  si: number;    // (E + D) > 0 ? (2 * S) / (E + D) : 2 * S
}

export interface SekedWireFrame {
  frameBytes: number;
  frameHex: string;
  crc32cHex: string;
  nibbleBytes: number;
  baselineJsonBytes: number;
  compressionRatio: number;
}

export interface SekedDomainLabels {
  e: string;
  r: string;
  c: string;
  d: string;
  s: string;
}

export interface SekedEvaluation {
  profile: SekedRuleProfile;
  face: ProductFace;
  primitives: SekedPrimitives;
  ratios: SekedRatios;
  directive: SekedDirective;
  directiveIndex: number;
  actionGuidance: string;
  wireFrame: SekedWireFrame;
  domainLabels: SekedDomainLabels;
  evaluatedAt: string;
}

export interface SekedMatrixVerificationReport {
  profile: SekedRuleProfile;
  totalStatesEvaluated: number;
  zeroSingularities: boolean;
  nanCount: number;
  infCount: number;
  divZeroCount: number;
  elapsedMs: number;
  usPerState: number;
  distribution: Record<SekedDirective, number>;
  crc32cHex: string;
  sha256Digest: string;
  sampleVectors: Array<{
    vector: string;
    sigma: number;
    ci: number;
    si: number;
    directive: SekedDirective;
  }>;
  verifiedAt: string;
}

