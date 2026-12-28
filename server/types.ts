import type {
  ActiveLock,
  AuditRecord,
  AuditVerifyChainReport,
  CustomAuditThresholds,
  IsmBaselineProfile,
  LicenseState,
  LicenseTier,
  LogEntry,
  ProductFace,
} from '../src/types/triad.js';

export type KmsProviderType = 'env-kms' | 'http-kms' | 'pkcs11-hsm';
export type KmsKeyPurpose = 'session_hmac' | 'license_verify' | 'audit_hmac';

export interface KeyProviderHealth {
  provider: KmsProviderType;
  ready: boolean;
  keyIds: Record<KmsKeyPurpose, string>;
  fipsOrHsmBacked: boolean;
}

export interface KeyProvider {
  init(): Promise<void>;
  health(): KeyProviderHealth;
  signHmacSha256(purpose: KmsKeyPurpose, data: Uint8Array | string): Promise<string>;
  verifyHmacSha256(purpose: KmsKeyPurpose, data: Uint8Array | string, sigHex: string): Promise<boolean>;
  signEd25519?(purpose: KmsKeyPurpose, data: Uint8Array | string): Promise<string>;
  verifyEd25519?(purpose: KmsKeyPurpose, data: Uint8Array | string, sigB64Url: string): Promise<boolean>;
}

export interface OperatorTokenClaims {
  sub: string;
  role: 'admin';
  jti: string;
  iat: number;
  exp: number;
}

export interface PersistedOperatorCredential {
  operatorId: string;
  saltHex: string;
  hashHex: string;
  claimedAt: string;
}

export interface PersistedWorkspaceState {
  licenseKey: string;
  dagRootHash: string;
  cumulativeAcquires: number;
  cumulativeSuccesses: number;
  cumulativeFailures: number;
  cumulativeExpirations: number;
}

export interface PersistedLicenseGrant {
  tokenId: string;
  tier: LicenseTier;
  label: string;
  unlockedFaces: ProductFace[];
  maxNodes: number;
  shardCount: number;
  mcpEnabled: boolean;
  customAuditRules: boolean;
  issuer: string;
  issuedAt: string;
  expiresAt: string;
  signatureHex: string;
  rawToken: string;
  activatedBy: string;
  activatedAt: string;
}

export interface PersistedAuditRow {
  seq: number;
  record: AuditRecord;
}

export interface PersistedAuditAuthorization {
  seq?: number;
  auditId: string;
  decision: 'APPROVE_OVERRIDE' | 'CONFIRM_BLOCK';
  operatorId: string;
  justification: string;
  confirmResourceId?: string;
  authorizedAt: string;
  authorizationSha256: string;
  kmsHmacHex?: string;
  createdAt?: number;
}

export interface AuthLockoutRecord {
  operatorId: string;
  failedAttempts: number;
  lockedUntilMs: number;
  lastFailedAtMs: number;
}

export interface SignedLicenseClaims {
  jti: string;
  tier: Exclude<LicenseTier, 'unprovisioned'>;
  label: string;
  unlockedFaces: ProductFace[];
  maxNodes: number;
  shardCount: number;
  mcpEnabled: boolean;
  customAuditRules: boolean;
  iss: string;
  iat: number;
  exp: number;
}

export interface AuditRunInput {
  targetResource: string;
  forceAnomaly?: boolean;
  thresholds?: Partial<CustomAuditThresholds>;
  ismProfile?: IsmBaselineProfile;
  simulateInjection?: boolean;
  actorId: string;
  dagRootHash: string;
  activeLocks: Record<string, ActiveLock>;
  recentLogs: LogEntry[];
  allowCustomRules: boolean;
  sekedDirective?: string;
  sekedSummary?: string;
  quarantinedResources: Set<string>;
}

export interface AuditAuthorizeInput {
  auditId: string;
  decision: 'APPROVE_OVERRIDE' | 'CONFIRM_BLOCK';
  operatorId: string;
  justification: string;
  confirmResourceId?: string;
  quarantinedResources: Set<string>;
}

export interface AuditAuthorizeResult {
  status: number;
  error?: string;
  audit?: AuditRecord;
  quarantinedResources?: string[];
  chainReport?: AuditVerifyChainReport;
}

export type UnprovisionedLicenseState = LicenseState & { tier: 'unprovisioned' };
