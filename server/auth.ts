import net from 'node:net';
import crypto from 'node:crypto';
import type express from 'express';
import type {
  IsmBaselineProfile,
  LicenseState,
  LicenseStatus,
  ProductFace,
} from '../src/types/triad.js';
import type {
  KeyProvider,
  OperatorTokenClaims,
  PersistedLicenseGrant,
  PersistedOperatorCredential,
  SignedLicenseClaims,
} from './types.js';
import {
  claimInitialOperatorCredentialInDb,
  clearAuthLockoutInDb,
  getAuthLockoutFromDb,
  getPersistedOperatorCredential,
  isTokenRevokedInDb,
  persistRevokedToken,
  recordAuthFailureInDb,
} from './db.js';
import { getGlobalKeyProvider } from './kms.js';

export const TOKEN_TTL_MS = 8 * 60 * 60 * 1000;
export const SCRYPT_N = 16384;
export const SCRYPT_R = 8;
export const SCRYPT_P = 1;
export const MIN_PASSCODE_LENGTH = 12;
export const AUTH_LOCKOUT_MAX_ATTEMPTS = 5;
export const AUTH_LOCKOUT_DURATION_MS = 15 * 60 * 1000;

const DUMMY_SCRYPT_SALT = '00112233445566778899aabbccddeeff';

const ALLOWED_FACES = new Set<ProductFace>(['swarm', 'fintech', 'spatial', 'audit', 'ingest']);
const VALID_PROVISIONED_TIERS = new Set<SignedLicenseClaims['tier']>([
  'developer_free',
  'modular_pro',
  'all_access_scale',
  'enterprise',
]);

export const UNPROVISIONED_LICENSE_STATE: LicenseState = {
  tier: 'unprovisioned',
  licenseKey: 'UNPROVISIONED',
  label: 'Unprovisioned (Activation Required)',
  unlockedFaces: [],
  maxNodes: 0,
  shardCount: 1,
  mcpEnabled: false,
  customAuditRules: false,
};

export function licenseGrantToState(grant: PersistedLicenseGrant): LicenseState {
  return {
    tier: grant.tier,
    licenseKey: grant.tokenId,
    label: grant.label,
    unlockedFaces: grant.unlockedFaces,
    maxNodes: grant.maxNodes,
    shardCount: grant.shardCount,
    mcpEnabled: grant.mcpEnabled,
    customAuditRules: grant.customAuditRules,
    tokenId: grant.tokenId,
    issuedAt: grant.issuedAt,
    expiresAt: grant.expiresAt,
    issuer: grant.issuer,
  };
}

export function licenseStateToStatus(state: LicenseState): LicenseStatus {
  return {
    provisioned: state.tier !== 'unprovisioned',
    tier: state.tier,
    label: state.label,
    unlockedFaces: state.unlockedFaces,
    maxNodes: state.maxNodes,
    shardCount: state.shardCount,
    mcpEnabled: state.mcpEnabled,
    customAuditRules: state.customAuditRules,
    tokenId: state.tokenId,
    issuedAt: state.issuedAt,
    expiresAt: state.expiresAt,
    issuer: state.issuer,
  };
}

// --- TRUSTED PROXY IP / HOST / PROTO / ORIGIN HELPERS (SEC-05 & SEC-08) ---

export function normalizeIp(rawIp: string | undefined | null): string {
  if (!rawIp || typeof rawIp !== 'string') return '';
  let ip = rawIp.trim();
  if (ip.startsWith('[') && ip.endsWith(']')) {
    ip = ip.slice(1, -1).trim();
  }
  // Strip IPv4-mapped IPv6 prefix ::ffff:
  if (ip.toLowerCase().startsWith('::ffff:')) {
    const v4 = ip.slice(7);
    if (net.isIPv4(v4)) {
      return v4;
    }
  }
  return ip;
}

export function parseTrustedProxies(
  rawEnv: string | undefined = process.env.TRIAD_TRUSTED_PROXIES
): string[] {
  if (!rawEnv || typeof rawEnv !== 'string') return [];
  const entries: string[] = [];
  for (const part of rawEnv.split(',')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const slashIdx = trimmed.indexOf('/');
    if (slashIdx === -1) {
      const normalized = normalizeIp(trimmed);
      if (net.isIP(normalized) !== 0) {
        entries.push(normalized);
      }
    } else {
      const addr = normalizeIp(trimmed.slice(0, slashIdx));
      const prefix = Number(trimmed.slice(slashIdx + 1));
      const ipVer = net.isIP(addr);
      if (
        (ipVer === 4 && Number.isInteger(prefix) && prefix >= 0 && prefix <= 32) ||
        (ipVer === 6 && Number.isInteger(prefix) && prefix >= 0 && prefix <= 128)
      ) {
        entries.push(`${addr}/${prefix}`);
      }
    }
  }
  return entries;
}

function buildBlockList(trustedProxies: string[]): net.BlockList {
  const blockList = new net.BlockList();
  for (const entry of trustedProxies) {
    const slashIdx = entry.indexOf('/');
    if (slashIdx === -1) {
      const ip = normalizeIp(entry);
      const ver = net.isIP(ip);
      if (ver === 4) blockList.addAddress(ip, 'ipv4');
      else if (ver === 6) blockList.addAddress(ip, 'ipv6');
    } else {
      const addr = normalizeIp(entry.slice(0, slashIdx));
      const prefix = Number(entry.slice(slashIdx + 1));
      const ver = net.isIP(addr);
      if (ver === 4) blockList.addSubnet(addr, prefix, 'ipv4');
      else if (ver === 6) blockList.addSubnet(addr, prefix, 'ipv6');
    }
  }
  return blockList;
}

export function isTrustedProxyIp(
  rawIp: string | undefined | null,
  trustedProxies: string[] = parseTrustedProxies()
): boolean {
  if (!trustedProxies || trustedProxies.length === 0) return false;
  const ip = normalizeIp(rawIp);
  const ver = net.isIP(ip);
  if (ver === 0) return false;
  const blockList = buildBlockList(trustedProxies);
  return blockList.check(ip, ver === 4 ? 'ipv4' : 'ipv6');
}

export function getClientIp(
  req: Pick<express.Request, 'headers' | 'socket' | 'ip'>,
  trustedProxies: string[] = parseTrustedProxies()
): string {
  const peerRaw = req.socket?.remoteAddress || req.ip || '';
  const peerIp = normalizeIp(peerRaw);
  const peerValid = net.isIP(peerIp) !== 0;

  if (!peerValid) {
    return 'local';
  }

  if (!isTrustedProxyIp(peerIp, trustedProxies)) {
    // Untrusted peer: completely ignore X-Forwarded-For
    return peerIp;
  }

  const fwdHeader = req.headers['x-forwarded-for'];
  const rawList = Array.isArray(fwdHeader) ? fwdHeader.join(',') : fwdHeader || '';
  const candidates = rawList
    .split(',')
    .map((part) => normalizeIp(part))
    .filter((ip) => net.isIP(ip) !== 0);

  if (candidates.length === 0) {
    return peerIp;
  }

  const blockList = buildBlockList(trustedProxies);
  for (let i = candidates.length - 1; i >= 0; i--) {
    const candidate = candidates[i];
    const ver = net.isIP(candidate);
    const isProxy = ver !== 0 && blockList.check(candidate, ver === 4 ? 'ipv4' : 'ipv6');
    if (!isProxy) {
      return candidate;
    }
  }

  return candidates[0];
}

export function resolveTrustedHostAndProto(
  req: Pick<express.Request, 'headers' | 'socket' | 'ip' | 'secure'>,
  trustedProxies: string[] = parseTrustedProxies()
): { host: string; proto: 'http' | 'https'; origin: string } {
  const peerIp = normalizeIp(req.socket?.remoteAddress || req.ip || '');
  const trusted = isTrustedProxyIp(peerIp, trustedProxies);

  const rawProtoHeader = trusted ? req.headers['x-forwarded-proto'] : undefined;
  const protoCandidate =
    typeof rawProtoHeader === 'string'
      ? rawProtoHeader.split(',')[0].trim().toLowerCase()
      : Array.isArray(rawProtoHeader) && rawProtoHeader[0]
        ? rawProtoHeader[0].split(',')[0].trim().toLowerCase()
        : '';

  const proto: 'http' | 'https' =
    protoCandidate === 'https' || (!protoCandidate && req.secure) ? 'https' : 'http';

  const rawHostHeader = trusted
    ? (typeof req.headers['x-forwarded-host'] === 'string' && req.headers['x-forwarded-host']) ||
      req.headers.host
    : req.headers.host;

  const firstHost = (rawHostHeader || 'localhost:3000').split(',')[0].trim();
  const safeHost = firstHost.replace(/[^a-zA-Z0-9.:[\]-]/g, '') || 'localhost:3000';

  return {
    host: safeHost,
    proto,
    origin: `${proto}://${safeHost}`,
  };
}

export function isAllowedOrigin(
  origin: string | undefined,
  trustedHost: string | undefined,
  allowedOriginsRaw: string | undefined = process.env.TRIAD_ALLOWED_ORIGINS
): boolean {
  if (!origin) return true;
  let parsed: URL;
  try {
    parsed = new URL(origin);
  } catch {
    return false;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return false;
  }

  const configuredOrigins = (allowedOriginsRaw || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  for (const entry of configuredOrigins) {
    try {
      const allowedUrl = new URL(entry);
      if (allowedUrl.origin === parsed.origin) {
        return true;
      }
    } catch {
      // ignore invalid origin entries
    }
  }

  if (trustedHost && parsed.host.toLowerCase() === trustedHost.toLowerCase()) {
    return true;
  }

  if (
    configuredOrigins.length === 0 &&
    process.env.NODE_ENV !== 'production' &&
    (parsed.hostname === 'localhost' ||
      parsed.hostname === '127.0.0.1' ||
      parsed.hostname === '::1')
  ) {
    return true;
  }

  return false;
}

// --- CREDENTIAL, SCRYPT, TIMING EQUALIZATION & LOCKOUT (SEC-06) ---

export function getEnvAdminPasscode(): string {
  return (process.env.TRIAD_ADMIN_PASSCODE || '').trim();
}

export function isAuthConfigured(): boolean {
  return getEnvAdminPasscode().length > 0 || getPersistedOperatorCredential() !== null;
}

export function constantTimeStringEqual(a: string, b: string): boolean {
  const ha = crypto.createHash('sha256').update(a).digest();
  const hb = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(ha, hb);
}

export function validatePasscodeComplexity(passcode: string): { valid: boolean; error?: string } {
  if (typeof passcode !== 'string' || passcode.length < MIN_PASSCODE_LENGTH) {
    return {
      valid: false,
      error: `Passcode must be at least ${MIN_PASSCODE_LENGTH} characters (ACSC ISM-1559).`,
    };
  }
  if (!/[a-zA-Z]/.test(passcode) || !/[0-9!@#$%^&*_\-+=.?]/.test(passcode)) {
    return {
      valid: false,
      error: 'Passcode must include letters plus at least one digit or symbol.',
    };
  }
  return { valid: true };
}

export function hashPasscodeScrypt(
  passcode: string,
  saltHex: string = crypto.randomBytes(16).toString('hex')
): { saltHex: string; hashHex: string } {
  const derived = crypto.scryptSync(passcode, saltHex, 64, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
  });
  return {
    saltHex,
    hashHex: derived.toString('hex'),
  };
}

export function verifyPasscodeScrypt(passcode: string, saltHex: string, hashHex: string): boolean {
  const derived = crypto.scryptSync(passcode, saltHex, 64, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
  });
  const expected = Buffer.from(hashHex, 'hex');
  return derived.length === expected.length && crypto.timingSafeEqual(derived, expected);
}

export function runDummyScryptCheck(candidate: string): void {
  crypto.scryptSync(candidate || 'triad-dummy-timing-pad', DUMMY_SCRYPT_SALT, 64, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
  });
}

let claimMutex: Promise<void> = Promise.resolve();

export async function claimInitialOperator(
  operatorId: string,
  passcode: string
): Promise<
  | { ok: true; credential: PersistedOperatorCredential }
  | { ok: false; status: number; error: string }
> {
  if (getEnvAdminPasscode().length > 0) {
    return {
      ok: false,
      status: 409,
      error: 'Operator passcode is managed by environment Secrets; sign in directly.',
    };
  }

  const complexity = validatePasscodeComplexity(passcode);
  if (!complexity.valid) {
    return {
      ok: false,
      status: 400,
      error: complexity.error || 'Passcode does not meet ISM-1559 complexity requirements.',
    };
  }

  let release!: () => void;
  const prev = claimMutex;
  claimMutex = new Promise<void>((resolve) => {
    release = resolve;
  });

  await prev;
  try {
    if (getPersistedOperatorCredential() !== null) {
      return {
        ok: false,
        status: 409,
        error: 'Initial operator passcode has already been claimed.',
      };
    }

    const { saltHex, hashHex } = hashPasscodeScrypt(passcode);
    const cred: PersistedOperatorCredential = {
      operatorId,
      saltHex,
      hashHex,
      claimedAt: new Date().toISOString(),
    };

    const inserted = claimInitialOperatorCredentialInDb(cred);
    if (!inserted) {
      return {
        ok: false,
        status: 409,
        error: 'Initial operator passcode has already been claimed.',
      };
    }

    return { ok: true, credential: cred };
  } finally {
    release();
  }
}

export async function authenticateOperator(
  operatorId: string,
  passcode: string,
  kms: KeyProvider = getGlobalKeyProvider()
): Promise<
  | { ok: true; token: string; operatorId: string; envManaged: boolean }
  | { ok: false; status: number; error: string; retryAfterSec?: number }
> {
  const now = Date.now();
  const lockout = getAuthLockoutFromDb(operatorId);
  if (lockout && lockout.lockedUntilMs > now) {
    const retryAfterSec = Math.max(1, Math.ceil((lockout.lockedUntilMs - now) / 1000));
    return {
      ok: false,
      status: 429,
      retryAfterSec,
      error: `Operator account '${operatorId}' is temporarily locked after repeated failures. Retry in ${retryAfterSec}s.`,
    };
  }

  const envPass = getEnvAdminPasscode();
  const claimed = getPersistedOperatorCredential();

  if (envPass.length === 0 && !claimed) {
    runDummyScryptCheck(passcode);
    return {
      ok: false,
      status: 400,
      error: 'No operator passcode configured yet. Claim initial passcode first.',
    };
  }

  let valid = false;
  if (envPass.length > 0) {
    runDummyScryptCheck(passcode);
    valid = passcode.length > 0 && constantTimeStringEqual(passcode, envPass);
  } else if (claimed) {
    if (claimed.operatorId !== operatorId) {
      runDummyScryptCheck(passcode);
      valid = false;
    } else {
      valid = passcode.length > 0 && verifyPasscodeScrypt(passcode, claimed.saltHex, claimed.hashHex);
    }
  }

  if (!valid) {
    const updatedLockout = recordAuthFailureInDb(
      operatorId,
      AUTH_LOCKOUT_MAX_ATTEMPTS,
      AUTH_LOCKOUT_DURATION_MS,
      now
    );
    if (updatedLockout.lockedUntilMs > now) {
      const retryAfterSec = Math.max(1, Math.ceil((updatedLockout.lockedUntilMs - now) / 1000));
      return {
        ok: false,
        status: 429,
        retryAfterSec,
        error: `Too many failed sign-in attempts for '${operatorId}'. Locked for ${retryAfterSec}s.`,
      };
    }
    return {
      ok: false,
      status: 401,
      error: 'Invalid operator credentials.',
    };
  }

  clearAuthLockoutInDb(operatorId);
  const token = await signOperatorToken(operatorId, kms);
  return {
    ok: true,
    token,
    operatorId,
    envManaged: envPass.length > 0,
  };
}

// --- KMS-SIGNED BEARER TOKENS & REVOCATION ---

const revokedTokenIds = new Set<string>();

export async function signOperatorToken(
  operatorId: string,
  kms: KeyProvider = getGlobalKeyProvider()
): Promise<string> {
  const now = Date.now();
  const claims: OperatorTokenClaims = {
    sub: operatorId,
    role: 'admin',
    jti: crypto.randomBytes(16).toString('hex'),
    iat: now,
    exp: now + TOKEN_TTL_MS,
  };
  const payloadB64 = Buffer.from(JSON.stringify(claims), 'utf8').toString('base64url');
  const sigHex = await kms.signHmacSha256('session_hmac', payloadB64);
  return `${payloadB64}.${sigHex}`;
}

export async function verifyOperatorToken(
  token: string,
  kms: KeyProvider = getGlobalKeyProvider()
): Promise<OperatorTokenClaims | null> {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payloadB64, sigHex] = parts;
  if (!payloadB64 || !sigHex || !/^[a-f0-9]{64}$/i.test(sigHex)) return null;

  let verified = false;
  try {
    verified = await kms.verifyHmacSha256('session_hmac', payloadB64, sigHex);
  } catch {
    return null;
  }
  if (!verified) return null;

  try {
    const claims = JSON.parse(
      Buffer.from(payloadB64, 'base64url').toString('utf8')
    ) as OperatorTokenClaims;
    if (!claims || claims.role !== 'admin' || !claims.sub || !claims.jti) return null;
    if (typeof claims.exp !== 'number' || !Number.isFinite(claims.exp) || Date.now() >= claims.exp) {
      return null;
    }
    if (revokedTokenIds.has(claims.jti) || isTokenRevokedInDb(claims.jti)) return null;
    return claims;
  } catch {
    return null;
  }
}

export function revokeOperatorToken(claims: OperatorTokenClaims): void {
  revokedTokenIds.add(claims.jti);
  persistRevokedToken(claims.jti, claims.exp);
}

export function extractBearerToken(req: Pick<express.Request, 'headers'>): string | null {
  const authHeader = req.headers.authorization;
  if (!authHeader || typeof authHeader !== 'string' || !authHeader.startsWith('Bearer ')) {
    return null;
  }
  const token = authHeader.slice(7).trim();
  return token.length > 0 ? token : null;
}

export async function getAuthenticatedOperator(
  req: Pick<express.Request, 'headers'>,
  kms: KeyProvider = getGlobalKeyProvider()
): Promise<OperatorTokenClaims | null> {
  const token = extractBearerToken(req);
  if (!token) return null;
  return verifyOperatorToken(token, kms);
}

export async function requireOperatorAuth(
  req: Pick<express.Request, 'headers'>,
  res: express.Response,
  kms: KeyProvider = getGlobalKeyProvider()
): Promise<OperatorTokenClaims | null> {
  const claims = await getAuthenticatedOperator(req, kms);
  if (!claims) {
    res.status(401).json({
      error: 'Operator authentication required for this privileged operation.',
      authRequired: true,
    });
    return null;
  }
  if (claims.role !== 'admin') {
    res.status(403).json({
      error: 'Insufficient operator scope for this privileged operation.',
      authRequired: true,
    });
    return null;
  }
  return claims;
}

// --- KMS-SIGNED LICENSE TOKEN ISSUANCE & VERIFICATION (SEC-07) ---

export async function issueSignedLicenseToken(
  claims: SignedLicenseClaims,
  kms: KeyProvider = getGlobalKeyProvider()
): Promise<string> {
  const payloadB64 = Buffer.from(JSON.stringify(claims), 'utf8').toString('base64url');
  const health = kms.health();
  if (health.keyIds.license_verify.includes('ed25519') && kms.signEd25519) {
    const sig = await kms.signEd25519('license_verify', payloadB64);
    return `${payloadB64}.${sig}`;
  }
  const sigHex = await kms.signHmacSha256('license_verify', payloadB64);
  return `${payloadB64}.${sigHex}`;
}

export async function verifySignedLicenseToken(
  signedToken: string,
  activatedBy: string,
  kms: KeyProvider = getGlobalKeyProvider()
): Promise<
  | { valid: true; grant: PersistedLicenseGrant; licenseState: LicenseState }
  | { valid: false; error: string }
> {
  if (!signedToken || typeof signedToken !== 'string') {
    return { valid: false, error: 'A KMS-signed license entitlement token is required.' };
  }
  const trimmed = signedToken.trim();
  const parts = trimmed.split('.');
  if (parts.length !== 2) {
    return { valid: false, error: 'Malformed signed license token envelope.' };
  }
  const [payloadB64, sigPart] = parts;
  if (!payloadB64 || !sigPart) {
    return { valid: false, error: 'Malformed signed license token signature.' };
  }

  const health = kms.health();
  let signatureValid = false;
  try {
    if (health.keyIds.license_verify.includes('ed25519') && kms.verifyEd25519) {
      signatureValid = await kms.verifyEd25519('license_verify', payloadB64, sigPart);
    } else if (/^[a-f0-9]{64}$/i.test(sigPart)) {
      signatureValid = await kms.verifyHmacSha256('license_verify', payloadB64, sigPart);
    }
  } catch {
    signatureValid = false;
  }

  if (!signatureValid) {
    return {
      valid: false,
      error: 'License token cryptographic signature verification failed.',
    };
  }

  let claims: SignedLicenseClaims;
  try {
    claims = JSON.parse(
      Buffer.from(payloadB64, 'base64url').toString('utf8')
    ) as SignedLicenseClaims;
  } catch {
    return { valid: false, error: 'Malformed license token claims payload.' };
  }

  if (
    !claims ||
    !VALID_PROVISIONED_TIERS.has(claims.tier) ||
    typeof claims.jti !== 'string' ||
    claims.jti.trim().length < 4 ||
    typeof claims.label !== 'string' ||
    !claims.label.trim() ||
    !Array.isArray(claims.unlockedFaces) ||
    claims.unlockedFaces.length === 0 ||
    !claims.unlockedFaces.every((f) => ALLOWED_FACES.has(f)) ||
    !Number.isInteger(claims.maxNodes) ||
    claims.maxNodes < 1 ||
    !Number.isInteger(claims.shardCount) ||
    claims.shardCount < 1 ||
    typeof claims.mcpEnabled !== 'boolean' ||
    typeof claims.customAuditRules !== 'boolean' ||
    typeof claims.iat !== 'number' ||
    !Number.isFinite(claims.iat) ||
    Math.abs(claims.iat) > 8.64e15 ||
    typeof claims.exp !== 'number' ||
    !Number.isFinite(claims.exp) ||
    Math.abs(claims.exp) > 8.64e15 ||
    claims.exp <= claims.iat ||
    Date.now() >= claims.exp
  ) {
    return {
      valid: false,
      error: 'License token claims are invalid or expired.',
    };
  }

  const grant: PersistedLicenseGrant = {
    tokenId: claims.jti.trim(),
    tier: claims.tier,
    label: claims.label.trim(),
    unlockedFaces: Array.from(new Set(claims.unlockedFaces)),
    maxNodes: claims.maxNodes,
    shardCount: claims.shardCount,
    mcpEnabled: claims.mcpEnabled,
    customAuditRules: claims.customAuditRules,
    issuer: typeof claims.iss === 'string' && claims.iss.trim() ? claims.iss.trim() : 'veklom-kms',
    issuedAt: new Date(claims.iat).toISOString(),
    expiresAt: new Date(claims.exp).toISOString(),
    signatureHex: sigPart,
    rawToken: trimmed,
    activatedBy,
    activatedAt: new Date().toISOString(),
  };

  return {
    valid: true,
    grant,
    licenseState: licenseGrantToState(grant),
  };
}

export function isIsmProfileAllowedByTier(
  _profile: IsmBaselineProfile,
  license: LicenseState
): boolean {
  return license.tier !== 'unprovisioned';
}
