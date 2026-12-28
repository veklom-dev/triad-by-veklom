import fs from 'node:fs';
import crypto from 'node:crypto';
import https from 'node:https';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import type {
  KeyProvider,
  KeyProviderHealth,
  KmsKeyPurpose,
  KmsProviderType,
} from './types.js';

const execFileAsync = promisify(execFile);

const WEAK_KEY_PATTERNS = [
  'changeme',
  'default',
  'example',
  'placeholder',
  'insecure',
  'test-secret',
  'dummy',
  'triad-free',
  'veklom-enterprise-root',
  'session_signing_secret',
  'password',
  '1234567890',
];

function assertStrongKeyMaterial(raw: string, buf: Buffer, envName: string): void {
  if (buf.length < 32) {
    throw new Error(
      `KMS fail-closed: ${envName} decoded to ${buf.length} bytes (< 32 bytes / 256-bit minimum).`
    );
  }
  const lower = raw.toLowerCase();
  for (const pat of WEAK_KEY_PATTERNS) {
    if (lower.includes(pat)) {
      throw new Error(`KMS fail-closed: ${envName} contains disallowed weak/default pattern '${pat}'.`);
    }
  }
  const uniqueBytes = new Set(buf);
  if (uniqueBytes.size < 8) {
    throw new Error(
      `KMS fail-closed: ${envName} rejected due to low entropy / repeating byte pattern.`
    );
  }
  // Reject simple repeating 2-byte or 4-byte patterns across the buffer
  const chunk4 = buf.subarray(0, 4).toString('hex');
  let allSameChunk4 = buf.length >= 8;
  for (let i = 4; i + 4 <= buf.length; i += 4) {
    if (buf.subarray(i, i + 4).toString('hex') !== chunk4) {
      allSameChunk4 = false;
      break;
    }
  }
  if (allSameChunk4) {
    throw new Error(`KMS fail-closed: ${envName} rejected due to repeating 4-byte pattern.`);
  }
}

export function decodeKmsSecretKey(rawValue: string | undefined, envName: string): Buffer {
  const raw = (rawValue || '').trim();
  if (!raw) {
    throw new Error(`KMS fail-closed: ${envName} is required and not set.`);
  }

  let decoded: Buffer;
  if (/^[0-9a-fA-F]+$/.test(raw) && raw.length % 2 === 0) {
    decoded = Buffer.from(raw, 'hex');
  } else if (/^[A-Za-z0-9+/]+={0,2}$/.test(raw) && raw.length >= 43) {
    decoded = Buffer.from(raw, 'base64');
  } else if (/^[A-Za-z0-9_-]+={0,2}$/.test(raw) && raw.length >= 43) {
    decoded = Buffer.from(raw, 'base64url');
  } else {
    decoded = Buffer.from(raw, 'utf8');
  }

  assertStrongKeyMaterial(raw, decoded, envName);
  return decoded;
}

function toBuffer(data: Uint8Array | string): Buffer {
  return typeof data === 'string' ? Buffer.from(data, 'utf8') : Buffer.from(data);
}

function timingSafeHexEqual(aHex: string, bHex: string): boolean {
  if (!/^[0-9a-fA-F]+$/.test(aHex) || !/^[0-9a-fA-F]+$/.test(bHex)) return false;
  if (aHex.length !== bHex.length || aHex.length === 0) return false;
  const a = Buffer.from(aHex, 'hex');
  const b = Buffer.from(bHex, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export class EnvKeyProvider implements KeyProvider {
  private ready = false;
  private sessionHmacKey: Buffer | null = null;
  private licenseVerifyHmacKey: Buffer | null = null;
  private licenseEd25519PubKey: crypto.KeyObject | null = null;
  private auditHmacKey: Buffer | null = null;

  constructor(private readonly env: NodeJS.ProcessEnv = process.env) {}

  async init(): Promise<void> {
    this.ready = false;
    this.sessionHmacKey = decodeKmsSecretKey(
      this.env.TRIAD_SESSION_HMAC_KEY,
      'TRIAD_SESSION_HMAC_KEY'
    );

    const rawLicenseKey = (this.env.TRIAD_LICENSE_VERIFY_KEY || '').trim();
    if (!rawLicenseKey) {
      throw new Error('KMS fail-closed: TRIAD_LICENSE_VERIFY_KEY is required and not set.');
    }

    if (rawLicenseKey.includes('BEGIN PUBLIC KEY')) {
      try {
        const pub = crypto.createPublicKey(rawLicenseKey);
        if (pub.asymmetricKeyType !== 'ed25519') {
          throw new Error(`Expected Ed25519 SPKI public key, got ${pub.asymmetricKeyType}`);
        }
        this.licenseEd25519PubKey = pub;
        this.licenseVerifyHmacKey = null;
      } catch (err) {
        throw new Error(
          `KMS fail-closed: invalid Ed25519 PEM in TRIAD_LICENSE_VERIFY_KEY: ${(err as Error).message}`
        );
      }
    } else {
      this.licenseVerifyHmacKey = decodeKmsSecretKey(rawLicenseKey, 'TRIAD_LICENSE_VERIFY_KEY');
      this.licenseEd25519PubKey = null;
    }

    const rawAuditKey = (this.env.TRIAD_AUDIT_HMAC_KEY || '').trim();
    if (rawAuditKey) {
      this.auditHmacKey = decodeKmsSecretKey(rawAuditKey, 'TRIAD_AUDIT_HMAC_KEY');
    } else {
      this.auditHmacKey = null;
    }

    this.ready = true;
  }

  health(): KeyProviderHealth {
    return {
      provider: 'env-kms',
      ready: this.ready,
      keyIds: {
        session_hmac: this.sessionHmacKey ? 'env:TRIAD_SESSION_HMAC_KEY' : 'unconfigured',
        license_verify: this.licenseEd25519PubKey
          ? 'env:TRIAD_LICENSE_VERIFY_KEY(ed25519)'
          : this.licenseVerifyHmacKey
            ? 'env:TRIAD_LICENSE_VERIFY_KEY(hmac)'
            : 'unconfigured',
        audit_hmac: this.auditHmacKey ? 'env:TRIAD_AUDIT_HMAC_KEY' : 'unconfigured',
      },
      fipsOrHsmBacked: false,
    };
  }

  private resolveHmacKey(purpose: KmsKeyPurpose): Buffer {
    if (!this.ready) {
      throw new Error('KMS fail-closed: KeyProvider has not been initialized.');
    }
    if (purpose === 'session_hmac') {
      if (!this.sessionHmacKey) throw new Error('KMS fail-closed: session_hmac key missing.');
      return this.sessionHmacKey;
    }
    if (purpose === 'license_verify') {
      if (!this.licenseVerifyHmacKey) {
        throw new Error(
          'KMS fail-closed: license_verify HMAC key unavailable (configured with Ed25519 public key).'
        );
      }
      return this.licenseVerifyHmacKey;
    }
    if (!this.auditHmacKey) {
      throw new Error('KMS fail-closed: optional audit_hmac key is not configured.');
    }
    return this.auditHmacKey;
  }

  async signHmacSha256(purpose: KmsKeyPurpose, data: Uint8Array | string): Promise<string> {
    const key = this.resolveHmacKey(purpose);
    return crypto.createHmac('sha256', key).update(toBuffer(data)).digest('hex');
  }

  async verifyHmacSha256(
    purpose: KmsKeyPurpose,
    data: Uint8Array | string,
    sigHex: string
  ): Promise<boolean> {
    const expected = await this.signHmacSha256(purpose, data);
    return timingSafeHexEqual(expected, sigHex);
  }

  async verifyEd25519(
    purpose: KmsKeyPurpose,
    data: Uint8Array | string,
    sigB64Url: string
  ): Promise<boolean> {
    if (!this.ready) {
      throw new Error('KMS fail-closed: KeyProvider has not been initialized.');
    }
    if (purpose !== 'license_verify' || !this.licenseEd25519PubKey) {
      return false;
    }
    try {
      const sigBuf = Buffer.from(sigB64Url, 'base64url');
      return crypto.verify(null, toBuffer(data), this.licenseEd25519PubKey, sigBuf);
    } catch {
      return false;
    }
  }
}

export class HttpKmsProvider implements KeyProvider {
  private ready = false;
  private endpoint = '';
  private authToken = '';
  private keyIds: Record<KmsKeyPurpose, string> = {
    session_hmac: '',
    license_verify: '',
    audit_hmac: 'unconfigured',
  };
  private tlsAgent: https.Agent | undefined;

  constructor(private readonly env: NodeJS.ProcessEnv = process.env) {}

  async init(): Promise<void> {
    this.ready = false;
    const rawEndpoint = (this.env.TRIAD_KMS_ENDPOINT || '').trim();
    if (!rawEndpoint) {
      throw new Error('KMS fail-closed: TRIAD_KMS_ENDPOINT is required for http-kms.');
    }
    let parsed: URL;
    try {
      parsed = new URL(rawEndpoint);
    } catch {
      throw new Error(`KMS fail-closed: invalid TRIAD_KMS_ENDPOINT '${rawEndpoint}'.`);
    }
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      throw new Error(`KMS fail-closed: unsupported KMS protocol '${parsed.protocol}'.`);
    }
    if (
      this.env.NODE_ENV === 'production' &&
      parsed.protocol !== 'https:' &&
      parsed.hostname !== '127.0.0.1' &&
      parsed.hostname !== 'localhost'
    ) {
      throw new Error('KMS fail-closed: http-kms requires https:// outside localhost in production.');
    }
    this.endpoint = parsed.origin + parsed.pathname.replace(/\/+$/, '');

    this.authToken = (this.env.TRIAD_KMS_AUTH_TOKEN || '').trim();
    if (!this.authToken) {
      throw new Error('KMS fail-closed: TRIAD_KMS_AUTH_TOKEN is required for http-kms.');
    }

    const sessionKeyId = (this.env.TRIAD_KMS_KEY_ID_SESSION || '').trim();
    const licenseKeyId = (this.env.TRIAD_KMS_KEY_ID_LICENSE || '').trim();
    const auditKeyId = (this.env.TRIAD_KMS_KEY_ID_AUDIT || '').trim();
    if (!sessionKeyId || !licenseKeyId) {
      throw new Error(
        'KMS fail-closed: TRIAD_KMS_KEY_ID_SESSION and TRIAD_KMS_KEY_ID_LICENSE are required for http-kms.'
      );
    }
    this.keyIds = {
      session_hmac: sessionKeyId,
      license_verify: licenseKeyId,
      audit_hmac: auditKeyId || 'unconfigured',
    };

    const certPath = (this.env.TRIAD_KMS_CLIENT_CERT || '').trim();
    const keyPath = (this.env.TRIAD_KMS_CLIENT_KEY || '').trim();
    const caPath = (this.env.TRIAD_KMS_CA_CERT || '').trim();
    if (certPath || keyPath || caPath) {
      if (!certPath || !keyPath) {
        throw new Error('KMS fail-closed: mTLS requires both TRIAD_KMS_CLIENT_CERT and TRIAD_KMS_CLIENT_KEY.');
      }
      this.tlsAgent = new https.Agent({
        cert: fs.readFileSync(certPath),
        key: fs.readFileSync(keyPath),
        ca: caPath ? fs.readFileSync(caPath) : undefined,
        rejectUnauthorized: true,
      });
    }

    const healthResp = await this.requestJson('GET', '/health');
    if (!healthResp || healthResp.ok === false) {
      throw new Error('KMS fail-closed: http-kms health probe did not report ready.');
    }
    this.ready = true;
  }

  private async requestJson(
    method: 'GET' | 'POST',
    routePath: string,
    payload?: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    const targetUrl = new URL(`${this.endpoint}${routePath}`);
    const bodyText = payload ? JSON.stringify(payload) : undefined;

    if (targetUrl.protocol === 'https:' && this.tlsAgent) {
      return new Promise((resolve, reject) => {
        const req = https.request(
          targetUrl,
          {
            method,
            agent: this.tlsAgent,
            timeout: 3000,
            headers: {
              Authorization: `Bearer ${this.authToken}`,
              ...(bodyText
                ? {
                    'Content-Type': 'application/json',
                    'Content-Length': Buffer.byteLength(bodyText),
                  }
                : {}),
            },
          },
          (res) => {
            const chunks: Buffer[] = [];
            res.on('data', (c) => chunks.push(Buffer.from(c)));
            res.on('end', () => {
              const txt = Buffer.concat(chunks).toString('utf8');
              if (!res.statusCode || res.statusCode < 200 || res.statusCode >= 300) {
                reject(new Error(`http-kms returned HTTP ${res.statusCode}: ${txt}`));
                return;
              }
              try {
                resolve((txt ? JSON.parse(txt) : { ok: true }) as Record<string, unknown>);
              } catch (err) {
                reject(err);
              }
            });
          }
        );
        req.on('timeout', () => {
          req.destroy(new Error('http-kms request timed out after 3000ms'));
        });
        req.on('error', reject);
        if (bodyText) req.write(bodyText);
        req.end();
      });
    }

    const res = await fetch(targetUrl.toString(), {
      method,
      signal: AbortSignal.timeout(3000),
      headers: {
        Authorization: `Bearer ${this.authToken}`,
        ...(bodyText ? { 'Content-Type': 'application/json' } : {}),
      },
      body: bodyText,
    });
    const text = await res.text();
    if (!res.ok) {
      throw new Error(`http-kms returned HTTP ${res.status}: ${text}`);
    }
    return (text ? JSON.parse(text) : { ok: true }) as Record<string, unknown>;
  }

  health(): KeyProviderHealth {
    return {
      provider: 'http-kms',
      ready: this.ready,
      keyIds: { ...this.keyIds },
      fipsOrHsmBacked: true,
    };
  }

  private getKeyId(purpose: KmsKeyPurpose): string {
    if (!this.ready) throw new Error('KMS fail-closed: http-kms not initialized.');
    const keyId = this.keyIds[purpose];
    if (!keyId || keyId === 'unconfigured') {
      throw new Error(`KMS fail-closed: key ID for '${purpose}' is unconfigured.`);
    }
    return keyId;
  }

  async signHmacSha256(purpose: KmsKeyPurpose, data: Uint8Array | string): Promise<string> {
    const keyId = this.getKeyId(purpose);
    const resp = await this.requestJson('POST', '/v1/hmac/sign', {
      keyId,
      algorithm: 'HMAC_SHA256',
      dataBase64: toBuffer(data).toString('base64'),
    });
    if (typeof resp.signatureHex !== 'string' || !/^[0-9a-fA-F]{64}$/.test(resp.signatureHex)) {
      throw new Error('KMS fail-closed: http-kms returned invalid HMAC signature.');
    }
    return resp.signatureHex.toLowerCase();
  }

  async verifyHmacSha256(
    purpose: KmsKeyPurpose,
    data: Uint8Array | string,
    sigHex: string
  ): Promise<boolean> {
    if (!/^[0-9a-fA-F]{64}$/.test(sigHex)) return false;
    const keyId = this.getKeyId(purpose);
    const resp = await this.requestJson('POST', '/v1/hmac/verify', {
      keyId,
      algorithm: 'HMAC_SHA256',
      dataBase64: toBuffer(data).toString('base64'),
      signatureHex: sigHex,
    });
    return resp.valid === true;
  }

  async signEd25519(purpose: KmsKeyPurpose, data: Uint8Array | string): Promise<string> {
    const keyId = this.getKeyId(purpose);
    const resp = await this.requestJson('POST', '/v1/ed25519/sign', {
      keyId,
      dataBase64: toBuffer(data).toString('base64'),
    });
    if (typeof resp.signatureB64Url !== 'string' || !resp.signatureB64Url) {
      throw new Error('KMS fail-closed: http-kms returned invalid Ed25519 signature.');
    }
    return resp.signatureB64Url;
  }

  async verifyEd25519(
    purpose: KmsKeyPurpose,
    data: Uint8Array | string,
    sigB64Url: string
  ): Promise<boolean> {
    const keyId = this.getKeyId(purpose);
    const resp = await this.requestJson('POST', '/v1/ed25519/verify', {
      keyId,
      dataBase64: toBuffer(data).toString('base64'),
      signatureB64Url: sigB64Url,
    });
    return resp.valid === true;
  }
}

export class Pkcs11HsmProvider implements KeyProvider {
  private ready = false;
  private modulePath = '';
  private slotId = '';
  private keyLabel = '';
  private pin = '';
  private bridgeBin = '';

  constructor(private readonly env: NodeJS.ProcessEnv = process.env) {}

  async init(): Promise<void> {
    this.ready = false;
    this.modulePath = (this.env.TRIAD_HSM_MODULE || '').trim();
    this.slotId = (this.env.TRIAD_HSM_SLOT || '').trim();
    this.keyLabel = (this.env.TRIAD_HSM_KEY_LABEL || '').trim();
    this.bridgeBin = (this.env.TRIAD_HSM_BRIDGE_BIN || '').trim();

    if (!this.modulePath) {
      throw new Error('KMS fail-closed: TRIAD_HSM_MODULE is required for pkcs11-hsm.');
    }
    if (!fs.existsSync(this.modulePath)) {
      throw new Error(
        `KMS fail-closed: PKCS#11 module '${this.modulePath}' does not exist or is unreadable.`
      );
    }
    if (!this.slotId) {
      throw new Error('KMS fail-closed: TRIAD_HSM_SLOT is required for pkcs11-hsm.');
    }
    if (!this.keyLabel) {
      throw new Error('KMS fail-closed: TRIAD_HSM_KEY_LABEL is required for pkcs11-hsm.');
    }

    const pinFile = (this.env.TRIAD_HSM_PIN_FILE || '').trim();
    if (pinFile) {
      if (!fs.existsSync(pinFile)) {
        throw new Error(`KMS fail-closed: TRIAD_HSM_PIN_FILE '${pinFile}' does not exist.`);
      }
      this.pin = fs.readFileSync(pinFile, 'utf8').trim();
    } else {
      this.pin = (this.env.TRIAD_HSM_PIN || '').trim();
    }
    if (!this.pin) {
      throw new Error('KMS fail-closed: TRIAD_HSM_PIN or TRIAD_HSM_PIN_FILE is required for pkcs11-hsm.');
    }

    if (!this.bridgeBin || !fs.existsSync(this.bridgeBin)) {
      throw new Error(
        'KMS fail-closed: TRIAD_HSM_BRIDGE_BIN PKCS#11 native bridge executable is required and missing.'
      );
    }

    const { stdout } = await execFileAsync(
      this.bridgeBin,
      ['health', '--module', this.modulePath, '--slot', this.slotId, '--label', this.keyLabel],
      {
        timeout: 3000,
        env: { ...process.env, TRIAD_HSM_PIN: this.pin },
      }
    );
    const parsed = JSON.parse(stdout) as { ok?: boolean };
    if (!parsed.ok) {
      throw new Error('KMS fail-closed: PKCS#11 bridge health check failed.');
    }
    this.ready = true;
  }

  health(): KeyProviderHealth {
    return {
      provider: 'pkcs11-hsm',
      ready: this.ready,
      keyIds: {
        session_hmac: `pkcs11:${this.slotId}:${this.keyLabel}:session`,
        license_verify: `pkcs11:${this.slotId}:${this.keyLabel}:license`,
        audit_hmac: `pkcs11:${this.slotId}:${this.keyLabel}:audit`,
      },
      fipsOrHsmBacked: true,
    };
  }

  async signHmacSha256(purpose: KmsKeyPurpose, data: Uint8Array | string): Promise<string> {
    if (!this.ready) throw new Error('KMS fail-closed: pkcs11-hsm not initialized.');
    const { stdout } = await execFileAsync(
      this.bridgeBin,
      [
        'hmac-sign',
        '--module',
        this.modulePath,
        '--slot',
        this.slotId,
        '--label',
        `${this.keyLabel}:${purpose}`,
        '--data-b64',
        toBuffer(data).toString('base64'),
      ],
      {
        timeout: 3000,
        env: { ...process.env, TRIAD_HSM_PIN: this.pin },
      }
    );
    const parsed = JSON.parse(stdout) as { signatureHex?: string };
    if (!parsed.signatureHex || !/^[0-9a-fA-F]{64}$/.test(parsed.signatureHex)) {
      throw new Error('KMS fail-closed: pkcs11-hsm returned invalid HMAC signature.');
    }
    return parsed.signatureHex.toLowerCase();
  }

  async verifyHmacSha256(
    purpose: KmsKeyPurpose,
    data: Uint8Array | string,
    sigHex: string
  ): Promise<boolean> {
    if (!/^[0-9a-fA-F]{64}$/.test(sigHex)) return false;
    const expected = await this.signHmacSha256(purpose, data);
    return timingSafeHexEqual(expected, sigHex);
  }
}

export function createKeyProvider(env: NodeJS.ProcessEnv = process.env): KeyProvider {
  const providerRaw = (env.TRIAD_KMS_PROVIDER || '').trim() as KmsProviderType | '';
  if (providerRaw === 'env-kms') {
    return new EnvKeyProvider(env);
  }
  if (providerRaw === 'http-kms') {
    return new HttpKmsProvider(env);
  }
  if (providerRaw === 'pkcs11-hsm') {
    return new Pkcs11HsmProvider(env);
  }
  throw new Error(
    `KMS fail-closed: TRIAD_KMS_PROVIDER must be 'env-kms', 'http-kms', or 'pkcs11-hsm' (got '${providerRaw || 'unset'}').`
  );
}

let activeKeyProvider: KeyProvider | null = null;

export async function initGlobalKeyProvider(
  env: NodeJS.ProcessEnv = process.env
): Promise<KeyProvider> {
  const provider = createKeyProvider(env);
  await provider.init();
  activeKeyProvider = provider;
  return provider;
}

export function setGlobalKeyProvider(provider: KeyProvider | null): void {
  activeKeyProvider = provider;
}

export function getGlobalKeyProvider(): KeyProvider {
  if (!activeKeyProvider || !activeKeyProvider.health().ready) {
    throw new Error(
      'KMS fail-closed: KeyProvider is not initialized. Call initGlobalKeyProvider() on startup.'
    );
  }
  return activeKeyProvider;
}
