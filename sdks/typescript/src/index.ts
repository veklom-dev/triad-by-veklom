/**
 * Official Zero-Dependency TypeScript SDK for Triad by Veklom.
 * Targets `triadd` (Go daemon) and `server.ts` over HTTP/1.1, WebSocket, and MCP JSON-RPC 2.0.
 */

export interface TriadClientOptions {
  baseUrl?: string;
  token?: string;
  timeoutMs?: number;
}

export interface TelemetryNodeInput {
  nodeId: string;
  pReal: [number, number, number];
  label?: string;
  isImpulse?: boolean;
  signalAgeMs?: number;
  timestampMs?: number;
}

export interface TelemetryStepRequest {
  dtSec?: number;
  nodes: TelemetryNodeInput[];
}

export interface LockAcquireRequest {
  resourceId: string;
  ttlMs?: number;
  strategy?: 'SHARDED_TRIAD' | 'MONOLITHIC_LEGACY';
}

export interface SekedEvaluateRequest {
  e: number;
  r: number;
  c: number;
  d: number;
  s: number;
  profile?: 'triad_runtime' | 'seked_v1';
  face?: 'swarm' | 'fintech' | 'spatial' | 'audit' | 'ingest';
}

export interface AuditRunRequest {
  targetResource: string;
  ismProfile?: 'STANDARD' | 'ISM_SECRET' | 'ISM_TOP_SECRET';
  forceAnomaly?: boolean;
  simulateInjection?: boolean;
}

export interface AuditAuthorizeRequest {
  decision: 'APPROVE_OVERRIDE' | 'CONFIRM_BLOCK';
  justification: string;
  confirmResourceId?: string;
}

export class TriadApiError extends Error {
  constructor(
    public readonly status: number,
    public readonly body: unknown,
    message?: string
  ) {
    super(message ?? `Triad API request failed with HTTP ${status}`);
    this.name = 'TriadApiError';
  }
}

export class TriadClient {
  private readonly baseUrl: string;
  private token?: string;
  private readonly timeoutMs: number;

  constructor(options: TriadClientOptions = {}) {
    this.baseUrl = (options.baseUrl ?? 'http://127.0.0.1:7000').replace(/\/+$/, '');
    this.token = options.token;
    this.timeoutMs = options.timeoutMs ?? 10_000;
  }

  public setToken(token: string | undefined): void {
    this.token = token;
  }

  private async request<T = Record<string, unknown>>(
    method: 'GET' | 'POST' | 'DELETE',
    path: string,
    body?: unknown,
    extraHeaders?: Record<string, string>
  ): Promise<T> {
    const headers: Record<string, string> = {
      Accept: 'application/json',
      ...extraHeaders,
    };
    if (this.token) {
      headers.Authorization = `Bearer ${this.token}`;
    }
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }

    const res = await fetch(`${this.baseUrl}${path}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(this.timeoutMs),
    });

    const text = await res.text();
    let parsed: unknown = text;
    if (text) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = text;
      }
    }

    if (!res.ok) {
      throw new TriadApiError(res.status, parsed);
    }
    return parsed as T;
  }

  public health(): Promise<Record<string, unknown>> {
    return this.request('GET', '/api/health');
  }

  public preflight(): Promise<Record<string, unknown>> {
    return this.request('GET', '/api/onboard/preflight');
  }

  public authStatus(): Promise<Record<string, unknown>> {
    return this.request('GET', '/api/auth/status');
  }

  public async authSetup(operatorId: string, passcode: string): Promise<Record<string, unknown>> {
    const res = await this.request<Record<string, unknown>>('POST', '/api/auth/setup', {
      operatorId,
      passcode,
    });
    if (typeof res.token === 'string') {
      this.token = res.token;
    }
    return res;
  }

  public async authLogin(operatorId: string, passcode: string): Promise<Record<string, unknown>> {
    const res = await this.request<Record<string, unknown>>('POST', '/api/auth/login', {
      operatorId,
      passcode,
    });
    if (typeof res.token === 'string') {
      this.token = res.token;
    }
    return res;
  }

  public async authLogout(): Promise<Record<string, unknown>> {
    const res = await this.request<Record<string, unknown>>('POST', '/api/auth/logout');
    this.token = undefined;
    return res;
  }

  public telemetryStep(req: TelemetryStepRequest): Promise<Record<string, unknown>> {
    return this.request('POST', '/api/telemetry/step', req);
  }

  public acquireLock(req: LockAcquireRequest): Promise<Record<string, unknown>> {
    return this.request('POST', '/api/locks/acquire', req);
  }

  public renewLock(
    key: string,
    ownerToken: string,
    ttlMs = 3000
  ): Promise<Record<string, unknown>> {
    return this.request(
      'POST',
      '/api/locks/renew',
      { key, ownerToken, ttlMs },
      { 'X-Lock-Owner': ownerToken }
    );
  }

  public releaseLock(key: string, ownerToken?: string): Promise<Record<string, unknown>> {
    return this.request(
      'POST',
      '/api/locks/release',
      { key, ownerToken },
      ownerToken ? { 'X-Lock-Owner': ownerToken } : undefined
    );
  }

  public lockStatus(lockKey: string): Promise<Record<string, unknown>> {
    return this.request('GET', `/api/locks/status/${encodeURIComponent(lockKey)}`);
  }

  public runAudit(req: AuditRunRequest): Promise<Record<string, unknown>> {
    return this.request('POST', '/api/audit', req);
  }

  public authorizeAudit(
    auditId: string,
    req: AuditAuthorizeRequest
  ): Promise<Record<string, unknown>> {
    return this.request('POST', `/api/audit/${encodeURIComponent(auditId)}/authorize`, req);
  }

  public verifyAuditChain(): Promise<Record<string, unknown>> {
    return this.request('GET', '/api/audit/verify-chain');
  }

  public sekedEvaluate(req: SekedEvaluateRequest): Promise<Record<string, unknown>> {
    return this.request('POST', '/api/seked/evaluate', req);
  }

  public sekedVerify100k(
    profile: 'triad_runtime' | 'seked_v1' = 'triad_runtime'
  ): Promise<Record<string, unknown>> {
    return this.request('POST', '/api/seked/verify-100k', { profile });
  }

  public mcpCall(
    toolName: string,
    args: Record<string, unknown> = {},
    id: string | number = 1
  ): Promise<Record<string, unknown>> {
    return this.request('POST', '/api/mcp', {
      jsonrpc: '2.0',
      id,
      method: 'tools/call',
      params: { name: toolName, arguments: args },
    });
  }

  public websocketTelemetryUrl(): string {
    const wsBase = this.baseUrl.replace(/^http:/i, 'ws:').replace(/^https:/i, 'wss:');
    return `${wsBase}/api/ws/telemetry`;
  }
}
