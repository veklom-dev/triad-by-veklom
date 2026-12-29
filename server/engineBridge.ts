import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import type {
  ProductFace,
  RingBufferSlot,
  SekedEvaluation,
  SekedMatrixVerificationReport,
  SekedRuleProfile,
  SekedWireFrame,
  SpatialNodeState,
  TelemetryStepRequest,
  TriadMetricsSnapshot,
} from '../src/types/triad.js';
import { SEKED_FACE_DOMAIN_LABELS } from '../src/engine/sekedKernel.js';

export const CORE_RPC_TIMEOUT_MS = 2000;
export const CORE_MAX_RESTARTS_IN_WINDOW = 5;
export const CORE_RESTART_WINDOW_MS = 60_000;

export class CoreUnavailableError extends Error {
  public readonly code = 'CORE_UNAVAILABLE';
  public readonly httpStatus = 503;
  public readonly mcpCode = -32005;

  constructor(message = 'triad-core-mcp engine unavailable (fail-closed).') {
    super(message);
    this.name = 'CoreUnavailableError';
  }
}

export class CoreInvalidRequestError extends Error {
  public readonly code = 'CORE_INVALID_PARAMS';
  public readonly httpStatus = 400;

  constructor(message: string) {
    super(message);
    this.name = 'CoreInvalidRequestError';
  }
}

export interface CoreEngineStatus {
  ready: boolean;
  binaryPath?: string;
  protocolVersion?: string;
  error?: string;
}

export interface CoreStepTelemetryOutput {
  dagRootHash: string;
  nodes: SpatialNodeState[];
  ringBuffer: RingBufferSlot[];
  metrics: TriadMetricsSnapshot;
  merkle?: Record<string, unknown>;
}

export interface CoreDagRootOutput {
  dagRootHash: string;
  hashAlgorithm: string;
  leafCount: number;
  hashesExecuted: number;
  hashesSkipped: number;
  hashSkipPct: number;
  lastReport?: unknown;
}

interface JsonRpcResponseEnvelope {
  jsonrpc?: string;
  id?: number | string | null;
  result?: {
    protocolVersion?: string;
    serverInfo?: { name?: string; version?: string };
    data?: unknown;
    [key: string]: unknown;
  };
  error?: {
    code: number;
    message: string;
  };
}

interface PendingRpc {
  resolve: (resp: JsonRpcResponseEnvelope) => void;
  reject: (err: Error) => void;
  timer: NodeJS.Timeout;
}

export function resolveTriadCoreBinaryPath(
  explicitBin?: string,
  env: NodeJS.ProcessEnv = process.env
): string | null {
  const fromArg = (explicitBin || '').trim();
  const fromEnv = (env.TRIAD_CORE_BIN || '').trim();
  const configured = fromArg || fromEnv;

  if (configured) {
    const resolved = path.resolve(configured);
    if (fs.existsSync(resolved) && fs.statSync(resolved).isFile()) {
      return resolved;
    }
    return null;
  }

  const exeSuffix = process.platform === 'win32' ? '.exe' : '';
  const candidates = [
    path.resolve(process.cwd(), 'triad-core', 'target', 'release', `triad-core-mcp${exeSuffix}`),
    path.resolve(process.cwd(), 'bin', `triad-core-mcp${exeSuffix}`),
  ];

  for (const candidate of candidates) {
    if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
      return candidate;
    }
  }
  return null;
}

export class TriadCoreBridge {
  private child: ChildProcessWithoutNullStreams | null = null;
  private rl: readline.Interface | null = null;
  private pending = new Map<number, PendingRpc>();
  private nextId = 1;
  private restartTimestamps: number[] = [];
  private closed = false;
  private ready = false;
  private protocolVersion: string | undefined;
  private binaryPath: string | null = null;
  private lastError: string | undefined;
  private startPromise: Promise<void> | null = null;
  private readonly explicitBin?: string;
  private readonly env: NodeJS.ProcessEnv;

  constructor(options?: { binaryPath?: string; env?: NodeJS.ProcessEnv }) {
    this.explicitBin = options?.binaryPath;
    this.env = options?.env || process.env;
  }

  status(): CoreEngineStatus {
    return {
      ready: this.ready && this.child !== null && !this.closed,
      ...(this.binaryPath ? { binaryPath: this.binaryPath } : {}),
      ...(this.protocolVersion ? { protocolVersion: this.protocolVersion } : {}),
      ...(this.lastError ? { error: this.lastError } : {}),
    };
  }

  async init(): Promise<boolean> {
    if (this.closed) {
      this.ready = false;
      this.lastError = 'triad-core-mcp bridge is closed.';
      return false;
    }

    try {
      await this.ensureStarted();
      const initResp = await this.callRaw('initialize', {});
      const proto =
        typeof initResp?.protocolVersion === 'string' ? initResp.protocolVersion : '2024-11-05';
      this.protocolVersion = proto;
      this.ready = true;
      this.lastError = undefined;
      return true;
    } catch (err) {
      this.ready = false;
      this.lastError = (err as Error).message || 'triad-core-mcp initialization failed (fail-closed).';
      return false;
    }
  }

  private async ensureStarted(): Promise<void> {
    if (this.closed) {
      throw new CoreUnavailableError('triad-core-mcp bridge has been closed.');
    }
    if (this.child && this.child.exitCode === null && !this.child.killed) {
      return;
    }
    if (this.startPromise) {
      return this.startPromise;
    }

    this.startPromise = this.spawnProcess();
    try {
      await this.startPromise;
    } finally {
      this.startPromise = null;
    }
  }

  private async spawnProcess(): Promise<void> {
    const wslBin = (this.env.TRIAD_CORE_WSL_BIN || '').trim();
    const useWsl = process.platform === 'win32' && wslBin.length > 0;
    const resolvedBin = useWsl ? `wsl.exe:${wslBin}` : resolveTriadCoreBinaryPath(this.explicitBin, this.env);
    this.binaryPath = resolvedBin;
    if (!resolvedBin) {
      const configured = (this.explicitBin || this.env.TRIAD_CORE_BIN || '').trim();
      const detail = configured
        ? `TRIAD_CORE_BIN binary not found at '${configured}'.`
        : 'triad-core-mcp binary not found (checked TRIAD_CORE_BIN, ./triad-core/target/release/triad-core-mcp, ./bin/triad-core-mcp).';
      this.ready = false;
      this.lastError = detail;
      throw new CoreUnavailableError(`triad-core-mcp unavailable (fail-closed): ${detail}`);
    }

    const now = Date.now();
    this.restartTimestamps = this.restartTimestamps.filter(
      (ts) => now - ts <= CORE_RESTART_WINDOW_MS
    );
    if (this.restartTimestamps.length >= CORE_MAX_RESTARTS_IN_WINDOW) {
      const msg = `triad-core-mcp restart budget exceeded (${CORE_MAX_RESTARTS_IN_WINDOW} restarts in ${CORE_RESTART_WINDOW_MS}ms).`;
      this.ready = false;
      this.lastError = msg;
      throw new CoreUnavailableError(msg);
    }
    this.restartTimestamps.push(now);

    const child = useWsl
      ? spawn('wsl.exe', ['-e', wslBin], {
          stdio: ['pipe', 'pipe', 'pipe'],
          windowsHide: true,
        })
      : spawn(resolvedBin, [], {
          stdio: ['pipe', 'pipe', 'pipe'],
          windowsHide: true,
        });

    this.child = child;
    const rl = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });
    this.rl = rl;

    rl.on('line', (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      let parsed: JsonRpcResponseEnvelope;
      try {
        parsed = JSON.parse(trimmed) as JsonRpcResponseEnvelope;
      } catch {
        return;
      }
      const idNum = typeof parsed.id === 'number' ? parsed.id : Number(parsed.id);
      if (!Number.isFinite(idNum)) return;
      const pendingReq = this.pending.get(idNum);
      if (!pendingReq) return;
      this.pending.delete(idNum);
      clearTimeout(pendingReq.timer);
      pendingReq.resolve(parsed);
    });

    child.stderr.on('data', () => {
      // Drain stderr to avoid backpressure stall
    });

    child.on('error', (err) => {
      this.handleProcessDown(`triad-core-mcp process error: ${err.message}`);
    });

    child.on('exit', (code, signal) => {
      this.handleProcessDown(
        `triad-core-mcp exited unexpectedly (code=${code ?? 'null'}, signal=${signal ?? 'null'}).`
      );
    });
  }

  private handleProcessDown(reason: string): void {
    this.ready = false;
    this.lastError = reason;
    if (this.rl) {
      this.rl.close();
      this.rl = null;
    }
    this.child = null;

    for (const [id, entry] of this.pending.entries()) {
      clearTimeout(entry.timer);
      entry.reject(new CoreUnavailableError(reason));
      this.pending.delete(id);
    }
  }

  async close(): Promise<void> {
    this.closed = true;
    this.ready = false;
    for (const [id, entry] of this.pending.entries()) {
      clearTimeout(entry.timer);
      entry.reject(new CoreUnavailableError('triad-core-mcp bridge closed.'));
      this.pending.delete(id);
    }
    if (this.rl) {
      this.rl.close();
      this.rl = null;
    }
    if (this.child) {
      const proc = this.child;
      this.child = null;
      try {
        proc.stdin.end();
      } catch {
        // ignore
      }
      try {
        proc.kill();
      } catch {
        // ignore
      }
    }
  }

  async callRaw(
    method: string,
    params: Record<string, unknown> = {}
  ): Promise<NonNullable<JsonRpcResponseEnvelope['result']>> {
    await this.ensureStarted();
    const child = this.child;
    if (!child || !child.stdin.writable) {
      this.handleProcessDown('triad-core-mcp stdin is not writable.');
      throw new CoreUnavailableError('triad-core-mcp stdin unavailable (fail-closed).');
    }

    const id = this.nextId++;
    const line = JSON.stringify({
      jsonrpc: '2.0',
      method,
      params,
      id,
    });

    const response = await new Promise<JsonRpcResponseEnvelope>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        this.handleProcessDown(`triad-core-mcp RPC '${method}' timed out after ${CORE_RPC_TIMEOUT_MS}ms.`);
        try {
          child.kill();
        } catch {
          // ignore
        }
        reject(new CoreUnavailableError(`triad-core-mcp RPC '${method}' timed out after ${CORE_RPC_TIMEOUT_MS}ms.`));
      }, CORE_RPC_TIMEOUT_MS);

      this.pending.set(id, { resolve, reject, timer });

      try {
        child.stdin.write(`${line}\n`, 'utf8', (writeErr) => {
          if (writeErr) {
            const pendingReq = this.pending.get(id);
            if (pendingReq) {
              this.pending.delete(id);
              clearTimeout(pendingReq.timer);
              reject(new CoreUnavailableError(`triad-core-mcp write failed: ${writeErr.message}`));
            }
          }
        });
      } catch (err) {
        const pendingReq = this.pending.get(id);
        if (pendingReq) {
          this.pending.delete(id);
          clearTimeout(pendingReq.timer);
        }
        reject(new CoreUnavailableError(`triad-core-mcp write threw: ${(err as Error).message}`));
      }
    });

    if (response.error) {
      if (response.error.code === -32602) {
        throw new CoreInvalidRequestError(response.error.message);
      }
      throw new CoreUnavailableError(
        `triad-core-mcp RPC error (${response.error.code}): ${response.error.message}`
      );
    }

    return response.result || {};
  }

  async callTool<T = unknown>(
    toolName: string,
    args: Record<string, unknown> = {}
  ): Promise<T> {
    const result = await this.callRaw('tools/call', {
      name: toolName,
      arguments: args,
    });
    this.ready = true;
    this.lastError = undefined;
    if (result && typeof result === 'object' && 'data' in result && result.data !== undefined) {
      return result.data as T;
    }
    return result as T;
  }

  async health(): Promise<Record<string, unknown>> {
    return this.callTool<Record<string, unknown>>('triad_health', {});
  }

  async getDagRoot(): Promise<CoreDagRootOutput> {
    return this.callTool<CoreDagRootOutput>('triad_get_dag_root', {});
  }

  async stepTelemetry(
    req: TelemetryStepRequest,
    latencyContext?: { shardedAvgLatencyMs?: number; evalshaAvgLatencyMs?: number }
  ): Promise<CoreStepTelemetryOutput> {
    if (!req || !Array.isArray(req.nodes) || req.nodes.length === 0) {
      throw new CoreInvalidRequestError('Telemetry step requires a non-empty nodes array.');
    }

    const nowMs = Date.now();
    const sectorMap = new Map<string, string>();
    const rustNodes = req.nodes.map((n) => {
      const nodeId = String(n.nodeId || '').trim();
      if (!nodeId) {
        throw new CoreInvalidRequestError('Every telemetry node requires a non-empty nodeId.');
      }
      if (n.sector) {
        sectorMap.set(nodeId, String(n.sector));
      }
      return {
        nodeId,
        label: n.label || nodeId,
        pReal: n.pReal,
        isImpulse: Boolean(n.isImpulse),
        signalAgeMs: typeof n.signalAgeMs === 'number' ? Math.max(0, Math.floor(n.signalAgeMs)) : 0,
        timestampMs: nowMs,
      };
    });

    const raw = await this.callTool<{
      nodes: Array<{
        id: string;
        label: string;
        pReal: [number, number, number];
        pPred: [number, number, number];
        vel: [number, number, number];
        deviationMm: number;
        driftMm: number;
        kineticEnergy: number;
        signalAgeMs: number;
        deadbandSuppressed: boolean;
        resetToReal: boolean;
        confidenceDecayActive: boolean;
        confidence: number;
        dirty: boolean;
        octreeCell: string;
        lastTxMs: number;
      }>;
      ringBuffer: RingBufferSlot[];
      merkle?: { dagRootHash?: string; leafHashes?: Record<string, string>; [k: string]: unknown };
      metrics: Omit<TriadMetricsSnapshot, 'shardedAvgLatencyMs' | 'evalshaAvgLatencyMs'>;
    }>('triad_step_telemetry', {
      dtSec: typeof req.dtSec === 'number' && req.dtSec > 0 ? req.dtSec : 0.05,
      nodes: rustNodes,
      thresholds: {
        deadbandMm: typeof req.deadbandMm === 'number' ? req.deadbandMm : 0.8,
        driftResetMm: typeof req.driftResetMm === 'number' ? req.driftResetMm : 15.0,
        decayGateMs: typeof req.decayGateMs === 'number' ? req.decayGateMs : 400,
        deadbandEnabled: req.deadbandEnabled !== false,
        priorityDropperEnabled: req.priorityDropperEnabled !== false,
      },
    });

    const dagRootHash =
      raw.metrics?.dagRootHash || raw.merkle?.dagRootHash || '';

    const nodes: SpatialNodeState[] = (raw.nodes || []).map((n) => ({
      id: n.id,
      label: n.label,
      sector: sectorMap.get(n.id) || 'alpha',
      pReal: { x: n.pReal[0], y: n.pReal[1], z: n.pReal[2] },
      pPred: { x: n.pPred[0], y: n.pPred[1], z: n.pPred[2] },
      vel: { x: n.vel[0], y: n.vel[1], z: n.vel[2] },
      deviationMm: n.deviationMm,
      driftMm: n.driftMm,
      kineticEnergy: n.kineticEnergy,
      signalAgeMs: n.signalAgeMs,
      deadbandSuppressed: n.deadbandSuppressed,
      resetToRealTriggered: n.resetToReal,
      confidenceDecayActive: n.confidenceDecayActive,
      confidence: n.confidence,
      dirty: n.dirty,
      hash: raw.merkle?.leafHashes?.[n.id] || dagRootHash.slice(0, 16),
      octreeCell: n.octreeCell,
      lastTxMs: n.lastTxMs,
    }));

    const metrics: TriadMetricsSnapshot = {
      ...raw.metrics,
      dagRootHash,
      shardedAvgLatencyMs: latencyContext?.shardedAvgLatencyMs ?? 0,
      evalshaAvgLatencyMs: latencyContext?.evalshaAvgLatencyMs ?? 0,
    };

    const ringBuffer: RingBufferSlot[] = (raw.ringBuffer || []).map((slot, idx) => {
      const s = slot as unknown as Record<string, unknown>;
      const energyNum = Number(s.energy ?? s.kineticEnergy ?? 0);
      const devNum = Number(s.deviationMm ?? 0);
      const tsNum = Number(s.timestampMs ?? nowMs);
      return {
        slotIndex:
          typeof s.slotIndex === 'number' && Number.isFinite(s.slotIndex) ? s.slotIndex : idx,
        nodeId: String(s.nodeId || ''),
        energy: Number.isFinite(energyNum) ? energyNum : 0,
        deviationMm: Number.isFinite(devNum) ? devNum : 0,
        isImpulse: Boolean(s.isImpulse),
        accepted: s.accepted !== false,
        timestampMs: Number.isFinite(tsNum) ? tsNum : nowMs,
      };
    });

    return {
      dagRootHash,
      nodes,
      ringBuffer,
      metrics,
      merkle: raw.merkle,
    };
  }

  async sekedEvaluate(params: {
    e: number;
    r: number;
    c: number;
    d: number;
    s: number;
    profile?: SekedRuleProfile;
    face?: ProductFace;
    deltaMm?: { dx?: number; dy?: number; dz?: number; deadbandSuppressed?: boolean };
  }): Promise<SekedEvaluation> {
    const face: ProductFace =
      params.face && SEKED_FACE_DOMAIN_LABELS[params.face] ? params.face : 'swarm';
    const profile: SekedRuleProfile =
      params.profile === 'seked_v1' ? 'seked_v1' : 'triad_runtime';

    const raw = await this.callTool<
      Omit<SekedEvaluation, 'domainLabels' | 'evaluatedAt' | 'wireFrame'> & {
        wireFrame: Partial<SekedWireFrame> & {
          frameBytes: number;
          frameHex: string;
          crc32cHex: string;
        };
        domainLabels?: SekedEvaluation['domainLabels'];
        evaluatedAt?: string;
      }
    >('triad_seked_evaluate', {
      e: params.e,
      r: params.r,
      c: params.c,
      d: params.d,
      s: params.s,
      profile,
      face,
      ...(params.deltaMm ? { deltaMm: params.deltaMm } : {}),
    });

    const nibbleBytes =
      typeof raw.wireFrame?.nibbleBytes === 'number' && Number.isFinite(raw.wireFrame.nibbleBytes)
        ? raw.wireFrame.nibbleBytes
        : 64;

    let baselineJsonBytes =
      typeof raw.wireFrame?.baselineJsonBytes === 'number' &&
      Number.isFinite(raw.wireFrame.baselineJsonBytes)
        ? raw.wireFrame.baselineJsonBytes
        : 0;

    if (baselineJsonBytes <= 0) {
      const jsonEquivalent = JSON.stringify({
        profile: raw.profile || profile,
        face: raw.face || face,
        primitives: raw.primitives,
        ratios: raw.ratios,
        directive: raw.directive,
        deltaMm: params.deltaMm || {},
        crc32cHex: raw.wireFrame?.crc32cHex || '',
      });
      baselineJsonBytes = new TextEncoder().encode(jsonEquivalent).length * 5;
    }

    const compressionRatio =
      typeof raw.wireFrame?.compressionRatio === 'number' &&
      Number.isFinite(raw.wireFrame.compressionRatio)
        ? raw.wireFrame.compressionRatio
        : Number((baselineJsonBytes / Math.max(1, nibbleBytes)).toFixed(2));

    const wireFrame: SekedWireFrame = {
      frameBytes: raw.wireFrame?.frameBytes ?? 23,
      frameHex: raw.wireFrame?.frameHex ?? '',
      crc32cHex: raw.wireFrame?.crc32cHex ?? '',
      nibbleBytes,
      baselineJsonBytes,
      compressionRatio,
    };

    const resolvedFace: ProductFace =
      raw.face && SEKED_FACE_DOMAIN_LABELS[raw.face] ? raw.face : face;

    return {
      profile: raw.profile || profile,
      face: resolvedFace,
      primitives: raw.primitives,
      ratios: raw.ratios,
      directive: raw.directive,
      directiveIndex: raw.directiveIndex,
      actionGuidance: raw.actionGuidance,
      wireFrame,
      domainLabels: raw.domainLabels || SEKED_FACE_DOMAIN_LABELS[resolvedFace],
      evaluatedAt: raw.evaluatedAt || new Date().toISOString(),
    };
  }

  async sekedVerify100k(
    profile: SekedRuleProfile = 'triad_runtime'
  ): Promise<Omit<SekedMatrixVerificationReport, 'sha256Digest'>> {
    const raw = await this.callTool<
      Omit<SekedMatrixVerificationReport, 'sha256Digest' | 'verifiedAt'> & {
        verifiedAt?: string;
      }
    >('triad_seked_verify_100k', { profile });
    return {
      ...raw,
      verifiedAt: raw.verifiedAt || new Date().toISOString(),
    };
  }
}
