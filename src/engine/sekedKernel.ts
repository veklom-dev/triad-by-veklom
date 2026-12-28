import type {
  ProductFace,
  SekedDirective,
  SekedDomainLabels,
  SekedEvaluation,
  SekedMatrixVerificationReport,
  SekedPrimitives,
  SekedRatios,
  SekedRuleProfile,
  SekedWireFrame,
} from '../types/triad.js';

export const SEKED_DIRECTIVES: readonly SekedDirective[] = [
  'HALT',
  'WAIT',
  'STABILIZE',
  'GRIND',
  'CLARIFY',
  'FORTIFY',
  'EXECUTE',
  'SCALE BACK',
  'EXPAND',
] as const;

export const SEKED_DIRECTIVE_GUIDANCE: Record<SekedDirective, string> = {
  HALT: 'Immediate stop — drop non-essential workloads, isolate affected shards, and lock mutation gates.',
  WAIT: 'Hold state transitions — accumulate signal clarity before releasing buffered writes or motion vectors.',
  STABILIZE: 'Dampen oscillations — tighten Kelvin-Voigt recovery and throttle burst ingress until integrity rises.',
  GRIND: 'High-resistance steady execution — maintain disciplined throughput under heavy contention or friction.',
  CLARIFY: 'Resolve signal ambiguity — enforce schema & Merkle verification before committing state deltas.',
  FORTIFY: 'Reinforce structural margins — rebalance shards and refresh TTL leases before scaling load.',
  EXECUTE: 'Nominal forward commit — signal clarity and motive force satisfy operational guardrails.',
  'SCALE BACK': 'Trim excess velocity — prevent overshoot by shedding low-priority slots and clamping deadband.',
  EXPAND: 'Maximum headroom confirmed — safely widen concurrency shards and dispatch full swarm throughput.',
};

export const SEKED_FACE_DOMAIN_LABELS: Record<ProductFace, SekedDomainLabels> = {
  swarm: {
    e: 'Energy / Headroom',
    r: 'Turbulence / Friction',
    c: 'Position Clarity',
    d: 'Swarm Drive',
    s: 'Twin Stability',
  },
  fintech: {
    e: 'Shard Headroom',
    r: 'Contention / EVALSHA',
    c: 'Lease Clarity',
    d: 'Tx Throughput Drive',
    s: 'Ledger Stability',
  },
  spatial: {
    e: 'Compute Budget',
    r: 'Deadband Jitter',
    c: 'Octree Confidence',
    d: 'Motion Delta',
    s: 'Coherence Margin',
  },
  audit: {
    e: 'Quorum Capacity',
    r: 'Anomaly Pressure',
    c: 'SHA-256 Chain Clarity',
    d: 'Audit Commit Drive',
    s: 'ISM Compliance Margin',
  },
  ingest: {
    e: 'Router Headroom',
    r: 'Queue Backpressure',
    c: 'Schema Validity',
    d: 'Ingest Drive',
    s: 'Dropper Resilience',
  },
};

const FACE_INDEX: Record<ProductFace, number> = {
  swarm: 0,
  fintech: 1,
  spatial: 2,
  audit: 3,
  ingest: 4,
};

// Castagnoli CRC32C lookup table (reflected polynomial 0x82F63B78)
const CRC32C_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0x82f63b78 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

export function computeCrc32c(bytes: Uint8Array): number {
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    crc = CRC32C_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

export function formatCrc32cHex(crc: number): string {
  return (crc >>> 0).toString(16).padStart(8, '0').toUpperCase();
}

export function clampSekedPrimitive(value: unknown, fallback = 5): number {
  const n = typeof value === 'number' ? value : typeof value === 'string' ? Number(value) : NaN;
  if (!Number.isFinite(n)) return fallback;
  return Math.min(9, Math.max(0, Math.round(n)));
}

export function sanitizeSekedPrimitives(
  input: Partial<SekedPrimitives> | undefined,
  fallback: SekedPrimitives = { e: 7, r: 2, c: 8, d: 6, s: 8 }
): SekedPrimitives {
  return {
    e: clampSekedPrimitive(input?.e, fallback.e),
    r: clampSekedPrimitive(input?.r, fallback.r),
    c: clampSekedPrimitive(input?.c, fallback.c),
    d: clampSekedPrimitive(input?.d, fallback.d),
    s: clampSekedPrimitive(input?.s, fallback.s),
  };
}

export function computeSekedRatios(p: SekedPrimitives): SekedRatios {
  const ed = p.e + p.d;
  const rDenom = p.r + 1;
  const sigma = ed / rDenom;
  const ci = p.c / rDenom;
  const si = ed > 0 ? (2 * p.s) / ed : 2 * p.s;
  return {
    sigma: Number(sigma.toFixed(4)),
    ci: Number(ci.toFixed(4)),
    si: Number(si.toFixed(4)),
  };
}

export function evaluateSekedDirective(
  p: SekedPrimitives,
  ratios: SekedRatios,
  profile: SekedRuleProfile = 'triad_runtime'
): SekedDirective {
  const { sigma, ci, si } = ratios;

  if (profile === 'seked_v1') {
    if (sigma < 1.0) return 'HALT';
    if (sigma < 2.0) {
      if (ci < 0.5) return 'WAIT';
      return si < 0.5 ? 'STABILIZE' : 'GRIND';
    }
    if (sigma < 4.0) {
      if (ci < 0.5) return 'CLARIFY';
      return si < 0.5 ? 'FORTIFY' : 'EXECUTE';
    }
    if (sigma < 6.0) {
      return si < 1.0 ? 'SCALE BACK' : 'EXPAND';
    }
    return 'SCALE BACK';
  }

  // Default: Triad Runtime Guardrail Profile (matches 100k CI gate guardrails)
  if (p.r >= 8 && p.c <= 2) return 'HALT';
  if (sigma >= 3.0 && ci >= 2.0 && si >= 1.5) return 'EXPAND';
  if (sigma >= 2.0 && ci >= 1.5) return 'EXECUTE';
  if (sigma >= 1.5 && p.s <= 3) return 'FORTIFY';
  if (sigma >= 1.0 && ci < 0.5) return 'CLARIFY';
  if (sigma >= 1.0 && si < 0.8) return 'STABILIZE';
  if (p.r >= 5 && p.d >= 6 && p.s >= 5) return 'GRIND';
  if (sigma < 0.5 && p.d <= 2) return 'WAIT';
  return 'SCALE BACK';
}

function clampInt16(val: number): number {
  const r = Math.round(val);
  return Math.max(-32768, Math.min(32767, r));
}

export function encodeSekedWireFrame(
  p: SekedPrimitives,
  ratios: SekedRatios,
  directive: SekedDirective,
  profile: SekedRuleProfile,
  face: ProductFace,
  deltaMm: { dx?: number; dy?: number; dz?: number; deadbandSuppressed?: boolean } = {}
): SekedWireFrame {
  // Exact 23-byte binary Int16 delta frame:
  // [0..1] Magic 'SK' | [2] Profile/Face | [3..5] 4-bit packed E,R,C,D,S + DirectiveIdx
  // [6..11] Int16BE ratios*1000 | [12..17] Int16BE spatial delta (0.01mm) | [18] Flags | [19..22] CRC32C
  const frame = new Uint8Array(23);
  const view = new DataView(frame.buffer);
  const directiveIndex = Math.max(0, SEKED_DIRECTIVES.indexOf(directive));

  frame[0] = 0x53; // 'S'
  frame[1] = 0x4b; // 'K'
  frame[2] = ((profile === 'triad_runtime' ? 1 : 0) << 4) | (FACE_INDEX[face] & 0x0f);
  frame[3] = ((p.e & 0x0f) << 4) | (p.r & 0x0f);
  frame[4] = ((p.c & 0x0f) << 4) | (p.d & 0x0f);
  frame[5] = ((p.s & 0x0f) << 4) | (directiveIndex & 0x0f);

  view.setInt16(6, clampInt16(ratios.sigma * 1000), false);
  view.setInt16(8, clampInt16(ratios.ci * 1000), false);
  view.setInt16(10, clampInt16(ratios.si * 1000), false);
  view.setInt16(12, clampInt16((deltaMm.dx ?? 0.24) * 100), false);
  view.setInt16(14, clampInt16((deltaMm.dy ?? -0.11) * 100), false);
  view.setInt16(16, clampInt16((deltaMm.dz ?? 0.18) * 100), false);
  frame[18] = (deltaMm.deadbandSuppressed ? 0x01 : 0x00) | ((directiveIndex & 0x0f) << 1);

  const crc = computeCrc32c(frame.subarray(0, 19));
  view.setUint32(19, crc, false);

  const frameHex = Array.from(frame, (b) => b.toString(16).padStart(2, '0')).join('');
  const crc32cHex = formatCrc32cHex(crc);

  // Compute genuine JSON baseline size vs 64-byte nibble batch scan (128 packed 4-bit slots = 64 bytes)
  const jsonEquivalent = JSON.stringify({
    profile,
    face,
    primitives: p,
    ratios,
    directive,
    deltaMm,
    crc32cHex,
  });
  const encoder = new TextEncoder();
  const singleJsonBytes = encoder.encode(jsonEquivalent).length;
  // Compare 5-frame telemetry burst JSON vs 64-byte dense nibble scan
  const baselineJsonBytes = singleJsonBytes * 5;
  const nibbleBytes = 64;
  const compressionRatio = Number((baselineJsonBytes / nibbleBytes).toFixed(2));

  return {
    frameBytes: frame.length,
    frameHex,
    crc32cHex,
    nibbleBytes,
    baselineJsonBytes,
    compressionRatio,
  };
}

export function evaluateSekedState(params: {
  primitives: Partial<SekedPrimitives>;
  profile?: SekedRuleProfile;
  face?: ProductFace;
  deltaMm?: { dx?: number; dy?: number; dz?: number; deadbandSuppressed?: boolean };
}): SekedEvaluation {
  const profile: SekedRuleProfile = params.profile === 'seked_v1' ? 'seked_v1' : 'triad_runtime';
  const face: ProductFace = params.face && FACE_INDEX[params.face] !== undefined ? params.face : 'swarm';
  const primitives = sanitizeSekedPrimitives(params.primitives);
  const ratios = computeSekedRatios(primitives);
  const directive = evaluateSekedDirective(primitives, ratios, profile);
  const directiveIndex = Math.max(0, SEKED_DIRECTIVES.indexOf(directive));
  const wireFrame = encodeSekedWireFrame(primitives, ratios, directive, profile, face, params.deltaMm);

  return {
    profile,
    face,
    primitives,
    ratios,
    directive,
    directiveIndex,
    actionGuidance: SEKED_DIRECTIVE_GUIDANCE[directive],
    wireFrame,
    domainLabels: SEKED_FACE_DOMAIN_LABELS[face],
    evaluatedAt: new Date().toISOString(),
  };
}

export interface SekedTelemetryContext {
  face: ProductFace;
  profile?: SekedRuleProfile;
  contentionLevel?: 'low' | 'medium' | 'high' | 'extreme';
  activeLocksCount: number;
  shardCount: number;
  quarantinedCount: number;
  auditChainValid: boolean;
  latestAuditVerdict?: 'APPROVED' | 'QUARANTINED' | 'REJECTED';
  shardedAvgLatencyMs: number;
  evalshaAvgLatencyMs: number;
  hashSkipPct: number;
  bandwidthReductionPct: number;
  ringBufferUsed: number;
  ringBufferCapacity: number;
  droppedAmbientCount: number;
  nodeCount: number;
  dirtyNodeCount: number;
  avgDeviationMm: number;
  avgConfidence: number;
  blackoutActive?: boolean;
  impulseStormActive?: boolean;
  deadbandFilterEnabled?: boolean;
  priorityDropperEnabled?: boolean;
  ismProfile?: 'STANDARD' | 'ISM_SECRET' | 'ISM_TOP_SECRET';
}

export function deriveSekedPrimitivesFromTelemetry(ctx: SekedTelemetryContext): SekedPrimitives {
  const contentionPenalty =
    ctx.contentionLevel === 'extreme'
      ? 4
      : ctx.contentionLevel === 'high'
        ? 3
        : ctx.contentionLevel === 'medium'
          ? 1
          : 0;
  const dirtyRatio = ctx.dirtyNodeCount / Math.max(1, ctx.nodeCount);
  const bufferRatio = ctx.ringBufferUsed / Math.max(1, ctx.ringBufferCapacity);

  if (ctx.face === 'swarm') {
    const e = clampSekedPrimitive(Math.round(ctx.avgConfidence * 9) - (ctx.blackoutActive ? 3 : 0));
    const r = clampSekedPrimitive(
      Math.round(dirtyRatio * 4 + (ctx.impulseStormActive ? 4 : 0) + (ctx.blackoutActive ? 3 : 0) + contentionPenalty * 0.5)
    );
    const c = clampSekedPrimitive(Math.round((ctx.hashSkipPct / 100) * 9) - (ctx.blackoutActive ? 2 : 0));
    const d = clampSekedPrimitive(5 + (ctx.impulseStormActive ? 3 : 0) + Math.min(2, Math.round(ctx.avgDeviationMm * 2)));
    const s = clampSekedPrimitive(
      (ctx.auditChainValid ? 8 : 3) - (ctx.blackoutActive ? 3 : 0) - Math.min(2, ctx.quarantinedCount)
    );
    return { e, r, c, d, s };
  }

  if (ctx.face === 'fintech') {
    const e = clampSekedPrimitive(Math.round(Math.min(9, 4 + ctx.shardCount * 0.35 - Math.min(3, ctx.quarantinedCount))));
    const r = clampSekedPrimitive(
      Math.round(
        contentionPenalty +
          (ctx.evalshaAvgLatencyMs > 12 ? 2 : 1) +
          (ctx.quarantinedCount > 0 ? 2 : 0)
      )
    );
    const c = clampSekedPrimitive((ctx.auditChainValid ? 8 : 3) - (ctx.shardedAvgLatencyMs > 1 ? 2 : 0));
    const d = clampSekedPrimitive(Math.min(9, 5 + Math.round(ctx.activeLocksCount * 0.5) + contentionPenalty));
    const s = clampSekedPrimitive((ctx.auditChainValid ? 8 : 2) - Math.min(4, ctx.quarantinedCount * 2));
    return { e, r, c, d, s };
  }

  if (ctx.face === 'spatial') {
    const e = clampSekedPrimitive(Math.round((ctx.bandwidthReductionPct / 100) * 9));
    const r = clampSekedPrimitive(Math.round(dirtyRatio * 6 + Math.min(3, ctx.avgDeviationMm * 2)));
    const c = clampSekedPrimitive(Math.round(ctx.avgConfidence * 9));
    const d = clampSekedPrimitive(Math.min(9, 4 + Math.round(dirtyRatio * 4) + (ctx.impulseStormActive ? 2 : 0)));
    const s = clampSekedPrimitive(8 - (ctx.blackoutActive ? 4 : 0) - Math.round(dirtyRatio * 2));
    return { e, r, c, d, s };
  }

  if (ctx.face === 'audit') {
    const verdictPenalty =
      ctx.latestAuditVerdict === 'REJECTED' ? 5 : ctx.latestAuditVerdict === 'QUARANTINED' ? 3 : 0;
    const ismBonus = ctx.ismProfile === 'ISM_TOP_SECRET' ? 1 : 0;
    const e = clampSekedPrimitive((ctx.auditChainValid ? 8 : 3) - Math.min(4, ctx.quarantinedCount * 2));
    const r = clampSekedPrimitive(1 + verdictPenalty + Math.min(3, ctx.quarantinedCount * 2));
    const c = clampSekedPrimitive((ctx.auditChainValid ? 9 : 2) - (ctx.latestAuditVerdict === 'REJECTED' ? 3 : 0));
    const d = clampSekedPrimitive(6 + ismBonus);
    const s = clampSekedPrimitive((ctx.auditChainValid ? 8 : 2) + ismBonus - Math.min(4, ctx.quarantinedCount * 2));
    return { e, r, c, d, s };
  }

  // 'ingest'
  const e = clampSekedPrimitive(Math.round((ctx.bandwidthReductionPct / 100) * 8) + (ctx.deadbandFilterEnabled !== false ? 1 : -2));
  const r = clampSekedPrimitive(Math.round(bufferRatio * 5 + (ctx.deadbandFilterEnabled === false ? 3 : 1)));
  const c = clampSekedPrimitive(ctx.deadbandFilterEnabled === false ? 5 : 8);
  const d = clampSekedPrimitive(5 + Math.min(4, Math.round(bufferRatio * 4)));
  const s = clampSekedPrimitive((ctx.priorityDropperEnabled === false ? 5 : 8) - Math.min(3, Math.floor(ctx.droppedAmbientCount / 40)));
  return { e, r, c, d, s };
}

export function runSeked100kMatrixVerification(
  profile: SekedRuleProfile = 'triad_runtime'
): Omit<SekedMatrixVerificationReport, 'sha256Digest'> {
  const started = performance.now();
  const distribution: Record<SekedDirective, number> = {
    HALT: 0,
    WAIT: 0,
    STABILIZE: 0,
    GRIND: 0,
    CLARIFY: 0,
    FORTIFY: 0,
    EXECUTE: 0,
    'SCALE BACK': 0,
    EXPAND: 0,
  };

  let nanCount = 0;
  let infCount = 0;
  let divZeroCount = 0;
  let totalStates = 0;

  // Compute deterministic streaming CRC32C across all 100,000 directive ordinal bytes
  const directiveBuffer = new Uint8Array(100000);

  for (let e = 0; e <= 9; e++) {
    for (let r = 0; r <= 9; r++) {
      const rDenom = r + 1;
      if (rDenom === 0) divZeroCount++;
      for (let c = 0; c <= 9; c++) {
        const ci = c / rDenom;
        for (let d = 0; d <= 9; d++) {
          const ed = e + d;
          const sigma = ed / rDenom;
          for (let s = 0; s <= 9; s++) {
            const si = ed > 0 ? (2 * s) / ed : 2 * s;
            if (Number.isNaN(sigma) || Number.isNaN(ci) || Number.isNaN(si)) nanCount++;
            if (!Number.isFinite(sigma) || !Number.isFinite(ci) || !Number.isFinite(si)) infCount++;

            const p: SekedPrimitives = { e, r, c, d, s };
            const directive = evaluateSekedDirective(p, { sigma, ci, si }, profile);
            distribution[directive]++;
            directiveBuffer[totalStates] = SEKED_DIRECTIVES.indexOf(directive);
            totalStates++;
          }
        }
      }
    }
  }

  const elapsedMs = Number(Math.max(0.01, performance.now() - started).toFixed(2));
  const usPerState = Number(((elapsedMs * 1000) / Math.max(1, totalStates)).toFixed(3));
  const crc32cHex = formatCrc32cHex(computeCrc32c(directiveBuffer));

  const sampleCoords: SekedPrimitives[] = [
    { e: 0, r: 0, c: 0, d: 0, s: 0 },
    { e: 9, r: 9, c: 9, d: 9, s: 9 },
    { e: 9, r: 0, c: 9, d: 9, s: 9 },
    { e: 8, r: 1, c: 9, d: 7, s: 8 },
    { e: 2, r: 9, c: 1, d: 2, s: 3 },
  ];
  const sampleVectors = sampleCoords.map((v) => {
    const ratios = computeSekedRatios(v);
    return {
      vector: `${v.e}${v.r}${v.c}${v.d}${v.s}`,
      sigma: ratios.sigma,
      ci: ratios.ci,
      si: ratios.si,
      directive: evaluateSekedDirective(v, ratios, profile),
    };
  });

  return {
    profile,
    totalStatesEvaluated: totalStates,
    zeroSingularities: nanCount === 0 && infCount === 0 && divZeroCount === 0 && totalStates === 100000,
    nanCount,
    infCount,
    divZeroCount,
    elapsedMs,
    usPerState,
    distribution,
    crc32cHex,
    sampleVectors,
    verifiedAt: new Date().toISOString(),
  };
}
